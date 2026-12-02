import type { ProfileLanguage } from '@qualor/shared';
import { ApiError, type ProfileRow, type ProjectProfile, type ServerIssue } from './api';
import { BACKOFF_MS, MAX_CACHED_PATHS, MAX_PATHS_PER_CALL } from './limits';
import type { ProfileLookup, ProfileView } from './profile';

/**
 * No request before `BACKOFF_MS[n]` has passed since the last failure, judged by `now()`. There is
 * no timer: the retry rides the next trigger (a pull, `qualor/refresh`, a token, a folder change),
 * because a pending timer would keep the CLI alive after the editor is gone.
 */
export class BackoffGate {
  private failures = 0;
  private failedAt = 0;
  private logged = false;
  /** Counts failures; a load remembers the epoch it started in. */
  private epoch = 0;

  constructor(private readonly now: () => number) {}

  open(): boolean {
    if (this.failures === 0) return true;
    const wait = BACKOFF_MS[Math.min(this.failures - 1, BACKOFF_MS.length - 1)] ?? 0;
    return this.now() >= this.failedAt + wait;
  }

  /** The epoch a load starts in, to hand back to `fail` / `succeed`. */
  begin(): number {
    return this.epoch;
  }

  /**
   * Counts a failure once per window: a load that started before the recorded failure (a sibling
   * batch of the same burst) adds nothing. True when it was counted.
   */
  fail(started: number): boolean {
    if (started !== this.epoch) return false;
    this.failures += 1;
    this.epoch += 1;
    this.failedAt = this.now();
    return true;
  }

  /** Resets only for a load that started after the last failure. */
  succeed(started: number): void {
    if (started !== this.epoch) return;
    this.failures = 0;
    this.logged = false;
  }

  /** A failure since the last success. */
  failing(): boolean {
    return this.failures > 0;
  }

  /** True once per failure state (until the next success). */
  firstFailure(): boolean {
    if (this.logged) return false;
    this.logged = true;
    return true;
  }
}

/** Waits for a promise at most `ms`; every wait settles on `dispose()` and clears its timer. */
class Waiters {
  private readonly open = new Set<() => void>();
  private disposed = false;

  /** True when `done` settled in time; false on a timeout or a dispose. */
  wait(done: Promise<void>, ms: number): Promise<boolean> {
    if (this.disposed || ms <= 0) return Promise.resolve(false);
    return new Promise<boolean>((resolve) => {
      const finish = (ok: boolean) => {
        clearTimeout(timer);
        this.open.delete(stop);
        resolve(ok);
      };
      const stop = () => {
        finish(false);
      };
      const timer = setTimeout(stop, ms);
      this.open.add(stop);
      void done.then(() => {
        finish(true);
      });
    });
  }

  dispose(): void {
    this.disposed = true;
    for (const stop of [...this.open]) stop();
  }
}

/** No token yet: not a server failure, so no backoff. */
function isNotConnected(err: unknown): boolean {
  return (
    err instanceof ApiError &&
    err.status === 401 &&
    (err.code === 'NOT_CONNECTED' || err.code === 'NOT_SIGNED_IN')
  );
}

/** Calls a callback so that a throw is logged once and never becomes an unhandled rejection. */
class Notifier {
  private logged = false;
  constructor(private readonly debug: ((line: string) => void) | undefined) {}

  call(name: string, fn: () => void): void {
    try {
      fn();
    } catch {
      if (this.logged) return;
      this.logged = true;
      try {
        this.debug?.(`${name} callback threw`);
      } catch {
        // A throwing logger changes nothing.
      }
    }
  }
}

function describeFailure(err: unknown): string {
  if (!(err instanceof ApiError)) return 'failed';
  if (err.code === 'TOO_MANY_PAGES') return 'too many pages';
  return err.status > 0 ? String(err.status) : 'failed';
}

interface Batch {
  paths: string[];
  done: Promise<void>;
  settle: () => void;
  /** A caller stopped waiting for this load, so its result needs an `onLoaded`. */
  abandoned: boolean;
}

/**
 * The server issues of one analysis, by path (a new analysis means a new cache). A read never
 * waits longer than the caller allows; a load that lands late is reported once by `onLoaded`.
 */
export class IssueCache {
  private readonly entries = new Map<string, readonly ServerIssue[]>();
  /** The issues of the analysis this cache replaces, by path, until a path's own load lands. */
  private readonly previous: Map<string, readonly ServerIssue[]>;
  private readonly loading = new Map<string, Batch>();
  private queue: Batch[] = [];
  private immediate: NodeJS.Immediate | undefined;
  private readonly statusOverrides = new Map<string, ServerIssue['status']>();
  private readonly notifier: Notifier;
  private dead = false;
  private disposed = false;
  private readonly waiters = new Waiters();
  private readonly gate: BackoffGate;
  /** Aborted on dispose: a load still on its way is cancelled with its request. */
  private readonly abort = new AbortController();

  constructor(
    private readonly o: {
      load: (paths: readonly string[], signal: AbortSignal) => Promise<ServerIssue[]>;
      onLoaded: () => void;
      /** A 404: the project is gone for this user; the cache asks no more. */
      onError: (err: unknown) => void;
      now?: () => number;
      /** One line per failure state: method, path, status; never a token or header. */
      debug?: (line: string) => void;
      /**
       * The issues of the analysis this cache replaces ({@link IssueCache.snapshot}), shown for a
       * path until its own load lands, so the first pull after a new analysis keeps its verdicts.
       */
      previous?: ReadonlyMap<string, readonly ServerIssue[]>;
    },
  ) {
    this.gate = new BackoffGate(o.now ?? Date.now);
    this.notifier = new Notifier(o.debug);
    this.previous = new Map(o.previous);
  }

  /**
   * The path's issues, waiting for a running or new load at most waitMs. Until its load lands (late
   * or failed), the previous analysis' issues of the path; undefined when there are none.
   */
  async get(path: string, waitMs: number): Promise<readonly ServerIssue[] | undefined> {
    if (this.disposed) return undefined;
    const known = this.entries.get(path);
    if (known !== undefined) return known;
    if (this.dead) return undefined;
    const batch = this.loading.get(path) ?? this.enqueue(path);
    if (batch === undefined) return this.previous.get(path);
    const done = await this.waiters.wait(batch.done, waitMs);
    if (this.disposed || this.dead) return undefined;
    if (!done) batch.abandoned = true;
    return this.entries.get(path) ?? this.previous.get(path);
  }

  /** The issues a cache for the next analysis shows until its own loads land: this one's, by path. */
  snapshot(): ReadonlyMap<string, readonly ServerIssue[]> {
    const out = new Map(this.previous);
    for (const [path, issues] of this.entries) {
      out.delete(path);
      out.set(path, issues);
    }
    for (const path of out.keys()) {
      if (out.size <= MAX_CACHED_PATHS) break;
      out.delete(path);
    }
    return out;
  }

  /** A load failed since the last success, or the project answered 404. */
  failed(): boolean {
    return this.dead || this.gate.failing();
  }

  /** A transition's result, applied at once (the diagnostic goes before the next read). */
  setStatus(issueId: string, status: ServerIssue['status']): void {
    // Kept for loads still on their way: an older answer must not undo a newer verdict.
    this.statusOverrides.set(issueId, status);
    for (const map of [this.entries, this.previous]) {
      for (const [path, issues] of map) {
        if (issues.some((i) => i.id === issueId)) {
          map.set(
            path,
            issues.map((i) => (i.id === issueId ? { ...i, status } : i)),
          );
        }
      }
    }
  }

  /** Settles every pending wait and aborts the loads still on their way. */
  dispose(): void {
    this.disposed = true;
    this.abort.abort();
    this.queue = [];
    if (this.immediate !== undefined) clearImmediate(this.immediate);
    this.immediate = undefined;
    this.waiters.dispose();
  }

  private enqueue(path: string): Batch | undefined {
    if (!this.gate.open()) return undefined;
    let batch = this.queue[this.queue.length - 1];
    if (batch === undefined || batch.paths.length >= MAX_PATHS_PER_CALL) {
      let settle: () => void = () => undefined;
      const done = new Promise<void>((resolve) => {
        settle = resolve;
      });
      batch = { paths: [], done, settle, abandoned: false };
      this.queue.push(batch);
    }
    batch.paths.push(path);
    this.loading.set(path, batch);
    // After the current macrotask, so pulls of separate message handlers share a call.
    this.immediate ??= setImmediate(() => {
      this.flush();
    });
    return batch;
  }

  private flush(): void {
    this.immediate = undefined;
    const batches = this.queue;
    this.queue = [];
    if (this.disposed) return;
    for (const batch of batches) void this.run(batch);
  }

  private async run(batch: Batch): Promise<void> {
    const started = this.gate.begin();
    let ok = false;
    try {
      const items = await this.o.load(batch.paths, this.abort.signal);
      if (!this.disposed) {
        this.gate.succeed(started);
        for (const path of batch.paths) {
          this.store(
            path,
            items.filter((i) => i.path === path),
          );
        }
        ok = true;
      }
    } catch (err) {
      if (!this.disposed) this.fail(err, started);
    } finally {
      for (const path of batch.paths) this.loading.delete(path);
      batch.settle();
    }
    if (ok && batch.abandoned && !this.disposed) this.notifier.call('onLoaded', this.o.onLoaded);
  }

  private store(path: string, issues: ServerIssue[]): void {
    this.previous.delete(path);
    this.entries.delete(path);
    this.entries.set(
      path,
      issues.map((i) => {
        const status = this.statusOverrides.get(i.id);
        return status === undefined ? i : { ...i, status };
      }),
    );
    while (this.entries.size > MAX_CACHED_PATHS) {
      const oldest = this.entries.keys().next();
      if (oldest.done === true) break;
      this.entries.delete(oldest.value);
    }
  }

  private fail(err: unknown, started: number): void {
    if (isNotConnected(err)) return;
    if (err instanceof ApiError && err.status === 404) {
      if (this.dead) return;
      this.dead = true;
      this.notifier.call('onError', () => {
        this.o.onError(err);
      });
      return;
    }
    // Anything else (5xx, too many pages, no network, a refused token) keeps the last good data.
    if (this.gate.fail(started) && this.gate.firstFailure()) {
      this.o.debug?.(`GET /issues ${describeFailure(err)}`);
    }
  }
}

interface ProfileLoad {
  done: Promise<void>;
  view: ProfileView | null;
  abandoned: boolean;
}

type Profile = NonNullable<ProjectProfile['profile']>;

/**
 * The profile rows of one binding, loaded once per profile (the file language's and `*`). Each
 * profile has its own backoff: one that cannot be read turns off the filtering of only the findings
 * it governs.
 */
export class ProfileCache {
  private readonly loads = new Map<string, ProfileLoad>();
  private readonly gates = new Map<string, BackoffGate>();
  private inFlight = 0;
  private disposed = false;
  private readonly waiters = new Waiters();
  private readonly notifier: Notifier;
  private readonly abort = new AbortController();

  constructor(
    private readonly o: {
      profiles: readonly ProjectProfile[];
      rows: (profileId: string, language: string, signal: AbortSignal) => Promise<ProfileRow[]>;
      onLoaded: () => void;
      now?: () => number;
      /** One line per profile and failure state: method, path, status; never a token or header. */
      warn?: (line: string) => void;
      debug?: (line: string) => void;
      /**
       * The views of the cache this one replaces ({@link ProfileCache.views}), by language, used for
       * a language until its own profile loads, so the first pull after a renewal keeps filtering.
       */
      previous?: ReadonlyMap<string, ProfileView>;
    },
  ) {
    this.notifier = new Notifier(o.debug);
  }

  /**
   * The views of the file language's profile and `*`, waiting at most waitMs for those on their
   * way. A profile that is not loaded (failing, or not in time) filters nothing; null when none is.
   */
  async lookup(fileLanguage: string | null, waitMs: number): Promise<ProfileLookup | null> {
    if (this.disposed) return null;
    const wanted = this.o.profiles.filter(
      (p) => p.profile !== null && (p.language === '*' || p.language === fileLanguage),
    );
    const pending = this.pendingLoads(wanted);
    if (pending.length > 0) {
      const done = await this.waiters.wait(
        Promise.all(pending.map((l) => l.done)).then(() => undefined),
        waitMs,
      );
      if (!done) for (const l of pending) l.abandoned = true;
    }
    const views = new Map<string, ProfileView>();
    for (const p of wanted) {
      const view = this.viewOf(p) ?? this.o.previous?.get(p.language);
      if (view !== undefined) views.set(p.language, view);
    }
    if (views.size === 0) return null;
    return (language: ProfileLanguage) => views.get(language) ?? null;
  }

  /** The loads of `wanted` that have no view yet; one that is not running is started. */
  private pendingLoads(wanted: readonly ProjectProfile[]): ProfileLoad[] {
    const pending: ProfileLoad[] = [];
    for (const p of wanted) {
      if (p.profile === null) continue;
      const load = this.loads.get(p.profile.id) ?? this.start(p.language, p.profile);
      if (load !== undefined && load.view === null) pending.push(load);
    }
    return pending;
  }

  /** What a cache that replaces this one uses until its own loads land: the views by language. */
  views(): ReadonlyMap<string, ProfileView> {
    const out = new Map(this.o.previous);
    for (const p of this.o.profiles) {
      const view = this.viewOf(p);
      if (view !== undefined) out.set(p.language, view);
    }
    return out;
  }

  /** A load failed since the last success of its profile. */
  failed(): boolean {
    for (const gate of this.gates.values()) if (gate.failing()) return true;
    return false;
  }

  /** Settles every pending wait and aborts the loads still on their way. */
  dispose(): void {
    this.disposed = true;
    this.abort.abort();
    this.waiters.dispose();
  }

  /** The loaded view of a profile; undefined while it loads, after a failure, or for none. */
  private viewOf(p: ProjectProfile): ProfileView | undefined {
    return p.profile === null ? undefined : (this.loads.get(p.profile.id)?.view ?? undefined);
  }

  private gate(profileId: string): BackoffGate {
    let gate = this.gates.get(profileId);
    if (gate === undefined) {
      gate = new BackoffGate(this.o.now ?? Date.now);
      this.gates.set(profileId, gate);
    }
    return gate;
  }

  private start(language: string, profile: Profile): ProfileLoad | undefined {
    if (!this.gate(profile.id).open()) return undefined;
    const load: ProfileLoad = { done: Promise.resolve(), view: null, abandoned: false };
    this.loads.set(profile.id, load);
    this.inFlight += 1;
    load.done = this.run(language, profile, load);
    return load;
  }

  private async run(language: string, profile: Profile, load: ProfileLoad): Promise<void> {
    const gate = this.gate(profile.id);
    const started = gate.begin();
    try {
      const rows = await this.o.rows(profile.id, language, this.abort.signal);
      if (this.disposed) return;
      gate.succeed(started);
      load.view = {
        unknownRules: profile.unknownRules,
        rows: new Map(rows.map((r) => [r.ruleKey, r])),
      };
    } catch (err) {
      if (this.disposed) return;
      // Forgotten, so the next lookup after the backoff (or a token) asks again.
      this.loads.delete(profile.id);
      if (!isNotConnected(err) && gate.fail(started) && gate.firstFailure()) {
        const effect =
          this.o.previous?.has(language) === true
            ? 'filters with the rows read before'
            : 'does not filter the local findings it governs';
        this.o.warn?.(
          `GET /api/v0/quality-profiles/:id/rules failed (${describeFailure(err)}): the ${language} profile ${effect}`,
        );
      }
    } finally {
      this.inFlight -= 1;
    }
    // One report for a batch, once nothing is on its way: a caller stopped waiting for a load that
    // landed since (a failed load has nothing new to show).
    if (!this.disposed && this.inFlight === 0 && this.landedLate()) {
      for (const l of this.loads.values()) l.abandoned = false;
      this.notifier.call('onLoaded', this.o.onLoaded);
    }
  }

  private landedLate(): boolean {
    for (const l of this.loads.values()) if (l.abandoned && l.view !== null) return true;
    return false;
  }
}
