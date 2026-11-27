import type { ProfileLanguage } from '@qualor/shared';
import { ApiError, type ProfileRow, type ProjectProfile, type ServerIssue } from './api';
import { BACKOFF_MS, MAX_CACHED_PATHS, MAX_PATHS_PER_CALL } from './limits';
import type { ProfileLookup, ProfileView } from './profile';

/**
 * No request before `BACKOFF_MS[n]` has passed since the last failure, judged by `now()`. There is
 * no timer: the retry rides the next trigger (a pull, `qualor/refresh`, a token, a folder change),
 * because a pending timer would keep the CLI alive after the editor is gone.
 */
class BackoffGate {
  private failures = 0;
  private failedAt = 0;
  private logged = false;

  constructor(private readonly now: () => number) {}

  open(): boolean {
    if (this.failures === 0) return true;
    const wait = BACKOFF_MS[Math.min(this.failures - 1, BACKOFF_MS.length - 1)] ?? 0;
    return this.now() >= this.failedAt + wait;
  }

  fail(): void {
    this.failures += 1;
    this.failedAt = this.now();
  }

  succeed(): void {
    this.failures = 0;
    this.logged = false;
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

function describeFailure(err: unknown): string {
  return err instanceof ApiError && err.status > 0 ? String(err.status) : 'failed';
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
  private readonly entries = new Map<string, ServerIssue[]>();
  private readonly loading = new Map<string, Batch>();
  private queue: Batch[] = [];
  private flushing = false;
  private dead = false;
  private disposed = false;
  private readonly waiters = new Waiters();
  private readonly gate: BackoffGate;

  constructor(
    private readonly o: {
      load: (paths: readonly string[]) => Promise<ServerIssue[]>;
      onLoaded: () => void;
      /** A 404: the project is gone for this user; the cache asks no more. */
      onError: (err: unknown) => void;
      now?: () => number;
      /** One line per failure state: method, path, status; never a token or header. */
      debug?: (line: string) => void;
    },
  ) {
    this.gate = new BackoffGate(o.now ?? Date.now);
  }

  /** The path's issues, waiting for a running or new load at most waitMs; undefined when not there in time. */
  async get(path: string, waitMs: number): Promise<readonly ServerIssue[] | undefined> {
    if (this.disposed) return undefined;
    const known = this.entries.get(path);
    if (known !== undefined) return known;
    if (this.dead) return undefined;
    const batch = this.loading.get(path) ?? this.enqueue(path);
    if (batch === undefined) return undefined;
    const done = await this.waiters.wait(batch.done, waitMs);
    if (!done) {
      batch.abandoned = true;
      return undefined;
    }
    return this.entries.get(path);
  }

  /** A transition's result, applied at once (the diagnostic goes before the next read). */
  setStatus(issueId: string, status: ServerIssue['status']): void {
    for (const [path, issues] of this.entries) {
      if (issues.some((i) => i.id === issueId)) {
        this.entries.set(
          path,
          issues.map((i) => (i.id === issueId ? { ...i, status } : i)),
        );
      }
    }
  }

  /** Settles every pending wait and ignores answers still on their way. */
  dispose(): void {
    this.disposed = true;
    this.queue = [];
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
    if (!this.flushing) {
      this.flushing = true;
      queueMicrotask(() => {
        this.flush();
      });
    }
    return batch;
  }

  private flush(): void {
    this.flushing = false;
    const batches = this.queue;
    this.queue = [];
    if (this.disposed) return;
    for (const batch of batches) void this.run(batch);
  }

  private async run(batch: Batch): Promise<void> {
    try {
      const items = await this.o.load(batch.paths);
      if (this.disposed) return;
      this.gate.succeed();
      for (const path of batch.paths) {
        this.store(
          path,
          items.filter((i) => i.path === path),
        );
      }
    } catch (err) {
      if (this.disposed) return;
      this.fail(err);
    } finally {
      for (const path of batch.paths) this.loading.delete(path);
      batch.settle();
    }
    if (batch.abandoned && !this.disposed && !this.dead) this.o.onLoaded();
  }

  private store(path: string, issues: ServerIssue[]): void {
    this.entries.delete(path);
    this.entries.set(path, issues);
    while (this.entries.size > MAX_CACHED_PATHS) {
      const oldest = this.entries.keys().next();
      if (oldest.done === true) break;
      this.entries.delete(oldest.value);
    }
  }

  private fail(err: unknown): void {
    if (err instanceof ApiError && err.status === 404) {
      this.dead = true;
      this.o.onError(err);
      return;
    }
    // Anything else (5xx, too many pages, no network, a refused token) keeps the last good data.
    this.gate.fail();
    if (this.gate.firstFailure()) this.o.debug?.(`GET /issues ${describeFailure(err)}`);
  }
}

interface ProfileLoad {
  done: Promise<void>;
  view: ProfileView | null;
  abandoned: boolean;
}

/** The profile rows of one binding, loaded once per profile (the file language's and `*`). */
export class ProfileCache {
  private readonly loads = new Map<string, ProfileLoad>();
  private inFlight = 0;
  private disposed = false;
  private readonly waiters = new Waiters();
  private readonly gate: BackoffGate;

  constructor(
    private readonly o: {
      profiles: readonly ProjectProfile[];
      rows: (profileId: string) => Promise<ProfileRow[]>;
      onLoaded: () => void;
      now?: () => number;
      debug?: (line: string) => void;
    },
  ) {
    this.gate = new BackoffGate(o.now ?? Date.now);
  }

  /** A lookup holding the file language's profile and '*', waiting at most waitMs; null when not loaded in time. */
  async lookup(fileLanguage: string | null, waitMs: number): Promise<ProfileLookup | null> {
    if (this.disposed) return null;
    const wanted = this.o.profiles.filter(
      (p) => p.profile !== null && (p.language === '*' || p.language === fileLanguage),
    );
    const pending: ProfileLoad[] = [];
    for (const p of wanted) {
      if (p.profile === null) continue;
      const load = this.loads.get(p.profile.id) ?? this.start(p.profile);
      if (load !== undefined && load.view === null) pending.push(load);
    }
    if (pending.length > 0) {
      const done = await this.waiters.wait(
        Promise.all(pending.map((l) => l.done)).then(() => undefined),
        waitMs,
      );
      if (!done) {
        for (const l of pending) l.abandoned = true;
        return null;
      }
    }
    const views = new Map<string, ProfileView>();
    for (const p of wanted) {
      const view = p.profile === null ? undefined : this.loads.get(p.profile.id)?.view;
      if (view === null || view === undefined) return null;
      views.set(p.language, view);
    }
    return (language: ProfileLanguage) => views.get(language) ?? null;
  }

  dispose(): void {
    this.disposed = true;
    this.waiters.dispose();
  }

  private start(profile: {
    id: string;
    unknownRules: 'activate' | 'ignore';
  }): ProfileLoad | undefined {
    if (!this.gate.open()) return undefined;
    const load: ProfileLoad = { done: Promise.resolve(), view: null, abandoned: false };
    this.loads.set(profile.id, load);
    this.inFlight += 1;
    load.done = this.run(profile, load);
    return load;
  }

  private async run(
    profile: { id: string; unknownRules: 'activate' | 'ignore' },
    load: ProfileLoad,
  ): Promise<void> {
    try {
      const rows = await this.o.rows(profile.id);
      if (this.disposed) return;
      this.gate.succeed();
      load.view = {
        unknownRules: profile.unknownRules,
        rows: new Map(rows.map((r) => [r.ruleKey, r])),
      };
    } catch (err) {
      if (this.disposed) return;
      // Forgotten, so the next lookup after the backoff asks again.
      this.loads.delete(profile.id);
      this.gate.fail();
      if (this.gate.firstFailure()) {
        this.o.debug?.(`GET /quality-profiles/rules ${describeFailure(err)}`);
      }
    } finally {
      this.inFlight -= 1;
    }
    // One report for a batch: the last abandoned load to land says so.
    if (load.view !== null && !this.disposed && this.inFlight === 0 && this.anyAbandoned()) {
      for (const l of this.loads.values()) l.abandoned = false;
      this.o.onLoaded();
    }
  }

  private anyAbandoned(): boolean {
    for (const l of this.loads.values()) if (l.abandoned) return true;
    return false;
  }
}
