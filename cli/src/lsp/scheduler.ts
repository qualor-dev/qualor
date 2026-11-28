import {
  contextHash,
  lineHash,
  MAX_HASHED_LINES,
  reportFingerprints,
  splitSourceLines,
} from '@qualor/shared';
import {
  LSPErrorCodes,
  ResponseError,
  type CancellationToken,
  type DiagnosticServerCancellationData,
  type Disposable,
} from 'vscode-languageserver';
import type { Logger } from '../log';
import {
  ON_SAVE_ENGINES,
  TOO_LARGE,
  type AnalyzeFileResult,
  type LocalEngine,
  type LocalFinding,
} from './analyze-file';
import { normalRelPath } from './diagnostics';
import { enabledEngines, type QualorSettings } from './settings';

export type Trigger = 'open' | 'change' | 'save';

/** A change is analysed once typing has paused this long. */
export const LSP_DEBOUNCE_MS = 500;
/** Documents analysed at the same time; the others wait for a slot, first come first served. */
export const MAX_CONCURRENT_DOCUMENTS = 2;

/**
 * Engines that read the buffer but do not run while typing (qualor without
 * securityRulesWhileTyping, PMD): a change runs one of them too while the document has no result
 * of it to carry over. staticcheck and go vet read the saved package, so a change never runs them.
 */
const BUFFER_ENGINES: ReadonlySet<LocalEngine> = new Set<LocalEngine>(['qualor', 'pmd']);

/**
 * open, save: every enabled engine; change: without the open-and-save engines (PMD, staticcheck,
 * go vet), and without qualor (the security rules) when !securityRulesWhileTyping. The quality
 * rules run on every trigger: they are ast-grep's, cheap enough to run while typing. So does
 * sonarjs, whose warm worker lints in about a fifth of a second.
 */
export function enginesFor(trigger: Trigger, s: QualorSettings): ReadonlySet<LocalEngine> {
  const engines = new Set(enabledEngines(s));
  if (trigger !== 'change') return engines;
  for (const engine of ON_SAVE_ENGINES) engines.delete(engine);
  if (!s.securityRulesWhileTyping) engines.delete('qualor');
  return engines;
}

/**
 * A job's engines: `enginesFor` its trigger and, on a change, each enabled buffer engine the
 * document has no result of to carry over (its open run was aborted, or it was invalidated).
 */
function jobEngines(
  trigger: Trigger,
  s: QualorSettings,
  carried: ReadonlyMap<LocalEngine, unknown>,
): ReadonlySet<LocalEngine> {
  const engines = enginesFor(trigger, s);
  if (trigger !== 'change') return engines;
  return new Set(
    [...enabledEngines(s)].filter(
      (e) => engines.has(e) || (BUFFER_ENGINES.has(e) && !carried.has(e)),
    ),
  );
}

/** analyzeFile analysed nothing: the buffer is over 1 MiB (every engine it ran is skipped so). */
const tooLarge = (result: AnalyzeFileResult): boolean =>
  result.skipped.some((s) => s.reason === TOO_LARGE);

/** The local engine that found `f`: its `source`, else its engineId. */
const sourceOf = (f: LocalFinding): string => f.source ?? f.finding.engineId;

/**
 * The findings with their fingerprints computed over the list, as the server computes them over
 * a report (data-model.md §5.1): an occurrence index counts only the equal findings listed.
 */
function refingerprinted(findings: readonly LocalFinding[]): LocalFinding[] {
  const fingerprints = reportFingerprints(findings.map((f) => f.finding));
  return findings.map((f, i) => ({ ...f, fingerprint: fingerprints[i] ?? f.fingerprint }));
}

/**
 * Both hashes cover at most MAX_HASHED_LINES flagged lines (report-format §7.3): a longer range
 * hashes as its first ones, so a span (end line minus start line) above this hashes as this one.
 */
const MAX_SPAN = MAX_HASHED_LINES - 1;

/** The lines of a text and, built once per span when needed, the start lines of each lineHash. */
class LineHashes {
  private readonly lines: readonly string[];
  private readonly starts = new Map<number, Map<string, number[]>>();

  constructor(lines: readonly string[]) {
    this.lines = lines;
  }

  /** Whether both hashes of the range from `start` over `span` more lines (clamped) are these. */
  holds(start: number, span: number, line: string, context: string): boolean {
    if (start < 1 || start > this.lines.length) return false;
    const end = this.end(start, span);
    return (
      lineHash(this.lines, start, end) === line && contextHash(this.lines, start, end) === context
    );
  }

  /** The start lines, ascending, where both hashes of a range over `span` more lines are these. */
  matches(span: number, line: string, context: string): number[] {
    let index = this.starts.get(span);
    if (index === undefined) {
      index = new Map();
      for (let start = 1; start <= this.lines.length; start++) {
        const hash = lineHash(this.lines, start, this.end(start, span));
        const list = index.get(hash);
        if (list === undefined) index.set(hash, [start]);
        else list.push(start);
      }
      this.starts.set(span, index);
    }
    return (index.get(line) ?? []).filter(
      (start) => contextHash(this.lines, start, this.end(start, span)) === context,
    );
  }

  private end(start: number, span: number): number {
    return Math.min(start + span, this.lines.length);
  }
}

/** Equal findings (one rule, one path, both hashes, one span) and the start lines they had. */
interface EqualFindings {
  line: string;
  context: string;
  span: number;
  starts: Set<number>;
}

/**
 * Where each old start line of equal findings goes: its own line while the hashes hold there,
 * else the nearest line of the text where both hold (the line above on a tie). Nearest pairs are
 * taken first and a line takes one old line, so equal findings never pile up on one line; an old
 * line left without one is dropped.
 */
function relocate(group: EqualFindings, hashes: LineHashes): Map<number, number> {
  const olds = [...group.starts].sort((a, b) => a - b);
  const out = new Map<number, number>();
  if (olds.every((old) => hashes.holds(old, group.span, group.line, group.context))) {
    for (const old of olds) out.set(old, old);
    return out;
  }
  const candidates = hashes.matches(group.span, group.line, group.context);
  const pairs = olds.flatMap((old) =>
    candidates.map((to) => ({ old, to, distance: Math.abs(to - old) })),
  );
  pairs.sort((a, b) => a.distance - b.distance || a.to - b.to || a.old - b.old);
  const taken = new Set<number>();
  for (const { old, to } of pairs) {
    if (out.has(old) || taken.has(to)) continue;
    out.set(old, to);
    taken.add(to);
  }
  return out;
}

/**
 * The finding moved by `delta` lines: its span and columns kept, its snippet moved with it. Its
 * secondary locations in the same file are dropped until the next full run: they may not have
 * moved with it, and a diagnostic must not point at the wrong lines (design §3).
 */
function moved(f: LocalFinding, delta: number): LocalFinding {
  const { location, snippet, secondaryLocations } = f.finding;
  if (delta === 0 || location === null) return f;
  const file = normalRelPath(location.path);
  return {
    ...f,
    finding: {
      ...f.finding,
      ...(secondaryLocations !== undefined && {
        secondaryLocations: secondaryLocations.filter((s) => normalRelPath(s.path) !== file),
      }),
      location: {
        ...location,
        startLine: location.startLine + delta,
        ...(location.endLine !== undefined && { endLine: location.endLine + delta }),
      },
      ...(snippet !== undefined && {
        snippet: { ...snippet, startLine: Math.max(1, snippet.startLine + delta) },
      }),
    },
  };
}

/**
 * The previous findings of `engine` (their `source`: `quality` and `qualor` both report as engine
 * `qualor`) whose lineHash and contextHash still hold at a line of `text`: at their own line, else
 * moved to the nearest such line (the line above on a tie, F6), re-fingerprinted. A moved finding
 * keeps only its secondary locations in other files.
 */
export function carryOver(
  previous: readonly LocalFinding[],
  text: string,
  engine: LocalEngine,
): LocalFinding[] {
  const hashes = new LineHashes(splitSourceLines(text));
  const groups = new Map<string, EqualFindings>();
  const keys = new Map<LocalFinding, string>();
  for (const f of previous) {
    const { location, lineHash: line, contextHash: context } = f.finding;
    if (sourceOf(f) !== engine || location === null) continue;
    const span = Math.min(
      Math.max((location.endLine ?? location.startLine) - location.startLine, 0),
      MAX_SPAN,
    );
    const key = [f.ruleKey, location.path, line, context, span].join('\u0000');
    const group = groups.get(key) ?? { line, context, span, starts: new Set<number>() };
    group.starts.add(location.startLine);
    groups.set(key, group);
    keys.set(f, key);
  }
  const moves = new Map([...groups].map(([key, group]) => [key, relocate(group, hashes)]));
  const kept: LocalFinding[] = [];
  for (const f of previous) {
    const key = keys.get(f);
    const from = f.finding.location?.startLine;
    if (key === undefined || from === undefined) continue;
    const to = moves.get(key)?.get(from);
    if (to !== undefined) kept.push(moved(f, to - from));
  }
  return refingerprinted(kept);
}

export interface DocumentSnapshot {
  uri: string;
  version: number;
  text: string;
}

export interface SchedulerOptions {
  debounceMs: number;
  maxConcurrent: number;
  log: Logger;
  /** The settings of the document's folder, read when its analysis starts; null: nothing runs and its result is null. */
  settingsOf(uri: string): QualorSettings | null;
  /**
   * Analyses the snapshot with these engines. It must settle soon after `signal` aborts (analyzeFile
   * rejects once the engines' process trees are killed): the run keeps its slot, and dispose()
   * waits for it, until it settles. A result after an abort is dropped.
   */
  run(
    doc: DocumentSnapshot,
    engines: ReadonlySet<LocalEngine>,
    signal: AbortSignal,
  ): Promise<AnalyzeFileResult | null>;
  /** A result for (uri, version) settled; the caller refreshes when no request waits for it. */
  onSettled(uri: string, version: number, waited: boolean): void;
  timers?: { set(fn: () => void, ms: number): unknown; clear(handle: unknown): void };
}

type Result = AnalyzeFileResult | null;

interface Job {
  trigger: Trigger;
  doc: DocumentSnapshot;
}

interface Running {
  readonly controller: AbortController;
  readonly doc: DocumentSnapshot;
}

interface Waiter {
  readonly version: number;
  resolve(result: Result): void;
  reject(error: unknown): void;
  listener: Disposable | null;
}

interface DocState {
  readonly uri: string;
  /** The newest version seen. */
  latest: DocumentSnapshot;
  /** The document's pending analysis: at most one of timer, queued and running is set. */
  timer: { handle: unknown } | null;
  queued: Job | null;
  running: Running | null;
  /** The result of `latest`, once settled; cleared by every newer analysis of the document. */
  settled: { version: number; result: Result } | null;
  /**
   * Each engine's findings from the document's last successful run that requested it, carried
   * over while the engine does not run. An engine a run skipped without a finding of its own
   * keeps its previous ones, or none ([]): it has a result all the same.
   */
  readonly carried: Map<LocalEngine, LocalFinding[]>;
  /** `inScope` and `file` of the last run that stored any of `carried`. */
  carriedScope: Pick<AnalyzeFileResult, 'inScope' | 'file'> | null;
  /** A failure is logged; the next one is not until a run succeeds. */
  failing: boolean;
  /** A settingsOf that threw is logged once per document. */
  settingsFailed: boolean;
  readonly waiters: Set<Waiter>;
}

function superseded(): ResponseError<DiagnosticServerCancellationData> {
  return new ResponseError(
    LSPErrorCodes.ServerCancelled,
    'the document changed; ask again for its newer version',
    { retriggerRequest: true },
  );
}

function cancelled(): ResponseError {
  return new ResponseError(LSPErrorCodes.RequestCancelled, 'the request was cancelled');
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Local analyses of the open documents: one pending analysis per document, the newest version
 * only. An open or a save runs at once, a change once typing pauses; a newer version aborts the
 * document's run (analyzeFile kills its engines), whose result is then never stored or served. At
 * most `maxConcurrent` runs at once (an aborted one until it settles); the others queue, first
 * come first served, and a document that changes while queued keeps its place with the newer
 * text. A run carries over the findings of each enabled engine it does not run (or skips without
 * a finding of its own), from the last run that did, while their lines are in the text, moved
 * with them. Until a run with qualor, or with PMD, has completed for the document (since it
 * opened or was invalidated), a change runs that engine too; it never runs staticcheck or go vet.
 */
export class AnalysisScheduler {
  private readonly o: SchedulerOptions;
  private readonly timers: NonNullable<SchedulerOptions['timers']>;
  private readonly docs = new Map<string, DocState>();
  /** Documents waiting for a slot, oldest first; each one's job is its `queued`. */
  private readonly queue: DocState[] = [];
  /** Runs not yet settled, aborted ones included. They never reject. */
  private readonly active = new Set<Promise<void>>();
  private ended = false;
  private disposed: Promise<void> | null = null;

  constructor(o: SchedulerOptions) {
    this.o = o;
    this.timers = o.timers ?? {
      set: (fn, ms) => setTimeout(fn, ms),
      clear: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
    };
  }

  /** Runs at once with every enabled engine. A document already open is closed first. */
  opened(doc: DocumentSnapshot): void {
    if (this.ended) return;
    if (this.docs.has(doc.uri)) this.closed(doc.uri);
    const state: DocState = {
      uri: doc.uri,
      latest: doc,
      timer: null,
      queued: null,
      running: null,
      settled: null,
      carried: new Map(),
      carriedScope: null,
      failing: false,
      settingsFailed: false,
      waiters: new Set(),
    };
    this.docs.set(doc.uri, state);
    this.enqueue(state, 'open', doc);
  }

  /** Aborts this document's run and analyses the newest version once typing pauses. */
  changed(doc: DocumentSnapshot): void {
    const state = this.live(doc.uri);
    if (state === null || !this.see(state, doc)) return;
    if (state.queued !== null) {
      state.queued.doc = doc;
      return;
    }
    this.stop(state);
    const timer: { handle: unknown } = { handle: null };
    timer.handle = this.timers.set(() => {
      if (state.timer !== timer) return;
      state.timer = null;
      this.enqueue(state, 'change', state.latest);
    }, this.o.debounceMs);
    state.timer = timer;
  }

  /** Aborts this document's run and runs at once with every enabled engine. */
  saved(doc: DocumentSnapshot): void {
    const state = this.live(doc.uri);
    if (state === null || !this.see(state, doc)) return;
    if (state.queued !== null) {
      state.queued.doc = doc;
      state.queued.trigger = 'save';
      return;
    }
    this.stop(state);
    this.enqueue(state, 'save', doc);
  }

  /** Aborts the document's run and forgets it; requests still waiting get null. */
  closed(uri: string): void {
    const state = this.live(uri);
    if (state === null) return;
    this.stop(state);
    this.docs.delete(uri);
    this.release(state);
  }

  /**
   * Drops results, for every document when `uri` is omitted. That is the stored result, the
   * findings carried over while typing, and the pending analysis: its timer is cleared and its
   * run aborted. A document waiting in the queue keeps its place. The document is then analysed
   * again with every enabled engine: at once when it is queued or a request waits for its latest
   * version, else on its next request, change or save. A change runs qualor and PMD too until a
   * run with each has completed for the document.
   */
  invalidate(uri?: string): void {
    if (this.ended) return;
    const states = uri === undefined ? [...this.docs.values()] : [this.docs.get(uri)];
    for (const state of states) {
      if (state === undefined) continue;
      state.settled = null;
      state.carried.clear();
      state.carriedScope = null;
      if (state.queued !== null) {
        state.queued.trigger = 'open';
        continue;
      }
      this.stop(state);
      const version = state.latest.version;
      if ([...state.waiters].some((w) => w.version === version)) {
        this.enqueue(state, 'open', state.latest);
      }
    }
  }

  /**
   * Waits for `version`'s result; rejects ResponseError(LSPErrorCodes.ServerCancelled, …, { retriggerRequest: true }) once superseded, RequestCancelled on `token`.
   * A version older than the newest seen is superseded at once; a newer one waits until it is
   * seen. An unknown or closed document gives null.
   */
  resultFor(uri: string, version: number, token: CancellationToken): Promise<Result> {
    const state = this.live(uri);
    if (state === null) return Promise.resolve(null);
    if (version < state.latest.version) return Promise.reject(superseded());
    if (token.isCancellationRequested) return Promise.reject(cancelled());
    const { settled } = state;
    if (settled?.version === version) return Promise.resolve(settled.result);
    const pending = new Promise<Result>((resolve, reject) => {
      const waiter: Waiter = { version, resolve, reject, listener: null };
      state.waiters.add(waiter);
      waiter.listener = token.onCancellationRequested(() => {
        if (!this.drop(state, waiter)) return;
        reject(cancelled());
      });
    });
    // Invalidated: no result and nothing pending.
    if (version === state.latest.version && !this.pending(state)) {
      this.enqueue(state, 'open', state.latest);
    }
    return pending;
  }

  /** Aborts every run, drops every timer, answers waiting requests with null and waits for the runs to settle. */
  dispose(): Promise<void> {
    if (this.disposed !== null) return this.disposed;
    this.ended = true;
    for (const state of this.docs.values()) {
      this.stop(state);
      this.release(state);
    }
    this.docs.clear();
    this.queue.length = 0;
    this.disposed = Promise.allSettled([...this.active]).then(() => undefined);
    return this.disposed;
  }

  private live(uri: string): DocState | null {
    return this.ended ? null : (this.docs.get(uri) ?? null);
  }

  /** Takes `doc` as the newest version (false, ignored, when it is older) and supersedes the requests for older ones. */
  private see(state: DocState, doc: DocumentSnapshot): boolean {
    if (doc.version < state.latest.version) return false;
    state.latest = doc;
    state.settled = null;
    for (const waiter of [...state.waiters]) {
      if (waiter.version < doc.version && this.drop(state, waiter)) waiter.reject(superseded());
    }
    return true;
  }

  private pending(state: DocState): boolean {
    return state.timer !== null || state.queued !== null || state.running !== null;
  }

  /** Ends the document's pending analysis: clears its timer, leaves the queue, aborts its run. */
  private stop(state: DocState): void {
    if (state.timer !== null) {
      this.timers.clear(state.timer.handle);
      state.timer = null;
    }
    if (state.queued !== null) {
      const at = this.queue.indexOf(state);
      if (at >= 0) this.queue.splice(at, 1);
      state.queued = null;
    }
    if (state.running !== null) {
      state.running.controller.abort();
      state.running = null;
    }
  }

  private enqueue(state: DocState, trigger: Trigger, doc: DocumentSnapshot): void {
    state.queued = { trigger, doc };
    this.queue.push(state);
    this.pump();
  }

  private pump(): void {
    while (this.queue.length > 0 && this.active.size < this.o.maxConcurrent) {
      const state = this.queue.shift();
      const job = state?.queued;
      if (state === undefined || job === null || job === undefined) continue;
      state.queued = null;
      this.start(state, job);
    }
  }

  /** Runs the job, or settles it at once when there is no engine to run (no slot taken). */
  private start(state: DocState, job: Job): void {
    const settings = this.settingsOf(state);
    if (settings === null) {
      this.settle(state, job.doc.version, null);
      return;
    }
    const enabled = enabledEngines(settings);
    const engines = jobEngines(job.trigger, settings, state.carried);
    if (engines.size === 0) {
      this.settle(state, job.doc.version, this.carriedAlone(state, enabled, job.doc.text));
      return;
    }
    const running: Running = { controller: new AbortController(), doc: job.doc };
    state.running = running;
    let run: Promise<Result>;
    try {
      run = this.o.run(job.doc, engines, running.controller.signal);
    } catch (e) {
      run = Promise.reject(e);
    }
    const tracked: Promise<void> = run
      .then(
        (result) => this.finished(state, running, engines, enabled, result),
        (error: unknown) => this.failed(state, running, error),
      )
      // Never rejects: an unhandled rejection would end the LSP process.
      .catch((e: unknown) => {
        this.o.log.error(`handling the local analysis of ${state.uri} failed: ${messageOf(e)}`);
      })
      .finally(() => {
        this.active.delete(tracked);
        this.pump();
      });
    this.active.add(tracked);
  }

  /** The document's settings; a settingsOf that throws counts as none (null), logged once. */
  private settingsOf(state: DocState): QualorSettings | null {
    try {
      return this.o.settingsOf(state.uri);
    } catch (e) {
      if (!state.settingsFailed) {
        state.settingsFailed = true;
        this.o.log.error(`reading the settings for ${state.uri} failed: ${messageOf(e)}`);
      }
      return null;
    }
  }

  /** The run is still the document's own: not aborted, the document still open. */
  private current(state: DocState, running: Running): boolean {
    return (
      !running.controller.signal.aborted &&
      state.running === running &&
      this.docs.get(state.uri) === state
    );
  }

  private finished(
    state: DocState,
    running: Running,
    engines: ReadonlySet<LocalEngine>,
    enabled: ReadonlySet<LocalEngine>,
    result: Result,
  ): void {
    if (!this.current(state, running)) return;
    state.running = null;
    state.failing = false;
    if (result === null) {
      // No result to carry over from: a change runs this run's buffer engines again.
      for (const engine of engines) state.carried.delete(engine);
      this.settle(state, running.doc.version, null);
      return;
    }
    const ran = this.store(state, engines, result);
    // Design §7.4: a file the scan would not analyse is not analysed, so a buffer too large to
    // analyse shows no finding, not even a carried one.
    const carried =
      result.inScope && !tooLarge(result)
        ? this.carriedOver(
            state,
            [...enabled].filter((e) => !ran.has(e)),
            running.doc.text,
          )
        : [];
    // A fingerprint's occurrence counts equal findings of one rule, and the run's own findings
    // are of other engines, so they leave the carried ones' fingerprints as carryOver computed
    // them: they are reportFingerprints over the served findings.
    const served =
      carried.length === 0 ? result : { ...result, findings: [...result.findings, ...carried] };
    this.settle(state, running.doc.version, served);
  }

  /**
   * Stores the run's findings of each engine it requested, and returns the engines that ran: all
   * of them but those it skipped without a finding of their own (a run that did not finish may
   * still report what it salvaged). Those keep their previous findings, or none. An engine skipped
   * because the buffer is too large counts as a run with no findings.
   */
  private store(
    state: DocState,
    engines: ReadonlySet<LocalEngine>,
    result: AnalyzeFileResult,
  ): ReadonlySet<LocalEngine> {
    const skipped = new Set(
      result.skipped.filter((s) => s.reason !== TOO_LARGE).map((s) => s.engine),
    );
    const ran = new Set<LocalEngine>();
    for (const engine of engines) {
      const own = result.findings.filter((f) => sourceOf(f) === engine);
      if (skipped.has(engine) && own.length === 0) {
        if (!state.carried.has(engine)) state.carried.set(engine, []);
        continue;
      }
      state.carried.set(engine, own);
      ran.add(engine);
    }
    state.carriedScope = { inScope: result.inScope, file: result.file };
    return ran;
  }

  /** The carried findings of `engines`, engine by engine, still holding in `text`, moved there. */
  private carriedOver(
    state: DocState,
    engines: readonly LocalEngine[],
    text: string,
  ): LocalFinding[] {
    return engines.flatMap((engine) => {
      const previous = state.carried.get(engine) ?? [];
      return previous.length === 0 ? [] : carryOver(previous, text, engine);
    });
  }

  private failed(state: DocState, running: Running, error: unknown): void {
    if (!this.current(state, running)) return;
    state.running = null;
    if (!state.failing) {
      state.failing = true;
      this.o.log.warn(`local analysis of ${state.uri} failed: ${messageOf(error)}`);
    }
    this.settle(state, running.doc.version, null);
  }

  /**
   * A job with no engine to run: the findings of every enabled engine carried over, still
   * holding, or null when none of them has a result.
   */
  private carriedAlone(state: DocState, enabled: ReadonlySet<LocalEngine>, text: string): Result {
    const scope = state.carriedScope;
    const engines = [...enabled].filter((e) => state.carried.has(e));
    if (scope === null || engines.length === 0) return null;
    return {
      inScope: scope.inScope,
      file: scope.file,
      findings: scope.inScope ? this.carriedOver(state, engines, text) : [],
      skipped: [],
      timingsMs: {},
      warnings: [],
    };
  }

  private settle(state: DocState, version: number, result: Result): void {
    state.settled = { version, result };
    let waited = false;
    for (const waiter of [...state.waiters]) {
      if (waiter.version !== version || !this.drop(state, waiter)) continue;
      waited = true;
      waiter.resolve(result);
    }
    try {
      this.o.onSettled(state.uri, version, waited);
    } catch (e) {
      this.o.log.error(`handling the local analysis of ${state.uri} failed: ${messageOf(e)}`);
    }
  }

  /** Answers every request still waiting with null. */
  private release(state: DocState): void {
    for (const waiter of [...state.waiters]) {
      if (this.drop(state, waiter)) waiter.resolve(null);
    }
  }

  /** Removes a waiter and its cancellation listener; false when it was already answered. */
  private drop(state: DocState, waiter: Waiter): boolean {
    if (!state.waiters.delete(waiter)) return false;
    waiter.listener?.dispose();
    waiter.listener = null;
    return true;
  }
}
