import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { engineMapping, type Language, type QualorConfig } from '@qualor/shared';
import type { ScopeFile } from '../discovery/discover';
import type { Logger } from '../log';
import { findRepoBinary, resolveBinary } from './binary';
import { confineAnalyzerEnv, mergeAnalyzerEnv, sanitizeAnalyzerEnv } from './env';
import {
  blockedByPolicy,
  blockedChildOutput,
  blockedReason,
  killActiveProcesses,
  MAX_STDOUT_FILE_BYTES,
  runProcess,
  type ProcessResult,
} from './process';
import { TransformFailure } from './reason';
import type {
  Analyzer,
  AnalyzerCommand,
  AnalyzerContext,
  AnalyzerPart,
  DotnetRun,
  ExecOptions,
  Preparation,
  SalvagedSarif,
  SarifCapture,
} from './types';

/** Same bound as external SARIF (ruling C10): larger JSON risks V8's string limit. */
const MAX_SARIF_BYTES = MAX_STDOUT_FILE_BYTES;

/** config.md §6: at most min(4, cpus) analyzers at once. */
function defaultConcurrency(): number {
  return Math.max(1, Math.min(4, os.availableParallelism()));
}

export async function mapLimit<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    for (let i = next++; i < items.length; i = next++) {
      results[i] = await fn(items[i] as T);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker));
  return results;
}

/** Runs `fn` once every earlier call naming the same group has settled; without one, at once. */
export type Serialiser = <T>(group: string | undefined, fn: () => Promise<T>) => Promise<T>;

/** One scan's exclusive groups (`AnalyzerCommand.exclusive`). Exported for direct testing. */
export function exclusiveGroups(): Serialiser {
  const tails = new Map<string, Promise<unknown>>();
  return <T>(group: string | undefined, fn: () => Promise<T>): Promise<T> => {
    if (group === undefined) return fn();
    const result = (tails.get(group) ?? Promise.resolve()).then(fn);
    // A failed run releases the group too.
    tails.set(
      group,
      result.catch(() => undefined),
    );
    return result;
  };
}

/** Probe results reusable across runs (`ExecOptions.reuse`); a long-lived caller owns one. */
export type ProbeCache = Map<string, Promise<ProcessResult>>;

export function createProbeCache(): ProbeCache {
  return new Map();
}

/** The capture reason of an analyzer whose run was aborted by `RunAnalyzersOptions.signal`. */
export const CANCELLED_REASON = 'cancelled';

/** The reason of a run whose stdout file is short: a write failed, or stdout did not end. */
export const STDOUT_FILE_REASON = 'could not save its output';

/** The capture reason of an analyzer qualor.yml switches off (`enabled: false`). */
export const DISABLED_REASON = 'disabled in qualor.yml';

export interface RunAnalyzersOptions {
  root: string;
  config: QualorConfig;
  files: readonly ScopeFile[];
  log: Logger;
  env?: Readonly<Record<string, string | undefined>>;
  concurrency?: number;
  tempRoot?: string;
  /** `qualor dotnet end`'s logs (config.md §6.1); absent or null in a plain `qualor scan`. */
  dotnet?: DotnetRun | null;
  /** The Trivy database directory the scan chose (vuln plan 3); absent or null: none. */
  trivyDatabaseDir?: string | null;
  /** The scan's database cache directory inside the checkout, repo-relative (vuln plan 3). */
  trivyCacheSkipDir?: string | null;
  /** Default true. False: no SIGINT/SIGTERM/SIGHUP handler that exits (a long-lived caller). */
  signalHandlers?: boolean;
  /** Aborted: running analyzers are killed and recorded as cancelled; nothing new starts. */
  signal?: AbortSignal;
  /** Replaces the PATH and scanner-image lookup; `repoBinary` then returns null. */
  resolveBinary?: (name: string) => string | null;
  /** More roots that PATH, CLASSPATH and the like are confined against, besides `root`. */
  confineRoots?: readonly string[];
  /** Caps every analyzer's `timeoutSeconds`. */
  maxTimeoutSeconds?: number;
  /** Reuses the results of `reuse: true` probes. */
  probes?: ProbeCache;
}

function readSarif(
  file: string,
  log: Logger,
  format: 'json' | 'text' = 'json',
): { value: unknown } | string {
  let size: number;
  try {
    size = statSync(file).size;
  } catch {
    return 'produced no SARIF output';
  }
  if (size > MAX_SARIF_BYTES)
    return `SARIF output is larger than ${MAX_SARIF_BYTES / 1024 / 1024} MiB`;
  if (format === 'text') {
    try {
      return { value: readFileSync(file, 'utf8') };
    } catch {
      return 'produced no SARIF output';
    }
  }
  try {
    return { value: JSON.parse(readFileSync(file, 'utf8')) as unknown };
  } catch (err) {
    // Fix-round-2 finding 1: V8's SyntaxError quotes a slice of the malformed input in its
    // message (e.g. `Unexpected token 'g', "{"runs": ghp_SUPERS"... is not valid JSON`), which
    // could be a secret an analyzer wrote out; `reason` stays a fixed string, detail goes to the
    // debug log only.
    log.debug(
      `SARIF output at ${file} is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
    return 'SARIF output is not valid JSON';
  }
}

/**
 * The environment of an analyzer's process, a run's or a `ctx.exec` command's: `base` with the
 * command's own `env` on top, without the names `dropEnv` names (ruling A9-18), then sanitized and
 * confined (both idempotent, so an already sanitized `base` stays as it was). Exported for direct
 * testing.
 */
export function execEnv(
  base: Readonly<Record<string, string | undefined>>,
  options: Pick<ExecOptions, 'env' | 'dropEnv'>,
  root: string,
  extraRoots: readonly string[] = [],
): Record<string, string> {
  const merged = mergeAnalyzerEnv(base, options.env);
  const dropEnv = options.dropEnv;
  const kept =
    dropEnv === undefined
      ? merged
      : Object.fromEntries(Object.entries(merged).filter(([name]) => !dropEnv(name)));
  return confineAnalyzerEnv(sanitizeAnalyzerEnv(kept), root, extraRoots);
}

/** Fix-round-2 finding 5: only a missing binary is "not installed"; anything else (e.g.
 * permission denied) is a distinct, still-fixed message. Exported for direct testing. */
export function spawnFailureReason(
  code: string | undefined,
  command?: string,
  platform: NodeJS.Platform = process.platform,
): string {
  if (command !== undefined && blockedByPolicy(code, command, platform)) {
    return blockedReason(command);
  }
  return code === 'ENOENT' ? 'not installed' : 'could not start';
}

/**
 * Fix-round-2 finding 2: every analyzer work directory currently on disk (it may hold a SARIF
 * file with secret plaintext, e.g. Gitleaks). The SIGINT/SIGTERM/SIGHUP handler below removes these
 * itself, because `process.exit()` does not unwind `capture()`'s pending `finally` and would
 * otherwise leave them behind in `os.tmpdir()`.
 */
const activeWorkDirs = new Set<string>();

/** Windows can briefly hold a lock on a just-closed file/directory (EBUSY/EPERM); a few retries
 * clear most of those without the caller having to do anything (fix-round-3 finding 2). */
const RM_OPTIONS = { recursive: true, force: true, maxRetries: 3, retryDelay: 100 } as const;

/** Never throws, even if `log.debug` itself does — logging must never break a cleanup path. */
function safeDebug(log: Logger | undefined, message: string): void {
  try {
    log?.debug(message);
  } catch {
    // ignored: a broken logger must not stop cleanup or the exit path that follows it
  }
}

function removeWorkDir(
  dir: string,
  log?: Logger,
  remove: (dir: string) => void = (d) => rmSync(d, RM_OPTIONS),
): void {
  try {
    remove(dir);
  } catch (err) {
    safeDebug(
      log,
      `could not remove analyzer work directory ${dir}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

/**
 * Removes every currently active analyzer work directory. A failure on one directory (logged at
 * debug, never thrown) does not stop the rest from being removed. `remove` is overridable only
 * for testing; production callers always get the real, retrying `rmSync`.
 */
export function removeActiveWorkDirs(log?: Logger, remove?: (dir: string) => void): void {
  for (const dir of activeWorkDirs) removeWorkDir(dir, log, remove);
  activeWorkDirs.clear();
}

/**
 * Fix-round-2 finding 3 / fix-round-3 finding 2: kills every tracked analyzer process tree and
 * removes every tracked work directory, then returns the conventional 128+signal exit code —
 * never throwing, so the SIGINT/SIGTERM/SIGHUP handler below always reaches `process.exit()` even if a
 * cleanup step misbehaves. Exported for direct testing of that guarantee.
 */
type CleanupSignal = 'SIGINT' | 'SIGTERM' | 'SIGHUP';

const SIGNAL_EXIT: Record<CleanupSignal, number> = { SIGHUP: 129, SIGINT: 130, SIGTERM: 143 };

/** SIGHUP (the terminal or the CI runner went away) exists on POSIX only. */
const CLEANUP_SIGNALS: readonly CleanupSignal[] =
  process.platform === 'win32' ? ['SIGINT', 'SIGTERM'] : ['SIGINT', 'SIGTERM', 'SIGHUP'];

export function emergencyCleanup(signal: CleanupSignal, log: Logger): number {
  safeDebug(
    log,
    `${signal}: killing active analyzer processes and removing their work directories`,
  );
  try {
    killActiveProcesses();
    removeActiveWorkDirs(log);
  } catch (err) {
    safeDebug(
      log,
      `${signal}: cleanup failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  return SIGNAL_EXIT[signal];
}

/**
 * Installed only for the duration of one `runAnalyzers` call, or of the taint engine's run in
 * `qualor dotnet end` (the caller removes the listeners again once it returns), so default signal
 * behaviour applies the rest of the time.
 */
export function installEmergencyCleanup(log: Logger): () => void {
  const installed = CLEANUP_SIGNALS.map((signal) => {
    const handler = () => process.exit(emergencyCleanup(signal, log));
    process.on(signal, handler);
    return { signal, handler };
  });
  return () => {
    for (const { signal, handler } of installed) process.removeListener(signal, handler);
  };
}

/**
 * `fn` with the same signal handling as `runAnalyzers`: on Ctrl+C or job cancellation every
 * tracked process tree is killed and every tracked work directory removed (the licence pass of
 * `scan/dependencies.ts` runs after the analyzers, outside their call).
 */
export async function withEmergencyCleanup<T>(log: Logger, fn: () => Promise<T>): Promise<T> {
  const uninstall = installEmergencyCleanup(log);
  try {
    return await fn();
  } finally {
    uninstall();
  }
}

/** A private work directory under `tempRoot`, removed by the signal handler too until released. */
export function createWorkDir(id: string, tempRoot: string = os.tmpdir()): string {
  const dir = mkdtempSync(path.join(tempRoot, `qualor-${id}-`));
  activeWorkDirs.add(dir);
  return dir;
}

/**
 * Tracks a private directory made elsewhere (the vulnerability database's staging copy in its cache
 * directory) like a `createWorkDir` one: the signal handler removes it until it is released.
 */
export function trackWorkDir(dir: string): void {
  activeWorkDirs.add(dir);
}

/**
 * Forgets a tracked path without removing it: a file that was renamed into place, or one its owner
 * has removed already.
 */
export function untrackWorkDir(dir: string): void {
  activeWorkDirs.delete(dir);
}

/** Removes a `createWorkDir` directory (failures are logged at debug, never thrown). */
export function releaseWorkDir(dir: string, log: Logger): void {
  activeWorkDirs.delete(dir);
  removeWorkDir(dir, log);
}

/** The SARIF of an analyzer whose process did not finish, kept in the capture. */
function salvaged(s: SalvagedSarif): {
  sarif: unknown;
  version: string | null;
  salvaged: true;
} {
  return { sarif: s.sarif, version: s.version, salvaged: true };
}

/** The reason of a run that did not finish, saying its salvaged findings are still reported. */
export const SALVAGE_NOTE = "the Roslyn taint engine's findings are included";
const withNote = (reason: string, note: string = SALVAGE_NOTE): string => `${reason}; ${note}`;

/** The fields every capture of one analyzer shares. */
type CaptureBase = Pick<
  SarifCapture,
  'engineId' | 'kind' | 'version' | 'required' | 'mapping' | 'ruleLanguages' | 'variant'
>;

/** One analyzer's capture once it has started: what its steps share. */
interface CaptureState {
  /** Names the source in log lines when it is not the analyzer (an analyzer part). */
  label?: string;
  analyzer: Analyzer;
  log: Logger;
  base: CaptureBase;
  started: number;
}

/** A capture's result for a run that ended with `status` (and a fixed `reason`, or null). */
type FinishRun = (status: SarifCapture['status'], reason: string | null) => SarifCapture;

/** The capture of an analyzer that is off, or has no file of its languages in scope; else null. */
function notApplicableCapture(
  analyzer: Analyzer,
  enabled: boolean | 'auto',
  base: CaptureBase,
  log: Logger,
  languages: ReadonlySet<Language>,
): SarifCapture | null {
  if (enabled === false) return skippedCapture(base, log, DISABLED_REASON, false);
  if (
    enabled === 'auto' &&
    analyzer.languages.length > 0 &&
    !analyzer.languages.some((l) => languages.has(l))
  ) {
    return skippedCapture(
      base,
      log,
      `no ${analyzer.languages.join('/')} files in scope`,
      base.required,
    );
  }
  return null;
}

async function capture(
  analyzer: Analyzer,
  o: RunAnalyzersOptions,
  languages: ReadonlySet<Language>,
  serialise: Serialiser,
): Promise<SarifCapture> {
  const settings = o.config.analyzers[analyzer.id];
  const configured = 'timeoutSeconds' in settings ? settings.timeoutSeconds : 0;
  const timeoutSeconds =
    o.maxTimeoutSeconds === undefined ? configured : Math.min(configured, o.maxTimeoutSeconds);
  const required = settings.enabled === true;
  const mapping = engineMapping(analyzer.id);
  const base: CaptureBase = {
    engineId: analyzer.id,
    kind: 'builtin',
    version: null,
    required,
    ...(mapping !== undefined && { mapping }),
    ...(analyzer.ruleLanguages !== undefined && { ruleLanguages: analyzer.ruleLanguages }),
    ...(analyzer.variant !== undefined && { variant: analyzer.variant }),
  };
  const notApplicable = notApplicableCapture(analyzer, settings.enabled, base, o.log, languages);
  if (notApplicable !== null) return notApplicable;

  const state: CaptureState = { analyzer, log: o.log, base, started: performance.now() };
  if (isAborted(o.signal)) return cancelledCapture(state);
  const workDir = createWorkDir(analyzer.id, o.tempRoot);
  const parentEnv = o.env ?? process.env;
  // Secrets stripped, and PATH/CLASSPATH never pointing into the checkout (ruling V3).
  const analyzerEnv = confineAnalyzerEnv(sanitizeAnalyzerEnv(parentEnv), o.root, o.confineRoots);
  try {
    const probes: ProbeFailure = { reason: null };
    const ctx = analyzerContext(o, languages, workDir, parentEnv, analyzerEnv, probes);
    const prep = await prepareSafely(state, ctx, o.signal);
    if (isAborted(o.signal)) return cancelledCapture(state);
    if ('status' in prep) return prep;
    if ('skip' in prep || 'unavailable' in prep) {
      return notRunCapture(state, withProbeFailure(prep, probes.reason));
    }
    if ('collected' in prep) return collectedCapture(state, prep.collected);
    const runOptions: RunOptions = {
      parentEnv,
      timeoutSeconds,
      serialise,
      ...(o.signal !== undefined && { signal: o.signal }),
      ...(o.confineRoots !== undefined && { confineRoots: o.confineRoots }),
    };
    if (prep.part !== undefined)
      return await runComposed(state, ctx, prep.run, prep.part, runOptions);
    return await runCapture(state, ctx, prep.run, runOptions);
  } finally {
    releaseWorkDir(workDir, o.log);
  }
}

/** Read through a call, so TypeScript does not narrow `aborted` across an await. */
function isAborted(signal: AbortSignal | undefined): boolean {
  return signal?.aborted === true;
}

/** The capture of an analyzer whose run was aborted. */
function cancelledCapture(state: CaptureState): SarifCapture {
  return {
    ...state.base,
    status: 'failed',
    reason: CANCELLED_REASON,
    durationMs: performance.now() - state.started,
  };
}

/** The capture of an analyzer that did not run (`reason`), logged at info. */
function skippedCapture(
  base: CaptureBase,
  log: Logger,
  reason: string,
  required: boolean,
  unavailable = false,
): SarifCapture {
  log.info(`${base.engineId}: skipped (${reason})`);
  return {
    ...base,
    required,
    status: 'skipped',
    reason,
    durationMs: 0,
    ...(unavailable && { unavailable }),
  };
}

/** Why the first command `prepare` ran could not start; null while every one started. */
interface ProbeFailure {
  reason: string | null;
}

/**
 * D9: an adapter that is unavailable because its version probe could not start says why in the
 * runner's words (a program Windows blocks is named), not "printed no version".
 */
function withProbeFailure(
  prep: Extract<Preparation, { skip: string } | { unavailable: string }>,
  reason: string | null,
): Extract<Preparation, { skip: string } | { unavailable: string }> {
  return 'unavailable' in prep && reason !== null ? { ...prep, unavailable: reason } : prep;
}

/** What an analyzer's `prepare` and `exec` see; a command that cannot start is noted in `probes`. */
function analyzerContext(
  o: RunAnalyzersOptions,
  languages: ReadonlySet<Language>,
  workDir: string,
  parentEnv: Readonly<Record<string, string | undefined>>,
  analyzerEnv: Record<string, string>,
  probes: ProbeFailure,
): AnalyzerContext {
  return {
    root: o.root,
    config: o.config,
    languages,
    files: o.files,
    workDir,
    log: o.log,
    dotnet: o.dotnet ?? null,
    trivyDatabaseDir: o.trivyDatabaseDir ?? null,
    trivyCacheSkipDir: o.trivyCacheSkipDir ?? null,
    // Ruling V3: every built-in analyzer binary comes from PATH or the scanner image, never
    // from the repository being scanned.
    resolveBinary:
      o.resolveBinary ?? ((name) => resolveBinary(name, { root: o.root, env: parentEnv })),
    repoBinary:
      o.resolveBinary === undefined
        ? (name) => findRepoBinary(name, { root: o.root, env: parentEnv })
        : () => null,
    env: analyzerEnv,
    exec: async (command, args, options) => {
      const start = () =>
        runProcess(
          {
            command,
            args,
            cwd: options.cwd ?? o.root,
            env: execEnv(analyzerEnv, options, o.root, o.confineRoots),
            timeoutMs: options.timeoutMs,
            // A shared probe is never killed by one run's abort.
            ...(o.signal !== undefined && options.reuse !== true && { signal: o.signal }),
          },
          o.log,
        );
      const result = await (options.reuse !== true || o.probes === undefined
        ? start()
        : reusedProbe(o.probes, command, args, start));
      if (result.spawnError !== undefined && probes.reason === null) {
        probes.reason = spawnFailureReason(result.spawnErrorCode, command);
      }
      return result;
    },
  };
}

/** The key of a reusable probe: the command line and the identity of the binary. */
function probeKey(command: string, args: readonly string[]): string | null {
  try {
    const st = statSync(command);
    return [command, args.join('\0'), `${st.mtimeMs}:${st.size}`].join('\0');
  } catch {
    return null; // a binary that cannot be stat-ed is never cached
  }
}

/** `start()`, or its earlier result when the cache holds one; only a run that exited 0 is kept. */
function reusedProbe(
  cache: ProbeCache,
  command: string,
  args: readonly string[],
  start: () => Promise<ProcessResult>,
): Promise<ProcessResult> {
  const key = probeKey(command, args);
  if (key === null) return start();
  const cached = cache.get(key);
  if (cached !== undefined) return cached;
  const result = start();
  cache.set(key, result);
  const forget = (r: ProcessResult | undefined) => {
    if (r?.exitCode !== 0 && cache.get(key) === result) cache.delete(key);
  };
  result.then(forget, () => forget(undefined));
  return result;
}

/** The analyzer's preparation, or its failed capture when `prepare` threw. */
async function prepareSafely(
  state: CaptureState,
  ctx: AnalyzerContext,
  signal?: AbortSignal,
): Promise<Preparation | SarifCapture> {
  const id = state.analyzer.id;
  try {
    return await state.analyzer.prepare(ctx);
  } catch (err) {
    // An aborted run: the throw is the abort's doing, not a broken adapter.
    if (isAborted(signal)) return cancelledCapture(state);
    // Fix-round finding 9: a throwing adapter must not crash the whole analyzer batch (which
    // `mapLimit`'s `Promise.all` would otherwise propagate as a full-scan failure) — record it
    // as a failed engine and let the other analyzers continue.
    const message = err instanceof Error ? (err.stack ?? err.message) : String(err);
    state.log.debug(`${id}: prepare() threw: ${message}`);
    state.log.error(`${id}: failed to prepare`);
    return {
      ...state.base,
      status: 'failed',
      reason: 'failed to prepare',
      durationMs: performance.now() - state.started,
    };
  }
}

/**
 * A preparation of `skip` or `unavailable`: skipped when the analyzer is not required, else
 * failed; a salvaged SARIF and the warnings are kept either way. A skipped capture is marked
 * `skippedForConfiguration` when the analyzer's configuration caused the skip (Ruling V40).
 */
function notRunCapture(
  state: CaptureState,
  prep: Extract<Preparation, { skip: string } | { unavailable: string }>,
): SarifCapture {
  const unavailable = 'unavailable' in prep;
  const reason = 'unavailable' in prep ? prep.unavailable : prep.skip;
  const note = 'salvage' in prep ? prep.salvage?.note : undefined;
  const kept: Partial<SarifCapture> = {
    ...('salvage' in prep && prep.salvage !== undefined && salvaged(prep.salvage)),
    ...('warnings' in prep && prep.warnings !== undefined && { warnings: prep.warnings }),
  };
  if (!state.base.required) {
    const s = skippedCapture(state.base, state.log, reason, false, unavailable);
    return {
      ...s,
      ...kept,
      ...('cause' in prep && prep.cause === 'configuration' && { skippedForConfiguration: true }),
      ...(kept.salvaged === true && { reason: withNote(reason, note) }),
    };
  }
  state.log.error(`${state.analyzer.id}: ${reason}`);
  return {
    ...state.base,
    status: 'failed',
    reason: kept.salvaged === true ? withNote(reason, note) : reason,
    durationMs: performance.now() - state.started,
    ...(unavailable && { unavailable }),
    ...kept,
  };
}

/** A preparation of `collected`: the SARIF written outside the CLI, recorded as `ok`. */
function collectedCapture(
  state: CaptureState,
  collected: Extract<Preparation, { collected: unknown }>['collected'],
): SarifCapture {
  return {
    ...state.base,
    status: 'ok',
    reason: null,
    durationMs: performance.now() - state.started,
    version: collected.version,
    sarif: collected.sarif,
    ...(collected.warnings !== undefined && { warnings: collected.warnings }),
  };
}

/** What `runCapture` needs besides the command. */
interface RunOptions {
  parentEnv: Readonly<Record<string, string | undefined>>;
  timeoutSeconds: number;
  serialise: Serialiser;
  signal?: AbortSignal;
  confineRoots?: readonly string[];
}

/** The runs of a SARIF log, none when it has no `runs` array. */
function runsOf(sarif: unknown): unknown[] {
  const runs = (sarif as { runs?: unknown } | null | undefined)?.runs;
  return Array.isArray(runs) ? (runs as unknown[]) : [];
}

/** `first`'s log with the runs of `second` after its own. */
function joinRuns(first: unknown, second: unknown): unknown {
  const base = typeof first === 'object' && first !== null ? first : { version: '2.1.0' };
  return { ...base, runs: [...runsOf(first), ...runsOf(second)] };
}

/**
 * An analyzer with a part (plan 0.18-7 R2): the part runs first, then the main command, and the
 * two captures are combined. The result is `ok` only when both ran completely: the server closes
 * every unmatched issue of an engine whose status is `ok`.
 */
async function runComposed(
  state: CaptureState,
  ctx: AnalyzerContext,
  run: AnalyzerCommand,
  part: AnalyzerPart,
  o: RunOptions,
): Promise<SarifCapture> {
  const partRun = part.run;
  // The part's capture, or the text of why it cannot run here.
  const partResult =
    'unavailable' in partRun
      ? partRun.unavailable
      : await runCapture({ ...state, label: part.name }, ctx, partRun, o);
  if (typeof partResult !== 'string' && partResult.reason === CANCELLED_REASON)
    return cancelledCapture(state);
  if (isAborted(o.signal)) return cancelledCapture(state);
  const main = await runCapture(state, ctx, run, o);
  if (main.reason === CANCELLED_REASON) return main;
  if (main.status !== 'ok') {
    // The main run did not finish: the part's findings are kept only when the part did.
    if (typeof partResult === 'string' || partResult.status !== 'ok') return main;
    return logged(state, {
      ...main,
      reason: `${main.reason ?? ''}; ${part.partKeptNote}`,
      sarif: joinRuns(main.salvaged === true ? main.sarif : undefined, partResult.sarif),
      salvaged: true,
    });
  }
  if (typeof partResult === 'string') return mainKept(state, main, part, partResult);
  if (partResult.status === 'ok') {
    return { ...main, sarif: joinRuns(main.sarif, partResult.sarif) };
  }
  const reason = `${part.name}: ${partResult.reason ?? partResult.status}; ${part.mainKeptNote}`;
  return logged(state, { ...main, status: partResult.status, reason, salvaged: true });
}

/** A composed capture, its status and reason logged once at warn. */
function logged(state: CaptureState, c: SarifCapture): SarifCapture {
  state.log.warn(`${state.analyzer.id}: ${c.status} (${c.reason ?? ''})`);
  return c;
}

/** The main run's findings with a part that cannot run here: skipped, or failed when required. */
function mainKept(
  state: CaptureState,
  main: SarifCapture,
  part: AnalyzerPart,
  unavailable: string,
): SarifCapture {
  const reason = `${unavailable}; ${part.mainKeptNote}`;
  if (state.base.required) state.log.error(`${state.analyzer.id}: ${unavailable}`);
  else state.log.info(`${state.analyzer.id}: skipped (${reason})`);
  return {
    ...main,
    status: state.base.required ? 'failed' : 'skipped',
    reason,
    unavailable: true,
    salvaged: true,
  };
}

/** Runs a preparation's command and reads its SARIF. */
async function runCapture(
  state: CaptureState,
  ctx: AnalyzerContext,
  run: AnalyzerCommand,
  o: RunOptions,
): Promise<SarifCapture> {
  const id = state.label ?? state.analyzer.id;
  // Fix-round finding 3: analyzers run repo-controlled code (ESLint plugins, PMD rulesets,
  // Semgrep rules), so the server token (and anything else that looks like a Qualor secret)
  // must never reach their process environment.
  // An adapter's own `env` is merged in and then sanitized again, so it cannot re-add one.
  const childEnv = execEnv(
    o.parentEnv,
    {
      ...(run.env !== undefined && { env: run.env }),
      ...(run.dropEnv !== undefined && { dropEnv: run.dropEnv }),
    },
    ctx.root,
    o.confineRoots,
  );
  const result = await o.serialise(run.exclusive, () =>
    runProcess(
      {
        command: run.command,
        args: run.args,
        cwd: run.cwd,
        env: childEnv,
        timeoutMs: o.timeoutSeconds * 1000,
        ...(run.stdoutToFile === true && { stdoutFile: run.sarifPath }),
        ...(o.signal !== undefined && { signal: o.signal }),
      },
      state.log,
    ),
  );
  const done: FinishRun = (status, reason) => finishedCapture(state, ctx, run, status, reason);
  // Fix-round finding 4: `reason` is a fixed message per failure kind, never the analyzer's own
  // stdout/stderr (config.md §6): that stays in the debug log only (`runProcess` already logs
  // it there).
  if (result.cancelled === true) return done('failed', CANCELLED_REASON);
  if (result.timedOut) return done('timeout', `timed out after ${o.timeoutSeconds} s`);
  if (result.spawnError !== undefined)
    return done('failed', spawnFailureReason(result.spawnErrorCode, run.command));
  if (result.exitCode === null || !run.okExitCodes.includes(result.exitCode)) {
    const detail = run.failureDetail?.(result.exitCode, result.stderr) ?? null;
    if (detail !== null) state.log.warn(`${id}: ${detail}`);
    if (blockedChildOutput(result.stderr)) return done('failed', blockedReason(run.command));
    return done('failed', `exited with code ${result.exitCode ?? 'null'}`);
  }
  if (result.stdoutFileIncomplete === true) return done('failed', STDOUT_FILE_REASON);
  for (const line of run.configWarnings?.(result.stderr) ?? []) {
    state.log.warn(`${id}: ${line}`);
  }
  return outputCapture(state, run, result, done);
}

/** The capture of a finished run, `status` logged at warn with its `reason`. */
function finishedCapture(
  state: CaptureState,
  ctx: AnalyzerContext,
  run: AnalyzerCommand,
  status: SarifCapture['status'],
  reason: string | null,
): SarifCapture {
  if (reason !== null && reason !== CANCELLED_REASON)
    state.log.warn(`${state.label ?? state.analyzer.id}: ${status} (${reason})`);
  const keep = status !== 'ok' && reason !== CANCELLED_REASON && run.salvage !== undefined;
  const roots = state.analyzer.sourceRoots?.(ctx);
  const runName = run.salvage?.runName;
  const named = (r: string) => (runName === undefined ? r : `${runName}: ${r}`);
  return {
    ...state.base,
    status,
    reason: keep && reason !== null ? withNote(named(reason), run.salvage?.note) : reason,
    durationMs: performance.now() - state.started,
    version: run.version ?? null,
    ...(roots !== undefined && { sourceRoots: roots }),
    ...(run.database !== undefined && { database: run.database }),
    ...(run.warnings !== undefined && { warnings: run.warnings }),
    ...(keep && run.salvage !== undefined && salvaged(run.salvage)),
  };
}

/** The SARIF a run that exited well wrote, converted by the command's `transform`. */
function outputCapture(
  state: CaptureState,
  run: AnalyzerCommand,
  tails: Pick<ProcessResult, 'stdout' | 'stderr'>,
  done: FinishRun,
): SarifCapture {
  const sarif = readSarif(run.sarifPath, state.log, run.outputFormat ?? 'json');
  if (typeof sarif === 'string') return done('failed', sarif);
  if (run.outputFormat === 'text' && run.transform === undefined)
    return done('failed', 'output could not be converted to SARIF');
  if (run.transform === undefined) return { ...done('ok', null), sarif: sarif.value };
  let converted: unknown;
  try {
    converted = run.transform(sarif.value, tails.stdout, tails.stderr);
  } catch (err) {
    // The adapter's own fixed reason: the run did not do what it was asked.
    if (err instanceof TransformFailure) return done('failed', err.reason);
    // Same rule as for invalid JSON: the detail (which may quote tool output) is debug-only.
    state.log.debug(
      `${state.label ?? state.analyzer.id}: output conversion failed: ${err instanceof Error ? err.message : String(err)}`,
    );
    return done('failed', 'output could not be converted to SARIF');
  }
  return { ...done('ok', null), sarif: converted };
}

/** The number of results in a SARIF document, 0 when it has none. */
function sarifResultCount(sarif: unknown): number {
  const runs = (sarif as { runs?: unknown } | null | undefined)?.runs;
  if (!Array.isArray(runs)) return 0;
  return runs.reduce<number>((sum, r) => {
    const results = (r as { results?: unknown } | null)?.results;
    return sum + (Array.isArray(results) ? results.length : 0);
  }, 0);
}

/**
 * One info line for an analyzer that ran to the end, with the duration the report records.
 * Skipped, failed and timed-out analyzers already have their own line.
 */
export function logDuration(c: SarifCapture, log: Logger): void {
  if (c.status !== 'ok') return;
  const seconds = (Math.max(0, Math.round(c.durationMs)) / 1000).toFixed(1);
  log.info(`${c.engineId}: ${seconds} s, ${sarifResultCount(c.sarif)} findings`);
}

export async function runAnalyzers(
  analyzers: readonly Analyzer[],
  o: RunAnalyzersOptions,
): Promise<SarifCapture[]> {
  // Fix-round findings 10 and (round 2) 2/3: kill every analyzer process tree and remove every
  // work directory on Ctrl+C / job cancellation, only for the duration of this call.
  const body = () => {
    const languages = new Set(o.files.map((f) => f.language).filter((l) => l !== 'other'));
    const serialise = exclusiveGroups();
    return mapLimit(analyzers, o.concurrency ?? defaultConcurrency(), async (a) => {
      const result = await capture(a, o, languages, serialise);
      logDuration(result, o.log);
      return result;
    });
  };
  return o.signalHandlers === false ? body() : withEmergencyCleanup(o.log, body);
}

/**
 * config.md §7 exit code 3: required analyzers that failed or timed out. With `engines` (the
 * report's engine entries), a required engine whose run succeeded but whose SARIF could not be
 * normalised counts too: the report records it as failed, so the exit code must agree.
 */
export function requiredFailures(
  captures: readonly SarifCapture[],
  engines: readonly { id: string; status: string }[] = [],
): string[] {
  const failed = (status: string) => status === 'failed' || status === 'timeout';
  const reported = new Map(engines.map((e) => [e.id, e.status]));
  return captures
    .filter((c) => c.required && (failed(c.status) || failed(reported.get(c.engineId) ?? '')))
    .map((c) => c.engineId);
}
