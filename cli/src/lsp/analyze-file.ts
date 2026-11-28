import { existsSync } from 'node:fs';
import path from 'node:path';
import {
  engineRuleDefaults,
  reportFingerprints,
  type IssueKind,
  type Language,
  type QualorConfig,
  type ReportEngine,
  type ReportFinding,
  type ReportQuality,
  type RuleMeta,
  type Severity,
} from '@qualor/shared';
import { real } from '../analyzers/binary';
import {
  createGitleaksAnalyzer,
  GITLEAKS_NOT_INSTALLED,
  gitleaksRepoFiles,
} from '../analyzers/gitleaks';
import { fileLines, normalizeCaptures } from '../analyzers/normalize';
import { AST_GREP_NOT_INSTALLED } from '../analyzers/qualor-quality';
import {
  createQualorAnalyzer,
  OPENGREP_NOT_INSTALLED,
  QUALOR_LANGUAGES,
  QUALOR_RULES_NOT_INSTALLED,
} from '../analyzers/qualor';
import {
  RUFF_NOT_INSTALLED,
  RUFF_NOT_INSTALLED_REPO_BINARY,
  ruffAnalyzer,
} from '../analyzers/ruff';
import {
  DISABLED_REASON,
  releaseWorkDir,
  runAnalyzers,
  type ProbeCache,
} from '../analyzers/runner';
import type { Analyzer } from '../analyzers/types';
import {
  MAX_ANALYZED_BYTES,
  scopeOne,
  type ScopeFile,
  type ScopeOneResult,
} from '../discovery/discover';
import { readSourceLines } from '../discovery/source';
import { silentLogger, type Logger } from '../log';
import { maskSecrets, prepareSecrets } from '../review/redact';
import { scrubFindingRuleIds } from '../scan/report';
import { directoryProblem, resolveEngine } from './engines';
import { copyIntoMirror, createRunDir, encodeBuffer, readDiskCopy, writeMirror } from './mirror';
import { createWarmSonarjsAnalyzer, type SonarjsWorker } from './sonarjs-worker';

/**
 * The local engines, in the order the results list them. `quality` is Qualor's code quality rules
 * (ast-grep), `qualor` its security rules (OpenGrep); both report as engine `qualor`. `sonarjs` is the
 * sonarjs pass for JavaScript and TypeScript, run by a warm worker in trusted workspaces.
 */
export const LOCAL_ENGINES = ['qualor', 'quality', 'sonarjs', 'gitleaks', 'ruff'] as const;
export type LocalEngine = (typeof LOCAL_ENGINES)[number];

export interface EngineSet {
  /** Absolute directory holding opengrep[.exe], ast-grep[.exe], gitleaks[.exe], ruff[.exe]. Engines are resolved only here. */
  enginesDir: string;
  /** Absolute directory of the extracted qualor-rules pack (holds manifest.json). */
  rulesDir: string;
  enabled: ReadonlySet<LocalEngine>;
}

export interface LocalFinding {
  finding: ReportFinding; // packages/shared/src/report/schema.ts, as `qualor scan` would put it in the report
  ruleKey: string; // `${engineId}:${ruleId}`
  /** The local engine that found it (`quality` and `qualor` both report as engine `qualor`); absent: its engineId. */
  source?: LocalEngine;
  quality: ReportQuality;
  kind: IssueKind;
  helpUri: string | null;
  fingerprint: string; // computeFingerprints over this engine's findings for the file
  severity: Severity; // the effective severity before any profile override
  cwe: readonly number[]; // CWE ids as numbers (89 for CWE-89), as the report schema holds them; [] when none
}

export interface AnalyzeFileInput {
  root: string; // absolute workspace folder (the repository root)
  relPath: string; // repository-relative, POSIX separators
  text: string; // the buffer
  config: QualorConfig; // loaded from the folder's qualor.yml, defaults otherwise
  engines: EngineSet;
  workDir: string; // absolute, private to the LSP process, reused between runs
  signal: AbortSignal;
}

export interface AnalyzeFileResult {
  inScope: boolean; // false: the scan would not analyse this file; findings is empty
  file: { language: Language; kind: 'main' | 'test' } | null; // null when out of scope
  findings: LocalFinding[];
  skipped: Array<{ engine: LocalEngine; reason: string }>;
  timingsMs: Partial<Record<LocalEngine, number>>;
}

export interface AnalyzeFileDeps {
  /** Replaces the adapters of `localAnalyzers` (tests). */
  analyzers?: Partial<Record<LocalEngine, Analyzer>>;
  /**
   * The LSP's sonarjs worker. Without one (an untrusted workspace, or no --node) sonarjs is skipped:
   * it is the only engine that runs the editor's own Node.
   */
  sonarjs?: SonarjsWorker;
  /** The CLI's environment; `process.env` by default. */
  env?: Readonly<Record<string, string | undefined>>;
  log?: Logger;
  probes?: ProbeCache;
  /** The secret texts the engines found, for log masking only; never in the result. */
  onSecrets?: (texts: readonly string[]) => void;
}

/** The scan analyses files up to this size (config.md §3.1); the editor analyses no larger buffer. */
export const LSP_MAX_BUFFER_BYTES = MAX_ANALYZED_BYTES;
/** Caps every engine's qualor.yml timeout while editing. */
export const LSP_ENGINE_TIMEOUT_SECONDS = 60;
/** The binary each engine runs, looked up in the engines directory only. */
export const ENGINE_BINARIES: Readonly<Record<LocalEngine, string>> = {
  qualor: 'opengrep',
  quality: 'ast-grep',
  sonarjs: 'sonarjs/worker.mjs',
  gitleaks: 'gitleaks',
  ruff: 'ruff',
};

/**
 * The most engine log lines one analysis holds until its secrets are known, and their bytes: room
 * for the first and the latest lines of a failure, each process's stderr tail (64 KiB) among them.
 */
export const HELD_LOG_LINES = 200;
export const HELD_LOG_BYTES = 256 * 1024;

const BINARIES: ReadonlySet<string> = new Set(Object.values(ENGINE_BINARIES));
/** The reason sonarjs does not run without the editor's Node (`--node`, passed in a trusted workspace only). */
export const SONARJS_UNTRUSTED = 'sonarjs runs in trusted workspaces only';
const TOO_LARGE = 'the file is larger than 1 MiB, which the editor does not analyse';

const notInEnginesDir = (engine: LocalEngine): string =>
  `${ENGINE_BINARIES[engine]} is not in the engines directory`;

/**
 * The scan's skip reasons that point at its own setup (PATH, the scanner image, QUALOR_RULES_DIR),
 * in the words of an editor user, whose engines come from --engines-dir and whose rules pack comes
 * from --rules-dir only. The scan keeps its own wording.
 */
const LSP_REASONS: ReadonlyMap<string, string> = new Map([
  [OPENGREP_NOT_INSTALLED, notInEnginesDir('qualor')],
  [AST_GREP_NOT_INSTALLED, notInEnginesDir('quality')],
  [GITLEAKS_NOT_INSTALLED, notInEnginesDir('gitleaks')],
  [RUFF_NOT_INSTALLED, notInEnginesDir('ruff')],
  [RUFF_NOT_INSTALLED_REPO_BINARY, notInEnginesDir('ruff')],
  [QUALOR_RULES_NOT_INSTALLED, 'the rules directory has no Qualor rules pack'],
]);

const isLocalEngine = (id: string): id is LocalEngine =>
  (LOCAL_ENGINES as readonly string[]).includes(id);

function applies(engine: LocalEngine, language: Language): boolean {
  if (engine === 'qualor' || engine === 'quality') return QUALOR_LANGUAGES.includes(language);
  if (engine === 'ruff') return language === 'python';
  if (engine === 'sonarjs') return language === 'javascript' || language === 'typescript';
  return true; // gitleaks: secrets live in any file
}

/** The enabled engines that analyse a file of `language`, as the scan's adapters would. */
export function applicableEngines(
  language: Language,
  enabled: ReadonlySet<LocalEngine>,
): LocalEngine[] {
  return LOCAL_ENGINES.filter((e) => enabled.has(e) && applies(e, language));
}

/** The scan's adapters, set for one file: the pack's rules of its language, Gitleaks on the file. */
export function localAnalyzers(
  engines: EngineSet,
): Record<Exclude<LocalEngine, 'sonarjs'>, Analyzer> {
  return {
    qualor: createQualorAnalyzer({
      packDir: engines.rulesDir,
      ruleSubset: 'file-languages',
      part: 'security',
    }),
    quality: createQualorAnalyzer({
      packDir: engines.rulesDir,
      ruleSubset: 'file-languages',
      part: 'quality',
    }),
    gitleaks: createGitleaksAnalyzer({ target: 'file' }),
    ruff: ruffAnalyzer,
  };
}

/**
 * The findings that have a location, with what the server would take from their rule (its
 * metadata, else the engine's defaults, report-format.md §7.1) and their fingerprints, computed as
 * the server does over the report (data-model.md §5.1; the key holds engine, rule and path, so the
 * file's findings alone give the same values).
 */
export function toLocalFindings(
  engines: readonly ReportEngine[],
  findings: readonly ReportFinding[],
  /** The rules (by id) of the engine `qualor` that belong to the quality part. */
  qualityRules: ReadonlySet<string> = new Set(),
): LocalFinding[] {
  // Two engines may share an id (the security and the quality part of `qualor`): their rules merge.
  const rules = new Map<string, Map<string, RuleMeta>>();
  for (const e of engines) {
    const own = rules.get(e.id) ?? new Map<string, RuleMeta>();
    for (const r of e.rules) own.set(r.id, r);
    rules.set(e.id, own);
  }
  const fingerprints = reportFingerprints(findings);
  const out: LocalFinding[] = [];
  findings.forEach((finding, i) => {
    const fingerprint = fingerprints[i];
    if (finding.location === null || fingerprint === undefined) return;
    const rule = rules.get(finding.engineId)?.get(finding.ruleId);
    const defaults = engineRuleDefaults(finding.engineId);
    out.push({
      finding,
      ruleKey: `${finding.engineId}:${finding.ruleId}`,
      source: sourceOf(finding, qualityRules),
      quality: rule?.quality ?? defaults.quality,
      kind: rule?.kind ?? 'issue',
      helpUri: rule?.helpUri ?? null,
      fingerprint,
      severity: finding.severity ?? rule?.defaultSeverity ?? defaults.defaultSeverity,
      cwe: [...(rule?.cwe ?? [])],
    });
  });
  return out;
}

function sourceOf(finding: ReportFinding, qualityRules: ReadonlySet<string>): LocalEngine {
  if (finding.engineId === 'qualor') return qualityRules.has(finding.ruleId) ? 'quality' : 'qualor';
  return isLocalEngine(finding.engineId) ? finding.engineId : 'qualor';
}

type Skip = AnalyzeFileResult['skipped'][number];
type InScope = Extract<ScopeOneResult, { inScope: true }>['file'];

function inScopeResult(
  file: InScope,
  findings: LocalFinding[],
  skipped: Skip[],
  timingsMs: AnalyzeFileResult['timingsMs'],
): AnalyzeFileResult {
  const order = (s: Skip) => LOCAL_ENGINES.indexOf(s.engine);
  return {
    inScope: true,
    file: { language: file.language, kind: file.kind },
    findings,
    skipped: [...skipped].sort((a, b) => order(a) - order(b)),
    timingsMs,
  };
}

/**
 * The sonarjs adapter for this file: the LSP's warm worker, told the real workspace file (the
 * analysers run on a private copy), or none without a worker.
 */
function warmSonarjs(input: AnalyzeFileInput, deps: AnalyzeFileDeps): Analyzer | undefined {
  if (deps.sonarjs === undefined) return undefined;
  const { root, relPath, signal } = input;
  return createWarmSonarjsAnalyzer(deps.sonarjs, { root, relPath }, signal);
}

/** Why the warm sonarjs adapter cannot run: no worker (an untrusted workspace) or no worker script in the engines directory. */
function sonarjsProblem(analyzer: Analyzer | undefined, engines: EngineSet): string | null {
  if (analyzer === undefined) return SONARJS_UNTRUSTED;
  return existsSync(path.join(engines.enginesDir, 'sonarjs', 'worker.mjs'))
    ? null
    : notInEnginesDir('sonarjs');
}

/** Why the engines directory, and the rules directory for qualor, cannot be used (or null each). */
interface DirectoryProblems {
  engines: string | null;
  rules: string | null;
}

/**
 * Why an applicable engine does not run for this folder, decided before anything starts, or null:
 * switched off in qualor.yml, no usable engines (or, for qualor, rules) directory, or a
 * configuration error the scan would exit 2 on (`analyzers.<id>: <problem>`).
 */
function preflight(
  id: LocalEngine,
  analyzer: Analyzer | undefined,
  input: AnalyzeFileInput,
  env: Readonly<Record<string, string | undefined>>,
  directories: DirectoryProblems,
): string | null {
  const { root, config } = input;
  // qualor.yml's `analyzers.qualor` governs both parts of Qualor's rules.
  const configId = id === 'quality' ? 'qualor' : id;
  if (config.analyzers[configId].enabled === false) return DISABLED_REASON;
  if (directories.engines !== null) return directories.engines;
  if ((id === 'qualor' || id === 'quality') && directories.rules !== null) return directories.rules;
  const problem = analyzer?.checkConfig?.(root, config, env) ?? null;
  return problem === null ? null : `analyzers.${configId}: ${problem}`;
}

/**
 * The logger the runner, the adapters and the normaliser get. Their lines are held and written
 * at debug: each outcome comes back in `skipped`, which the caller logs once per folder and engine
 * (a warn of the runner's would repeat on every analysis while typing). Engine output (stderr) may
 * quote a secret the run finds, so the lines are written only once the run's secrets are known,
 * after `onSecrets`, masked with them; when they are not known (a cancelled or failed run, a secret
 * scan whose output could not be read), only their count is. At most `HELD_LOG_LINES` lines and
 * `HELD_LOG_BYTES` are held (`HeldLines`), and nothing at all when `log` does not write debug.
 */
function heldLog(log: Logger): {
  logger: Logger;
  write(secrets: readonly string[]): void;
  drop(): void;
} {
  const noop = (): void => undefined;
  // Never written at this level: nothing is held.
  if (log.level !== 'debug') {
    return {
      logger: { level: log.level, error: noop, warn: noop, info: noop, debug: noop },
      write: noop,
      drop: noop,
    };
  }
  const held = new HeldLines();
  const hold = (message: string): void => held.add(message);
  return {
    logger: { level: log.level, error: hold, warn: hold, info: hold, debug: hold },
    write: (secrets) => {
      const { head, tail, dropped } = held.take();
      const masks = prepareSecrets(secrets);
      const out = (line: string) => log.debug(maskSecrets(line, masks).text);
      head.forEach(out);
      if (dropped > 0) {
        log.debug(
          `${dropped} engine log line(s) left out here: more than ${HELD_LOG_LINES} lines or ${HELD_LOG_BYTES / 1024} KiB`,
        );
      }
      tail.forEach(out);
    },
    drop: () => {
      const { head, tail, dropped } = held.take();
      const count = head.length + tail.length + dropped;
      if (count > 0) {
        log.debug(`${count} engine log line(s) left out: the run's secrets are not known`);
      }
    },
  };
}

/**
 * The lines of one run, bounded by `HELD_LOG_LINES` and `HELD_LOG_BYTES`: the first lines up to
 * half of each, then the latest within the other half; the ones between are counted. A line is
 * never cut (a cut secret could no longer be masked), so one larger than a half is counted only.
 */
class HeldLines {
  private readonly head: string[] = [];
  private headBytes = 0;
  private headOpen = true;
  private readonly tail: { line: string; bytes: number }[] = [];
  private tailBytes = 0;
  private dropped = 0;

  add(line: string): void {
    const bytes = Buffer.byteLength(line);
    const halfLines = HELD_LOG_LINES / 2;
    const halfBytes = HELD_LOG_BYTES / 2;
    if (this.headOpen && this.head.length < halfLines && this.headBytes + bytes <= halfBytes) {
      this.head.push(line);
      this.headBytes += bytes;
      return;
    }
    this.headOpen = false;
    this.tail.push({ line, bytes });
    this.tailBytes += bytes;
    while (this.tail.length > halfLines || this.tailBytes > halfBytes) {
      this.tailBytes -= this.tail.shift()?.bytes ?? 0;
      this.dropped++;
    }
  }

  /** What is held, which is then forgotten. */
  take(): { head: string[]; tail: string[]; dropped: number } {
    const out = {
      head: this.head.splice(0),
      tail: this.tail.splice(0).map((t) => t.line),
      dropped: this.dropped,
    };
    this.headBytes = 0;
    this.headOpen = true;
    this.tailBytes = 0;
    this.dropped = 0;
    return out;
  }
}

interface Run {
  input: AnalyzeFileInput;
  file: InScope;
  bytes: Uint8Array;
  analyzers: readonly Analyzer[];
  env: Readonly<Record<string, string | undefined>>;
  log: Logger;
  deps: AnalyzeFileDeps;
}

/**
 * The engines on a private copy of the buffer (and, for Gitleaks, the repository files it reads),
 * normalised as the scan normalises them, with secret rule ids scrubbed. The copy is removed once
 * the runner has settled, so no engine process still holds it.
 */
async function runOnCopy(r: Run): Promise<{
  engines: ReportEngine[];
  /** The local engine of each entry of `engines` (a capture's variant, else its engine id). */
  ids: string[];
  findings: ReportFinding[];
}> {
  const { root, relPath, config, engines, workDir, signal } = r.input;
  const held = heldLog(r.log);
  // Engines may report real paths; the copy's root is one too (an 8.3 or linked temp directory).
  const runDir = real(createRunDir(workDir));
  try {
    const { mirrorRoot, absPath } = writeMirror(runDir, relPath, r.bytes);
    if (r.analyzers.some((a) => a.id === 'gitleaks')) {
      copyIntoMirror(root, mirrorRoot, gitleaksRepoFiles(root, config, r.env));
    }
    const file: ScopeFile = { ...r.file, absPath, size: r.bytes.length };
    const captures = await runAnalyzers(r.analyzers, {
      root: mirrorRoot,
      config,
      files: [file],
      log: held.logger,
      env: r.env,
      tempRoot: runDir,
      signalHandlers: false,
      signal,
      resolveBinary: (name) =>
        BINARIES.has(name) ? resolveEngine(engines.enginesDir, name, { root }) : null,
      confineRoots: [root],
      maxTimeoutSeconds: LSP_ENGINE_TIMEOUT_SECONDS,
      ...(r.deps.probes !== undefined && { probes: r.deps.probes }),
    });
    signal.throwIfAborted();
    const rootLines = fileLines(root);
    const found: { texts: readonly string[]; unknown: boolean } = { texts: [], unknown: false };
    const normalized = normalizeCaptures(captures, {
      repoRoot: mirrorRoot,
      readLines: (p) => (p === file.path ? readSourceLines(absPath) : rootLines(p)),
      knownPaths: new Set([file.path]),
      log: held.logger,
      onSecrets: (texts, unknown) => {
        found.texts = texts;
        found.unknown = unknown;
      },
    });
    if (found.texts.length > 0) r.deps.onSecrets?.(found.texts);
    if (!found.unknown) held.write(found.texts);
    return {
      ...scrubFindingRuleIds(normalized, found.texts),
      ids: captures.map((c) => c.variant ?? c.engineId),
    };
  } finally {
    held.drop();
    releaseWorkDir(runDir, r.log);
  }
}

/**
 * Contracts §C4: one buffer through the scan's own scope rules, adapters, normaliser and
 * fingerprints, so its findings are those `qualor scan` would report for the saved file. Engines
 * come only from `engines.enginesDir`, run on a private copy below `workDir` (nothing is written
 * into the folder), install no signal handler and are killed when `signal` aborts; the promise
 * then rejects with `signal.reason`.
 */
export async function analyzeFile(
  input: AnalyzeFileInput,
  deps: AnalyzeFileDeps = {},
): Promise<AnalyzeFileResult> {
  const { root, relPath, text, config, engines, signal } = input;
  const log = deps.log ?? silentLogger;
  const env = deps.env ?? process.env;
  signal.throwIfAborted();
  const bytes = encodeBuffer(text, readDiskCopy(root, relPath));
  const scope = scopeOne({ root, relPath, config, content: bytes, log });
  if (!scope.inScope) {
    return { inScope: false, file: null, findings: [], skipped: [], timingsMs: {} };
  }
  const applicable = applicableEngines(scope.file.language, engines.enabled);
  if (bytes.length > LSP_MAX_BUFFER_BYTES) {
    log.debug(`${scope.file.path}: ${TOO_LARGE}`);
    const skipped = applicable.map((engine) => ({ engine, reason: TOO_LARGE }));
    return inScopeResult(scope.file, [], skipped, {});
  }
  const local = localAnalyzers(engines);
  const directories: DirectoryProblems = {
    engines: directoryProblem(engines.enginesDir, root, 'engines'),
    rules:
      applicable.includes('qualor') || applicable.includes('quality')
        ? directoryProblem(engines.rulesDir, root, 'rules')
        : null,
  };
  const skipped: Skip[] = [];
  const runnable: Analyzer[] = [];
  for (const id of applicable) {
    const replaced = deps.analyzers?.[id];
    const analyzer = replaced ?? (id === 'sonarjs' ? warmSonarjs(input, deps) : local[id]);
    const reason =
      preflight(id, analyzer, input, env, directories) ??
      (id === 'sonarjs' && replaced === undefined ? sonarjsProblem(analyzer, engines) : null);
    if (reason === null && analyzer !== undefined) runnable.push(analyzer);
    else skipped.push({ engine: id, reason: reason ?? SONARJS_UNTRUSTED });
  }
  if (runnable.length === 0) return inScopeResult(scope.file, [], skipped, {});

  const ran = await runOnCopy({
    input,
    file: scope.file,
    bytes,
    analyzers: runnable,
    env,
    log,
    deps,
  });
  const timingsMs: AnalyzeFileResult['timingsMs'] = {};
  const qualityRules = new Set<string>();
  ran.engines.forEach((e, i) => {
    const id = ran.ids[i] ?? e.id;
    if (!isLocalEngine(id)) return;
    if (id === 'quality') e.rules.forEach((rule) => qualityRules.add(rule.id));
    timingsMs[id] = e.durationMs;
    if (e.status === 'ok') return;
    const reason = e.reason ?? e.status;
    skipped.push({ engine: id, reason: LSP_REASONS.get(reason) ?? reason });
  });
  // Ruling F12: a finding without a location has no place in the file, so it is no diagnostic.
  const unplaced = ran.findings.filter((f) => f.location === null).length;
  if (unplaced > 0) log.debug(`${unplaced} finding(s) without a location dropped`);
  return inScopeResult(
    scope.file,
    toLocalFindings(ran.engines, ran.findings, qualityRules),
    skipped,
    timingsMs,
  );
}
