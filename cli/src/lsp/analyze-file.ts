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
import {
  GO_RUNNER_MAX_WARNINGS,
  GO_RUNNER_NOT_INSTALLED,
  goToolNotInstalled,
} from '../analyzers/golang';
import { fileLines, normalizeCaptures, type FoundSecrets } from '../analyzers/normalize';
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
import type { Analyzer, SarifCapture } from '../analyzers/types';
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
import {
  javaGoAnalyzers,
  javaGoProblem,
  runOnDisk,
  toolchains,
  type JavaGoEngine,
  type Toolchains,
} from './java-go';
import { copyIntoMirror, createRunDir, encodeBuffer, readDiskCopy, writeMirror } from './mirror';
import { createWarmSonarjsAnalyzer, type SonarjsWorker } from './sonarjs-worker';
import type { ToolchainFolder } from './toolchains';

export { GO_UNSAVED } from './java-go';

/**
 * The local engines, in the order the results list them. `quality` is Qualor's code quality rules
 * (ast-grep), `qualor` its security rules (OpenGrep); both report as engine `qualor`. `sonarjs` is the
 * sonarjs pass for JavaScript and TypeScript, run by a warm worker in trusted workspaces. `pmd`
 * (Java), `staticcheck` and `govet` (Go) run in trusted workspaces on the developer's own Java and
 * Go toolchain.
 */
export const LOCAL_ENGINES = [
  'qualor',
  'quality',
  'sonarjs',
  'gitleaks',
  'ruff',
  'pmd',
  'staticcheck',
  'govet',
] as const;
export type LocalEngine = (typeof LOCAL_ENGINES)[number];

/** Engines that only run on open and save, never while typing. */
export const ON_SAVE_ENGINES: ReadonlySet<LocalEngine> = new Set<LocalEngine>([
  'pmd',
  'staticcheck',
  'govet',
]);
/** On-disk engines: they read the saved package, never the buffer's copy. */
export const DISK_ENGINES: ReadonlySet<LocalEngine> = new Set<LocalEngine>([
  'staticcheck',
  'govet',
]);

/** The reason an engine that runs the developer's own tools does not run without `--node`. */
export const untrusted = (engine: LocalEngine): string =>
  `${engine} runs in trusted workspaces only`;

export interface EngineSet {
  /**
   * Absolute directory holding opengrep[.exe], ast-grep[.exe], gitleaks[.exe], ruff[.exe],
   * sonarjs/worker.mjs, pmd/ (conf/ and lib/), staticcheck[.exe] and golang/run.mjs (contracts
   * §C10). Engines are resolved only here.
   */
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
  /**
   * The Go engines' runner and module-plan warnings (packages not loaded, modules left out), masked
   * with the run's secrets, at most `MAX_ENGINE_WARNINGS` per engine; `qualor lsp` logs each once
   * per folder at warn. [] otherwise.
   */
  warnings: Array<{ engine: LocalEngine; text: string }>;
}

export interface AnalyzeFileDeps {
  /** Replaces the adapters of `localAnalyzers` (tests). */
  analyzers?: Partial<Record<LocalEngine, Analyzer>>;
  /**
   * The LSP's sonarjs worker. Without one (an untrusted workspace, or no --node) sonarjs is skipped:
   * it is the only engine that runs the editor's own Node.
   */
  sonarjs?: SonarjsWorker;
  /**
   * Present only in a trusted workspace (`--node`): the editor's Node, which runs the Go runner,
   * and every workspace folder, inside which no Java, Go toolchain or Go cache is ever taken.
   * Without it, PMD, staticcheck and go vet are skipped.
   */
  trusted?: { node: string; folders: readonly ToolchainFolder[] };
  /** The CLI's environment; `process.env` by default. */
  env?: Readonly<Record<string, string | undefined>>;
  log?: Logger;
  probes?: ProbeCache;
  /** The secret texts the engines found, for log masking only; never in the result. */
  onSecrets?: (texts: readonly string[]) => void;
  /**
   * Caps every engine's qualor.yml timeout; LSP_ENGINE_TIMEOUT_SECONDS by default. The tests that
   * run the real engines raise it: a loaded CI runner takes longer than an editor.
   */
  maxTimeoutSeconds?: number;
}

/** What the editor's adapters need besides the engines: the folder, the work directory, trust. */
export interface EditorAnalyzerContext {
  /** The workspace folder (`AnalyzeFileInput.root`): repository rulesets are read here. */
  root: string;
  /** The LSP's own work directory (`AnalyzeFileInput.workDir`). */
  workDir: string;
  env: Readonly<Record<string, string | undefined>>;
  trusted?: AnalyzeFileDeps['trusted'];
  /** The analysis's Java and Go lookups; by default the adapters' own, made when first asked. */
  tools?: Toolchains;
}

/** The Go runner's warnings and its one "N more" line, per engine. */
export const MAX_ENGINE_WARNINGS = GO_RUNNER_MAX_WARNINGS + 1;
/** The scan analyses files up to this size (config.md §3.1); the editor analyses no larger buffer. */
export const LSP_MAX_BUFFER_BYTES = MAX_ANALYZED_BYTES;
/** Caps every engine's qualor.yml timeout while editing. */
export const LSP_ENGINE_TIMEOUT_SECONDS = 60;
/** The binary (or the file or folder) each engine runs, looked up in the engines directory only. */
export const ENGINE_BINARIES: Readonly<Record<LocalEngine, string>> = {
  qualor: 'opengrep',
  quality: 'ast-grep',
  sonarjs: 'sonarjs/worker.mjs',
  gitleaks: 'gitleaks',
  ruff: 'ruff',
  pmd: 'pmd/lib',
  staticcheck: 'staticcheck',
  govet: 'golang/run.mjs',
};

/**
 * The most engine log lines one analysis holds until its secrets are known, and their bytes: room
 * for the first and the latest lines of a failure, each process's stderr tail (64 KiB) among them.
 */
export const HELD_LOG_LINES = 200;
export const HELD_LOG_BYTES = 256 * 1024;

const BINARIES: ReadonlySet<string> = new Set(Object.values(ENGINE_BINARIES));
/** The reason sonarjs does not run without the editor's Node (`--node`, passed in a trusted workspace only). */
export const SONARJS_UNTRUSTED = untrusted('sonarjs');
/** The skip reason of every engine for a buffer over `LSP_MAX_BUFFER_BYTES`. */
export const TOO_LARGE = 'the file is larger than 1 MiB, which the editor does not analyse';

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
  [GO_RUNNER_NOT_INSTALLED, notInEnginesDir('govet')],
  [goToolNotInstalled('staticcheck', false), notInEnginesDir('staticcheck')],
  [goToolNotInstalled('staticcheck', true), notInEnginesDir('staticcheck')],
]);

const isLocalEngine = (id: string): id is LocalEngine =>
  (LOCAL_ENGINES as readonly string[]).includes(id);

function applies(engine: LocalEngine, language: Language): boolean {
  if (engine === 'qualor' || engine === 'quality') return QUALOR_LANGUAGES.includes(language);
  if (engine === 'ruff') return language === 'python';
  if (engine === 'sonarjs') return language === 'javascript' || language === 'typescript';
  if (engine === 'pmd') return language === 'java';
  if (engine === 'staticcheck' || engine === 'govet') return language === 'go';
  return true; // gitleaks: secrets live in any file
}

/** The enabled engines that analyse a file of `language`, as the scan's adapters would. */
export function applicableEngines(
  language: Language,
  enabled: ReadonlySet<LocalEngine>,
): LocalEngine[] {
  return LOCAL_ENGINES.filter((e) => enabled.has(e) && applies(e, language));
}

/**
 * The scan's adapters, set for one file: the pack's rules of its language, Gitleaks on the file,
 * PMD started on the developer's Java with the folder's rulesets, and the Go engines with the
 * developer's build and staticcheck caches on the editor's Node.
 */
export function localAnalyzers(
  engines: EngineSet,
  editor: EditorAnalyzerContext,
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
    ...javaGoAnalyzers(engines.enginesDir, editor),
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
  warnings: Warning[] = [],
): AnalyzeFileResult {
  const order = (s: Skip) => LOCAL_ENGINES.indexOf(s.engine);
  return {
    inScope: true,
    file: { language: file.language, kind: file.kind },
    findings,
    skipped: [...skipped].sort((a, b) => order(a) - order(b)),
    timingsMs,
    warnings,
  };
}

type Warning = AnalyzeFileResult['warnings'][number];

/**
 * The warn-level lines of the Go engines of one analysis, held (unmasked) until the run's secrets
 * are known: at most `MAX_ENGINE_WARNINGS` per engine, whatever the log level.
 */
class EngineWarnings {
  private readonly held: Warning[] = [];
  private readonly counts = new Map<LocalEngine, number>();

  add(engine: LocalEngine, text: string): void {
    const count = this.counts.get(engine) ?? 0;
    if (count >= MAX_ENGINE_WARNINGS) return;
    this.counts.set(engine, count + 1);
    this.held.push({ engine, text });
  }

  /** What is held, masked with `secrets`. */
  masked(secrets: readonly string[]): Warning[] {
    const masks = prepareSecrets(secrets);
    return this.held.map(({ engine, text }) => ({ engine, text: maskSecrets(text, masks).text }));
  }
}

/**
 * `analyzer` (a Go engine), its warn-level lines also kept in `warnings`: those its preparation
 * logs (the module plan's: modules left out, files outside every module, a refused module cache)
 * and its run's `configWarnings` (the runner's: packages not loaded). The runner still logs both.
 */
function keepingWarnings(
  analyzer: Analyzer,
  engine: LocalEngine,
  warnings: EngineWarnings,
): Analyzer {
  return {
    ...analyzer,
    prepare: async (ctx) => {
      const log = ctx.log;
      const kept: Logger = {
        level: log.level,
        error: (m) => log.error(m),
        warn: (m) => {
          warnings.add(engine, m);
          log.warn(m);
        },
        info: (m) => log.info(m),
        debug: (m) => log.debug(m),
      };
      const prep = await analyzer.prepare({ ...ctx, log: kept });
      if (!('run' in prep) || prep.run.configWarnings === undefined) return prep;
      const own = prep.run.configWarnings.bind(prep.run);
      const configWarnings = (stderr: string): readonly string[] => {
        const lines = own(stderr);
        for (const line of lines) warnings.add(engine, line);
        return lines;
      };
      return { ...prep, run: { ...prep.run, configWarnings } };
    },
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

const isJavaGo = (id: LocalEngine): id is JavaGoEngine => id === 'pmd' || DISK_ENGINES.has(id);

/**
 * Why PMD or a Go engine does not run in a workspace the editor does not trust (no `--node`), or
 * null; only asked of an untrusted editor. Checked first, before anything reads the folder for it (a repository ruleset).
 */
function untrustedProblem(id: LocalEngine): string | null {
  return isJavaGo(id) ? untrusted(id) : null;
}

/** Why PMD or a Go engine cannot run in this trusted editor, once `preflight` passed, or null. */
function editorProblem(id: LocalEngine, o: Parameters<typeof javaGoProblem>[1]): string | null {
  return isJavaGo(id) ? javaGoProblem(id, o) : null;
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

type Env = Readonly<Record<string, string | undefined>>;

/** The engines of one pass and what every pass of the analysis shares. */
interface Run {
  input: AnalyzeFileInput;
  file: InScope;
  analyzers: readonly Analyzer[];
  env: Env;
  /** The analysis's held log (`heldLog`), which the engines of every pass write to. */
  logger: Logger;
  /** Where a run directory that cannot be removed is reported. */
  log: Logger;
  probes: ProbeCache | undefined;
  /**
   * Every workspace folder (and the document's): PATH, LD_* and the like are kept off all of them
   * for each pass's engines, which may start java, go, node and git.
   */
  confineRoots: readonly string[];
  /** The cap on every engine's timeout (`AnalyzeFileDeps.maxTimeoutSeconds`). */
  maxTimeoutSeconds: number;
}

/** What one pass found, normalised as the scan normalises it. */
interface Pass {
  engines: ReportEngine[];
  /** The local engine of each entry of `engines` (a capture's variant, else its engine id). */
  ids: string[];
  findings: ReportFinding[];
  /** The secret texts its engines found, and whether a secret engine's output could not be read. */
  secrets: { texts: readonly string[]; unknown: boolean };
  /** The same secrets, as the other pass's normalisation folds them in (`foreignSecrets`). */
  found: FoundSecrets;
}

/** A pass whose engines have run, normalised once the other pass's secrets are known. */
type Normalise = (foreign: FoundSecrets | undefined) => Pass;

const NO_SECRETS: FoundSecrets = { regions: [], texts: [], fragments: [], unknown: false };

/** Where the engines of a pass run: the root and the file they see, and how they find binaries. */
export interface PassSite {
  root: string;
  file: ScopeFile;
  env: Env;
  /** The pass's own directory below the LSP work directory; the runner's work directories go here. */
  runDir: string;
  resolveBinary: (name: string) => string | null;
  readLines: (repoPath: string) => readonly string[] | null;
}

/** The engines of a pass at its site; then `normalise` gives what they found. */
async function runPass(r: Run, site: PassSite): Promise<Normalise> {
  const { config, signal } = r.input;
  const captures = await runAnalyzers(r.analyzers, {
    root: site.root,
    config,
    files: [site.file],
    log: r.logger,
    env: site.env,
    tempRoot: site.runDir,
    signalHandlers: false,
    signal,
    resolveBinary: site.resolveBinary,
    confineRoots: r.confineRoots,
    maxTimeoutSeconds: r.maxTimeoutSeconds,
    ...(r.probes !== undefined && { probes: r.probes }),
  });
  signal.throwIfAborted();
  return (foreign) => normalise(r, site, captures, foreign);
}

/**
 * The captures of a pass normalised as the scan normalises them, with `foreign` (the other pass's
 * secrets) folded in as one normaliser over both passes would.
 */
function normalise(
  r: Run,
  site: PassSite,
  captures: readonly SarifCapture[],
  foreign: FoundSecrets | undefined,
): Pass {
  const secrets: Pass['secrets'] = { texts: [], unknown: false };
  let found = NO_SECRETS;
  const normalized = normalizeCaptures(captures, {
    repoRoot: site.root,
    readLines: site.readLines,
    knownPaths: new Set([site.file.path]),
    log: r.logger,
    onSecrets: (texts, unknown) => {
      secrets.texts = texts;
      secrets.unknown = unknown;
    },
    onFoundSecrets: (f) => {
      found = f;
    },
    ...(foreign !== undefined && { foreignSecrets: foreign }),
  });
  return {
    engines: normalized.engines,
    ids: captures.map((c) => c.variant ?? c.engineId),
    findings: normalized.findings,
    secrets,
    found,
  };
}

/**
 * The engines on a private copy of the buffer (and, for Gitleaks, the repository files it reads),
 * normalised while the copy exists. The copy is removed once the runner has settled, so no engine
 * process still holds it.
 */
async function runOnCopy(r: Run, bytes: Uint8Array): Promise<Pass> {
  const { root, relPath, config, engines, workDir } = r.input;
  // Engines may report real paths; the copy's root is one too (an 8.3 or linked temp directory).
  const runDir = real(createRunDir(workDir));
  try {
    const { mirrorRoot, absPath } = writeMirror(runDir, relPath, bytes);
    if (r.analyzers.some((a) => a.id === 'gitleaks')) {
      copyIntoMirror(root, mirrorRoot, gitleaksRepoFiles(root, config, r.env));
    }
    const file: ScopeFile = { ...r.file, absPath, size: bytes.length };
    const rootLines = fileLines(root);
    const normalised = await runPass(r, {
      root: mirrorRoot,
      file,
      env: r.env,
      runDir,
      resolveBinary: (name) =>
        BINARIES.has(name) ? resolveEngine(engines.enginesDir, name, { root }) : null,
      readLines: (p) => (p === file.path ? readSourceLines(absPath) : rootLines(p)),
    });
    return normalised(undefined);
  } finally {
    releaseWorkDir(runDir, r.log);
  }
}

/**
 * The copy pass and the disk pass, run at the same time and both settled (so no engine of the
 * analysis still runs when this returns or rejects), with the first rejection rethrown. The disk
 * pass is normalised last, with the copy's secrets folded in: its findings are those one normaliser
 * over both passes gives (`qualor scan`'s). The copy needs none of the disk pass's secrets, since
 * no engine there finds any (only Gitleaks and Qualor's security rules do, on the copy). Their
 * engine log lines are held in one log and written once every secret any of them found is known,
 * masked with all of them; secret rule ids and the Go engines' `warnings` are masked with all of
 * them too (none are kept when a secret engine's output could not be read).
 */
async function runPasses(
  passes: {
    copy: ((logger: Logger) => Promise<Pass>) | null;
    disk: ((logger: Logger) => Promise<Normalise>) | null;
  },
  log: Logger,
  onSecrets: AnalyzeFileDeps['onSecrets'],
  warnings: EngineWarnings,
): Promise<Pick<Pass, 'engines' | 'ids' | 'findings'> & { warnings: Warning[] }> {
  const held = heldLog(log);
  try {
    const [copy, disk] = await Promise.allSettled([
      passes.copy?.(held.logger) ?? null,
      passes.disk?.(held.logger) ?? null,
    ]);
    if (copy.status === 'rejected') throw copy.reason;
    if (disk.status === 'rejected') throw disk.reason;
    const copied = copy.value;
    const done = [copied, disk.value?.(copied?.found) ?? null].filter((p) => p !== null);
    const texts = [...new Set(done.flatMap((p) => p.secrets.texts))];
    if (texts.length > 0) onSecrets?.(texts);
    const known = !done.some((p) => p.secrets.unknown);
    if (known) held.write(texts);
    const scrubbed = scrubFindingRuleIds(
      { engines: done.flatMap((p) => p.engines), findings: done.flatMap((p) => p.findings) },
      texts,
    );
    return {
      ...scrubbed,
      ids: done.flatMap((p) => p.ids),
      warnings: known ? warnings.masked(texts) : [],
    };
  } finally {
    held.drop();
  }
}

/** The problems of the engines and rules directories (the rules one only when a rule engine applies). */
function directoryProblems(
  applicable: readonly LocalEngine[],
  engines: AnalyzeFileInput['engines'],
  root: string,
): DirectoryProblems {
  return {
    engines: directoryProblem(engines.enginesDir, root, 'engines'),
    rules:
      applicable.includes('qualor') || applicable.includes('quality')
        ? directoryProblem(engines.rulesDir, root, 'rules')
        : null,
  };
}

/** Which analyzers run on the private copy, which on the saved file, and why the others do not. */
interface EnginePlan {
  onCopy: Analyzer[];
  onDisk: Analyzer[];
  skipped: Skip[];
  warnings: EngineWarnings;
}

function planEngines(
  applicable: readonly LocalEngine[],
  c: {
    input: AnalyzeFileInput;
    deps: AnalyzeFileDeps;
    env: NodeJS.ProcessEnv;
    local: ReturnType<typeof localAnalyzers>;
    directories: DirectoryProblems;
    editor: Parameters<typeof javaGoProblem>[1] & { trusted: boolean };
  },
): EnginePlan {
  const { input, deps, env, local, directories, editor } = c;
  const plan: EnginePlan = { onCopy: [], onDisk: [], skipped: [], warnings: new EngineWarnings() };
  for (const id of applicable) {
    const replaced = deps.analyzers?.[id];
    const analyzer = replaced ?? (id === 'sonarjs' ? warmSonarjs(input, deps) : local[id]);
    const reason =
      (editor.trusted ? null : untrustedProblem(id)) ??
      preflight(id, analyzer, input, env, directories) ??
      (id === 'sonarjs' && replaced === undefined
        ? sonarjsProblem(analyzer, input.engines)
        : null) ??
      editorProblem(id, editor);
    if (reason !== null || analyzer === undefined) {
      plan.skipped.push({ engine: id, reason: reason ?? SONARJS_UNTRUSTED });
    } else if (DISK_ENGINES.has(id)) {
      plan.onDisk.push(keepingWarnings(analyzer, id, plan.warnings));
    } else {
      plan.onCopy.push(analyzer);
    }
  }
  return plan;
}

/**
 * What the run reports per engine: its timing and the quality rules it ran; an engine that did
 * not finish ok is added to `skipped` with its reason.
 */
function collectOutcomes(
  ran: Awaited<ReturnType<typeof runPasses>>,
  skipped: Skip[],
): { timingsMs: AnalyzeFileResult['timingsMs']; qualityRules: Set<string> } {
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
  return { timingsMs, qualityRules };
}

/**
 * Contracts §C4: one buffer through the scan's own scope rules, adapters, normaliser and
 * fingerprints, so its findings are those `qualor scan` would report for the saved file. Engines
 * come only from `engines.enginesDir` (Java and Go are the developer's), run on a private copy
 * below `workDir` (nothing is written into the folder), install no signal handler and are killed
 * when `signal` aborts; the promise then rejects with `signal.reason`. staticcheck and go vet read
 * the saved package in the folder instead, and only while the buffer equals the saved file.
 */
export async function analyzeFile(
  input: AnalyzeFileInput,
  deps: AnalyzeFileDeps = {},
): Promise<AnalyzeFileResult> {
  const { root, relPath, text, config, engines, workDir, signal } = input;
  const log = deps.log ?? silentLogger;
  const env = deps.env ?? process.env;
  signal.throwIfAborted();
  const disk = readDiskCopy(root, relPath);
  const bytes = encodeBuffer(text, disk);
  const scope = scopeOne({ root, relPath, config, content: bytes, log });
  if (!scope.inScope) {
    return { inScope: false, file: null, findings: [], skipped: [], timingsMs: {}, warnings: [] };
  }
  const applicable = applicableEngines(scope.file.language, engines.enabled);
  if (bytes.length > LSP_MAX_BUFFER_BYTES) {
    log.debug(`${scope.file.path}: ${TOO_LARGE}`);
    const skipped = applicable.map((engine) => ({ engine, reason: TOO_LARGE }));
    return inScopeResult(scope.file, [], skipped, {});
  }
  // One lookup of each toolchain per analysis: what the preflight approves is what runs.
  const folders = deps.trusted?.folders ?? [];
  const tools = toolchains(env, folders);
  const local = localAnalyzers(engines, { root, workDir, env, trusted: deps.trusted, tools });
  const editor = {
    trusted: deps.trusted !== undefined,
    enginesDir: engines.enginesDir,
    tools,
    unsaved: disk === null || Buffer.compare(disk, bytes) !== 0,
  };
  const { onCopy, onDisk, skipped, warnings } = planEngines(applicable, {
    input,
    deps,
    env,
    local,
    directories: directoryProblems(applicable, engines, root),
    editor,
  });
  if (onCopy.length === 0 && onDisk.length === 0) {
    return inScopeResult(scope.file, [], skipped, {});
  }

  const confineRoots = [...new Set([root, ...folders.map((f) => f.root)])];
  const run = {
    input,
    file: scope.file,
    env,
    log,
    probes: deps.probes,
    confineRoots,
    maxTimeoutSeconds: deps.maxTimeoutSeconds ?? LSP_ENGINE_TIMEOUT_SECONDS,
  };
  const on = { file: scope.file, size: bytes.length, env, tools, node: deps.trusted?.node, log };
  const ran = await runPasses(
    {
      copy:
        onCopy.length === 0
          ? null
          : (logger) => runOnCopy({ ...run, analyzers: onCopy, logger }, bytes),
      disk:
        onDisk.length === 0
          ? null
          : (logger) =>
              runOnDisk(input, on, (site) => runPass({ ...run, analyzers: onDisk, logger }, site)),
    },
    log,
    deps.onSecrets,
    warnings,
  );
  const { timingsMs, qualityRules } = collectOutcomes(ran, skipped);
  // Ruling F12: a finding without a location has no place in the file, so it is no diagnostic.
  const unplaced = ran.findings.filter((f) => f.location === null).length;
  if (unplaced > 0) log.debug(`${unplaced} finding(s) without a location dropped`);
  return inScopeResult(
    scope.file,
    toLocalFindings(ran.engines, ran.findings, qualityRules),
    skipped,
    timingsMs,
    ran.warnings,
  );
}
