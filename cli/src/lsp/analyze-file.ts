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
import { createGitleaksAnalyzer, gitleaksRepoFiles } from '../analyzers/gitleaks';
import { fileLines, normalizeCaptures } from '../analyzers/normalize';
import { createQualorAnalyzer, QUALOR_LANGUAGES } from '../analyzers/qualor';
import { ruffAnalyzer } from '../analyzers/ruff';
import { releaseWorkDir, runAnalyzers, type ProbeCache } from '../analyzers/runner';
import type { Analyzer } from '../analyzers/types';
import {
  MAX_ANALYZED_BYTES,
  scopeOne,
  type ScopeFile,
  type ScopeOneResult,
} from '../discovery/discover';
import { readSourceLines } from '../discovery/source';
import { silentLogger, type Logger } from '../log';
import { scrubFindingRuleIds } from '../scan/report';
import { directoryProblem, resolveEngine } from './engines';
import { copyIntoMirror, createRunDir, encodeBuffer, readDiskCopy, writeMirror } from './mirror';

export type LocalEngine = 'qualor' | 'gitleaks' | 'ruff';

export interface EngineSet {
  /** Absolute directory holding opengrep[.exe], gitleaks[.exe], ruff[.exe]. Engines are resolved only here. */
  enginesDir: string;
  /** Absolute directory of the extracted qualor-rules pack (holds manifest.json). */
  rulesDir: string;
  enabled: ReadonlySet<LocalEngine>;
}

export interface LocalFinding {
  finding: ReportFinding; // packages/shared/src/report/schema.ts, as `qualor scan` would put it in the report
  ruleKey: string; // `${engineId}:${ruleId}`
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
  /** The CLI's environment; `process.env` by default. */
  env?: Readonly<Record<string, string | undefined>>;
  log?: Logger;
  probes?: ProbeCache;
  /** The secret texts the engines found, for log masking only; never in the result. */
  onSecrets?: (texts: readonly string[]) => void;
}

/** The scan analyses files up to this size (config.md Â§3.1); the editor analyses no larger buffer. */
export const LSP_MAX_BUFFER_BYTES = MAX_ANALYZED_BYTES;
/** Caps every engine's qualor.yml timeout while editing. */
export const LSP_ENGINE_TIMEOUT_SECONDS = 60;
/** The binary each engine runs, looked up in the engines directory only. */
export const ENGINE_BINARIES: Readonly<Record<LocalEngine, string>> = {
  qualor: 'opengrep',
  gitleaks: 'gitleaks',
  ruff: 'ruff',
};

/** The local engines, in the order the results list them. */
const LOCAL_ENGINES: readonly LocalEngine[] = ['qualor', 'gitleaks', 'ruff'];
const BINARIES: ReadonlySet<string> = new Set(Object.values(ENGINE_BINARIES));
const TOO_LARGE = 'the file is larger than 1 MiB, which the editor does not analyse';
/** The runner's own reason for an analyzer qualor.yml switches off. */
const DISABLED = 'disabled in qualor.yml';

const isLocalEngine = (id: string): id is LocalEngine =>
  (LOCAL_ENGINES as readonly string[]).includes(id);

function applies(engine: LocalEngine, language: Language): boolean {
  if (engine === 'qualor') return QUALOR_LANGUAGES.includes(language);
  if (engine === 'ruff') return language === 'python';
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
export function localAnalyzers(engines: EngineSet): Record<LocalEngine, Analyzer> {
  return {
    qualor: createQualorAnalyzer({ packDir: engines.rulesDir, ruleSubset: 'file-languages' }),
    gitleaks: createGitleaksAnalyzer({ target: 'file' }),
    ruff: ruffAnalyzer,
  };
}

/**
 * The findings that have a location, with what the server would take from their rule (its
 * metadata, else the engine's defaults, report-format.md Â§7.1) and their fingerprints, computed as
 * the server does over the report (data-model.md Â§5.1; the key holds engine, rule and path, so the
 * file's findings alone give the same values).
 */
export function toLocalFindings(
  engines: readonly ReportEngine[],
  findings: readonly ReportFinding[],
): LocalFinding[] {
  const rules = new Map(
    engines.map((e) => [e.id, new Map<string, RuleMeta>(e.rules.map((r) => [r.id, r]))]),
  );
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
 * Why an applicable engine does not run for this folder, decided before anything starts, or null:
 * switched off in qualor.yml, no usable engines (or, for qualor, rules) directory, or a
 * configuration error the scan would exit 2 on (`analyzers.<id>: <problem>`).
 */
function preflight(
  id: LocalEngine,
  analyzer: Analyzer,
  input: AnalyzeFileInput,
  env: Readonly<Record<string, string | undefined>>,
): string | null {
  const { root, config, engines } = input;
  if (config.analyzers[id].enabled === false) return DISABLED;
  const enginesProblem = directoryProblem(engines.enginesDir, root, 'engines');
  if (enginesProblem !== null) return enginesProblem;
  if (id === 'qualor') {
    const rulesProblem = directoryProblem(engines.rulesDir, root, 'rules');
    if (rulesProblem !== null) return rulesProblem;
  }
  const problem = analyzer.checkConfig?.(root, config, env) ?? null;
  return problem === null ? null : `analyzers.${id}: ${problem}`;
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
async function runOnCopy(r: Run): Promise<{ engines: ReportEngine[]; findings: ReportFinding[] }> {
  const { root, relPath, config, engines, workDir, signal } = r.input;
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
      log: r.log,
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
    let secrets: readonly string[] = [];
    const normalized = normalizeCaptures(captures, {
      repoRoot: mirrorRoot,
      readLines: (p) => (p === file.path ? readSourceLines(absPath) : rootLines(p)),
      knownPaths: new Set([file.path]),
      log: r.log,
      onSecrets: (texts) => {
        secrets = texts;
      },
    });
    if (secrets.length > 0) r.deps.onSecrets?.(secrets);
    return scrubFindingRuleIds(normalized, secrets);
  } finally {
    releaseWorkDir(runDir, r.log);
  }
}

/**
 * Contracts Â§C4: one buffer through the scan's own scope rules, adapters, normaliser and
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
  const skipped: Skip[] = [];
  const runnable: Analyzer[] = [];
  for (const id of applicable) {
    const analyzer = deps.analyzers?.[id] ?? local[id];
    const reason = preflight(id, analyzer, input, env);
    if (reason === null) runnable.push(analyzer);
    else skipped.push({ engine: id, reason });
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
  for (const e of ran.engines) {
    if (!isLocalEngine(e.id)) continue;
    timingsMs[e.id] = e.durationMs;
    if (e.status !== 'ok') skipped.push({ engine: e.id, reason: e.reason ?? e.status });
  }
  // Ruling F12: a finding without a location has no place in the file, so it is no diagnostic.
  const unplaced = ran.findings.filter((f) => f.location === null).length;
  if (unplaced > 0) log.debug(`${unplaced} finding(s) without a location dropped`);
  return inScopeResult(scope.file, toLocalFindings(ran.engines, ran.findings), skipped, timingsMs);
}
