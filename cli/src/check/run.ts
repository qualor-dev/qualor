import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  realpathSync,
  statSync,
} from 'node:fs';
import path from 'node:path';
import {
  compareCodeUnits,
  duplicatePrimaries,
  engineMapping,
  engineRuleDefaults,
  GUARD_ENGINE,
  reportFingerprints,
  type DedupeItem,
  type Language,
  type LineRange,
  type NormalizeWarning,
  type QualorConfig,
  type ReportEngine,
  type ReportFinding,
  type RuleMeta,
  type Severity,
} from '@qualor/shared';
import { checkArchitecture } from '../architecture/capture';
import { isInside, staysInside, within } from '../analyzers/binary';
import { readPlainFile } from '../analyzers/checked-copy';
import {
  createGitleaksAnalyzer,
  checkGitleaksConfig,
  gitleaksRepoFiles,
} from '../analyzers/gitleaks';
import { createGoAnalyzer } from '../analyzers/golang';
import { fileLines, normalizeCaptures, type FoundSecrets } from '../analyzers/normalize';
import { createPmdAnalyzer } from '../analyzers/pmd';
import { AST_GREP_NOT_INSTALLED } from '../analyzers/qualor-quality';
import {
  createQualorAnalyzer,
  OPENGREP_NOT_INSTALLED,
  QUALOR_LANGUAGES,
  QUALOR_RULES_NOT_INSTALLED,
} from '../analyzers/qualor';
import { ruffAnalyzer } from '../analyzers/ruff';
import { createWorkDir, DISABLED_REASON, releaseWorkDir, runAnalyzers } from '../analyzers/runner';
import { SONARJS_VERSION } from '../analyzers/sonarjs';
import type { Analyzer, SarifCapture } from '../analyzers/types';
import { loadSettings, type ConfigFlags, type Settings } from '../config/settings';
import { detectLanguage } from '../discovery/languages';
import { MAX_ANALYZED_BYTES, scopeOne, type ScopeFile } from '../discovery/discover';
import { CliError, EXIT, type ExitCode } from '../errors';
import { GUARD_RULES } from '../guard/findings';
import { GUARD_MAX_FILE_BYTES, type GuardChange } from '../guard/types';
import { VERSION } from '../index';
import { createGit } from '../git/git';
import type { CliIO } from '../io';
import type { Logger } from '../log';
import { copyIntoMirror } from '../lsp/mirror';
import { editorPmdLaunch, pmdEngineProblem } from '../lsp/pmd-launcher';
import { SonarjsWorker } from '../lsp/sonarjs-worker';
import { findGo, findJava, goCaches } from '../lsp/toolchains';
import { scrubFindingRuleIds } from '../scan/report';
import { applyConnectedMode } from './connected';
import { discoverCheckDiff, type CheckDiff } from './diff';
import { trustedDownloadCa } from './download-ca';
import { discoverEngines } from './engines';
import {
  formatClaudeHookOutput,
  formatHookReason,
  formatJson,
  formatOpenhandsHookOutput,
  formatText,
} from './format';
import { runCheckGuard } from './guard';
import { writeClaudeHookNotice } from './hook-host';
import { claimStop, evaluateLoopBreaker, parseHookStdin, type LoopStopReason } from './hooks';
import type { CheckFinding, CheckFlags, CheckResult, HookStdin, ResolvedEngines } from './types';

const DEFAULT_HOOK_TIMEOUT_SECONDS = 45;
const DEFAULT_CLI_TIMEOUT_SECONDS = 120;
const MAX_HOOK_STDIN_BYTES = 1024 * 1024;
const STDIN_FIRST_BYTE_MS = 100;
const STDIN_BODY_TIMEOUT_MS = 2_000;
const BINARY_SNIFF_BYTES = 8 * 1024;

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  blocker: 4,
};

export interface CheckBatchInput {
  diff: CheckDiff;
  settings: Settings;
  engines: ResolvedEngines;
  scopeFiles: readonly ScopeFile[];
  gitleaksPaths: readonly string[];
  gitleaksSkippedLarge: boolean;
  env: Readonly<Record<string, string | undefined>>;
  log: Logger;
  signal: AbortSignal;
  deadlineAt: number;
}

export interface CheckBatchResult {
  engines: ReportEngine[];
  findings: ReportFinding[];
  warnings: NormalizeWarning[];
  secrets: { texts: readonly string[]; unknown: boolean };
  timingsMs: Record<string, number>;
  skipped: Array<{ engine: string; reason: string }>;
}

export interface CheckRunDeps {
  discoverDiff?: typeof discoverCheckDiff;
  discoverEngines?: typeof discoverEngines;
  runGuard?: typeof runCheckGuard;
  applyConnected?: typeof applyConnectedMode;
  readStdin?: () => Promise<string>;
  runBatch?: (o: CheckBatchInput) => Promise<CheckBatchResult>;
  analyzers?: readonly Analyzer[];
  sonarjsWorker?: SonarjsWorker;
  stateDir?: string;
  now?: () => number;
}

export interface HookStdinStream {
  isTTY?: boolean;
  destroyed?: boolean;
  readable?: boolean;
  readableEnded?: boolean;
  pause?: () => unknown;
  on(event: 'data', listener: (chunk: Buffer | string) => void): unknown;
  on(event: 'end' | 'close', listener: () => void): unknown;
  on(event: 'error', listener: (err: Error) => void): unknown;
  removeListener(event: string, listener: (...args: never[]) => void): unknown;
}

function elapsedMs(startedAt: number): number {
  return Math.max(0, Math.round(performance.now() - startedAt));
}

function nonEmpty(value: string | undefined): string | undefined {
  return value === undefined || value.trim() === '' ? undefined : value.trim();
}

export function readHookStdin(
  stream: HookStdinStream = process.stdin as unknown as HookStdinStream,
  timeouts: { firstByteMs?: number; bodyMs?: number } = {},
): Promise<string> {
  if (
    stream.isTTY === true ||
    stream.destroyed === true ||
    stream.readableEnded === true ||
    stream.readable === false
  ) {
    return Promise.resolve('');
  }

  const firstByteMs = timeouts.firstByteMs ?? STDIN_FIRST_BYTE_MS;
  const bodyMs = timeouts.bodyMs ?? STDIN_BODY_TIMEOUT_MS;

  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;
    let firstTimer: NodeJS.Timeout | undefined;
    let bodyTimer: NodeJS.Timeout | undefined;

    const cleanup = () => {
      if (firstTimer !== undefined) clearTimeout(firstTimer);
      if (bodyTimer !== undefined) clearTimeout(bodyTimer);
      stream.removeListener('data', onData as (...args: never[]) => void);
      stream.removeListener('end', onEnd as (...args: never[]) => void);
      stream.removeListener('error', onError as (...args: never[]) => void);
      stream.removeListener('close', onEnd as (...args: never[]) => void);
      try {
        stream.pause?.();
      } catch {
        // Ignore pause errors on custom/ended streams.
      }
    };

    const finish = (value: string) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(value);
    };

    const armBodyTimer = () => {
      if (bodyTimer !== undefined) clearTimeout(bodyTimer);
      bodyTimer = setTimeout(() => {
        finish(Buffer.concat(chunks).toString('utf8'));
      }, bodyMs);
      bodyTimer.unref?.();
    };

    const onData = (chunk: Buffer | string) => {
      if (firstTimer !== undefined) {
        clearTimeout(firstTimer);
        firstTimer = undefined;
      }
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      totalBytes += buf.length;
      if (totalBytes > MAX_HOOK_STDIN_BYTES) {
        finish('');
        return;
      }
      chunks.push(buf);
      armBodyTimer();
    };

    const onEnd = () => {
      finish(Buffer.concat(chunks).toString('utf8'));
    };

    const onError = () => {
      finish('');
    };

    stream.on('data', onData);
    stream.on('end', onEnd);
    stream.on('close', onEnd);
    stream.on('error', onError);

    firstTimer = setTimeout(() => {
      finish('');
    }, firstByteMs);
    firstTimer.unref?.();
  });
}

function resolveHookCwd(
  defaultCwd: string,
  stdinCwd: string | undefined,
  explicitFiles: readonly string[],
): string {
  if (explicitFiles.length > 0 || stdinCwd === undefined || !path.isAbsolute(stdinCwd)) {
    return defaultCwd;
  }
  try {
    return statSync(stdinCwd).isDirectory() ? stdinCwd : defaultCwd;
  } catch {
    return defaultCwd;
  }
}

function resolveSettingsFlags(flags: CheckFlags, cliCwd: string): ConfigFlags {
  const out: ConfigFlags = {};
  if (flags.config !== undefined) out.config = path.resolve(cliCwd, flags.config);
  if (flags.projectKey !== undefined) out.projectKey = flags.projectKey;
  if (flags.tokenFile !== undefined) out.tokenFile = path.resolve(cliCwd, flags.tokenFile);
  if (flags.serverUrl !== undefined) out.serverUrl = flags.serverUrl;
  if (flags.caFile !== undefined) out.caFile = path.resolve(cliCwd, flags.caFile);
  return out;
}

function readSafeHead(
  root: string,
  realRoot: string,
  relPath: string,
): { absPath: string; size: number; headBytes: Buffer } | null {
  const absPath = path.join(root, ...relPath.split('/'));
  if (!within(path.resolve(root), path.resolve(absPath)) || !staysInside(root, absPath)) {
    return null;
  }
  let current = root;
  for (const segment of relPath.split('/')) {
    current = path.join(current, segment);
    try {
      if (lstatSync(current).isSymbolicLink()) return null;
    } catch {
      return null;
    }
  }
  let fd: number | null = null;
  try {
    if (realpathSync(absPath) !== path.join(realRoot, ...relPath.split('/'))) return null;
    fd = openSync(
      absPath,
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    );
    const stat = fstatSync(fd);
    if (!stat.isFile()) return null;
    const buf = Buffer.alloc(Math.min(BINARY_SNIFF_BYTES, Math.max(1, stat.size)));
    const read = stat.size === 0 ? 0 : readSync(fd, buf, 0, buf.length, 0);
    return { absPath, size: stat.size, headBytes: buf.subarray(0, read) };
  } catch {
    return null;
  } finally {
    if (fd !== null) closeSync(fd);
  }
}

interface CollectedFiles {
  scopeFiles: ScopeFile[];
  gitleaksPaths: string[];
  gitleaksSkippedLarge: boolean;
  fileByPath: Map<string, { kind: 'main' | 'test'; language: Language }>;
}

function recordGitleaksPath(relPath: string, size: number, gitleaksPaths: string[]): boolean {
  if (size <= MAX_ANALYZED_BYTES) {
    gitleaksPaths.push(relPath);
    return false;
  }
  return size <= GUARD_MAX_FILE_BYTES;
}

function inspectChangedFile(
  diff: CheckDiff,
  realRoot: string,
  change: GuardChange,
  config: QualorConfig,
  log: Logger,
  acc: CollectedFiles,
): void {
  if (change.status === 'D' || (change.status === 'T' && change.headRegular === false)) return;
  const read = readSafeHead(diff.root, realRoot, change.path);
  if (read === null) return;
  const scoped = scopeOne({
    root: diff.root,
    relPath: change.path,
    config,
    content: read.headBytes,
    log,
  });
  if (scoped.inScope) {
    acc.scopeFiles.push({
      path: scoped.file.path,
      absPath: read.absPath,
      language: scoped.file.language,
      grammar: scoped.file.grammar,
      kind: scoped.file.kind,
      size: read.size,
    });
    acc.fileByPath.set(scoped.file.path, {
      kind: scoped.file.kind,
      language: scoped.file.language,
    });
    if (recordGitleaksPath(scoped.file.path, read.size, acc.gitleaksPaths)) {
      acc.gitleaksSkippedLarge = true;
    }
    return;
  }
  if (scoped.reason === 'not-included' && !read.headBytes.includes(0)) {
    if (recordGitleaksPath(change.path, read.size, acc.gitleaksPaths)) {
      acc.gitleaksSkippedLarge = true;
    }
  }
}

function collectCheckedFiles(diff: CheckDiff, config: QualorConfig, log: Logger): CollectedFiles {
  const acc: CollectedFiles = {
    scopeFiles: [],
    gitleaksPaths: [],
    gitleaksSkippedLarge: false,
    fileByPath: new Map(),
  };

  let realRoot: string;
  try {
    realRoot = realpathSync(diff.root);
  } catch {
    return acc;
  }

  for (const change of diff.changes) {
    inspectChangedFile(diff, realRoot, change, config, log, acc);
  }

  return acc;
}

function makeBinaryResolver(
  roots: readonly string[],
  engines: ResolvedEngines,
  goPath: string | null,
): (name: string) => string | null {
  const map: Readonly<Record<string, string | null>> = {
    opengrep: engines.opengrep,
    'ast-grep': engines.astGrep,
    gitleaks: engines.gitleaks,
    ruff: engines.ruff,
    pmd: engines.pmdBin,
    staticcheck: engines.staticcheck,
    node: engines.node,
    go: goPath,
  };
  return (name) => {
    const candidate = Object.hasOwn(map, name) ? (map[name] ?? null) : null;
    if (candidate === null) return null;
    return roots.some((r) => isInside(r, candidate)) ? null : candidate;
  };
}

function buildPmdAnalyzer(
  root: string,
  engines: ResolvedEngines,
  env: Readonly<Record<string, string | undefined>>,
): { analyzer: Analyzer } | { skip: string } {
  if (engines.pmdBin !== null) {
    return { analyzer: createPmdAnalyzer() };
  }
  if (engines.pmdDir !== null) {
    if (engines.layout === 'vsix') {
      const problem = pmdEngineProblem(path.dirname(engines.pmdDir));
      if (problem !== null) return { skip: problem };
    }
    const java = findJava(env, [{ root, uri: root }]);
    return {
      analyzer: createPmdAnalyzer({
        launch: editorPmdLaunch({ pmdDir: engines.pmdDir, java }),
        rulesetRoot: root,
      }),
    };
  }
  return { skip: 'PMD is not installed (run `qualor engines install` or set --engines-dir)' };
}

function buildGoExtraEnv(
  root: string,
  engines: ResolvedEngines,
  env: Readonly<Record<string, string | undefined>>,
  goWorkDir: string,
): Record<string, string> {
  return {
    ELECTRON_RUN_AS_NODE: '1',
    ...goCaches(env, [{ root, uri: root }], goWorkDir),
    ...(engines.goRunner !== null && { QUALOR_GO_DIR: path.dirname(engines.goRunner) }),
  };
}

function collectSonarjsRules(
  rules: readonly unknown[],
  ruleMap: Map<string, Record<string, unknown>>,
): void {
  for (const rule of rules) {
    if (typeof rule === 'object' && rule !== null && 'id' in rule && typeof rule.id === 'string') {
      if (!ruleMap.has(rule.id)) {
        ruleMap.set(rule.id, rule as Record<string, unknown>);
      }
    }
  }
}

function buildSonarjsSarif(
  rules: Record<string, unknown>[],
  results: unknown[],
  includeInfoUri: boolean,
): Record<string, unknown> {
  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'eslint-plugin-sonarjs',
            version: SONARJS_VERSION,
            ...(includeInfoUri && { informationUri: 'https://github.com/SonarSource/SonarJS' }),
            rules,
          },
        },
        results,
      },
    ],
  };
}

function prepareSonarjsFiles(o: {
  root: string;
  config: QualorConfig;
  files: readonly ScopeFile[];
  engines: ResolvedEngines;
  log: Logger;
  injectedWorker?: SonarjsWorker;
}):
  | { ready: true; kept: ScopeFile[]; realRoot: string }
  | { ready: false; skipped?: { engine: string; reason: string } } {
  const jsTsAll = o.files.filter((f) => f.language === 'javascript' || f.language === 'typescript');
  if (jsTsAll.length === 0) return { ready: false };
  if (o.config.analyzers.sonarjs.enabled === false) {
    return { ready: false, skipped: { engine: 'sonarjs', reason: DISABLED_REASON } };
  }
  if (
    o.injectedWorker === undefined &&
    (o.engines.sonarjsWorker === null || o.engines.node === null)
  ) {
    const reason =
      o.engines.sonarjsWorker === null
        ? 'sonarjs worker is not installed (run `qualor engines install` or set --engines-dir)'
        : 'node runtime is not available for sonarjs worker';
    return { ready: false, skipped: { engine: 'sonarjs', reason } };
  }

  const kept = jsTsAll.filter((f) => f.size <= MAX_ANALYZED_BYTES);
  const skippedLarge = jsTsAll.length - kept.length;
  if (skippedLarge > 0) {
    o.log.warn(
      `sonarjs: ${skippedLarge} JavaScript/TypeScript file(s) larger than 1 MiB were not analysed`,
    );
  }
  if (kept.length === 0) {
    return {
      ready: false,
      skipped: {
        engine: 'sonarjs',
        reason: 'no JavaScript or TypeScript files in scope (all are larger than 1 MiB)',
      },
    };
  }
  try {
    return { ready: true, kept, realRoot: realpathSync(o.root) };
  } catch {
    return {
      ready: false,
      skipped: { engine: 'sonarjs', reason: 'repository root could not be resolved' },
    };
  }
}

async function lintSonarjsFiles(o: {
  worker: SonarjsWorker;
  root: string;
  realRoot: string;
  kept: readonly ScopeFile[];
  typeChecking: boolean;
  signal: AbortSignal;
}): Promise<{
  ruleMap: Map<string, Record<string, unknown>>;
  results: unknown[];
  okCount: number;
  stoppedReason: string | null;
  lastError: string | null;
}> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  const results: unknown[] = [];
  let okCount = 0;
  let stoppedReason: string | null = null;
  let lastError: string | null = null;

  for (const file of o.kept) {
    if (o.signal.aborted) {
      stoppedReason = 'cancelled';
      break;
    }
    const bytes = readPlainFile(o.root, o.realRoot, file.absPath);
    if (bytes === null) {
      lastError = 'path-refused';
      continue;
    }
    const answer = await o.worker.lint(
      {
        root: o.root,
        filePath: file.absPath,
        text: bytes.toString('utf8'),
        typeChecking: o.typeChecking,
      },
      o.signal,
    );
    if ('stopped' in answer) {
      stoppedReason = answer.stopped;
      break;
    }
    if (!answer.ok) {
      lastError = answer.error;
      continue;
    }
    okCount++;
    results.push(...answer.results);
    collectSonarjsRules(answer.rules, ruleMap);
  }
  return { ruleMap, results, okCount, stoppedReason, lastError };
}

async function runSonarjsBatch(o: {
  root: string;
  config: QualorConfig;
  files: readonly ScopeFile[];
  engines: ResolvedEngines;
  env: Readonly<Record<string, string | undefined>>;
  log: Logger;
  signal: AbortSignal;
  injectedWorker?: SonarjsWorker;
}): Promise<{ capture: SarifCapture | null; skipped?: { engine: string; reason: string } }> {
  const prep = prepareSonarjsFiles(o);
  if (!prep.ready)
    return { capture: null, ...(prep.skipped !== undefined && { skipped: prep.skipped }) };

  const worker =
    o.injectedWorker ??
    new SonarjsWorker({
      node: o.engines.node as string,
      script: o.engines.sonarjsWorker as string,
      env: o.env,
      log: o.log,
      roots: () => [o.root],
    });

  const started = performance.now();
  let runOut: Awaited<ReturnType<typeof lintSonarjsFiles>>;
  try {
    runOut = await lintSonarjsFiles({
      worker,
      root: o.root,
      realRoot: prep.realRoot,
      kept: prep.kept,
      typeChecking: o.config.analyzers.sonarjs.typeChecking !== false,
      signal: o.signal,
    });
  } finally {
    await worker.dispose();
  }

  const durationMs = performance.now() - started;
  const mapping = engineMapping('sonarjs');
  const required = o.config.analyzers.sonarjs.enabled === true;
  if (runOut.stoppedReason !== null) {
    return {
      capture: {
        engineId: 'sonarjs',
        kind: 'builtin',
        version: SONARJS_VERSION,
        required,
        status: 'failed',
        reason: runOut.stoppedReason,
        durationMs,
        ...(mapping !== undefined && { mapping }),
        ruleLanguages: ['typescript', 'javascript'],
        ...(runOut.okCount > 0 && {
          salvaged: true,
          sarif: buildSonarjsSarif([...runOut.ruleMap.values()], runOut.results, false),
        }),
      },
      skipped: { engine: 'sonarjs', reason: runOut.stoppedReason },
    };
  }
  if (runOut.okCount === 0) {
    const reason =
      runOut.lastError === 'lint-failed'
        ? 'sonarjs could not check changed files'
        : 'sonarjs skipped changed files';
    return { capture: null, skipped: { engine: 'sonarjs', reason } };
  }
  return {
    capture: {
      engineId: 'sonarjs',
      kind: 'builtin',
      version: SONARJS_VERSION,
      required,
      status: 'ok',
      reason: null,
      durationMs,
      ...(mapping !== undefined && { mapping }),
      ruleLanguages: ['typescript', 'javascript'],
      sarif: buildSonarjsSarif([...runOut.ruleMap.values()], runOut.results, true),
    },
  };
}

interface PlannedRootAnalyzers {
  analyzers: Analyzer[];
  skipped: Array<{ engine: string; reason: string }>;
  goWorkDir: string | null;
  goPath: string | null;
  sonarjsInjected: boolean;
}

function planQualorAnalyzer(
  config: QualorConfig,
  engines: ResolvedEngines,
  analyzers: Analyzer[],
  skipped: Array<{ engine: string; reason: string }>,
): void {
  if (config.analyzers.qualor.enabled === false) {
    skipped.push({ engine: 'qualor', reason: DISABLED_REASON });
    return;
  }
  if (engines.rulesDir === null) {
    skipped.push({ engine: 'qualor', reason: QUALOR_RULES_NOT_INSTALLED });
    return;
  }
  if (engines.opengrep !== null && engines.astGrep !== null) {
    analyzers.push(
      createQualorAnalyzer({
        packDir: engines.rulesDir,
        ruleSubset: 'file-languages',
        part: 'all',
      }),
    );
    return;
  }
  if (engines.opengrep !== null) {
    analyzers.push(
      createQualorAnalyzer({
        packDir: engines.rulesDir,
        ruleSubset: 'file-languages',
        part: 'security',
      }),
    );
    skipped.push({ engine: 'quality', reason: AST_GREP_NOT_INSTALLED });
    return;
  }
  if (engines.astGrep !== null) {
    analyzers.push(
      createQualorAnalyzer({
        packDir: engines.rulesDir,
        ruleSubset: 'file-languages',
        part: 'quality',
      }),
    );
    skipped.push({ engine: 'qualor', reason: OPENGREP_NOT_INSTALLED });
    return;
  }
  skipped.push({
    engine: 'qualor',
    reason: `${OPENGREP_NOT_INSTALLED}; ${AST_GREP_NOT_INSTALLED}`,
  });
}

function planGoAnalyzers(o: {
  root: string;
  config: QualorConfig;
  engines: ResolvedEngines;
  env: Readonly<Record<string, string | undefined>>;
  analyzers: Analyzer[];
  skipped: Array<{ engine: string; reason: string }>;
}): { goWorkDir: string | null; goPath: string | null } {
  const foundGo = findGo(o.env, [{ root: o.root, uri: o.root }]);
  const goPath = 'path' in foundGo ? foundGo.path : null;
  if (o.engines.goRunner === null || o.engines.node === null) {
    const reason =
      o.engines.goRunner === null
        ? "Qualor's Go runner is not installed (run `qualor engines install` or set --engines-dir)"
        : 'node runtime is not available for Go analyzers';
    if (o.config.analyzers.staticcheck.enabled !== false) {
      o.skipped.push({ engine: 'staticcheck', reason });
    }
    if (o.config.analyzers.govet.enabled !== false) {
      o.skipped.push({ engine: 'govet', reason });
    }
    return { goWorkDir: null, goPath };
  }
  const goWorkDir = createWorkDir('check-go');
  const extraEnv = buildGoExtraEnv(o.root, o.engines, o.env, goWorkDir);
  if (o.config.analyzers.staticcheck.enabled !== false) {
    o.analyzers.push(createGoAnalyzer('staticcheck', { extraEnv }));
  } else {
    o.skipped.push({ engine: 'staticcheck', reason: DISABLED_REASON });
  }
  if (o.config.analyzers.govet.enabled !== false) {
    o.analyzers.push(createGoAnalyzer('govet', { extraEnv }));
  } else {
    o.skipped.push({ engine: 'govet', reason: DISABLED_REASON });
  }
  return { goWorkDir, goPath };
}

function planDefaultRootAnalyzers(o: {
  root: string;
  config: QualorConfig;
  scopeFiles: readonly ScopeFile[];
  engines: ResolvedEngines;
  env: Readonly<Record<string, string | undefined>>;
}): PlannedRootAnalyzers {
  const analyzers: Analyzer[] = [];
  const skipped: Array<{ engine: string; reason: string }> = [];
  let goWorkDir: string | null = null;
  let goPath: string | null = null;

  const languages = new Set(o.scopeFiles.map((f) => f.language));
  const hasMainQualor = o.scopeFiles.some(
    (f) => f.kind === 'main' && QUALOR_LANGUAGES.includes(f.language),
  );
  if (hasMainQualor) planQualorAnalyzer(o.config, o.engines, analyzers, skipped);

  if (languages.has('python')) {
    if (o.config.analyzers.ruff.enabled === false) {
      skipped.push({ engine: 'ruff', reason: DISABLED_REASON });
    } else {
      analyzers.push(ruffAnalyzer);
    }
  }

  if (languages.has('java')) {
    if (o.config.analyzers.pmd.enabled === false) {
      skipped.push({ engine: 'pmd', reason: DISABLED_REASON });
    } else {
      const pmd = buildPmdAnalyzer(o.root, o.engines, o.env);
      if ('analyzer' in pmd) analyzers.push(pmd.analyzer);
      else skipped.push({ engine: 'pmd', reason: pmd.skip });
    }
  }

  if (languages.has('go')) {
    const goPlan = planGoAnalyzers({ ...o, analyzers, skipped });
    goWorkDir = goPlan.goWorkDir;
    goPath = goPlan.goPath;
  }

  return { analyzers, skipped, goWorkDir, goPath, sonarjsInjected: false };
}

function buildMirrorScopeFiles(
  mirrorRoot: string,
  relPaths: readonly string[],
  config: QualorConfig,
): ScopeFile[] {
  const out: ScopeFile[] = [];
  for (const rel of relPaths) {
    const absPath = path.join(mirrorRoot, ...rel.split('/'));
    try {
      const st = statSync(absPath);
      if (!st.isFile()) continue;
      const { language, grammar } = detectLanguage(rel, config.languages);
      out.push({
        path: rel,
        absPath,
        language,
        grammar,
        kind: 'main',
        size: st.size,
      });
    } catch {
      // File could not be copied into the mirror; skip it cleanly.
    }
  }
  return out;
}

const NO_FOUND_SECRETS: FoundSecrets = {
  regions: [],
  texts: [],
  fragments: [],
  unknown: false,
};

async function runMirroredGitleaks(o: {
  input: CheckBatchInput;
  injected: readonly Analyzer[] | undefined;
  injectedGitleaks: Analyzer | undefined;
  gitleaksExpected: boolean;
  remainingTimeoutSeconds: () => number;
  skipped: Array<{ engine: string; reason: string }>;
}): Promise<{
  captures: SarifCapture[];
  mirrorDir: string | null;
  mirrorRoot: string | null;
  secretsUnknown: boolean;
}> {
  const { diff, settings, engines, gitleaksPaths, gitleaksSkippedLarge, env, log, signal } =
    o.input;
  if (settings.config.analyzers.gitleaks.enabled === false) {
    if (
      gitleaksPaths.length > 0 &&
      (o.injected === undefined || o.injectedGitleaks !== undefined)
    ) {
      o.skipped.push({ engine: 'gitleaks', reason: DISABLED_REASON });
    }
    return { captures: [], mirrorDir: null, mirrorRoot: null, secretsUnknown: false };
  }
  let secretsUnknown = gitleaksSkippedLarge;
  if (!o.gitleaksExpected) {
    return { captures: [], mirrorDir: null, mirrorRoot: null, secretsUnknown };
  }
  const configProblem = checkGitleaksConfig(diff.root, settings.config, env);
  if (configProblem !== null) {
    o.skipped.push({ engine: 'gitleaks', reason: `analyzers.gitleaks: ${configProblem}` });
    return { captures: [], mirrorDir: null, mirrorRoot: null, secretsUnknown: true };
  }
  const mirrorDir = createWorkDir('check-gitleaks');
  const mirrorRoot = path.join(mirrorDir, 'repo');
  mkdirSync(mirrorRoot, { recursive: true });
  const repoConfigFiles = gitleaksRepoFiles(diff.root, settings.config, env);
  copyIntoMirror(diff.root, mirrorRoot, [...new Set([...gitleaksPaths, ...repoConfigFiles])]);
  const mirrorFiles = buildMirrorScopeFiles(mirrorRoot, gitleaksPaths, settings.config);
  if (mirrorFiles.length === 0) {
    o.skipped.push({
      engine: 'gitleaks',
      reason: 'changed files could not be staged into temporary scan directory',
    });
    return { captures: [], mirrorDir, mirrorRoot, secretsUnknown: true };
  }
  if (mirrorFiles.length < gitleaksPaths.length) {
    secretsUnknown = true;
    log.warn(
      `gitleaks: only ${mirrorFiles.length} of ${gitleaksPaths.length} changed file(s) could be staged into temporary scan directory`,
    );
  }
  const gitleaksAnalyzer = o.injectedGitleaks ?? createGitleaksAnalyzer({ target: 'tree' });
  const captures = await runAnalyzers([gitleaksAnalyzer], {
    root: mirrorRoot,
    config: settings.config,
    files: mirrorFiles,
    log,
    env,
    signalHandlers: false,
    signal,
    maxTimeoutSeconds: o.remainingTimeoutSeconds(),
    confineRoots: [diff.root, mirrorRoot],
    resolveBinary: makeBinaryResolver([diff.root, mirrorRoot], engines, null),
  });
  return { captures, mirrorDir, mirrorRoot, secretsUnknown };
}

function normalizeBatchCaptures(o: {
  root: string;
  scopeFiles: readonly ScopeFile[];
  rootCaptures: readonly SarifCapture[];
  gitleaksCaptures: readonly SarifCapture[];
  gitleaksPaths: readonly string[];
  mirrorRoot: string | null;
  gitleaksExpected: boolean;
  initialSecretsUnknown: boolean;
  log: Logger;
}): {
  engines: ReportEngine[];
  findings: ReportFinding[];
  warnings: NormalizeWarning[];
  secretTexts: string[];
  secretsUnknown: boolean;
} {
  let gitleaksSecretsTexts: readonly string[] = [];
  let rootSecretsTexts: readonly string[] = [];
  let rootSecretsUnknown = false;
  let gitleaksNormUnknown = false;
  let gitleaksSecretsUnknown = o.initialSecretsUnknown;
  const gitleaksKnownPaths = new Set(o.gitleaksPaths);
  let gitleaksFound: FoundSecrets = NO_FOUND_SECRETS;
  let normalizedGitleaks: ReturnType<typeof normalizeCaptures> | null = null;

  if (o.gitleaksCaptures.length > 0 && o.mirrorRoot !== null) {
    normalizedGitleaks = normalizeCaptures(o.gitleaksCaptures, {
      repoRoot: o.mirrorRoot,
      readLines: fileLines(o.mirrorRoot),
      knownPaths: gitleaksKnownPaths,
      log: o.log,
      onSecrets: (texts, unknown) => {
        gitleaksSecretsTexts = texts;
        gitleaksNormUnknown = unknown;
      },
      onFoundSecrets: (found) => {
        gitleaksFound = found;
      },
    });
  }

  const scopeKnownPaths = new Set(o.scopeFiles.map((f) => f.path));
  let rootFound: FoundSecrets = NO_FOUND_SECRETS;
  const normalizedRoot = normalizeCaptures(o.rootCaptures, {
    repoRoot: o.root,
    readLines: fileLines(o.root),
    knownPaths: scopeKnownPaths,
    log: o.log,
    ...(o.gitleaksCaptures.length > 0 && { foreignSecrets: gitleaksFound }),
    onSecrets: (texts, unknown) => {
      rootSecretsTexts = texts;
      rootSecretsUnknown = unknown;
    },
    onFoundSecrets: (found) => {
      rootFound = found;
    },
  });

  if (
    o.gitleaksCaptures.length > 0 &&
    o.mirrorRoot !== null &&
    (rootFound.texts.length > 0 || rootFound.regions.length > 0 || rootFound.unknown)
  ) {
    normalizedGitleaks = normalizeCaptures(o.gitleaksCaptures, {
      repoRoot: o.mirrorRoot,
      readLines: fileLines(o.mirrorRoot),
      knownPaths: gitleaksKnownPaths,
      log: o.log,
      foreignSecrets: rootFound,
    });
  }

  if (o.gitleaksExpected) {
    const glEngine = normalizedGitleaks?.engines.find((e) => e.id === 'gitleaks');
    if (glEngine === undefined || glEngine.status !== 'ok') gitleaksSecretsUnknown = true;
  }

  return {
    engines: [...normalizedRoot.engines, ...(normalizedGitleaks?.engines ?? [])],
    findings: [...normalizedRoot.findings, ...(normalizedGitleaks?.findings ?? [])],
    warnings: [...normalizedRoot.warnings, ...(normalizedGitleaks?.warnings ?? [])],
    secretTexts: [...new Set([...gitleaksSecretsTexts, ...rootSecretsTexts])],
    secretsUnknown: gitleaksSecretsUnknown || gitleaksNormUnknown || rootSecretsUnknown,
  };
}

function buildRootPlan(
  input: CheckBatchInput,
  injected: readonly Analyzer[] | undefined,
): PlannedRootAnalyzers {
  if (injected === undefined) {
    return planDefaultRootAnalyzers({
      root: input.diff.root,
      config: input.settings.config,
      scopeFiles: input.scopeFiles,
      engines: input.engines,
      env: input.env,
    });
  }
  const foundGo =
    input.engines.goRunner !== null
      ? findGo(input.env, [{ root: input.diff.root, uri: input.diff.root }])
      : null;
  return {
    analyzers: injected.filter((a) => a.id !== 'gitleaks'),
    skipped: [],
    goWorkDir: null,
    goPath: foundGo !== null && 'path' in foundGo ? foundGo.path : null,
    sonarjsInjected: injected.some((a) => a.id === 'sonarjs'),
  };
}

/** The check of the architecture rules; empty without rules. */
async function architectureCaptures(input: CheckBatchInput): Promise<SarifCapture[]> {
  const { diff, settings, scopeFiles, env, log, signal, deadlineAt } = input;
  const capture = await checkArchitecture({
    config: settings.config,
    root: diff.root,
    git: createGit(diff.root, env),
    files: scopeFiles,
    untracked: true,
    timeLimitMs: Math.max(0, deadlineAt - Date.now()),
    log,
    signal,
  });
  return capture === undefined ? [] : [capture];
}

async function runDefaultBatch(
  input: CheckBatchInput,
  deps: CheckRunDeps,
): Promise<CheckBatchResult> {
  const { diff, settings, engines, scopeFiles, gitleaksPaths, env, log, signal, deadlineAt } =
    input;
  const remainingTimeoutSeconds = () => Math.max(1, Math.ceil((deadlineAt - Date.now()) / 1000));
  const skipped: Array<{ engine: string; reason: string }> = [];
  const timingsMs: Record<string, number> = {};
  const injected = deps.analyzers;

  const plan = buildRootPlan(input, injected);
  skipped.push(...plan.skipped);

  const goExtraEnv =
    engines.goRunner !== null ? { ...env, QUALOR_GO_DIR: path.dirname(engines.goRunner) } : env;
  const resolveBinary = makeBinaryResolver([diff.root], engines, plan.goPath);

  let rootCaptures: SarifCapture[] = [];
  try {
    if (plan.analyzers.length > 0 && scopeFiles.length > 0) {
      rootCaptures = await runAnalyzers(plan.analyzers, {
        root: diff.root,
        config: settings.config,
        files: scopeFiles,
        log,
        env: goExtraEnv,
        signalHandlers: false,
        signal,
        maxTimeoutSeconds: remainingTimeoutSeconds(),
        resolveBinary,
      });
    }
  } finally {
    if (plan.goWorkDir !== null) releaseWorkDir(plan.goWorkDir, log);
  }

  if (!plan.sonarjsInjected) {
    const sonar = await runSonarjsBatch({
      root: diff.root,
      config: settings.config,
      files: scopeFiles,
      engines,
      env,
      log,
      signal,
      ...(deps.sonarjsWorker !== undefined && { injectedWorker: deps.sonarjsWorker }),
    });
    if (sonar.capture !== null) rootCaptures.push(sonar.capture);
    else if (sonar.skipped !== undefined) skipped.push(sonar.skipped);
  }

  rootCaptures.push(...(await architectureCaptures(input)));

  const injectedGitleaks = injected?.find((a) => a.id === 'gitleaks');
  const gitleaksExpected =
    settings.config.analyzers.gitleaks.enabled !== false &&
    gitleaksPaths.length > 0 &&
    (injected === undefined || injectedGitleaks !== undefined);

  let gitleaksMirrorDir: string | null = null;
  let norm: ReturnType<typeof normalizeBatchCaptures>;
  try {
    const gl = await runMirroredGitleaks({
      input,
      injected,
      injectedGitleaks,
      gitleaksExpected,
      remainingTimeoutSeconds,
      skipped,
    });
    gitleaksMirrorDir = gl.mirrorDir;
    norm = normalizeBatchCaptures({
      root: diff.root,
      scopeFiles,
      rootCaptures,
      gitleaksCaptures: gl.captures,
      gitleaksPaths,
      mirrorRoot: gl.mirrorRoot,
      gitleaksExpected,
      initialSecretsUnknown: gl.secretsUnknown,
      log,
    });
  } finally {
    if (gitleaksMirrorDir !== null) releaseWorkDir(gitleaksMirrorDir, log);
  }

  for (const engine of norm.engines) {
    timingsMs[engine.id] = engine.durationMs;
    if (engine.status !== 'ok' && !skipped.some((s) => s.engine === engine.id)) {
      skipped.push({ engine: engine.id, reason: engine.reason ?? engine.status });
    }
  }

  const scrubbed = scrubFindingRuleIds(
    { engines: norm.engines, findings: norm.findings },
    norm.secretTexts,
  );
  return {
    engines: scrubbed.engines,
    findings: scrubbed.findings,
    warnings: norm.warnings,
    secrets: { texts: norm.secretTexts, unknown: norm.secretsUnknown },
    timingsMs,
    skipped,
  };
}

function buildRuleTable(engines: readonly ReportEngine[]): Map<string, Map<string, RuleMeta>> {
  const table = new Map<string, Map<string, RuleMeta>>();
  const addRule = (engineId: string, rule: RuleMeta) => {
    let byRule = table.get(engineId);
    if (byRule === undefined) {
      byRule = new Map<string, RuleMeta>();
      table.set(engineId, byRule);
    }
    byRule.set(rule.id, rule);
  };
  for (const r of GUARD_RULES) addRule(GUARD_ENGINE, r);
  for (const e of engines) {
    for (const r of e.rules) addRule(e.id, r);
  }
  return table;
}

function toCheckFindings(
  findings: readonly ReportFinding[],
  engines: readonly ReportEngine[],
  fileByPath: ReadonlyMap<string, { kind: 'main' | 'test'; language: Language }>,
): CheckFinding[] {
  const rules = buildRuleTable(engines);
  const fingerprints = reportFingerprints(findings);
  const out: CheckFinding[] = [];
  findings.forEach((finding, i) => {
    const fingerprint = fingerprints[i];
    if (fingerprint === undefined) return;
    const rule = rules.get(finding.engineId)?.get(finding.ruleId);
    const defaults = engineRuleDefaults(finding.engineId);
    const fileMeta = finding.location !== null ? fileByPath.get(finding.location.path) : undefined;
    out.push({
      engine: finding.engineId,
      ruleId: finding.ruleId,
      ruleKey: `${finding.engineId}:${finding.ruleId}`,
      message: finding.message,
      severity: finding.severity ?? rule?.defaultSeverity ?? defaults.defaultSeverity,
      kind: rule?.kind ?? 'issue',
      quality: rule?.quality ?? defaults.quality,
      scope: rule?.scope ?? 'all',
      fileKind: fileMeta?.kind ?? null,
      fileLanguage: fileMeta?.language ?? null,
      location: finding.location,
      lineHash: finding.lineHash,
      contextHash: finding.contextHash,
      fingerprint,
      helpUri: rule?.helpUri ?? null,
      cwe: [...(rule?.cwe ?? [])],
    });
  });
  return out;
}

function dedupeCheckFindings(findings: readonly CheckFinding[]): CheckFinding[] {
  if (findings.length < 2) return [...findings];
  const items: DedupeItem[] = findings.map((f, idx) => ({
    id: `${idx}:${f.fingerprint}`,
    engineId: f.engine,
    ruleKey: f.ruleKey,
    quality: f.quality,
    cwe: f.cwe,
    path: f.location?.path ?? null,
    startLine: f.location?.startLine ?? null,
  }));
  const primaryOf = duplicatePrimaries(items);
  return findings.filter((_, idx) => {
    const item = items[idx];
    return item !== undefined && primaryOf.get(item.id) === null;
  });
}

function overlapsChangedLines(
  finding: CheckFinding,
  changedLines: ReadonlyMap<string, LineRange[]>,
  allLines: boolean,
): boolean {
  if (finding.engine === GUARD_ENGINE || finding.location === null || allLines) return true;
  const ranges = changedLines.get(finding.location.path);
  if (ranges === undefined || ranges.length === 0) return false;
  const start = finding.location.startLine;
  const end = finding.location.endLine ?? start;
  return ranges.some(([rStart, rEnd]) => start <= rEnd && end >= rStart);
}

function isBlockingFinding(f: CheckFinding, minSeverity: Severity): boolean {
  if (f.engine === GUARD_ENGINE) return true;
  if (f.kind !== 'issue') return false;
  return SEVERITY_RANK[f.severity] >= SEVERITY_RANK[minSeverity];
}

function sortFindings(findings: readonly CheckFinding[]): CheckFinding[] {
  return [...findings].sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      compareCodeUnits(a.location?.path ?? '', b.location?.path ?? '') ||
      (a.location?.startLine ?? 0) - (b.location?.startLine ?? 0) ||
      compareCodeUnits(a.ruleKey, b.ruleKey) ||
      compareCodeUnits(a.fingerprint, b.fingerprint),
  );
}

function hookStopNotice(
  stopReason: LoopStopReason | undefined,
  attempts: number,
  blockingCount: number,
): string | null {
  const noun = blockingCount === 1 ? 'issue' : 'issues';
  const verb = blockingCount === 1 ? 'remains' : 'remain';
  if (stopReason === 'max_retries' || stopReason === 'no_progress') {
    const attemptWord = attempts === 1 ? 'attempt' : 'attempts';
    const why = stopReason === 'no_progress' ? 'no progress' : 'max retries reached';
    return `Qualor check stopped blocking after ${attempts} ${attemptWord} (${why}); ${blockingCount} blocking ${noun} ${verb} for human review.`;
  }
  if (stopReason === 'warn_only') {
    return `Qualor check found ${blockingCount} blocking ${noun} (--max-retries 0, warn-only): run \`qualor check\` to review.`;
  }
  if (stopReason === 'released') {
    return `Qualor check already stopped blocking in this turn; ${blockingCount} blocking ${noun} ${verb} for human review.`;
  }
  return null;
}

type HookFormat = 'claude-hook' | 'openhands-hook';

/**
 * Only copies of a hook with the very same flags answer for each other: any flag can change the
 * verdict, so hooks that differ each check the stop and keep their own counter.
 */
function hookScope(flags: CheckFlags): string {
  return JSON.stringify(flags);
}

function writeHookResponse(
  hookFormat: HookFormat,
  io: CliIO,
  stdin: HookStdin,
  payload: { action: 'allow' | 'block'; reason?: string; message?: string },
): ExitCode {
  if (hookFormat === 'claude-hook') {
    if (payload.action === 'allow' && payload.message !== undefined) {
      return writeClaudeHookNotice(io, stdin, payload.message);
    }
    const out = formatClaudeHookOutput({
      action: payload.action,
      ...(payload.reason !== undefined && { reason: payload.reason }),
    });
    if (out !== '') io.stdout(`${out}\n`);
    return EXIT.OK;
  }
  const out = formatOpenhandsHookOutput({
    action: payload.action,
    ...(payload.reason !== undefined && { reason: payload.reason }),
    ...(payload.message !== undefined && { warning: payload.message }),
  });
  if (out.stdout !== '') io.stdout(`${out.stdout}\n`);
  if (out.stderr !== '') io.stderr(out.stderr);
  return out.exitCode;
}

function emitHookOutcome(o: {
  hookFormat: HookFormat;
  diff: CheckDiff;
  stdin: HookStdin;
  flags: CheckFlags;
  startedAtMs: number;
  blocking: readonly CheckFinding[];
  notices: readonly string[];
  secrets: { texts: readonly string[]; unknown: boolean };
  io: CliIO;
  deps: CheckRunDeps;
}): ExitCode {
  const decision = evaluateLoopBreaker({
    format: o.hookFormat,
    root: o.diff.root,
    stdin: o.stdin,
    blocking: o.blocking,
    maxRetries: o.flags.maxRetries,
    startedAt: o.startedAtMs,
    scope: hookScope(o.flags),
    ...(o.deps.stateDir !== undefined && { stateDir: o.deps.stateDir }),
    ...(o.deps.now !== undefined && { now: o.deps.now }),
  });

  if (decision.action === 'block') {
    const reason = formatHookReason(o.blocking, { warnings: o.notices, secrets: o.secrets });
    return writeHookResponse(o.hookFormat, o.io, o.stdin, { action: 'block', reason });
  }

  // The copy that answered this stop has said it all.
  if (decision.stopReason === 'duplicate') return EXIT.OK;
  const stopNotice = hookStopNotice(decision.stopReason, decision.attempts, o.blocking.length);
  const message = stopNotice ?? (o.notices.length > 0 ? o.notices.join('; ') : undefined);
  return writeHookResponse(o.hookFormat, o.io, o.stdin, {
    action: 'allow',
    ...(message !== undefined && { message }),
  });
}

function handleEmptyCheckDiff(o: {
  diff: CheckDiff;
  flags: CheckFlags;
  hookFormat: HookFormat | null;
  hookStdin: HookStdin;
  startedAt: number;
  io: CliIO;
  deps: CheckRunDeps;
}): ExitCode {
  if (o.hookFormat !== null) {
    evaluateLoopBreaker({
      format: o.hookFormat,
      root: o.diff.root,
      stdin: o.hookStdin,
      blocking: [],
      maxRetries: o.flags.maxRetries,
      scope: hookScope(o.flags),
      ...(o.deps.stateDir !== undefined && { stateDir: o.deps.stateDir }),
      ...(o.deps.now !== undefined && { now: o.deps.now }),
    });
    return EXIT.OK;
  }
  const emptyResult: CheckResult = {
    root: o.diff.root,
    baseRevision: o.diff.baseRevision,
    changedFiles: 0,
    truncatedCount: o.diff.truncatedCount,
    blocking: [],
    warnings: [],
    skipped: [],
    notices: [],
    connected: {
      enabled: false,
      serverUrl: null,
      projectKey: null,
      branchName: null,
      suppressedCount: 0,
      warning: null,
    },
    timingsMs: {},
    totalMs: elapsedMs(o.startedAt),
  };
  o.io.stdout(o.flags.format === 'json' ? formatJson(emptyResult) : formatText(emptyResult));
  return EXIT.OK;
}

async function applyConnectedWithTimeout(o: {
  diff: CheckDiff;
  effectiveCwd: string;
  settings: ReturnType<typeof loadSettings>;
  localCheckFindings: readonly CheckFinding[];
  changedPaths: readonly string[];
  languages: readonly Language[];
  flags: CheckFlags;
  hookFormat: HookFormat | null;
  timeoutSeconds: number;
  env: CliIO['env'];
  signal: AbortSignal;
  deps: CheckRunDeps;
}): Promise<Awaited<ReturnType<typeof applyConnectedMode>>> {
  const applyConnected = o.deps.applyConnected ?? applyConnectedMode;
  try {
    return await applyConnected({
      root: o.diff.root,
      cwd: o.effectiveCwd,
      settings: o.settings,
      findings: o.localCheckFindings,
      changedPaths: o.changedPaths,
      languages: o.languages,
      hookMode: o.hookFormat !== null,
      requireServer: o.flags.requireServer,
      env: o.env,
      signal: o.signal,
    });
  } catch (err) {
    if (!o.signal.aborted) throw err;
    if (o.flags.requireServer && o.hookFormat === null) {
      throw new CliError(EXIT.SERVER, `Qualor server check timed out after ${o.timeoutSeconds} s`);
    }
    return {
      connected: false,
      serverUrl: nonEmpty(o.settings.config.server.url) ?? null,
      projectKey: nonEmpty(o.settings.config.project.key) ?? null,
      branchName: null,
      findings: [...o.localCheckFindings],
      suppressedCount: 0,
      warning: `Connected mode timed out after ${o.timeoutSeconds} s; local analysis still runs`,
    };
  }
}

async function runGuardStep(o: {
  flags: CheckFlags;
  diff: CheckDiff;
  settings: ReturnType<typeof loadSettings>;
  env: CliIO['env'];
  secrets: { texts: readonly string[]; unknown: boolean };
  timingsMs: Record<string, number>;
  skipped: Array<{ engine: string; reason: string }>;
  deps: CheckRunDeps;
}): Promise<ReportFinding[]> {
  if (o.flags.noGuard) {
    o.skipped.push({ engine: GUARD_ENGINE, reason: 'disabled (--no-guard)' });
    return [];
  }
  const guard = o.deps.runGuard ?? runCheckGuard;
  const guardRes = await guard({
    diff: o.diff,
    settings: o.settings,
    env: o.env as NodeJS.ProcessEnv,
    secrets: o.secrets,
  });
  o.timingsMs[GUARD_ENGINE] = guardRes.durationMs;
  if (guardRes.skippedReason !== null) {
    o.skipped.push({ engine: GUARD_ENGINE, reason: guardRes.skippedReason });
  }
  return guardRes.findings;
}

async function resolveCheckEngines(o: {
  flags: CheckFlags;
  diff: CheckDiff;
  effectiveCwd: string;
  hookFormat: HookFormat | null;
  io: CliIO;
  log: Logger;
  deps: CheckRunDeps;
}): Promise<ResolvedEngines> {
  let downloadCa: string[] | undefined;
  try {
    downloadCa = trustedDownloadCa({
      ...(o.flags.caFile !== undefined && { caFile: o.flags.caFile }),
      env: o.io.env,
      cwd: o.effectiveCwd,
    });
  } catch (err) {
    if (o.hookFormat === null) throw err;
    o.log.warn(err instanceof Error ? err.message : String(err));
  }
  const discover = o.deps.discoverEngines ?? discoverEngines;
  return discover({
    root: o.diff.root,
    version: VERSION,
    ...(o.flags.enginesDir !== undefined && { enginesDir: o.flags.enginesDir }),
    ...(o.flags.rulesDir !== undefined && { rulesDir: o.flags.rulesDir }),
    ...(o.flags.node !== undefined && { node: o.flags.node }),
    offline: o.flags.offline,
    ...(downloadCa !== undefined && { ca: downloadCa }),
    env: o.io.env,
    log: o.log,
  });
}

function finalizeCheckOutcome(o: {
  flags: CheckFlags;
  diff: CheckDiff;
  hookFormat: HookFormat | null;
  hookStdin: HookStdin;
  engines: ResolvedEngines;
  connectedRes: Awaited<ReturnType<typeof applyConnectedMode>>;
  skipped: Array<{ engine: string; reason: string }>;
  timingsMs: Record<string, number>;
  secrets: { texts: readonly string[]; unknown: boolean };
  startedAt: number;
  startedAtMs: number;
  io: CliIO;
  deps: CheckRunDeps;
}): ExitCode {
  const scopedFindings = o.connectedRes.connected
    ? o.connectedRes.findings
    : o.connectedRes.findings.filter(
        (f) => f.fileKind === null || f.scope === 'all' || f.scope === f.fileKind,
      );
  const kept = scopedFindings.filter((f) =>
    overlapsChangedLines(f, o.diff.changedLines, o.flags.allLines),
  );
  const blocking = sortFindings(kept.filter((f) => isBlockingFinding(f, o.flags.minSeverity)));
  const warnings = sortFindings(kept.filter((f) => !isBlockingFinding(f, o.flags.minSeverity)));

  const notices = [...o.engines.warnings];
  if (o.diff.truncatedCount > 0) {
    notices.push(`${o.diff.truncatedCount} changed file(s) omitted (file limit reached).`);
  }

  if (o.hookFormat !== null) {
    const hookNotices = [
      ...notices,
      ...(o.connectedRes.warning !== null ? [o.connectedRes.warning] : []),
    ];
    return emitHookOutcome({
      hookFormat: o.hookFormat,
      diff: o.diff,
      stdin: o.hookStdin,
      flags: o.flags,
      startedAtMs: o.startedAtMs,
      blocking,
      notices: hookNotices,
      secrets: o.secrets,
      io: o.io,
      deps: o.deps,
    });
  }

  const result: CheckResult = {
    root: o.diff.root,
    baseRevision: o.diff.baseRevision,
    changedFiles: o.diff.changes.length,
    truncatedCount: o.diff.truncatedCount,
    blocking,
    warnings,
    skipped: o.skipped,
    notices,
    connected: {
      enabled: o.connectedRes.connected,
      serverUrl: o.connectedRes.serverUrl,
      projectKey: o.connectedRes.projectKey,
      branchName: o.connectedRes.branchName,
      suppressedCount: o.connectedRes.suppressedCount,
      warning: o.connectedRes.warning,
    },
    timingsMs: o.timingsMs,
    totalMs: elapsedMs(o.startedAt),
  };

  o.io.stdout(
    o.flags.format === 'json'
      ? formatJson(result, { secrets: o.secrets })
      : formatText(result, { secrets: o.secrets }),
  );
  return blocking.length > 0 ? EXIT.GATE_FAILED : EXIT.OK;
}

export async function runCheck(
  flags: CheckFlags,
  io: CliIO,
  log: Logger,
  deps: CheckRunDeps = {},
): Promise<ExitCode> {
  const startedAt = performance.now();
  const startedAtMs = (deps.now ?? (() => Date.now()))();
  const hookFormat =
    flags.format === 'claude-hook' || flags.format === 'openhands-hook' ? flags.format : null;

  let hookStdin: HookStdin = {};
  let effectiveCwd = io.cwd;
  if (hookFormat !== null) {
    const rawStdin = await (deps.readStdin ?? (() => readHookStdin()))();
    hookStdin = parseHookStdin(rawStdin);
    effectiveCwd = resolveHookCwd(io.cwd, hookStdin.cwd, flags.files);
  }

  const discoverDiff = deps.discoverDiff ?? discoverCheckDiff;
  const diff = await discoverDiff({
    cwd: effectiveCwd,
    env: io.env,
    ...(flags.base !== undefined && { base: flags.base }),
    ...(flags.files.length > 0 && { files: flags.files }),
  });
  if (diff.empty) {
    return handleEmptyCheckDiff({ diff, flags, hookFormat, hookStdin, startedAt, io, deps });
  }

  const run = { flags, io, log, deps, diff, effectiveCwd, hookStdin, startedAt, startedAtMs };
  if (hookFormat === null) return checkChanges({ ...run, hookFormat });
  const claim = claimStop({
    root: diff.root,
    stdin: hookStdin,
    scope: hookScope(flags),
    ...(deps.stateDir !== undefined && { stateDir: deps.stateDir }),
    ...(deps.now !== undefined && { now: deps.now }),
  });
  // Another copy of the hook is checking this very stop: its answer is the answer.
  if (claim === null) return EXIT.OK;
  try {
    return await checkChanges({ ...run, hookFormat });
  } finally {
    claim.release();
  }
}

async function checkChanges(o: {
  flags: CheckFlags;
  io: CliIO;
  log: Logger;
  deps: CheckRunDeps;
  diff: CheckDiff;
  effectiveCwd: string;
  hookFormat: HookFormat | null;
  hookStdin: HookStdin;
  startedAt: number;
  startedAtMs: number;
}): Promise<ExitCode> {
  const { flags, io, log, deps, diff, effectiveCwd, hookFormat, hookStdin } = o;
  const settings = loadSettings({
    cwd: diff.root,
    env: io.env,
    flags: resolveSettingsFlags(flags, effectiveCwd),
    log,
  });
  const engines = await resolveCheckEngines({
    flags,
    diff,
    effectiveCwd,
    hookFormat,
    io,
    log,
    deps,
  });

  const timeoutSeconds =
    flags.timeoutSeconds ??
    (hookFormat !== null ? DEFAULT_HOOK_TIMEOUT_SECONDS : DEFAULT_CLI_TIMEOUT_SECONDS);
  const deadlineAt = Date.now() + timeoutSeconds * 1000;
  const analysisController = new AbortController();
  const analysisTimer = setTimeout(() => analysisController.abort(), timeoutSeconds * 1000);
  analysisTimer.unref?.();

  try {
    const collected = collectCheckedFiles(diff, settings.config, log);
    const batchInput: CheckBatchInput = {
      diff,
      settings,
      engines,
      scopeFiles: collected.scopeFiles,
      gitleaksPaths: collected.gitleaksPaths,
      gitleaksSkippedLarge: collected.gitleaksSkippedLarge,
      env: io.env,
      log,
      signal: analysisController.signal,
      deadlineAt,
    };

    const batch = deps.runBatch
      ? await deps.runBatch(batchInput)
      : await runDefaultBatch(batchInput, deps);
    const skipped: Array<{ engine: string; reason: string }> = [...batch.skipped];
    const timingsMs: Record<string, number> = { ...batch.timingsMs };
    const guardFindings = await runGuardStep({
      flags,
      diff,
      settings,
      env: io.env,
      secrets: batch.secrets,
      timingsMs,
      skipped,
      deps,
    });

    const localCheckFindings = dedupeCheckFindings(
      toCheckFindings([...batch.findings, ...guardFindings], batch.engines, collected.fileByPath),
    );
    const changedPaths = [...new Set(diff.changes.map((c) => c.path))];
    const languages = [
      ...new Set(
        collected.scopeFiles.map((f) => f.language).filter((l): l is Language => l !== 'other'),
      ),
    ];

    const connectedRes = await applyConnectedWithTimeout({
      diff,
      effectiveCwd,
      settings,
      localCheckFindings,
      changedPaths,
      languages,
      flags,
      hookFormat,
      timeoutSeconds,
      env: io.env,
      signal: analysisController.signal,
      deps,
    });

    return finalizeCheckOutcome({
      flags,
      diff,
      hookFormat,
      hookStdin,
      engines,
      connectedRes,
      skipped,
      timingsMs,
      secrets: batch.secrets,
      startedAt: o.startedAt,
      startedAtMs: o.startedAtMs,
      io,
      deps,
    });
  } finally {
    clearTimeout(analysisTimer);
  }
}
