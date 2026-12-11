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
import { GUARD_MAX_FILE_BYTES } from '../guard/types';
import { VERSION } from '../index';
import type { CliIO } from '../io';
import type { Logger } from '../log';
import { copyIntoMirror } from '../lsp/mirror';
import { editorPmdLaunch, pmdEngineProblem } from '../lsp/pmd-launcher';
import { SonarjsWorker } from '../lsp/sonarjs-worker';
import { findGo, findJava, goCaches } from '../lsp/toolchains';
import { scrubFindingRuleIds } from '../scan/report';
import { caBundle, readCaFile } from '../server/http';
import { applyConnectedMode } from './connected';
import { discoverCheckDiff, type CheckDiff } from './diff';
import { discoverEngines } from './engines';
import {
  formatClaudeHookOutput,
  formatHookReason,
  formatJson,
  formatOpenhandsHookOutput,
  formatText,
} from './format';
import { runCheckGuard } from './guard';
import { evaluateLoopBreaker, parseHookStdin } from './hooks';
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

function resolveTrustedDownloadCa(
  flags: CheckFlags,
  env: Readonly<Record<string, string | undefined>>,
  cwd: string,
): string[] | undefined {
  const raw = flags.caFile ?? nonEmpty(env['QUALOR_CA_FILE']);
  if (raw === undefined) return undefined;
  return caBundle(readCaFile(path.resolve(cwd, raw), raw));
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

function collectCheckedFiles(diff: CheckDiff, config: QualorConfig, log: Logger): CollectedFiles {
  const scopeFiles: ScopeFile[] = [];
  const gitleaksPaths: string[] = [];
  let gitleaksSkippedLarge = false;
  const fileByPath = new Map<string, { kind: 'main' | 'test'; language: Language }>();

  let realRoot: string;
  try {
    realRoot = realpathSync(diff.root);
  } catch {
    return { scopeFiles, gitleaksPaths, gitleaksSkippedLarge, fileByPath };
  }

  for (const change of diff.changes) {
    if (change.status === 'D' || (change.status === 'T' && change.headRegular === false)) continue;
    const read = readSafeHead(diff.root, realRoot, change.path);
    if (read === null) continue;
    const scoped = scopeOne({
      root: diff.root,
      relPath: change.path,
      config,
      content: read.headBytes,
      log,
    });
    const binary = read.headBytes.includes(0);
    if (scoped.inScope) {
      scopeFiles.push({
        path: scoped.file.path,
        absPath: read.absPath,
        language: scoped.file.language,
        grammar: scoped.file.grammar,
        kind: scoped.file.kind,
        size: read.size,
      });
      fileByPath.set(scoped.file.path, {
        kind: scoped.file.kind,
        language: scoped.file.language,
      });
      if (read.size <= MAX_ANALYZED_BYTES) {
        gitleaksPaths.push(scoped.file.path);
      } else if (read.size <= GUARD_MAX_FILE_BYTES) {
        gitleaksSkippedLarge = true;
      }
    } else if (scoped.reason === 'not-included' && !binary) {
      if (read.size <= MAX_ANALYZED_BYTES) {
        gitleaksPaths.push(change.path);
      } else if (read.size <= GUARD_MAX_FILE_BYTES) {
        gitleaksSkippedLarge = true;
      }
    }
  }

  return { scopeFiles, gitleaksPaths, gitleaksSkippedLarge, fileByPath };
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
  const jsTsAll = o.files.filter((f) => f.language === 'javascript' || f.language === 'typescript');
  if (jsTsAll.length === 0) return { capture: null };
  if (o.config.analyzers.sonarjs.enabled === false) {
    return { capture: null, skipped: { engine: 'sonarjs', reason: DISABLED_REASON } };
  }
  if (
    o.injectedWorker === undefined &&
    (o.engines.sonarjsWorker === null || o.engines.node === null)
  ) {
    const reason =
      o.engines.sonarjsWorker === null
        ? 'sonarjs worker is not installed (run `qualor engines install` or set --engines-dir)'
        : 'node runtime is not available for sonarjs worker';
    return { capture: null, skipped: { engine: 'sonarjs', reason } };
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
      capture: null,
      skipped: {
        engine: 'sonarjs',
        reason: 'no JavaScript or TypeScript files in scope (all are larger than 1 MiB)',
      },
    };
  }

  let realRoot: string;
  try {
    realRoot = realpathSync(o.root);
  } catch {
    return {
      capture: null,
      skipped: { engine: 'sonarjs', reason: 'repository root could not be resolved' },
    };
  }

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
  const ruleMap = new Map<string, Record<string, unknown>>();
  const results: unknown[] = [];
  let okCount = 0;
  let stoppedReason: string | null = null;
  let lastError: string | null = null;

  try {
    for (const file of kept) {
      if (o.signal.aborted) {
        stoppedReason = 'cancelled';
        break;
      }
      const bytes = readPlainFile(o.root, realRoot, file.absPath);
      if (bytes === null) {
        lastError = 'path-refused';
        continue;
      }
      const answer = await worker.lint(
        {
          root: o.root,
          filePath: file.absPath,
          text: bytes.toString('utf8'),
          typeChecking: o.config.analyzers.sonarjs.typeChecking !== false,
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
      for (const rule of answer.rules) {
        if (
          typeof rule === 'object' &&
          rule !== null &&
          'id' in rule &&
          typeof rule.id === 'string'
        ) {
          if (!ruleMap.has(rule.id)) {
            ruleMap.set(rule.id, rule as Record<string, unknown>);
          }
        }
      }
    }
  } finally {
    await worker.dispose();
  }

  const durationMs = performance.now() - started;
  const mapping = engineMapping('sonarjs');
  if (stoppedReason !== null) {
    return {
      capture: {
        engineId: 'sonarjs',
        kind: 'builtin',
        version: SONARJS_VERSION,
        required: o.config.analyzers.sonarjs.enabled === true,
        status: 'failed',
        reason: stoppedReason,
        durationMs,
        ...(mapping !== undefined && { mapping }),
        ruleLanguages: ['typescript', 'javascript'],
        ...(okCount > 0 && {
          salvaged: true,
          sarif: {
            version: '2.1.0',
            $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
            runs: [
              {
                tool: {
                  driver: {
                    name: 'eslint-plugin-sonarjs',
                    version: SONARJS_VERSION,
                    rules: [...ruleMap.values()],
                  },
                },
                results,
              },
            ],
          },
        }),
      },
      skipped: { engine: 'sonarjs', reason: stoppedReason },
    };
  }

  if (okCount === 0) {
    const reason =
      lastError === 'lint-failed'
        ? 'sonarjs could not check changed files'
        : 'sonarjs skipped changed files';
    return { capture: null, skipped: { engine: 'sonarjs', reason } };
  }

  return {
    capture: {
      engineId: 'sonarjs',
      kind: 'builtin',
      version: SONARJS_VERSION,
      required: o.config.analyzers.sonarjs.enabled === true,
      status: 'ok',
      reason: null,
      durationMs,
      ...(mapping !== undefined && { mapping }),
      ruleLanguages: ['typescript', 'javascript'],
      sarif: {
        version: '2.1.0',
        $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
        runs: [
          {
            tool: {
              driver: {
                name: 'eslint-plugin-sonarjs',
                version: SONARJS_VERSION,
                informationUri: 'https://github.com/SonarSource/SonarJS',
                rules: [...ruleMap.values()],
              },
            },
            results,
          },
        ],
      },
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

  if (hasMainQualor) {
    if (o.config.analyzers.qualor.enabled === false) {
      skipped.push({ engine: 'qualor', reason: DISABLED_REASON });
    } else if (o.engines.rulesDir === null) {
      skipped.push({ engine: 'qualor', reason: QUALOR_RULES_NOT_INSTALLED });
    } else if (o.engines.opengrep !== null && o.engines.astGrep !== null) {
      analyzers.push(
        createQualorAnalyzer({
          packDir: o.engines.rulesDir,
          ruleSubset: 'file-languages',
          part: 'all',
        }),
      );
    } else if (o.engines.opengrep !== null) {
      analyzers.push(
        createQualorAnalyzer({
          packDir: o.engines.rulesDir,
          ruleSubset: 'file-languages',
          part: 'security',
        }),
      );
      skipped.push({ engine: 'quality', reason: AST_GREP_NOT_INSTALLED });
    } else if (o.engines.astGrep !== null) {
      analyzers.push(
        createQualorAnalyzer({
          packDir: o.engines.rulesDir,
          ruleSubset: 'file-languages',
          part: 'quality',
        }),
      );
      skipped.push({ engine: 'qualor', reason: OPENGREP_NOT_INSTALLED });
    } else {
      skipped.push({
        engine: 'qualor',
        reason: `${OPENGREP_NOT_INSTALLED}; ${AST_GREP_NOT_INSTALLED}`,
      });
    }
  }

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
    const foundGo = findGo(o.env, [{ root: o.root, uri: o.root }]);
    goPath = 'path' in foundGo ? foundGo.path : null;
    if (o.engines.goRunner === null || o.engines.node === null) {
      const reason =
        o.engines.goRunner === null
          ? "Qualor's Go runner is not installed (run `qualor engines install` or set --engines-dir)"
          : 'node runtime is not available for Go analyzers';
      if (o.config.analyzers.staticcheck.enabled !== false) {
        skipped.push({ engine: 'staticcheck', reason });
      }
      if (o.config.analyzers.govet.enabled !== false) {
        skipped.push({ engine: 'govet', reason });
      }
    } else {
      goWorkDir = createWorkDir('check-go');
      const extraEnv = buildGoExtraEnv(o.root, o.engines, o.env, goWorkDir);
      if (o.config.analyzers.staticcheck.enabled !== false) {
        analyzers.push(createGoAnalyzer('staticcheck', { extraEnv }));
      } else {
        skipped.push({ engine: 'staticcheck', reason: DISABLED_REASON });
      }
      if (o.config.analyzers.govet.enabled !== false) {
        analyzers.push(createGoAnalyzer('govet', { extraEnv }));
      } else {
        skipped.push({ engine: 'govet', reason: DISABLED_REASON });
      }
    }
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

async function runDefaultBatch(
  input: CheckBatchInput,
  deps: CheckRunDeps,
): Promise<CheckBatchResult> {
  const {
    diff,
    settings,
    engines,
    scopeFiles,
    gitleaksPaths,
    gitleaksSkippedLarge,
    env,
    log,
    signal,
    deadlineAt,
  } = input;
  const remainingTimeoutSeconds = () => Math.max(1, Math.ceil((deadlineAt - Date.now()) / 1000));
  const skipped: Array<{ engine: string; reason: string }> = [];
  const timingsMs: Record<string, number> = {};
  const injected = deps.analyzers;

  const plan: PlannedRootAnalyzers =
    injected !== undefined
      ? {
          analyzers: injected.filter((a) => a.id !== 'gitleaks'),
          skipped: [],
          goWorkDir: null,
          goPath:
            engines.goRunner !== null
              ? (() => {
                  const found = findGo(env, [{ root: diff.root, uri: diff.root }]);
                  return 'path' in found ? found.path : null;
                })()
              : null,
          sonarjsInjected: injected.some((a) => a.id === 'sonarjs'),
        }
      : planDefaultRootAnalyzers({
          root: diff.root,
          config: settings.config,
          scopeFiles,
          engines,
          env,
        });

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
    if (plan.goWorkDir !== null) {
      releaseWorkDir(plan.goWorkDir, log);
    }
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
    if (sonar.capture !== null) {
      rootCaptures.push(sonar.capture);
    } else if (sonar.skipped !== undefined) {
      skipped.push(sonar.skipped);
    }
  }

  // Gitleaks runs in its own private temp mirror of changed files only so it never scans the whole repo.
  const injectedGitleaks = injected?.find((a) => a.id === 'gitleaks');
  const gitleaksExpected =
    settings.config.analyzers.gitleaks.enabled !== false &&
    gitleaksPaths.length > 0 &&
    (injected === undefined || injectedGitleaks !== undefined);

  let gitleaksCaptures: SarifCapture[] = [];
  let gitleaksSecretsUnknown =
    settings.config.analyzers.gitleaks.enabled !== false && gitleaksSkippedLarge;
  let gitleaksMirrorDir: string | null = null;

  let allNormalizedEngines: ReportEngine[];
  let allFindings: ReportFinding[];
  let allWarnings: NormalizeWarning[];
  let gitleaksSecretsTexts: readonly string[] = [];
  let rootSecretsTexts: readonly string[] = [];
  let rootSecretsUnknown = false;
  let gitleaksNormUnknown = false;

  try {
    let mirrorRoot: string | null = null;
    if (settings.config.analyzers.gitleaks.enabled === false) {
      if (gitleaksPaths.length > 0 && (injected === undefined || injectedGitleaks !== undefined)) {
        skipped.push({ engine: 'gitleaks', reason: DISABLED_REASON });
      }
    } else if (gitleaksExpected) {
      const configProblem = checkGitleaksConfig(diff.root, settings.config, env);
      if (configProblem !== null) {
        skipped.push({ engine: 'gitleaks', reason: `analyzers.gitleaks: ${configProblem}` });
        gitleaksSecretsUnknown = true;
      } else {
        gitleaksMirrorDir = createWorkDir('check-gitleaks');
        mirrorRoot = path.join(gitleaksMirrorDir, 'repo');
        mkdirSync(mirrorRoot, { recursive: true });
        const repoConfigFiles = gitleaksRepoFiles(diff.root, settings.config, env);
        copyIntoMirror(diff.root, mirrorRoot, [...new Set([...gitleaksPaths, ...repoConfigFiles])]);
        const mirrorFiles = buildMirrorScopeFiles(mirrorRoot, gitleaksPaths, settings.config);
        if (mirrorFiles.length === 0) {
          gitleaksSecretsUnknown = true;
          skipped.push({
            engine: 'gitleaks',
            reason: 'changed files could not be staged into temporary scan directory',
          });
        } else {
          if (mirrorFiles.length < gitleaksPaths.length) {
            gitleaksSecretsUnknown = true;
            log.warn(
              `gitleaks: only ${mirrorFiles.length} of ${gitleaksPaths.length} changed file(s) could be staged into temporary scan directory`,
            );
          }
          const gitleaksAnalyzer = injectedGitleaks ?? createGitleaksAnalyzer({ target: 'tree' });
          gitleaksCaptures = await runAnalyzers([gitleaksAnalyzer], {
            root: mirrorRoot,
            config: settings.config,
            files: mirrorFiles,
            log,
            env,
            signalHandlers: false,
            signal,
            maxTimeoutSeconds: remainingTimeoutSeconds(),
            confineRoots: [diff.root, mirrorRoot],
            resolveBinary: makeBinaryResolver([diff.root, mirrorRoot], engines, null),
          });
        }
      }
    }

    const gitleaksKnownPaths = new Set(gitleaksPaths);
    let gitleaksFound: FoundSecrets = NO_FOUND_SECRETS;
    let normalizedGitleaks: ReturnType<typeof normalizeCaptures> | null = null;

    if (gitleaksCaptures.length > 0 && mirrorRoot !== null) {
      normalizedGitleaks = normalizeCaptures(gitleaksCaptures, {
        repoRoot: mirrorRoot,
        readLines: fileLines(mirrorRoot),
        knownPaths: gitleaksKnownPaths,
        log,
        onSecrets: (texts, unknown) => {
          gitleaksSecretsTexts = texts;
          gitleaksNormUnknown = unknown;
        },
        onFoundSecrets: (found) => {
          gitleaksFound = found;
        },
      });
    }

    const scopeKnownPaths = new Set(scopeFiles.map((f) => f.path));
    let rootFound: FoundSecrets = NO_FOUND_SECRETS;
    const normalizedRoot = normalizeCaptures(rootCaptures, {
      repoRoot: diff.root,
      readLines: fileLines(diff.root),
      knownPaths: scopeKnownPaths,
      log,
      ...(gitleaksCaptures.length > 0 && { foreignSecrets: gitleaksFound }),
      onSecrets: (texts, unknown) => {
        rootSecretsTexts = texts;
        rootSecretsUnknown = unknown;
      },
      onFoundSecrets: (found) => {
        rootFound = found;
      },
    });

    if (
      gitleaksCaptures.length > 0 &&
      mirrorRoot !== null &&
      (rootFound.texts.length > 0 || rootFound.regions.length > 0 || rootFound.unknown)
    ) {
      normalizedGitleaks = normalizeCaptures(gitleaksCaptures, {
        repoRoot: mirrorRoot,
        readLines: fileLines(mirrorRoot),
        knownPaths: gitleaksKnownPaths,
        log,
        foreignSecrets: rootFound,
      });
    }

    allNormalizedEngines = [...normalizedRoot.engines, ...(normalizedGitleaks?.engines ?? [])];
    allFindings = [...normalizedRoot.findings, ...(normalizedGitleaks?.findings ?? [])];
    allWarnings = [...normalizedRoot.warnings, ...(normalizedGitleaks?.warnings ?? [])];

    if (gitleaksExpected) {
      const glEngine = normalizedGitleaks?.engines.find((e) => e.id === 'gitleaks');
      if (glEngine === undefined || glEngine.status !== 'ok') {
        gitleaksSecretsUnknown = true;
      }
    }
  } finally {
    if (gitleaksMirrorDir !== null) {
      releaseWorkDir(gitleaksMirrorDir, log);
    }
  }

  for (const engine of allNormalizedEngines) {
    timingsMs[engine.id] = engine.durationMs;
    if (engine.status !== 'ok' && !skipped.some((s) => s.engine === engine.id)) {
      skipped.push({ engine: engine.id, reason: engine.reason ?? engine.status });
    }
  }

  const secretTexts = [...new Set([...gitleaksSecretsTexts, ...rootSecretsTexts])];
  const secretsUnknown = gitleaksSecretsUnknown || gitleaksNormUnknown || rootSecretsUnknown;
  const scrubbed = scrubFindingRuleIds(
    { engines: allNormalizedEngines, findings: allFindings },
    secretTexts,
  );

  return {
    engines: scrubbed.engines,
    findings: scrubbed.findings,
    warnings: allWarnings,
    secrets: { texts: secretTexts, unknown: secretsUnknown },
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
  stopReason: 'clean' | 'max_retries' | 'no_progress' | 'warn_only' | undefined,
  attempts: number,
  blockingCount: number,
): string | null {
  const noun = blockingCount === 1 ? 'issue' : 'issues';
  if (stopReason === 'max_retries' || stopReason === 'no_progress') {
    const attemptWord = attempts === 1 ? 'attempt' : 'attempts';
    const why = stopReason === 'no_progress' ? 'no progress' : 'max retries reached';
    return `Qualor check stopped blocking after ${attempts} ${attemptWord} (${why}); ${blockingCount} blocking ${noun} remain for human review.`;
  }
  if (stopReason === 'warn_only') {
    return `Qualor check found ${blockingCount} blocking ${noun} (--max-retries 0, warn-only): run \`qualor check\` to review.`;
  }
  return null;
}

function emitHookOutcome(o: {
  hookFormat: 'claude-hook' | 'openhands-hook';
  diff: CheckDiff;
  stdin: HookStdin;
  maxRetries: number;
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
    maxRetries: o.maxRetries,
    ...(o.deps.stateDir !== undefined && { stateDir: o.deps.stateDir }),
    ...(o.deps.now !== undefined && { now: o.deps.now }),
  });

  if (decision.action === 'block') {
    const reason = formatHookReason(o.blocking, {
      warnings: o.notices,
      secrets: o.secrets,
    });
    if (o.hookFormat === 'claude-hook') {
      const out = formatClaudeHookOutput({ action: 'block', reason });
      if (out !== '') o.io.stdout(`${out}\n`);
      return EXIT.OK;
    }
    const out = formatOpenhandsHookOutput({ action: 'block', reason });
    if (out.stdout !== '') o.io.stdout(`${out.stdout}\n`);
    if (out.stderr !== '') o.io.stderr(out.stderr);
    return out.exitCode;
  }

  const stopNotice = hookStopNotice(decision.stopReason, decision.attempts, o.blocking.length);
  const message = stopNotice ?? (o.notices.length > 0 ? o.notices.join('; ') : undefined);

  if (o.hookFormat === 'claude-hook') {
    const out = formatClaudeHookOutput({
      action: 'allow',
      ...(message !== undefined && { systemMessage: message }),
    });
    if (out !== '') o.io.stdout(`${out}\n`);
    return EXIT.OK;
  }

  const out = formatOpenhandsHookOutput({
    action: 'allow',
    ...(message !== undefined && { warning: message }),
  });
  if (out.stdout !== '') o.io.stdout(`${out.stdout}\n`);
  if (out.stderr !== '') o.io.stderr(out.stderr);
  return out.exitCode;
}

export async function runCheck(
  flags: CheckFlags,
  io: CliIO,
  log: Logger,
  deps: CheckRunDeps = {},
): Promise<ExitCode> {
  const startedAt = performance.now();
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
    if (hookFormat !== null) {
      evaluateLoopBreaker({
        format: hookFormat,
        root: diff.root,
        stdin: hookStdin,
        blocking: [],
        maxRetries: flags.maxRetries,
        ...(deps.stateDir !== undefined && { stateDir: deps.stateDir }),
        ...(deps.now !== undefined && { now: deps.now }),
      });
      return EXIT.OK;
    }
    const emptyResult: CheckResult = {
      root: diff.root,
      baseRevision: diff.baseRevision,
      changedFiles: 0,
      truncatedCount: diff.truncatedCount,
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
      totalMs: elapsedMs(startedAt),
    };
    io.stdout(flags.format === 'json' ? formatJson(emptyResult) : formatText(emptyResult));
    return EXIT.OK;
  }

  const settings = loadSettings({
    cwd: diff.root,
    env: io.env,
    flags: resolveSettingsFlags(flags, effectiveCwd),
    log,
  });

  let trustedDownloadCa: string[] | undefined;
  try {
    trustedDownloadCa = resolveTrustedDownloadCa(flags, io.env, effectiveCwd);
  } catch (err) {
    if (hookFormat === null) throw err;
    log.warn(err instanceof Error ? err.message : String(err));
  }

  const discover = deps.discoverEngines ?? discoverEngines;
  const engines = await discover({
    root: diff.root,
    version: VERSION,
    ...(flags.enginesDir !== undefined && { enginesDir: flags.enginesDir }),
    ...(flags.rulesDir !== undefined && { rulesDir: flags.rulesDir }),
    ...(flags.node !== undefined && { node: flags.node }),
    offline: flags.offline,
    ...(trustedDownloadCa !== undefined && { ca: trustedDownloadCa }),
    env: io.env,
    log,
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

    let guardFindings: ReportFinding[] = [];
    if (flags.noGuard) {
      skipped.push({ engine: GUARD_ENGINE, reason: 'disabled (--no-guard)' });
    } else {
      const guard = deps.runGuard ?? runCheckGuard;
      const guardRes = await guard({
        diff,
        settings,
        env: io.env as NodeJS.ProcessEnv,
        secrets: batch.secrets,
      });
      timingsMs[GUARD_ENGINE] = guardRes.durationMs;
      if (guardRes.skippedReason !== null) {
        skipped.push({ engine: GUARD_ENGINE, reason: guardRes.skippedReason });
      }
      guardFindings = guardRes.findings;
    }

    const combinedReportFindings = [...batch.findings, ...guardFindings];
    const localCheckFindings = dedupeCheckFindings(
      toCheckFindings(combinedReportFindings, batch.engines, collected.fileByPath),
    );

    const changedPaths = [...new Set(diff.changes.map((c) => c.path))];
    const languages = [
      ...new Set(
        collected.scopeFiles.map((f) => f.language).filter((l): l is Language => l !== 'other'),
      ),
    ];

    const applyConnected = deps.applyConnected ?? applyConnectedMode;
    let connectedRes: Awaited<ReturnType<typeof applyConnectedMode>>;
    try {
      connectedRes = await applyConnected({
        root: diff.root,
        cwd: effectiveCwd,
        settings,
        findings: localCheckFindings,
        changedPaths,
        languages,
        hookMode: hookFormat !== null,
        requireServer: flags.requireServer,
        env: io.env,
        signal: analysisController.signal,
      });
    } catch (err) {
      if (analysisController.signal.aborted) {
        if (flags.requireServer && hookFormat === null) {
          throw new CliError(
            EXIT.SERVER,
            `Qualor server check timed out after ${timeoutSeconds} s`,
          );
        }
        connectedRes = {
          connected: false,
          serverUrl: nonEmpty(settings.config.server.url) ?? null,
          projectKey: nonEmpty(settings.config.project.key) ?? null,
          branchName: null,
          findings: localCheckFindings,
          suppressedCount: 0,
          warning: `Connected mode timed out after ${timeoutSeconds} s; local analysis still runs`,
        };
      } else {
        throw err;
      }
    }

    const scopedFindings = connectedRes.connected
      ? connectedRes.findings
      : connectedRes.findings.filter(
          (f) => f.fileKind === null || f.scope === 'all' || f.scope === f.fileKind,
        );

    const kept = scopedFindings.filter((f) =>
      overlapsChangedLines(f, diff.changedLines, flags.allLines),
    );

    const blocking = sortFindings(kept.filter((f) => isBlockingFinding(f, flags.minSeverity)));
    const warnings = sortFindings(kept.filter((f) => !isBlockingFinding(f, flags.minSeverity)));

    const notices = [...engines.warnings];
    if (diff.truncatedCount > 0) {
      notices.push(`${diff.truncatedCount} changed file(s) omitted (file limit reached).`);
    }

    if (hookFormat !== null) {
      const hookNotices = [
        ...notices,
        ...(connectedRes.warning !== null ? [connectedRes.warning] : []),
      ];
      return emitHookOutcome({
        hookFormat,
        diff,
        stdin: hookStdin,
        maxRetries: flags.maxRetries,
        blocking,
        notices: hookNotices,
        secrets: batch.secrets,
        io,
        deps,
      });
    }

    const result: CheckResult = {
      root: diff.root,
      baseRevision: diff.baseRevision,
      changedFiles: diff.changes.length,
      truncatedCount: diff.truncatedCount,
      blocking,
      warnings,
      skipped,
      notices,
      connected: {
        enabled: connectedRes.connected,
        serverUrl: connectedRes.serverUrl,
        projectKey: connectedRes.projectKey,
        branchName: connectedRes.branchName,
        suppressedCount: connectedRes.suppressedCount,
        warning: connectedRes.warning,
      },
      timingsMs,
      totalMs: elapsedMs(startedAt),
    };

    io.stdout(
      flags.format === 'json'
        ? formatJson(result, { secrets: batch.secrets })
        : formatText(result, { secrets: batch.secrets }),
    );
    return blocking.length > 0 ? EXIT.GATE_FAILED : EXIT.OK;
  } finally {
    clearTimeout(analysisTimer);
  }
}
