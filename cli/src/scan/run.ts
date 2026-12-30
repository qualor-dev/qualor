import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  assertNever,
  compareCodeUnits,
  engineMapping,
  GUARD_ENGINE,
  REPORT_BOUNDS,
  type DependencyIgnore,
  type QualorConfig,
  type Report,
} from '@qualor/shared';
import { architectureCapture, importCollector, SCAN_TIME_LIMIT_MS } from '../architecture/capture';
import { resolveBinary, type ResolveBinaryOptions } from '../analyzers/binary';
import { loadExternalSarif } from '../analyzers/external';
import { fileLines, normalizeCaptures } from '../analyzers/normalize';
import { builtinAnalyzers } from '../analyzers/registry';
import {
  createWorkDir,
  releaseWorkDir,
  requiredFailures,
  runAnalyzers,
  withEmergencyCleanup,
} from '../analyzers/runner';
import { LICENSE_ENGINE_ID } from '../analyzers/trivy-licenses';
import { parseTrivyIgnore } from '../analyzers/trivyignore';
import type { Analyzer, DotnetRun, SarifCapture } from '../analyzers/types';
import type { ScanFlags } from '../args';
import { platformId } from '../commands/version';
import type { CiMergeRequest } from '../config/ci';
import { loadSettings, requireServer, type Settings } from '../config/settings';
import { importCoverage } from '../coverage/import';
import { trustedDownloadCa } from '../check/download-ca';
import { discoverEngines } from '../check/engines';
import { discoverFiles, type ScopeFile } from '../discovery/discover';
import { findNotScanned } from '../discovery/not-scanned';
import { detectDuplications } from '../duplication/detect';
import { CliError, EXIT, type ExitCode } from '../errors';
import { createGit, type Git } from '../git/git';
import { azureHead, fetchPolicy, resolveScm, scanTag } from '../git/scm';
import { guardPassSafely, maskGuardFindings, runGuardPass } from '../guard/pass';
import { VERSION } from '../index';
import type { CliIO } from '../io';
import type { Logger } from '../log';
import { loadParsers, type Parsers } from '../parse/grammars';
import { baseSecretScan, SECRET_ENGINE } from '../review/base-secrets';
import { fetchReviewContext, type ReviewContext } from '../review/context';
import { SnapshotDeadline, SnapshotTooSlow } from '../review/deadline';
import { maskSecrets, prepareSecrets } from '../review/redact';
import { buildReviewSnapshot, type BuiltSnapshot } from '../review/snapshot';
import { uploadReviewSnapshot } from '../review/upload';
import { httpBaselineClient, type NewCodeBaselineClient } from '../server/baseline-client';
import { serverEndpoint } from '../server/endpoint';
import { describeGate, gateExitCode, waitForAnalysis, type WaitOptions } from '../server/gate';
import { clean, type ServerEndpoint } from '../server/http';
import { ensureProject, withAutoCreate, type EnsureProjectOutcome } from '../server/project-ensure';
import { uploadReport } from '../server/upload';
import { checkServerVersion } from '../server/version';
import { Warnings } from '../warnings';
import {
  checkCiTag,
  checkVersionLabel,
  serverRecordsVersions,
  versionExitCode,
  versionLabel,
} from './version';
import { collectDependencies, type DependencyPassHooks } from './dependencies';
import { withEngineBundle } from './engine-bundle';
import { repositoryCacheDirOf, resolveVulnerabilityDb, type VulnerabilityDbChoice } from './vulndb';
import {
  analyzeFiles,
  duplicationFilter,
  duplicationInputs,
  type AnalyzedFile,
} from './analyze-files';
import {
  checkReportPath,
  codeQualityReport,
  dependencyScanningReport,
  unnamedDependencyFindings,
  MAX_GITLAB_REPORT_BYTES,
  sastReport,
  writeGitLabReport,
  type GitLabRedaction,
  type WrittenReport,
} from './gitlab-reports';
import {
  assembleReport,
  scrubRuleIds,
  scrubSecretValues,
  validateReport,
  withPrivateReportFile,
  writeReport,
} from './report';
import { listSecretFiles } from './secret-files';

export interface ScanDeps {
  parsers?: Parsers;
  analyzers?: readonly Analyzer[];
  /** undefined: an HTTP client when a trusted URL and a token are configured; null: no server. */
  baselineClient?: NewCodeBaselineClient | null;
  git?: Git;
  now?: () => Date;
  /** Pauses between upload retries and gate polls (tests replace the timer). */
  wait?: (ms: number) => Promise<unknown>;
  /** The clock of the gate deadline and of the AI review snapshot's (tests move it). */
  clock?: () => number;
  /** `qualor dotnet end`'s logs (config.md §6.1); absent or null in a plain `qualor scan`. */
  dotnet?: DotnetRun | null;
  /**
   * undefined: ask the server for its version when a scan starts; null: do not (tests). Resolves
   * to the version, or null when the server did not say.
   */
  serverVersion?: ((endpoint: ServerEndpoint, log: Logger) => Promise<string | null>) | null;
  /** `qualor dotnet end`'s own warnings (config.md §6.1), added to the report's `warnings`. */
  extraWarnings?: readonly { code: string; message: string }[];
  /** The Trivy licence pass's process helper and binary lookup (tests fake them). */
  licensePass?: DependencyPassHooks;
  /**
   * Where the AI review's snapshot and the scan of its merge base make their private directories
   * (tests); the system's temporary directory by default.
   */
  reviewTempRoot?: string;
  /**
   * undefined: choose the Trivy vulnerability database (the server's, a verified cache, or
   * today's) before the analyzers, when Trivy runs (vuln plan 3); null: do not (tests).
   */
  vulnerabilityDb?: null | typeof resolveVulnerabilityDb;
  /**
   * How the vulnerability database step finds the trivy binary (tests fake it); by default the
   * analyzer's own lookup: PATH or the scanner image, never the checkout.
   */
  resolveTrivy?: (o: ResolveBinaryOptions) => string | null;
  /** Replaces the test protection pass (tests only: to make it fail). */
  guardPass?: typeof runGuardPass;
  /**
   * How the engine bundle is found when an analyzer has no tool here (0.21). undefined: for real
   * (installed, or one signed download), unless the caller gives its own `analyzers`; null: never.
   */
  discoverEngines?: typeof discoverEngines | null;
}

/**
 * Trivy's vulnerability pass runs in this scan: among the analyzers, not turned off, and its binary
 * found the way the analyzer finds it. Without the binary, the database step is skipped silently.
 */
function trivyRuns(
  analyzers: readonly Analyzer[],
  settings: Settings,
  env: CliIO['env'],
  deps: ScanDeps,
  log: Logger,
): boolean {
  if (!analyzers.some((a) => a.id === 'trivy')) return false;
  if (settings.config.analyzers.trivy.enabled === false) return false;
  const find = deps.resolveTrivy ?? ((o: ResolveBinaryOptions) => resolveBinary('trivy', o));
  if (find({ root: settings.root, env }) !== null) return true;
  log.debug('no trivy binary: the vulnerability database is not fetched');
  return false;
}

interface BuiltReport {
  report: Report;
  /** Required analyzers that failed or timed out (config.md §7 exit 3). */
  failed: string[];
  /** What the GitLab report files need beyond the report (scm.md §9, ruling G6). */
  gitlab: GitLabContext;
  /** The analyzers as they ran: those without a tool here use the engine bundle's. */
  analyzers: readonly Analyzer[];
}

interface GitLabContext {
  redaction: GitLabRedaction;
  /**
   * Ruling G6: engines that did not complete: failed, timed out, or unavailable (the tool could
   * not run here). A configuration skip or a disabled analyzer is complete.
   */
  incomplete: string[];
}

/**
 * The ids of the root `.trivyignore` (it already passed `checkTrivyConfig`: inside the repository,
 * a regular file, at most 1 MiB), for the report's `dependencyIgnores`. Undefined when there is no
 * such file or Trivy is turned off.
 */
function readDependencyIgnores(
  settings: Settings,
  warnings: Warnings,
): DependencyIgnore[] | undefined {
  if (settings.config.analyzers.trivy.enabled === false) return undefined;
  let text: string;
  try {
    text = readFileSync(path.join(settings.root, '.trivyignore'), 'utf8');
  } catch {
    return undefined;
  }
  const { entries, truncated } = parseTrivyIgnore(text);
  if (truncated) {
    warnings.add(
      'TRIVYIGNORE_TRUNCATED',
      `.trivyignore lists more than ${REPORT_BOUNDS.dependencyIgnores} ids; the rest were not reported`,
    );
  }
  return entries;
}

/**
 * Version mode: the report of a tag scan holds the dependency list (the licence pass, forced on)
 * and the `.trivyignore` ids, and nothing the server would turn into issues. File discovery still
 * ran, because the inventory is scoped to the scan's files (`knownPaths`).
 */
async function buildVersionReport(inputs: {
  settings: Settings;
  analyzers: readonly Analyzer[];
  projectKey: string;
  io: CliIO;
  log: Logger;
  deps: ScanDeps;
  scm: Awaited<ReturnType<typeof resolveScm>>;
  scope: readonly { path: string }[];
  warnings: Warnings;
  analysisDate: Date;
  /** The vulnerability database cache inside the checkout: the licence pass skips it too. */
  repositoryCacheDir: string | null;
}): Promise<BuiltReport> {
  const { settings, projectKey, io, log, deps, scm, scope, warnings, analysisDate } = inputs;
  const { root, config } = settings;
  const licenses = await collectDependencies({
    root,
    config,
    knownPaths: new Set(scope.map((f) => f.path)),
    log,
    env: io.env,
    force: true,
    cacheSkipDir: inputs.repositoryCacheDir,
    ...deps.licensePass,
  });
  if (licenses !== null) warnings.addAll(licenses.warnings);
  const dependencyIgnores = readDependencyIgnores(settings, warnings);
  const report = validateReport(
    scrubRuleIds(
      scrubSecretValues(
        assembleReport({
          config,
          projectKey,
          scm,
          analysisDate,
          files: [],
          coverage: new Map(),
          duplications: [],
          engines: {
            engines: licenses === null ? [] : [licenses.engine],
            findings: [],
            warnings: [],
          },
          warnings,
          ...(licenses?.entries !== undefined && { dependencies: licenses.entries }),
          ...(dependencyIgnores !== undefined && { dependencyIgnores }),
        }),
        [settings.token],
      ),
      [],
    ),
  );
  return {
    report,
    failed: [],
    gitlab: { redaction: { texts: [], unknown: false }, incomplete: [] },
    analyzers: inputs.analyzers,
  };
}

const LARGE_FILE_DEBUG_BYTES = 256 * 1024;
const MAX_LARGEST_FILES_LOGGED = 5;

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

/**
 * Debug summary of the discovered scope: file counts by kind and language, total size, and up to
 * five files of 256 KiB or more so slow scans can spot generated bundles immediately.
 */
export function logDiscoverySummary(scope: readonly ScopeFile[], log: Logger): void {
  let mainCount = 0;
  let testCount = 0;
  let totalBytes = 0;
  const byLanguage = new Map<string, number>();
  for (const f of scope) {
    if (f.kind === 'main') mainCount += 1;
    else testCount += 1;
    totalBytes += f.size;
    byLanguage.set(f.language, (byLanguage.get(f.language) ?? 0) + 1);
  }
  const langs = [...byLanguage.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([lang, n]) => `${lang}=${n}`)
    .join(', ');
  const breakdown = langs.length > 0 ? `: ${langs}` : '';
  log.debug(
    `discovered ${scope.length} files (${mainCount} main, ${testCount} test; ${formatBytes(totalBytes)})${breakdown}`,
  );
  const large = scope
    .filter((f) => f.size >= LARGE_FILE_DEBUG_BYTES)
    .sort((a, b) => b.size - a.size || a.path.localeCompare(b.path))
    .slice(0, MAX_LARGEST_FILES_LOGGED);
  if (large.length > 0) {
    const listed = large.map((f) => `${f.path} (${formatBytes(f.size)})`).join(', ');
    log.debug(`largest files in scope: ${listed}`);
  }
}

/** The new-code baseline client: the test's, else an HTTP client when there is a server. */
function baselineClientFor(
  deps: ScanDeps,
  endpoint: ServerEndpoint | null,
  log: Logger,
): NewCodeBaselineClient | null {
  if (deps.baselineClient !== undefined) return deps.baselineClient;
  return endpoint === null ? null : httpBaselineClient(endpoint, log);
}

function projectEnsurer(
  endpoint: ServerEndpoint,
  projectKey: string,
  settings: Settings,
  log: Logger,
): (mainBranchName: string) => Promise<EnsureProjectOutcome> {
  return (mainBranchName) =>
    ensureProject(
      endpoint,
      {
        key: projectKey,
        name: settings.config.project.name,
        mainBranchName,
        organizationKey: settings.config.project.organization,
      },
      log,
    );
}

interface BuildReportInputs {
  settings: Settings;
  flags: ScanFlags;
  projectKey: string;
  endpoint: ServerEndpoint | null;
  analyzers: readonly Analyzer[];
  io: CliIO;
  log: Logger;
  deps: ScanDeps;
  /** The `--sarif` files, read before any request (a bad one is a usage error), and their warnings. */
  external: { captures: SarifCapture[]; warnings: Warnings };
  /** The vulnerability pass's database (vuln plan 3); null when none was chosen. */
  vulnerabilityDb: VulnerabilityDbChoice | null;
  /**
   * The vulnerability database cache inside the checkout (`repositoryCacheDirOf`), or null. It
   * holds the archive, not the project: never a file of the scan nor read by Trivy, whether or not
   * a database was chosen.
   */
  repositoryCacheDir: string | null;
  /** The server's version, for the test protection pass; null when unknown. */
  serverVersion: string | null;
}

function collectSeedWarnings(inputs: BuildReportInputs, versionMode: boolean): Warnings {
  const warnings = new Warnings();
  for (const w of inputs.deps.extraWarnings ?? []) warnings.add(w.code, w.message);
  for (const w of inputs.vulnerabilityDb?.warnings ?? []) warnings.add(w.code, w.message);
  const { config } = inputs.settings;
  if (versionMode && (config.sarif.length > 0 || config.coverage.reports.length > 0)) {
    warnings.add(
      'TAG_SCAN_IGNORES_INPUTS',
      'a tag scan records the dependency list only: --sarif and --coverage files were not read',
    );
  }
  warnings.addAll(inputs.external.warnings.list());
  return warnings;
}

async function analyzeDiscoveredFiles(
  scope: ScopeFile[],
  config: QualorConfig,
  deps: ScanDeps,
  warnings: Warnings,
  log: Logger,
): Promise<AnalyzedFile[]> {
  const parsers = deps.parsers ?? (await loadParsers());
  try {
    return analyzeFiles(scope, {
      parsers,
      warnings,
      log,
      collectUnits: duplicationFilter(config),
      collectImports: importCollector(config.architecture, log),
    });
  } finally {
    if (deps.parsers === undefined) parsers.delete();
  }
}

async function runLicensePass(
  inputs: BuildReportInputs,
  knownPaths: ReadonlySet<string>,
  warnings: Warnings,
): Promise<Awaited<ReturnType<typeof collectDependencies>> | null> {
  if (!inputs.analyzers.some((a) => a.id === 'trivy')) return null;
  const licenses = await collectDependencies({
    root: inputs.settings.root,
    config: inputs.settings.config,
    knownPaths,
    log: inputs.log,
    env: inputs.io.env,
    cacheSkipDir: inputs.repositoryCacheDir,
    ...inputs.deps.licensePass,
  });
  if (licenses !== null) warnings.addAll(licenses.warnings);
  return licenses;
}

async function runGuardWithLogs(
  inputs: BuildReportInputs,
  context: {
    git: Git;
    scm: Awaited<ReturnType<typeof resolveScm>>['scm'];
    files: ScopeFile[];
    captures: readonly SarifCapture[];
    engines: ReturnType<typeof normalizeCaptures>;
    licenses: Awaited<ReturnType<typeof collectDependencies>> | null;
  },
  warnings: Warnings,
): Promise<Awaited<ReturnType<typeof guardPassSafely>>> {
  const engineRows = [
    ...context.engines.engines,
    ...(context.licenses === null ? [] : [context.licenses.engine]),
  ];
  const ranEngines = new Set(engineRows.filter((e) => e.status !== 'skipped').map((e) => e.id));
  // Rulings V36, V40: a switch-off is stated only for an analyzer skipped for its configuration.
  const skippedForConfiguration = new Set(
    context.captures.filter((c) => c.skippedForConfiguration === true).map((c) => c.engineId),
  );
  const guard = await guardPassSafely(inputs.deps.guardPass ?? runGuardPass, {
    git: context.git,
    root: inputs.settings.root,
    scm: context.scm,
    settings: inputs.settings,
    env: inputs.io.env,
    files: context.files,
    ranEngines,
    skippedForConfiguration,
    serverVersion: inputs.serverVersion,
    ...(inputs.deps.parsers !== undefined && { parsers: inputs.deps.parsers }),
  });
  if (guard === null) return null;
  warnings.addAll(guard.warnings);
  // A protection that fails open shows in the CI log, as a failed licence pass does.
  if (guard.engine.status === 'failed' && typeof guard.engine.reason === 'string') {
    inputs.log.warn(guard.engine.reason);
  }
  // A skipped pass switches test protection off for the merge request, so it says so too.
  if (guard.engine.status === 'skipped' && typeof guard.engine.reason === 'string') {
    inputs.log.info(`guard: skipped (${guard.engine.reason})`);
  }
  return guard;
}

function buildGitLabContext(
  captures: readonly SarifCapture[],
  engines: Report['engines'],
  redaction: GitLabRedaction,
): GitLabContext {
  const unavailable = new Set(
    captures.filter((c) => c.unavailable === true).map((c) => c.engineId),
  );
  const isIncomplete = (e: Report['engines'][number]) =>
    e.status === 'failed' || e.status === 'timeout' || unavailable.has(e.id);
  return {
    redaction,
    // The licence and test protection passes put nothing in GitLab's files, so they never mark
    // them incomplete.
    incomplete: engines
      .filter((e) => e.id !== LICENSE_ENGINE_ID && e.id !== GUARD_ENGINE)
      .filter(isIncomplete)
      .map((e) => e.id),
  };
}

/** The scan's analyzers, those without a tool on this machine with the engine bundle's (0.21). */
async function analyzersWithTools(
  { settings, flags, analyzers, io, log, deps }: BuildReportInputs,
  files: readonly ScopeFile[],
): Promise<readonly Analyzer[]> {
  const own = deps.analyzers === undefined ? discoverEngines : null;
  const discover = deps.discoverEngines === undefined ? own : deps.discoverEngines;
  if (discover === null) return analyzers;
  return withEngineBundle(analyzers, {
    root: settings.root,
    config: settings.config,
    files,
    env: io.env,
    offline: flags.offline === true,
    ca: () =>
      trustedDownloadCa({
        ...(flags.caFile !== undefined && { caFile: flags.caFile }),
        env: io.env,
        cwd: io.cwd,
      }),
    log,
    discover,
  });
}

async function buildReport(inputs: BuildReportInputs): Promise<BuiltReport> {
  const { settings, flags, projectKey, endpoint, io, log, deps } = inputs;
  const { root, config } = settings;
  const analysisDate = (deps.now ?? (() => new Date()))();
  // A tag scan is a version: the dependency list only, no analyzer, metric or coverage input.
  const versionMode = scanTag(flags, settings.ci) !== null;
  const warnings = collectSeedWarnings(inputs, versionMode);
  const external = inputs.external.captures;

  const ensureForScan =
    !flags.dryRun && endpoint !== null
      ? projectEnsurer(endpoint, projectKey, settings, log)
      : undefined;
  const baselineClient = baselineClientFor(deps, endpoint, log);
  const git = deps.git ?? createGit(root, io.env);
  const scm = await resolveScm({
    git,
    settings,
    flags,
    baselineClient,
    ...(ensureForScan !== undefined && { ensureProject: ensureForScan }),
    warnings,
    log,
  });

  const cacheDir = inputs.repositoryCacheDir;
  const scope = discoverFiles({
    root,
    config,
    warnings,
    log,
    ...(cacheDir !== null && { leaveOut: [cacheDir] }),
  });
  logDiscoverySummary(scope, log);
  if (versionMode) return buildVersionReport({ ...inputs, scm, scope, warnings, analysisDate });

  const analyzed = await analyzeDiscoveredFiles(scope, config, deps, warnings, log);
  const duplications = detectDuplications(duplicationInputs(analyzed), config.duplication);
  const coverage = await importCoverage({
    root,
    reports: config.coverage.reports,
    files: analyzed.map((a) => ({ path: a.file.path, kind: a.file.kind, lines: a.lines })),
    pathPrefixes: config.coverage.pathPrefixes,
    warnings,
    log,
  });
  const files = analyzed.map((a) => a.file);
  // The scan's scope: a finding (and a lockfile of the licence pass) elsewhere is left out.
  const knownPaths = new Set(files.map((f) => f.path));
  const analyzers = await analyzersWithTools(inputs, files);
  const architecture = await architectureCapture({
    config,
    root,
    git,
    files: analyzed,
    untracked: false,
    timeLimitMs: SCAN_TIME_LIMIT_MS,
    log,
  });
  for (const warning of architecture?.warnings ?? []) log.warn(warning.message);
  const captures = [
    ...(await runAnalyzers(analyzers, {
      root,
      config,
      files,
      log,
      env: io.env,
      dotnet: deps.dotnet ?? null,
      trivyDatabaseDir: inputs.vulnerabilityDb?.dir ?? null,
      trivyCacheSkipDir: cacheDir,
    })),
    ...(architecture === undefined ? [] : [architecture]),
    ...external,
  ];
  const leftOut = await findNotScanned({
    git,
    root,
    config,
    scanned: new Set(scope.map((f) => f.path)),
    log,
  });
  const hidden = leftOut?.hidden ?? new Map<string, string>();
  let redaction: GitLabRedaction = { texts: [], unknown: false };
  const normalized = normalizeCaptures(captures, {
    repoRoot: root,
    readLines: fileLines(root),
    knownPaths,
    secretPaths: new Set(hidden.keys()),
    log,
    onSecrets: (texts, unknown) => {
      redaction = { texts, unknown };
    },
  });
  warnings.addAll(normalized.warnings);
  const { engines, files: secretFiles } = listSecretFiles(normalized, {
    root,
    config,
    hidden,
    warnings,
    log,
  });
  // Spec §1: the licence pass, after the analyzers, wherever Trivy runs. Its failure or timeout
  // is a warning and no inventory; the vulnerability findings above are unaffected.
  const licenses = await runLicensePass(inputs, knownPaths, warnings);
  const dependencyIgnores = readDependencyIgnores(settings, warnings);
  // Test protection (R1): after the analyzers, so it knows which ones ran. It never fails the scan.
  const guard = await runGuardWithLogs(
    inputs,
    { git, scm: scm.scm, files, captures, engines, licenses },
    warnings,
  );

  const extraEngines = [
    ...(licenses === null ? [] : [licenses.engine]),
    ...(guard === null ? [] : [guard.engine]),
  ];
  const report = validateReport(
    scrubRuleIds(
      scrubSecretValues(
        assembleReport({
          config,
          projectKey,
          scm,
          analysisDate,
          files: [...analyzed, ...secretFiles].sort((a, b) =>
            compareCodeUnits(a.file.path, b.file.path),
          ),
          coverage,
          duplications,
          engines: {
            ...engines,
            engines: [...engines.engines, ...extraEngines],
            findings: [...engines.findings, ...maskGuardFindings(guard?.findings ?? [], redaction)],
          },
          warnings,
          ...(licenses?.entries !== undefined && { dependencies: licenses.entries }),
          ...(dependencyIgnores !== undefined && { dependencyIgnores }),
          ...(leftOut !== undefined && { notScanned: leftOut.report }),
        }),
        [settings.token],
      ),
      redaction.texts,
    ),
  );
  return {
    report,
    failed: requiredFailures(captures, report.engines),
    gitlab: buildGitLabContext(captures, report.engines, redaction),
    analyzers,
  };
}

/**
 * scm.md §9: GitLab's report files, from the final report (redacted and scrubbed), written before
 * the upload so they exist whatever the gate says (the CI component keeps them `when: always`).
 * Ruling G6: when an engine did not complete, the Code Quality file is not written (GitLab would
 * show that engine's findings as fixed) and the SAST and Dependency Scanning scans are a
 * `failure`. A file that cannot be
 * written now (the path was checked before the scan) is a warning: the analysis still uploads.
 */
async function writeGitLabReports(
  flags: ScanFlags,
  report: Report,
  gitlab: GitLabContext,
  io: CliIO,
  log: Logger,
  now: () => Date,
): Promise<void> {
  const incomplete = gitlab.incomplete.join(', ');
  const attempt = async (flag: string, write: () => Promise<void>) => {
    try {
      await write();
    } catch (err) {
      if (!(err instanceof CliError)) throw err;
      log.warn(`${err.message}; the analysis goes on without it`);
    }
  };
  const written = (flag: string, what: string, w: WrittenReport) => {
    log.info(`wrote ${w.target} (${w.kept} ${what})`);
    if (w.dropped > 0) {
      log.warn(
        `--${flag}: ${w.dropped} of ${w.kept + w.dropped} ${what} left out: the file is capped at ${MAX_GITLAB_REPORT_BYTES} bytes`,
      );
    }
  };
  const codeQualityFile = flags.gitlabCodeQuality;
  if (codeQualityFile !== undefined) {
    const flag = 'gitlab-code-quality';
    if (gitlab.incomplete.length > 0) {
      log.warn(
        `--${flag}: not written, because not every analyzer completed (${incomplete}): GitLab would show their findings as fixed`,
      );
    } else {
      await attempt(flag, async () => {
        const w = await writeGitLabReport(
          flag,
          io.cwd,
          codeQualityFile,
          codeQualityReport(report, gitlab.redaction),
          (kept) => kept,
        );
        written(flag, 'Code Quality entries', w);
      });
    }
  }
  const sastFile = flags.gitlabSast;
  if (sastFile !== undefined) {
    const flag = 'gitlab-sast';
    if (gitlab.incomplete.length > 0) {
      log.warn(
        `--${flag}: the scan is marked failed, because not every analyzer completed (${incomplete})`,
      );
    }
    await attempt(flag, async () => {
      const sast = sastReport(
        report,
        { start: new Date(report.analysisDate), end: now() },
        { redaction: gitlab.redaction, incomplete: gitlab.incomplete },
      );
      const w = await writeGitLabReport(
        flag,
        io.cwd,
        sastFile,
        sast.vulnerabilities,
        (vulnerabilities) => ({ ...sast, vulnerabilities }),
      );
      written(flag, 'SAST vulnerabilities', w);
    });
  }
  const dependencyFile = flags.gitlabDependencyScanning;
  if (dependencyFile !== undefined) {
    const flag = 'gitlab-dependency-scanning';
    if (gitlab.incomplete.length > 0) {
      log.warn(
        `--${flag}: the scan is marked failed, because not every analyzer completed (${incomplete})`,
      );
    }
    const unnamed = unnamedDependencyFindings(report);
    if (unnamed > 0) {
      log.warn(
        `--${flag}: the scan is marked failed, because ${unnamed} dependency finding(s) have no package: GitLab would take them as fixed`,
      );
    }
    await attempt(flag, async () => {
      const ds = dependencyScanningReport(
        report,
        { start: new Date(report.analysisDate), end: now() },
        { redaction: gitlab.redaction, incomplete: gitlab.incomplete },
      );
      const w = await writeGitLabReport(
        flag,
        io.cwd,
        dependencyFile,
        ds.vulnerabilities,
        (vulnerabilities) => ({ ...ds, vulnerabilities }),
      );
      written(flag, 'Dependency Scanning vulnerabilities', w);
    });
  }
}

function summary(report: Report): string {
  return (
    `${report.files.length} files, ${report.findings.length} findings, ` +
    `${report.duplications.length} duplications, new code ${report.scm.baseline.status}`
  );
}

interface ReviewSnapshotOptions {
  endpoint: ServerEndpoint;
  settings: Settings;
  projectKey: string;
  /** The analysis of the report just uploaded. */
  analysisId: string;
  /** The report uploaded: its merge request (CI's, or the one `--mr` names) and engine records. */
  report: Report;
  /** The secrets the scan's analyzers found, or that they are unknown. */
  redaction: GitLabRedaction;
  /** The scan's analyzers: its secret engine scans the merge base's files too (ruling R13). */
  analyzers: readonly Analyzer[];
  /** The engines that did not complete, ruling G6's list (`BuiltReport.gitlab.incomplete`). */
  incomplete: readonly string[];
  /** The CLI's environment, as the scan's analyzers had it (`GITLEAKS_CONFIG`). */
  env: CliIO['env'];
  log: Logger;
  deps: ScanDeps;
}

const SNAPSHOT_TOO_SLOW =
  'AI review: building the repository snapshot took longer than 10 minutes, so none is sent';

/** An engine whose findings are secrets the report masks (its mapping's `redactRegion`). */
function redactsSecrets(engineId: string): boolean {
  const redact = engineMapping(engineId)?.redactRegion;
  return redact !== undefined && redact !== false;
}

/**
 * Whether `analyzers.semgrep.configs` names nothing but the image's own `qualor-default`: no rule
 * file of the user's. Read from the scan's configuration, not from the engine's reason text.
 */
const semgrepOnDefaults = (config: QualorConfig): boolean =>
  config.analyzers.semgrep.configs.every((entry) => entry === 'qualor-default');

/**
 * Review Focus 2: the scan's secret scans that did not complete, read from the report's engine
 * records (`engines`), the analyzers the scan ran and `incomplete`, ruling G6's list (`buildReport`:
 * failed, timed out, or unavailable, the tool could not run here). Every engine whose findings are
 * secrets the report masks (Gitleaks, and the secret rules of Semgrep and of Qualor's rules) that
 * qualor.yml does not switch off must have looked at the files. In order:
 * - no record at all: unknown, so not complete;
 * - `ok`: complete;
 * - failed or timed out: not complete, whatever the list says;
 * - skipped: it scanned nothing, which is complete only when there was nothing to scan.
 *   - Gitleaks: never. It has something to scan in every repository, and its only skip is a
 *     `configFile` that does not exist or is not a regular file.
 *   - an engine in the list: its tool could not run here.
 *   - Semgrep whose configs name anything but `qualor-default`: the rule files the configuration
 *     names never ran (a path that does not exist). Semgrep on its defaults ran nothing because
 *     the scanner image ships no rule file: nothing to run.
 *   - Qualor's rules without their pack or without a file of their languages: nothing to run.
 * - ok, but with a `SEMGREP_CONFIG_MISSING` report warning (`warnings`): it ran the rule files that
 *   exist, and a file the configuration names did not, so its secret rules may be missing.
 */
export function incompleteSecretScans(
  analyzers: readonly Pick<Analyzer, 'id'>[],
  engines: readonly Pick<Report['engines'][number], 'id' | 'status'>[],
  config: QualorConfig,
  incomplete: readonly string[],
  warnings: readonly { code: string }[] = [],
): string[] {
  const missingConfig = warnings.some((w) => w.code === 'SEMGREP_CONFIG_MISSING');
  const status = new Map(engines.map((e) => [e.id, e.status]));
  const unavailable = new Set(incomplete);
  const unfinished = (id: string): boolean => {
    const recorded = status.get(id);
    if (recorded === undefined) return true;
    if (recorded === 'ok') return id === 'semgrep' && missingConfig;
    if (recorded !== 'skipped') return true;
    if (id === SECRET_ENGINE || unavailable.has(id)) return true;
    return id === 'semgrep' && !semgrepOnDefaults(config);
  };
  return analyzers
    .filter((a) => redactsSecrets(a.id) && config.analyzers[a.id].enabled !== false)
    .filter((a) => unfinished(a.id))
    .map((a) => a.id);
}

/** What CI lacks when it does not name the merge request's head commit, for the warning. */
export function unnamedHead(ci: Settings['ci']): string {
  switch (ci.provider) {
    case 'github':
    case 'forgejo':
      return "the event's pull_request.head.sha is not a commit id";
    case 'gitlab':
    case 'none': {
      // Outside CI (--mr flags) the warning keeps GitLab's wording, as it always did.
      const merged = ci.gitlab?.mergeRequestEventType;
      return merged === 'merged_result' || merged === 'merge_train'
        ? `CI_MERGE_REQUEST_SOURCE_BRANCH_SHA is not a commit id in this ${merged.replace('_', ' ')} pipeline`
        : 'CI_COMMIT_SHA is not a commit id';
    }
    case 'azure':
      return 'SYSTEM_PULLREQUEST_SOURCECOMMITID is not a commit id and the merge commit has no second parent';
    default:
      return assertNever(ci.provider, 'CI provider');
  }
}

/** Why the snapshot could not be built, for its warning. */
function unavailableText(
  reason: Extract<BuiltSnapshot, { kind: 'unavailable' }>['reason'],
  o: { headSha: string; targetBranch: string; autoFetch: boolean },
): string {
  switch (reason) {
    case 'head_missing':
      return o.autoFetch
        ? `the merge request's head commit ${o.headSha} is not in the clone and could not be fetched (a checkout with more history, a larger fetch-depth, has it)`
        : `the merge request's head commit ${o.headSha} is not in the clone (scm.autoFetch is false)`;
    case 'no_merge_base':
      return `the merge request's head and origin/${o.targetBranch} have no common commit in this clone`;
    case 'too_large':
      return "the merge request's changes alone are over the server's snapshot limits";
    case 'head_unscanned':
      return 'the head files that differ from the scanned checkout could not be scanned';
  }
}

/**
 * The snapshot of `s.mr`, built in `s.tempRoot` and uploaded, then removed whatever happens. Its
 * warnings are those of `sendReviewSnapshot`; it throws on a git, disk or network failure, and
 * SnapshotTooSlow when the snapshot is not built by `s.deadline`: git and the merge base's secret
 * scan stop there (the snapshot is not built at all, or not sent).
 */
async function buildAndUpload(
  o: ReviewSnapshotOptions,
  s: {
    mr: CiMergeRequest & { headSha: string };
    context: ReviewContext;
    secrets: readonly string[];
    tempRoot: string;
    deadline: SnapshotDeadline;
  },
): Promise<void> {
  const { settings, log } = o;
  const { mr, tempRoot, deadline } = s;
  // One directory for git and the secret engine, the scan root: the merge base's files are laid
  // out from git's working directory, and the head scan's paths, which the engine's path rules
  // and allowlists match, are the analyzers' root's.
  const root = settings.root;
  const policy = fetchPolicy(settings);
  let built: BuiltSnapshot;
  try {
    built = await buildReviewSnapshot({
      git: deadline.git(o.deps.git ?? createGit(root, o.env)),
      config: settings.config,
      headSha: mr.headSha,
      targetBranch: mr.targetBranch,
      sinceSha: s.context.lastReviewedCommit,
      mergeRequest: { id: mr.id, title: mr.title, description: mr.description },
      secrets: s.secrets,
      // The analyzers scanned the working tree: the head's files it does not hold as the head
      // does (a merge commit checked out, a file a CI step edited) are scanned again (ruling R14).
      secretsFrom: 'working-tree',
      baseSecrets: baseSecretScan({
        analyzers: o.analyzers,
        root,
        config: settings.config,
        env: o.env,
        log,
        tempRoot,
        deadline,
      }),
      limits: s.context.limits,
      policy,
      log,
      tempRoot,
    });
  } catch (err) {
    // A failure past the deadline came of it (a call it cut, or one it refused): it is the reason.
    if (deadline.passed) throw new SnapshotTooSlow();
    throw err;
  }
  // Whatever the build came to, it came too late: nothing is sent.
  if (deadline.passed) {
    if (built.kind === 'built') await built.cleanup();
    throw new SnapshotTooSlow();
  }
  if (built.kind === 'unavailable') {
    const why = unavailableText(built.reason, {
      headSha: mr.headSha,
      targetBranch: mr.targetBranch,
      autoFetch: policy.autoFetch,
    });
    log.warn(`AI review: no snapshot sent, ${why}`);
    return;
  }
  try {
    log.info(
      `AI review: uploading the repository snapshot (${built.files} files, ${built.size} bytes gzipped, ${built.redactions} secrets masked${built.partial ? "; partial: the server's limits left files out" : ''})`,
    );
    const outcome = await uploadReviewSnapshot(
      o.endpoint,
      { analysisId: o.analysisId, projectKey: o.projectKey, file: built.file, size: built.size },
      { log, ...(o.deps.wait !== undefined && { wait: o.deps.wait }) },
    );
    if (outcome === 'uploaded') log.info('AI review: repository snapshot uploaded');
  } finally {
    await built.cleanup();
  }
}

/**
 * AI review (6I-2): the merge request's repository snapshot, after its report, when the server
 * says AI review runs for the project. The snapshot is built with the scan's own configuration,
 * analyzers and secrets (the token among them), the merge base's files scanned by the same secret
 * engine from the same root (ruling R13), and is always removed afterwards (on Ctrl+C or a
 * cancelled job too). A scan that exits 3 sends none (`runScan` returns first). No snapshot goes
 * when a secret scan of the scan did not complete or its output could not be read (Review Focus
 * 2; one qualor.yml switches off is the user's choice, said once), or when the merge request's
 * head is unknown or not in the clone (ruling R12); each of those, a snapshot that cannot be
 * built, a refused upload (said by `uploadReviewSnapshot`) and any failure is one warning. A
 * snapshot not built within ten minutes of the path's start is not sent either (6I-3): git stops
 * at the deadline, and one warning says so. It never throws and never decides the exit code.
 * Nothing it logs holds a secret, the token or snapshot content.
 */
async function sendReviewSnapshot(o: ReviewSnapshotOptions): Promise<void> {
  const { settings, log } = o;
  const mr = settings.ci.mergeRequest;
  if (mr === null) return;
  const token = settings.token;
  const secrets = [...o.redaction.texts, ...(token === null || token === '' ? [] : [token])];
  const deadline = new SnapshotDeadline(o.deps.clock ?? Date.now);
  try {
    const context = await fetchReviewContext(
      o.endpoint,
      { projectKey: o.projectKey, mergeRequest: mr.id },
      log,
    );
    if (context === null) return;
    if (!context.review) {
      log.info(
        `AI review is off for this project (${context.reason ?? 'no reason given'}), so no repository snapshot is sent`,
      );
      return;
    }
    // The snapshot is of the merge request CI runs for (its head, title and description): never
    // sent with the analysis of another one.
    const reported = o.report.scm.mergeRequest;
    if (reported?.id !== mr.id || reported.targetBranch !== mr.targetBranch) {
      log.warn(
        'AI review: no snapshot sent, --mr and --mr-target name another merge request than the one CI runs for',
      );
      return;
    }
    // The secrets the scan found are unknown: none of them could be masked.
    if (o.redaction.unknown) {
      log.warn("AI review: no snapshot sent, the secret scan's output could not be read");
      return;
    }
    const incomplete = incompleteSecretScans(
      o.analyzers,
      o.report.engines,
      settings.config,
      o.incomplete,
      o.report.warnings,
    );
    if (incomplete.length > 0) {
      log.warn(
        `AI review: no snapshot sent, the secret scan (${incomplete.join(', ')}) did not complete`,
      );
      return;
    }
    if (mr.headSha === null) {
      log.warn(
        `AI review: no snapshot sent, the merge request's head commit is unknown (${unnamedHead(settings.ci)})`,
      );
      return;
    }
    // Switched off by the user: the shared patterns, and the secrets the other analyzers found,
    // mask the snapshot (and no line the merge request removes is sent, ruling R13).
    if (
      o.analyzers.some((a) => a.id === SECRET_ENGINE) &&
      settings.config.analyzers[SECRET_ENGINE].enabled === false
    ) {
      log.info(
        'AI review: the secret scan is off in qualor.yml; only built-in patterns mask secrets in the snapshot',
      );
    }
    const head = { ...mr, headSha: mr.headSha };
    // Everything the snapshot writes goes below one private directory, which Ctrl+C or a cancelled
    // job removes too: the snapshot holds the repository's code.
    await withEmergencyCleanup(log, async () => {
      const dir = createWorkDir('review', o.deps.reviewTempRoot);
      try {
        await buildAndUpload(o, { mr: head, context, secrets, tempRoot: dir, deadline });
      } finally {
        releaseWorkDir(dir, log);
      }
    });
  } catch (err) {
    if (err instanceof SnapshotTooSlow) {
      log.warn(SNAPSHOT_TOO_SLOW);
      return;
    }
    // A git, disk or network failure: its text masked like the snapshot, made safe for a terminal.
    const text = err instanceof Error ? err.message : String(err);
    log.warn(
      `AI review: no snapshot sent: ${clean(maskSecrets(text, prepareSecrets(secrets)).text)}`,
    );
  }
}

/** What `qualor scan` settles before any git, tool or network call. */
interface PreparedScan {
  settings: Settings;
  analyzers: readonly Analyzer[];
  /** The tag of a tag scan (a version), else null. */
  tag: string | null;
  endpoint: ServerEndpoint | null;
  projectKey: string;
}

/** A tag scan: the CI tag, Trivy (it records the dependency list) and the version label. */
function checkTagScan(flags: ScanFlags, settings: Settings, tag: string | null): void {
  // The tag of a tag pipeline is CI's; `--tag` was checked with the arguments.
  if (tag !== null && flags.tag === undefined) checkCiTag(tag);
  if (tag !== null && settings.config.analyzers.trivy.enabled === false) {
    throw new CliError(
      EXIT.USAGE,
      'A tag scan records the dependency list and needs Trivy (analyzers.trivy.enabled)',
    );
  }
  if (tag !== null) checkVersionLabel(versionLabel(settings.config.project.version, tag));
}

/**
 * A configuration error of an enabled analyzer stops the scan before any git, tool or network
 * call (ruling V4: a PMD ruleset that references a URL).
 */
function checkAnalyzerConfigs(
  analyzers: readonly Analyzer[],
  settings: Settings,
  env: CliIO['env'],
): void {
  for (const analyzer of analyzers) {
    if (settings.config.analyzers[analyzer.id].enabled === false) continue;
    const problem = analyzer.checkConfig?.(settings.root, settings.config, env) ?? null;
    if (problem !== null) throw new CliError(EXIT.USAGE, `analyzers.${analyzer.id}: ${problem}`);
  }
}

/** scm.md §9: a report file that cannot be written is a usage error before any work. */
function checkGitLabReportPaths(flags: ScanFlags, cwd: string): void {
  if (flags.gitlabCodeQuality !== undefined) {
    checkReportPath('gitlab-code-quality', cwd, flags.gitlabCodeQuality);
  }
  if (flags.gitlabSast !== undefined) checkReportPath('gitlab-sast', cwd, flags.gitlabSast);
  if (flags.gitlabDependencyScanning !== undefined) {
    checkReportPath('gitlab-dependency-scanning', cwd, flags.gitlabDependencyScanning);
  }
}

/** The settings and every usage check of `qualor scan`, in order, before any work (exit 2). */
function prepareScan(flags: ScanFlags, io: CliIO, log: Logger, deps: ScanDeps): PreparedScan {
  const settings = loadSettings({ cwd: io.cwd, env: io.env, flags, log });
  const analyzers = deps.analyzers ?? builtinAnalyzers();
  const tag = scanTag(flags, settings.ci);
  checkTagScan(flags, settings, tag);
  // A tag scan runs no analyzer but Trivy's inventory pass, whose `.trivyignore` and cache guards
  // are the trivy analyzer's.
  checkAnalyzerConfigs(
    tag === null ? analyzers : analyzers.filter((a) => a.id === 'trivy'),
    settings,
    io.env,
  );
  if (flags.dryRun && flags.output === undefined) {
    throw new CliError(EXIT.USAGE, '--dry-run needs --output FILE');
  }
  checkGitLabReportPaths(flags, io.cwd);
  if (!flags.dryRun) requireServer(settings, { offerDryRun: true });
  // Ruling V8 and the server settings (URL shape, token, CA file) exit 2 before any request;
  // under --dry-run a repo-chosen URL only warns and nothing is sent.
  const found = serverEndpoint(settings, { upload: !flags.dryRun, log, env: io.env });
  // The upload's proxy settings (ruling V9) come from the environment the CLI was given.
  const endpoint = found === null ? null : { ...found, env: io.env };
  const projectKey = settings.config.project.key;
  if (projectKey === undefined || projectKey === '') {
    throw new CliError(
      EXIT.USAGE,
      'no project key: set project.key, QUALOR_PROJECT_KEY or --project-key (in CI it defaults to the project path)',
    );
  }
  return { settings, analyzers, tag, endpoint, projectKey };
}

/**
 * Fail fast on a bad --sarif file: a usage error comes before any git or network call, and
 * before the vulnerability database is downloaded (ruling R6). A tag scan reads none.
 */
function readExternalSarif(
  settings: Settings,
  tag: string | null,
): { captures: SarifCapture[]; warnings: Warnings } {
  const sarifWarnings = new Warnings();
  return {
    captures:
      tag === null
        ? loadExternalSarif(settings.config.sarif, {
            root: settings.root,
            warnings: sarifWarnings,
          })
        : [],
    warnings: sarifWarnings,
  };
}

/** The server's version, asked when a scan starts (null without a server, or when tests say so). */
async function askServerVersion(
  endpoint: ServerEndpoint | null,
  deps: ScanDeps,
  log: Logger,
): Promise<string | null> {
  if (endpoint === null || deps.serverVersion === null) return null;
  return (deps.serverVersion ?? checkServerVersion)(endpoint, log);
}

/**
 * Builds the report. Vuln plan 3: the vulnerability pass's database is chosen before it runs. A
 * tag scan has no vulnerability pass, and --dry-run asks the server for nothing new (Review Focus
 * 3). Its private copy lives until the analyzers are done: Ctrl+C or a cancelled job removes it at
 * any point in between, like the AI review's snapshot.
 */
async function buildScanReport(
  flags: ScanFlags,
  io: CliIO,
  log: Logger,
  deps: ScanDeps,
  scan: PreparedScan & { external: { captures: SarifCapture[]; warnings: Warnings } },
  serverVersion: string | null,
): Promise<BuiltReport> {
  const { settings, analyzers, tag, endpoint, projectKey, external } = scan;
  // Left out of every scan, also one that chooses no database (Trivy off, a tag scan).
  const repositoryCacheDir = repositoryCacheDirOf(settings.root, io.env);
  const build = (vulnerabilityDb: VulnerabilityDbChoice | null) =>
    buildReport({
      settings,
      flags,
      projectKey,
      endpoint,
      analyzers,
      io,
      log,
      deps,
      external,
      vulnerabilityDb,
      repositoryCacheDir,
      serverVersion,
    });
  const choose = deps.vulnerabilityDb === undefined ? resolveVulnerabilityDb : deps.vulnerabilityDb;
  if (choose === null || tag !== null || !trivyRuns(analyzers, settings, io.env, deps, log)) {
    return build(null);
  }
  return withEmergencyCleanup(log, async () => {
    const vulnerabilityDb = await choose({
      endpoint: flags.dryRun ? null : endpoint,
      root: settings.root,
      env: io.env,
      log,
      now: deps.now ?? (() => new Date()),
    });
    for (const w of vulnerabilityDb.warnings) log.warn(w.message);
    try {
      return await build(vulnerabilityDb);
    } finally {
      await vulnerabilityDb.cleanup();
    }
  });
}

/** The test seams of the gate poll: its pauses and its clock. */
function pollSeams(deps: ScanDeps): Pick<WaitOptions, 'wait' | 'now'> {
  return {
    ...(deps.wait !== undefined && { wait: deps.wait }),
    ...(deps.clock !== undefined && { now: deps.clock }),
  };
}

/** A version has no issues and no gate: the exit code is the upload's and the processing's. */
async function finishVersion(
  endpoint: ServerEndpoint,
  analysisId: string,
  label: string,
  settings: Settings,
  log: Logger,
  deps: ScanDeps,
): Promise<ExitCode> {
  if (!settings.config.gate.wait) {
    log.info('not waiting for the analysis (gate.wait is false)');
    return EXIT.OK;
  }
  const analysis = await waitForAnalysis(endpoint, analysisId, {
    timeoutMs: settings.config.gate.timeoutSeconds * 1000,
    log,
    version: label,
    ...pollSeams(deps),
  });
  const outcome = versionExitCode(analysis, label);
  if (outcome.code === EXIT.OK) log.info(outcome.message);
  else log.error(outcome.message);
  return outcome.code;
}

/** With `gate.wait`, the gate verdict, printed, becomes the exit code (ruling E6). */
async function finishGate(
  endpoint: ServerEndpoint,
  analysisId: string,
  settings: Settings,
  log: Logger,
  deps: ScanDeps,
): Promise<ExitCode> {
  const { gate } = settings.config;
  if (!gate.wait) {
    log.info('not waiting for the quality gate (gate.wait is false)');
    return EXIT.OK;
  }
  const analysis = await waitForAnalysis(endpoint, analysisId, {
    timeoutMs: gate.timeoutSeconds * 1000,
    log,
    ...pollSeams(deps),
  });
  const code = gateExitCode(analysis, gate.failOnError);
  for (const line of describeGate(analysis)) {
    if (code === EXIT.OK) log.info(line);
    else log.error(line);
  }
  return code;
}

/** An Azure pull request build the pipeline did not name the head of: the merge commit's second parent. */
async function withAzureHead(
  prepared: PreparedScan,
  io: CliIO,
  deps: ScanDeps,
): Promise<PreparedScan> {
  const { settings } = prepared;
  const ci = await azureHead(deps.git ?? createGit(settings.root, io.env), settings.ci);
  return ci === settings.ci ? prepared : { ...prepared, settings: { ...settings, ci } };
}

/**
 * `qualor scan` (config.md §5, §7). With `--dry-run` the report is written to `--output`.
 * Otherwise it is uploaded (ruling E5), and with `gate.wait` the gate verdict becomes the exit
 * code (ruling E6); a required analyzer failure uploads and then exits 3 at once (ruling E3).
 */
export async function runScan(
  flags: ScanFlags,
  io: CliIO,
  log: Logger,
  deps: ScanDeps = {},
): Promise<ExitCode> {
  log.info(`qualor ${VERSION} (${platformId()})`);
  const prepared = await withAzureHead(prepareScan(flags, io, log, deps), io, deps);
  const { settings, tag, endpoint, projectKey } = prepared;
  const external = readExternalSarif(settings, tag);
  const serverVersion = await askServerVersion(endpoint, deps, log);
  const { report, failed, gitlab, analyzers } = await buildScanReport(
    flags,
    io,
    log,
    deps,
    { ...prepared, external },
    serverVersion,
  );
  const failedRequired = (): ExitCode => {
    log.error(`required analyzers failed: ${failed.join(', ')}`);
    return EXIT.ANALYZER_FAILED;
  };
  await writeGitLabReports(flags, report, gitlab, io, log, deps.now ?? (() => new Date()));

  if (flags.dryRun) {
    const outPath = path.resolve(io.cwd, flags.output ?? '');
    const bytes = await writeReport(report, outPath);
    log.info(`wrote ${outPath} (${bytes} bytes): ${summary(report)}`);
    return failed.length > 0 ? failedRequired() : EXIT.OK;
  }

  if (endpoint === null) throw new Error('internal error: requireServer passed without a server');
  // Spec §13: a tag scan never fails a release pipeline because the server predates versions.
  if (tag !== null && !serverRecordsVersions(serverVersion)) {
    log.warn(
      'The server is older than 0.15 and cannot record versions; upgrade the server to record releases',
    );
    return EXIT.OK;
  }
  const ensureForUpload = projectEnsurer(endpoint, projectKey, settings, log);
  const { analysisId } = await withPrivateReportFile(report, ({ file, size }) => {
    log.info(`uploading the report (${size} bytes gzipped): ${summary(report)}`);
    return withAutoCreate(
      () =>
        uploadReport(
          endpoint,
          { projectKey, file, size },
          { log, ...(deps.wait !== undefined && { wait: deps.wait }) },
        ),
      () => ensureForUpload(report.scm.mainBranch),
    );
  });
  log.info(`analysis ${analysisId} queued on ${new URL(endpoint.url).origin}`);
  // Ruling E3: the report is uploaded (the failed engine is recorded and its issues stay open,
  // server ruling T2), but the gate is not awaited: exit 3 wins. No AI review snapshot either: the
  // scan's results, the secrets it masks among them, may be incomplete.
  if (failed.length > 0) return failedRequired();
  if (report.scm.tag !== undefined && report.scm.tag !== null) {
    const label = versionLabel(report.project.version, report.scm.tag);
    return finishVersion(endpoint, analysisId, label, settings, log, deps);
  }
  if (settings.ci.mergeRequest !== null) {
    await sendReviewSnapshot({
      endpoint,
      settings,
      projectKey,
      analysisId,
      report,
      redaction: gitlab.redaction,
      analyzers,
      incomplete: gitlab.incomplete,
      env: io.env,
      log,
      deps,
    });
  }
  return finishGate(endpoint, analysisId, settings, log, deps);
}
