import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  compareCodeUnits,
  engineMapping,
  goVersionSupported,
  gosecVersionSupported,
  cppcheckVersionSupported,
  parseConfig,
  PHPSTAN_VERSION,
  splitSourceLines,
  staticcheckVersionSupported,
  swiftlintVersionSupported,
  type NormalizeWarning,
  type Quality,
  type QualorConfig,
  type QualorConfigInput,
  type ReportEngine,
  type ReportFinding,
} from '@qualor/shared';
import { parse } from 'yaml';
import { describe, expect } from 'vitest';
import { findRepoBinary, resolveBinary } from '../src/analyzers/binary';
import { DEFAULT_DETEKT_JAR } from '../src/analyzers/detekt';
import { DEFAULT_QUALOR_RULES_DIR, loadQualorPack, type QualorPack } from '../src/analyzers/qualor';
import { findsecbugsPlugin, spotbugsHome } from '../src/analyzers/spotbugs';
import { DEFAULT_PHPSTAN_PHAR, parsePhpstanVersion } from '../src/analyzers/phpstan';
import {
  DEFAULT_GO_DIR,
  parseGosecVersion,
  parseGoVersion,
  parseStaticcheckVersion,
} from '../src/analyzers/golang';
import { fileLines, normalizeCaptures, type NormalizedEngines } from '../src/analyzers/normalize';
import type { ProcessResult } from '../src/analyzers/process';
import { runAnalyzers } from '../src/analyzers/runner';
import type { Analyzer, AnalyzerContext, ExecOptions, SarifCapture } from '../src/analyzers/types';
import { discoverFiles, type ScopeFile } from '../src/discovery/discover';
import { createLogger, silentLogger, type Logger } from '../src/log';
import { ENGINE_BINARIES } from '../src/lsp/analyze-file';
import { Warnings } from '../src/warnings';
import { FIXTURES_DIR, loadFixture } from './fixtures';
import { qualorRulesPins } from './install-pins';
import { writeTree } from './tmp';

const here = path.dirname(fileURLToPath(import.meta.url));
/** Recorded real tool output that is not SARIF, or SARIF only the CLI tests use. */
export const ANALYZER_OUTPUT_DIR = path.join(here, 'analyzer-output');
/** The real SARIF samples of Phase 0 (rebased to `file:///fixture-root`), shared with the golden tests. */
export const SARIF_SAMPLES_DIR = path.resolve(here, '../../packages/shared/test/sarif-samples');

export function recorded(name: string): unknown {
  return JSON.parse(readFileSync(path.join(ANALYZER_OUTPUT_DIR, name), 'utf8')) as unknown;
}

export function sarifSample(engineId: string): unknown {
  return JSON.parse(
    readFileSync(path.join(SARIF_SAMPLES_DIR, `${engineId}.sarif`), 'utf8'),
  ) as unknown;
}

/**
 * Ruling T4 of plan 1B, extended by plan 1D: a test that needs a real analyzer binary runs where
 * the binary is installed and skips elsewhere (a Windows laptop), but CI sets
 * `QUALOR_REQUIRE_ANALYZERS=1`, which makes it run, and fail, when the tool is missing.
 */
export const REQUIRE_ANALYZERS = requireAnalyzers(process.env['QUALOR_REQUIRE_ANALYZERS']);

/** Only `1` turns the gate on; any other non-empty value is a typo worth a warning, not a skip. */
export function requireAnalyzers(
  value: string | undefined,
  warn: (message: string) => void = console.warn,
): boolean {
  if (value !== undefined && value !== '' && value !== '1') {
    warn(`QUALOR_REQUIRE_ANALYZERS=${value} is ignored: set it to 1 to require the analyzers`);
  }
  return value === '1';
}

export function toolInstalled(name: string): boolean {
  return resolveBinary(name, { root: process.cwd(), env: process.env }) !== null;
}

/** `describe` that runs when every tool of every group (any one of a group) is installed. */
export function describeWithTools(
  groups: readonly (string | readonly string[])[],
): typeof describe {
  const ok = groups.every((g) => (typeof g === 'string' ? [g] : g).some(toolInstalled));
  return describe.runIf(REQUIRE_ANALYZERS || ok) as typeof describe;
}

/**
 * Plan 8E: real detekt needs its jar (tools/analyzers/install.sh, which both CIs' test jobs run)
 * and java; `QUALOR_REQUIRE_ANALYZERS=1` makes it run, and fail, when either is missing.
 */
export function describeWithDetekt(): typeof describe {
  const ok = existsSync(DEFAULT_DETEKT_JAR) && toolInstalled('java');
  return describe.runIf(REQUIRE_ANALYZERS || ok) as typeof describe;
}

/** Plan 6A: the FindSecBugs jar in the SpotBugs home the CLI would run, or null. */
export function installedFindsecbugs(): { jar: string; version: string } | null {
  const launcher = resolveBinary('spotbugs', { root: process.cwd(), env: process.env });
  const install = launcher === null ? null : spotbugsHome(launcher);
  return install === null ? null : findsecbugsPlugin(install.home);
}

/** Plan 6A: real FindSecBugs needs SpotBugs with the plugin, java and javac; CI requires them. */
export function describeWithFindsecbugs(): typeof describe {
  const ok = installedFindsecbugs() !== null && toolInstalled('java') && toolInstalled('javac');
  return describe.runIf(REQUIRE_ANALYZERS || ok) as typeof describe;
}

/**
 * Plan 9A: real PHPStan needs its phar (tools/analyzers/install.sh, which both CIs' test jobs run)
 * and php; `QUALOR_REQUIRE_ANALYZERS=1` makes it run, and fail, when either is missing. Elsewhere
 * it runs only when the phar is the pinned `PHPSTAN_VERSION` (Task 9: the expected findings are
 * those of that version), so a phar of another version skips these tests instead of failing them.
 */
export function describeWithPhpstan(): typeof describe {
  return describe.runIf(REQUIRE_ANALYZERS || phpstanPinnedInstalled()) as typeof describe;
}

function phpstanPinnedInstalled(): boolean {
  if (!existsSync(DEFAULT_PHPSTAN_PHAR)) return false;
  const php = resolveBinary('php', { root: process.cwd(), env: process.env });
  if (php === null) return false;
  const r = spawnSync(php, [DEFAULT_PHPSTAN_PHAR, '--version'], {
    encoding: 'utf8',
    timeout: 60_000,
    cwd: os.tmpdir(),
  });
  return r.status === 0 && parsePhpstanVersion(r.stdout ?? '') === PHPSTAN_VERSION;
}

/**
 * Plan 8F: real SwiftLint runs under `QUALOR_REQUIRE_ANALYZERS=1` (it then fails when missing), or
 * when the resolved `swiftlint version` is of the supported minor (ruling F18), so a Homebrew
 * SwiftLint of another version on a developer machine skips these tests instead of failing them.
 */
export function describeWithSwiftlint(): typeof describe {
  const ok = swiftlintInstalledSupported();
  return describe.runIf(REQUIRE_ANALYZERS || ok) as typeof describe;
}

function swiftlintInstalledSupported(): boolean {
  const bin = resolveBinary('swiftlint', { root: process.cwd(), env: process.env });
  if (bin === null) return false;
  const r = spawnSync(bin, ['version'], { encoding: 'utf8', timeout: 30_000 });
  return r.status === 0 && swiftlintVersionSupported((r.stdout ?? '').trim());
}

/**
 * Plan 9B: real RuboCop needs Qualor's pass in /opt/qualor/rubocop (tools/analyzers/install-rubocop.sh,
 * which both CIs' analyzer jobs run); `QUALOR_REQUIRE_ANALYZERS=1` makes it run, and fail, when missing.
 */
export function describeWithRubocop(): typeof describe {
  const ok =
    existsSync('/opt/qualor/rubocop/run.rb') && existsSync('/opt/qualor/rubocop/ruby/bin/ruby');
  return describe.runIf(REQUIRE_ANALYZERS || ok) as typeof describe;
}

/**
 * Plan 9C: Qualor's Go runner where the qualor/scanner image and install-go.sh put it; the one
 * definition of this path for the tests (tools/fixtures/run.ts imports it).
 */
export const GO_RUNNER_FILE = path.posix.join(DEFAULT_GO_DIR, 'run.mjs');

/**
 * Plan 9C: the real Go tools (install-go.sh, which every CI job requiring the analyzers runs) run
 * under `QUALOR_REQUIRE_ANALYZERS=1` (they then fail when missing), or when node and the runner are
 * there and the resolved go, staticcheck and gosec are of supported versions (ruling F18's gate),
 * so a laptop with another Go first on PATH skips these tests instead of failing them.
 */
export function describeWithGo(): typeof describe {
  return describe.runIf(REQUIRE_ANALYZERS || goToolsSupported()) as typeof describe;
}

function goToolsSupported(): boolean {
  if (!toolInstalled('node') || !existsSync(GO_RUNNER_FILE)) return false;
  const version = (name: string, args: string[], parse: (stdout: string) => string | null) => {
    const bin = resolveBinary(name, { root: process.cwd(), env: process.env });
    if (bin === null) return null;
    // GOTOOLCHAIN=local: probing must never download a toolchain a go.mod nearby asks for.
    const env = { ...process.env, GOTOOLCHAIN: 'local', GOFLAGS: '' };
    const r = spawnSync(bin, args, { encoding: 'utf8', timeout: 30_000, env, cwd: os.tmpdir() });
    return r.status === 0 ? parse(r.stdout ?? '') : null;
  };
  const go = version('go', ['version'], parseGoVersion);
  const sc = version('staticcheck', ['-version'], parseStaticcheckVersion);
  const gs = version('gosec', ['-version'], parseGosecVersion);
  return (
    go !== null &&
    goVersionSupported(go) &&
    sc !== null &&
    staticcheckVersionSupported(sc) &&
    gs !== null &&
    gosecVersionSupported(gs)
  );
}

/**
 * Plan 2D (probe P6), Linux only (ruling R8): a real `dotnet build` writes the hook into
 * MSBuild's user directory, and only Linux lets a test isolate it there (`XDG_DATA_HOME`). Never
 * on Windows, where it would land in the developer's real profile. Never on macOS either: since
 * .NET 8, MSBuild's user extensions path there ignores `XDG_DATA_HOME` (ruling R6), and
 * `QUALOR_MSBUILD_USER_DIR` only steers the CLI's own write, not the real MSBuild process a test
 * spawns — nothing here would keep a real build off the developer's actual profile.
 */
export function describeWithDotnet(): typeof describe {
  const ok = process.platform === 'linux' && (REQUIRE_ANALYZERS || toolInstalled('dotnet'));
  return describe.runIf(ok) as typeof describe;
}

export interface FakeContextOptions {
  config?: Omit<QualorConfigInput, 'version'>;
  binaries?: Readonly<Record<string, string>>;
  exec?: (command: string, args: readonly string[], options: ExecOptions) => ProcessResult;
  workDir?: string;
  /**
   * With `env` and without `binaries`, binaries resolve for real (`resolveBinary` and
   * `findRepoBinary` with this PATH). `env` is also the context's analyzer environment.
   */
  env?: Readonly<Record<string, string | undefined>>;
}

/** An `AnalyzerContext` for `prepare()` unit tests: no process is ever started. */
export function fakeContext(root: string, o: FakeContextOptions = {}): AnalyzerContext {
  const config: QualorConfig = parseConfig({ version: 1, ...o.config });
  const exec =
    o.exec ?? (() => ({ exitCode: 0, timedOut: false, durationMs: 1, stdout: '', stderr: '' }));
  return {
    root,
    config,
    languages: new Set(['typescript', 'javascript', 'java']),
    files: [],
    workDir: o.workDir ?? path.join(root, '.work'),
    log: silentLogger,
    dotnet: null,
    resolveBinary: (name) =>
      o.env === undefined || o.binaries !== undefined
        ? (o.binaries?.[name] ?? null)
        : resolveBinary(name, { root, env: o.env }),
    repoBinary: (name) =>
      o.env === undefined || o.binaries !== undefined
        ? null
        : findRepoBinary(name, { root, env: o.env }),
    env: o.env ?? {},
    exec: (command, args, options) => Promise.resolve(exec(command, args, options)),
  };
}

/**
 * `exec` with the runner's probe reuse (`ExecOptions.reuse`, `ProbeCache`): a `reuse: true` call
 * is answered from `cache` when the same command line exited 0 before; any other result is not
 * kept. Share `cache` between contexts to stand for one session's runs.
 */
export function probeCachingExec(
  exec: NonNullable<FakeContextOptions['exec']>,
  cache: Map<string, ProcessResult> = new Map(),
): NonNullable<FakeContextOptions['exec']> {
  return (command, args, options) => {
    if (options.reuse !== true) return exec(command, args, options);
    const key = [command, ...args].join('\0');
    const kept = cache.get(key);
    if (kept !== undefined) return kept;
    const result = exec(command, args, options);
    if (result.exitCode === 0) cache.set(key, result);
    return result;
  };
}

function filesUnder(dir: string): string[] {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((d) => d.isFile())
    .map((d) => path.relative(dir, path.join(d.parentPath, d.name)).split(path.sep).join('/'));
}

/**
 * Normalises recorded SARIF (paths under `/fixture-root`) against a fixture's sources exactly as
 * `runScan` does, through `normalizeCaptures`, with the analyzer's mapping, source roots and rule
 * languages.
 */
export function normalizeRecorded(
  sarif: unknown,
  analyzer: Pick<Analyzer, 'id' | 'ruleLanguages'>,
  fixture: string,
  sourceRoots: readonly string[] = [],
): NormalizedEngines {
  const dir = path.join(FIXTURES_DIR, fixture);
  const mapping = engineMapping(analyzer.id);
  const capture: SarifCapture = {
    engineId: analyzer.id,
    kind: 'builtin',
    status: 'ok',
    reason: null,
    durationMs: 1,
    version: null,
    required: false,
    sarif,
    sourceRoots,
    ...(mapping !== undefined && { mapping }),
    ...(analyzer.ruleLanguages !== undefined && { ruleLanguages: analyzer.ruleLanguages }),
  };
  return normalizeCaptures([capture], {
    repoRoot: '/fixture-root',
    readLines: (p) => {
      try {
        return splitSourceLines(readFileSync(path.join(dir, p), 'utf8'));
      } catch {
        return null;
      }
    },
    knownPaths: new Set(filesUnder(dir)),
    log: silentLogger,
  });
}

type FindingLike = {
  engineId: string;
  ruleId: string;
  severity?: string;
  location: { path: string; startLine: number } | null;
};

/** `ruleKey path:line [severity]`, the same key `compareFixture` matches on. */
export function findingKeys(findings: readonly FindingLike[]): string[] {
  return findings
    .map(
      (f) =>
        `${f.engineId}:${f.ruleId} ${f.location?.path ?? '(project)'}:${f.location?.startLine ?? 1} [${f.severity}]`,
    )
    .sort(compareCodeUnits);
}

/** The fixture's `expected.json` findings of one engine, in `findingKeys` form. */
export function expectedKeys(fixture: string, engineId: string): string[] {
  return loadFixture(fixture)
    .expected.findings.filter((f) => f.ruleKey.startsWith(`${engineId}:`))
    .map((f) => `${f.ruleKey} ${f.path}:${f.startLine} [${f.severity}]`)
    .sort(compareCodeUnits);
}

/** `javac` of every `src/main/java` file into `target/classes`, as a Maven build would. */
export function compileJava(root: string): void {
  const src = path.join(root, 'src', 'main', 'java');
  const sources = filesUnder(src)
    .filter((p) => p.endsWith('.java'))
    .map((p) => path.join(src, p));
  const javac = resolveBinary('javac', { root, env: process.env });
  if (javac === null) throw new Error('javac is not installed');
  const r = spawnSync(
    javac,
    [
      '--release',
      '17',
      '-encoding',
      'UTF-8',
      '-d',
      path.join(root, 'target', 'classes'),
      ...sources,
    ],
    { encoding: 'utf8' },
  );
  if (r.status !== 0) throw new Error(`javac failed: ${r.stderr}`);
}

/**
 * Copies a fixture to `dir`, lets `prepareCopy` add what the tool needs (compiled classes, a
 * node_modules link, another qualor.yml), then runs the real adapter through the runner and the
 * normaliser with the copy's own qualor.yml. `env` replaces the parent environment of the run.
 */
export async function scanFixtureWith(
  analyzer: Analyzer,
  fixture: string,
  dir: string,
  prepareCopy: (root: string) => void = () => undefined,
  env?: Readonly<Record<string, string | undefined>>,
): Promise<{ capture: SarifCapture; out: NormalizedEngines; keys: string[] }> {
  cpSync(path.join(FIXTURES_DIR, fixture), dir, { recursive: true });
  prepareCopy(dir);
  const config = parseConfig(parse(readFileSync(path.join(dir, 'qualor.yml'), 'utf8')));
  const files = discoverFiles({ root: dir, config, warnings: new Warnings(), log: silentLogger });
  const [capture] = await runAnalyzers([analyzer], {
    root: dir,
    config,
    files,
    log: silentLogger,
    ...(env !== undefined && { env }),
  });
  if (capture === undefined) throw new Error('no capture');
  const out = normalizeCaptures([capture], {
    repoRoot: dir,
    readLines: fileLines(dir),
    knownPaths: new Set(files.map((f) => f.path)),
    log: silentLogger,
  });
  expect(out.engines[0]?.status, out.engines[0]?.reason ?? '').toBe('ok');
  return { capture, out, keys: findingKeys(out.findings) };
}

/**
 * An HTTP listener on 127.0.0.1 that records every request (ruling V5 probes: an analyzer must
 * never reach it). Loopback works under `docker run --network none` too.
 */
export async function startListener(): Promise<{
  url: string;
  hits: string[];
  close: () => Promise<void>;
}> {
  const hits: string[] = [];
  const server = createServer((req, res) => {
    hits.push(`${req.method ?? ''} ${req.url ?? ''}`);
    res.statusCode = 404;
    res.end();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('no port');
  return {
    url: `http://127.0.0.1:${address.port}`,
    hits,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

/**
 * A stand-in repository root and analyzer work directory for `prepare()` unit tests that assert
 * exact command lines (sonarjs.test.ts): fixed, so the expected `args` arrays can name them
 * literally. Neither is created on disk — `prepare()` never stats `ctx.root` or `ctx.workDir`
 * themselves, only paths built from them.
 */
export const ROOT = path.resolve('/fixture-root');
export const WORK = path.join(ROOT, '.work');

/** A temporary directory with an empty `run.mjs`, standing in for `/opt/qualor/sonarjs`. */
export function fakeSonarjsDir(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'qualor-sonarjs-'));
  writeFileSync(path.join(dir, 'run.mjs'), '');
  return dir;
}

/** A recorded finding, with the `ruleKey` (`engineId:ruleId`) and `quality` its rule carries
 * (report.findings itself only carries `ruleId`/`severity`; `quality` lives on the rule, as
 * `compareFixture` in packages/shared/src/fixtures.ts also looks it up). */
export interface RecordedIssue extends ReportFinding {
  ruleKey: string;
  quality: Quality | undefined;
}

/** Every `artifactLocation.uri` a recorded SARIF log's results point at. */
function urisIn(sarif: unknown): Set<string> {
  const out = new Set<string>();
  const runs = (sarif as { runs?: unknown[] } | null)?.runs ?? [];
  for (const run of runs) {
    const results = (run as { results?: unknown[] }).results ?? [];
    for (const result of results) {
      const locations = (result as { locations?: unknown[] }).locations ?? [];
      for (const location of locations) {
        const uri = (location as { physicalLocation?: { artifactLocation?: { uri?: unknown } } })
          .physicalLocation?.artifactLocation?.uri;
        if (typeof uri === 'string') out.add(uri);
      }
    }
  }
  return out;
}

/**
 * Normalises a recorded SARIF log (a repo-relative path, e.g.
 * `cli/test/analyzer-output/sonarjs/basic.sarif`) through the same pipeline `runScan` uses, with
 * `engineId`'s own mapping. Every result's own `artifactLocation.uri` counts as in scope (there is
 * no fixture checkout to read source lines from), so a finding's location and rule mapping are
 * exactly as the engine mapping computes them; only the source text (snippet, line hash) is a
 * fallback, which these tests do not assert on.
 */
export function scanWithRecordedSarif(
  engineId: string,
  sarifPathFromRepoRoot: string,
): { issues: RecordedIssue[]; warnings: NormalizeWarning[]; engines: ReportEngine[] } {
  const repoRoot = path.resolve(here, '..', '..');
  const sarif = JSON.parse(
    readFileSync(path.join(repoRoot, sarifPathFromRepoRoot), 'utf8'),
  ) as unknown;
  const mapping = engineMapping(engineId);
  const capture: SarifCapture = {
    engineId,
    kind: 'builtin',
    status: 'ok',
    reason: null,
    durationMs: 1,
    version: null,
    required: false,
    sarif,
    ...(mapping !== undefined && { mapping }),
  };
  const out = normalizeCaptures([capture], {
    repoRoot: '/recorded',
    readLines: () => null,
    knownPaths: urisIn(sarif),
    log: silentLogger,
  });
  const quality = new Map<string, Quality>();
  for (const e of out.engines)
    for (const r of e.rules) if (r.quality) quality.set(`${e.id}:${r.id}`, r.quality);
  const issues = out.findings.map((f) => {
    const ruleKey = `${f.engineId}:${f.ruleId}`;
    return { ...f, ruleKey, quality: quality.get(ruleKey) };
  });
  return { issues, warnings: out.warnings, engines: out.engines };
}

/** Plan 9D: a C/C++ `ScopeFile`; `.c` and `.h` are C unless `language` says otherwise. */
export function cFamilyScopeFile(
  root: string,
  rel: string,
  language: 'c' | 'cpp' = /\.[ch]$/.test(rel) ? 'c' : 'cpp',
): ScopeFile {
  return {
    path: rel,
    absPath: path.join(root, rel),
    language,
    grammar: language,
    kind: 'main',
    size: 10,
  };
}

export interface CFamilyContextOptions {
  /** What `resolveBinary` finds, by tool name (`{ cppcheck: '/opt/qualor/bin/cppcheck' }`). */
  binaries: Readonly<Record<string, string>>;
  /** What `<tool> --version` prints. */
  versionStdout: string;
  config?: Omit<QualorConfigInput, 'version'>;
  /** Receives every log line (`createLogger('debug')`: info without a prefix, `warn: …`). */
  lines?: string[];
  /** Per-file language overrides of `cFamilyScopeFile`'s default. */
  languages?: Readonly<Record<string, 'c' | 'cpp'>>;
}

/**
 * Plan 9D: a temporary repository holding `files`, a work directory, and a `prepare()` context
 * whose scope is the repository's C/C++ sources. No process is ever started.
 */
export function cFamilyContext(
  tmp: () => string,
  files: Record<string, string>,
  o: CFamilyContextOptions,
): { ctx: AnalyzerContext; root: string; work: string } {
  const root = tmp();
  const work = tmp();
  writeTree(root, files);
  const base = fakeContext(root, {
    binaries: o.binaries,
    workDir: work,
    config: o.config ?? {},
    exec: () => ({
      exitCode: 0,
      timedOut: false,
      durationMs: 1,
      stdout: o.versionStdout,
      stderr: '',
    }),
  });
  const lines = o.lines ?? [];
  const sources = Object.keys(files).filter((f) => /\.(c|h|cc|cpp|hpp)$/.test(f));
  return {
    ctx: {
      ...base,
      files: sources.map((f) => cFamilyScopeFile(root, f, o.languages?.[f])),
      log: createLogger('debug', (t) => lines.push(t)),
    },
    root,
    work,
  };
}

/**
 * Plan 9D: real cppcheck runs under `QUALOR_REQUIRE_ANALYZERS=1`, or when the resolved
 * `cppcheck --version` is of the pinned minor (the tests' expectations are 2.22's), so a
 * distribution's other cppcheck on a developer machine skips these tests instead of failing them.
 */
export function describeWithCppcheck(): typeof describe {
  const bin = resolveBinary('cppcheck', { root: process.cwd(), env: process.env });
  let ok = false;
  if (bin !== null) {
    const r = spawnSync(bin, ['--version'], { encoding: 'utf8', timeout: 30_000 });
    const v = /^Cppcheck (\S+)$/.exec((r.stdout ?? '').trim())?.[1];
    ok = v !== undefined && cppcheckVersionSupported(v);
  }
  return describe.runIf(REQUIRE_ANALYZERS || ok) as typeof describe;
}

/** Plan 9D: the clang-tidy major the CI and the toolbox install (tools/analyzers/install-clang-tidy.sh). */
export function pinnedClangTidyMajor(): string {
  const script = readFileSync(
    path.resolve(here, '../../tools/analyzers/install-clang-tidy.sh'),
    'utf8',
  );
  const major = /^CLANG_TIDY_VERSION=(\d+)\./m.exec(script)?.[1];
  if (major === undefined) throw new Error('install-clang-tidy.sh pins no CLANG_TIDY_VERSION');
  return major;
}

/**
 * Plan 9D: real clang-tidy runs under `QUALOR_REQUIRE_ANALYZERS=1`, or with a clang-tidy of the
 * pinned major (the tests' expectations are that LLVM's), so a distribution's clang-tidy 14–21 on a
 * developer machine skips these tests instead of failing them.
 */
export function describeWithClangTidy(): typeof describe {
  const bin = resolveBinary('clang-tidy', { root: process.cwd(), env: process.env });
  let ok = false;
  if (bin !== null) {
    const r = spawnSync(bin, ['--version'], { encoding: 'utf8', timeout: 30_000 });
    ok = /LLVM version (\d+)\./.exec(r.stdout ?? '')?.[1] === pinnedClangTidyMajor();
  }
  return describe.runIf(REQUIRE_ANALYZERS || ok) as typeof describe;
}

/** Plan 9D: a SARIF result of a C/C++ engine, as far as the real-binary tests read it. */
export interface KeyedResult {
  ruleId: string;
  message?: { text: string };
  locations: {
    physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } };
  }[];
}

export function sarifResults(sarif: unknown): KeyedResult[] {
  return (sarif as { runs: { results?: KeyedResult[] }[] }).runs[0]?.results ?? [];
}

/** `path:line ruleId`, the URI decoded (C/C++ results outside the repository are dropped). */
export function resultKey(r: KeyedResult): string {
  const loc = r.locations[0]!.physicalLocation;
  return `${decodeURIComponent(loc.artifactLocation.uri)}:${loc.region.startLine} ${r.ruleId}`;
}

/**
 * Plan 9D: runs one real analyzer over `root` with the default configuration, and normalises its
 * capture as a scan does (out-of-repository results dropped, with their warning). `log` receives
 * the analyzer's log lines (silent by default).
 */
export async function scanRepoWith(
  analyzer: Analyzer,
  root: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
  log: Logger = silentLogger,
  settings: Omit<QualorConfigInput, 'version'> = {},
): Promise<{ capture: SarifCapture; out: NormalizedEngines }> {
  const config = parseConfig({ version: 1, ...settings });
  const files = discoverFiles({ root, config, warnings: new Warnings(), log: silentLogger });
  const [capture] = await runAnalyzers([analyzer], { root, config, files, log, env });
  if (capture === undefined) throw new Error('no capture');
  const out = normalizeCaptures([capture], {
    repoRoot: root,
    readLines: fileLines(root),
    knownPaths: new Set(files.map((f) => f.path)),
    log: silentLogger,
  });
  return { capture, out };
}

export { qualorRulesPins };

/**
 * Plan 6B-1: the pack is published once install.sh names its URL (it does since qualor-rules
 * 2026.10.1). Only then can CI install it, so only then does QUALOR_REQUIRE_ANALYZERS=1 require it.
 */
export const QUALOR_RULES_PUBLISHED = qualorRulesPins().url !== '';

/** The pack the qualor engine would load from the image's directory, or null. */
export function installedQualorRules(): QualorPack | null {
  const pack = loadQualorPack(DEFAULT_QUALOR_RULES_DIR);
  return 'problem' in pack ? null : pack;
}

/** Plan 6B-1: real runs need OpenGrep and the pack; required in CI once the pack is published. */
export function describeWithQualorRules(): typeof describe {
  const ok = installedQualorRules() !== null && toolInstalled('opengrep');
  return describe.runIf((REQUIRE_ANALYZERS && QUALOR_RULES_PUBLISHED) || ok) as typeof describe;
}

/**
 * Plan 0.18-3: the one directory holding opengrep, gitleaks and ruff as PATH (else the image)
 * resolves them, or null: `qualor lsp` takes all three from one engines directory.
 */
export function localEnginesDir(): string | null {
  const dirs = new Set<string>();
  // The three the suite runs: the other engines' files (sonarjs/worker.mjs, pmd/lib,
  // golang/run.mjs) are not on PATH, and their suites build an engines directory of their own.
  for (const engine of ['qualor', 'gitleaks', 'ruff'] as const) {
    const name = ENGINE_BINARIES[engine];
    const bin = resolveBinary(name, { root: process.cwd(), env: process.env });
    if (bin === null) return null;
    dirs.add(path.dirname(bin));
  }
  const [dir] = dirs;
  return dirs.size === 1 && dir !== undefined ? dir : null;
}

/** QUALOR_RULES_DIR, else /opt/qualor/rules/qualor, when it loads as a pack; else null. */
export function localRulesDir(): string | null {
  const dir = process.env['QUALOR_RULES_DIR'] || DEFAULT_QUALOR_RULES_DIR;
  return path.isAbsolute(dir) && !('problem' in loadQualorPack(dir)) ? dir : null;
}

/**
 * Plan 0.18-3: `analyzeFile` with the real engines runs where the engines directory and the pack
 * are both found; under QUALOR_REQUIRE_ANALYZERS=1 (and the pack published) it runs, and fails,
 * without them.
 */
export function describeWithLocalEngines(): typeof describe {
  const ok = localEnginesDir() !== null && localRulesDir() !== null;
  return describe.runIf((REQUIRE_ANALYZERS && QUALOR_RULES_PUBLISHED) || ok) as typeof describe;
}
