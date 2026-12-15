import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  opendirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
  type Dir,
  type Stats,
} from 'node:fs';
import { availableParallelism, totalmem } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';
import {
  compareCodeUnits,
  QUALOR_KIND_PROPERTY,
  QUALOR_QUALITY_PROPERTY,
  QUALOR_SEVERITY_PROPERTY,
  qualorManifestSchema,
  qualorRuleHelpUri,
  qualorRuleId,
  type Language,
  type NormalizeWarning,
  type QualorAstGrepRule,
  type QualorManifest,
  type SarifLog,
} from '@qualor/shared';
import { MAX_ANALYZED_BYTES, type ScopeFile } from '../discovery/discover';
import { isInside } from './binary';
import { deadProxyEnv } from './offline';
import {
  MAIN_KEPT_NOTE,
  NO_QUALITY_RULES,
  PART_KEPT_NOTE,
  pathKey,
  qualityCommand,
  qualityPlan,
  type AstGrepCommand,
} from './qualor-quality';
import { shown } from './reason';
import {
  isNativeOpengrepCore,
  isObject,
  isOpengrepVariable,
  MAX_RULE_FILE_BYTES,
  offlineFlags,
  OPENGREP_GROUP,
  excludeFlags,
  warmOpengrep,
} from './semgrep';

export { isNativeOpengrepCore };
import type {
  Analyzer,
  AnalyzerContext,
  Preparation,
  TaintFallbackReason,
  TaintRun,
} from './types';

/** Where the qualor/scanner image installs Qualor's security rules (install-qualor-rules.sh). */
export const DEFAULT_QUALOR_RULES_DIR = '/opt/qualor/rules/qualor';

/** The languages of the pack's rules: `js` covers JavaScript and TypeScript. */
export const QUALOR_LANGUAGES: readonly Language[] = [
  'javascript',
  'typescript',
  'python',
  'java',
  'go',
  'csharp',
];

export const OPENGREP_NOT_INSTALLED = 'OpenGrep is not installed';

export const QUALOR_RULES_NOT_INSTALLED =
  "Qualor's security rules are not installed (set QUALOR_RULES_DIR to a rules release, or use a qualor/scanner image that includes them)";

/**
 * The longest file list passed on OpenGrep's command line: Linux allows about 2 MiB for the
 * arguments and the environment together, Windows 32,767 characters for the whole command line.
 * Above it, OpenGrep selects the files itself (config.md §6).
 */
export const MAX_TARGET_ARG_BYTES = process.platform === 'win32' ? 24_000 : 1_000_000;

const MAX_MANIFEST_BYTES = 1024 * 1024;
const MAX_PACK_ENTRIES = 100_000;

type PackTop = 'rules' | 'quality';

export interface QualorPack {
  dir: string;
  manifest: QualorManifest;
  /**
   * The pack's ast-grep code quality rules, verified apart from the security rules (0.18-7): null
   * when the manifest lists none (any quality/ directory is then ignored), else the rules or why
   * they cannot run. A problem here never refuses the pack.
   */
  quality: QualorQuality | { problem: string } | null;
}

export interface QualorQuality {
  astGrep: string;
  rules: readonly QualorAstGrepRule[];
}

interface PackWalk {
  stack: string[];
  files: string[];
  entries: number;
}

/**
 * Reads the pack directory `rel` into `walk`: subdirectories onto its stack, anything else into its
 * files. Returns why the pack is refused, or null.
 */
function walkPackDir(dir: string, rel: string, walk: PackWalk): string | null {
  let handle: Dir;
  try {
    handle = opendirSync(path.join(dir, ...rel.split('/')));
  } catch {
    return 'the rules pack cannot be read';
  }
  try {
    for (let e = handle.readSync(); e !== null; e = handle.readSync()) {
      walk.entries += 1;
      if (walk.entries > MAX_PACK_ENTRIES) return 'the rules pack has too many files';
      const child = `${rel}/${e.name}`;
      if (e.isSymbolicLink()) return `the rules pack holds a symbolic link (${shown(child)})`;
      if (e.isDirectory()) walk.stack.push(child);
      else walk.files.push(child);
    }
  } finally {
    handle.closeSync();
  }
  return null;
}

/**
 * Every entry below `<dir>/<top>` that is not a directory, as `<top>/…` paths, whatever its name:
 * OpenGrep reads any config it is given (a `.jsonnet` file too), so the manifest must list each one.
 * Any symbolic link is a problem.
 */
function packFiles(dir: string, top: PackTop): { files: string[] } | { problem: string } {
  const none = { problem: `the rules pack has no ${top}/ directory` };
  let stat: Stats;
  try {
    stat = lstatSync(path.join(dir, top));
  } catch {
    return none;
  }
  if (!stat.isDirectory()) return none;
  const walk: PackWalk = { stack: [top], files: [], entries: 0 };
  while (walk.stack.length > 0) {
    const problem = walkPackDir(dir, walk.stack.pop() as string, walk);
    if (problem !== null) return { problem };
  }
  return { files: walk.files.toSorted(compareCodeUnits) };
}

/**
 * Why `<dir>/<top>` is not exactly the files `listed` (path to SHA-256), each a regular file whose
 * checksum matches, or null. `noun` names a file in the reasons.
 */
function verifyPackTree(
  dir: string,
  top: PackTop,
  listed: ReadonlyMap<string, string>,
  noun: string,
): string | null {
  const found = packFiles(dir, top);
  if ('problem' in found) return found.problem;
  for (const file of found.files) {
    if (!listed.has(file)) {
      return `the rules pack holds ${shown(file)}, which its manifest does not list`;
    }
  }
  for (const [file, sha256] of listed) {
    const full = path.join(dir, ...file.split('/'));
    let s: Stats;
    try {
      s = lstatSync(full);
    } catch {
      return `the rules pack is missing ${file}`;
    }
    if (!s.isFile() || s.size > MAX_RULE_FILE_BYTES) {
      return `${noun} ${file} is not a regular rule file`;
    }
    if (createHash('sha256').update(readFileSync(full)).digest('hex') !== sha256) {
      return `${noun} ${file} does not match its manifest checksum`;
    }
  }
  return null;
}

/** The quality part of a pack (see QualorPack.quality). */
function loadQuality(dir: string, manifest: QualorManifest): QualorPack['quality'] {
  const rules = manifest.astGrepRules;
  if (rules === undefined) return null;
  if (!Array.isArray(rules) || manifest.astGrep === undefined) {
    return { problem: "the rules pack's code quality rules are not valid" };
  }
  const problem = verifyPackTree(
    dir,
    'quality',
    new Map(rules.map((r) => [r.path, r.sha256])),
    "the rules pack's code quality rule",
  );
  if (problem !== null) return { problem };
  return { astGrep: manifest.astGrep, rules };
}

/**
 * config.md §6: the pack at `dir` when `rules/` holds exactly the files `manifest.json` lists, each
 * a regular file whose SHA-256 matches; else why not, as a fixed reason for the report. The quality
 * rules are verified apart (`quality`): their problems never refuse the pack.
 */
export function loadQualorPack(dir: string): QualorPack | { problem: string } {
  const manifestFile = path.join(dir, 'manifest.json');
  let stat: Stats;
  try {
    stat = lstatSync(manifestFile);
  } catch {
    return { problem: 'the rules pack has no manifest.json' };
  }
  if (!stat.isFile()) return { problem: 'the rules pack manifest.json is not a regular file' };
  if (stat.size > MAX_MANIFEST_BYTES) {
    return { problem: 'the rules pack manifest.json is larger than 1 MiB' };
  }
  let manifest: QualorManifest;
  try {
    manifest = qualorManifestSchema.parse(JSON.parse(readFileSync(manifestFile, 'utf8')));
  } catch {
    return { problem: 'the rules pack manifest.json is not valid' };
  }
  const problem = verifyPackTree(
    dir,
    'rules',
    new Map(manifest.rules.map((r) => [r.path, r.sha256])),
    'the rules pack file',
  );
  if (problem !== null) return { problem };
  return { dir, manifest, quality: loadQuality(dir, manifest) };
}

/** The engine version a SARIF driver names: its semantic version, else its version, else OpenGrep. */
function engineVersion(driver: Record<string, unknown>): string {
  if (typeof driver['semanticVersion'] === 'string') return driver['semanticVersion'];
  if (typeof driver['version'] === 'string') return driver['version'];
  return 'OpenGrep';
}

/** One OpenGrep rule descriptor made Qualor's (see withQualorRules). */
function qualorRule(rule: unknown, byId: Map<string, QualorManifest['rules'][number]>): void {
  if (!isObject(rule) || typeof rule['id'] !== 'string') return;
  const id = qualorRuleId(rule['id']);
  if (id === null) return;
  rule['id'] = id;
  rule['name'] = id;
  // Each rule's page in the qualor-rules repository, in place of whatever OpenGrep wrote.
  const helpUri = qualorRuleHelpUri(id);
  if (helpUri !== null) rule['helpUri'] = helpUri;
  else delete rule['helpUri'];
  const entry = byId.get(id);
  if (entry === undefined) return;
  rule['shortDescription'] = { text: entry.title };
  // The quality is the manifest's only: none written for an entry without it (security).
  const own = Object.entries(isObject(rule['properties']) ? rule['properties'] : {}).filter(
    ([k]) => k !== QUALOR_QUALITY_PROPERTY,
  );
  rule['properties'] = {
    ...Object.fromEntries(own),
    [QUALOR_KIND_PROPERTY]: entry.kind,
    [QUALOR_SEVERITY_PROPERTY]: entry.severity,
    ...(entry.quality !== undefined && { [QUALOR_QUALITY_PROPERTY]: entry.quality }),
  };
}

/**
 * One OpenGrep result made Qualor's: its rule id mapped, its in-source suppressions removed. Only
 * the taint engine's results (`engine`) keep a `confidence` property (6B-C# engine spec R-9): an
 * OpenGrep that copied its rules' metadata (`confidence: high|medium`) into its results would
 * otherwise mark its findings "possible" (fix round 1 of Task 28, M4).
 */
function qualorResult(result: unknown, engine: boolean): void {
  if (!isObject(result)) return;
  const properties = result['properties'];
  if (!engine && isObject(properties) && 'confidence' in properties) {
    const rest = Object.fromEntries(Object.entries(properties).filter(([k]) => k !== 'confidence'));
    if (Object.keys(rest).length > 0) result['properties'] = rest;
    else delete result['properties'];
  }
  if (typeof result['ruleId'] === 'string') {
    result['ruleId'] = qualorRuleId(result['ruleId']) ?? result['ruleId'];
  }
  const suppressions = result['suppressions'];
  if (!Array.isArray(suppressions)) return;
  const kept = suppressions.filter((s) => !(isObject(s) && s['kind'] === 'inSource'));
  if (kept.length > 0) result['suppressions'] = kept;
  else delete result['suppressions'];
}

/** One OpenGrep driver made Qualor's: its version names the pack, its rules are mapped. */
function qualorDriver(
  driver: Record<string, unknown>,
  manifest: QualorManifest,
  byId: Map<string, QualorManifest['rules'][number]>,
): void {
  driver['version'] = `${engineVersion(driver)} + qualor-rules ${manifest.version}`;
  for (const rule of Array.isArray(driver['rules']) ? driver['rules'] : []) qualorRule(rule, byId);
}

/**
 * config.md §6: OpenGrep's SARIF made Qualor's. Rule ids `<lang>.<name>` become `<lang>/<name>`;
 * each gets its page in the qualor-rules repository as its help link; a rule the manifest lists gets
 * its title as the short description and its kind and severity as properties (report-format.md
 * §7.1); in-source suppressions (`nosem` comments in the checkout) are
 * removed; the driver version names the pack; a result keeps a `confidence` property only when
 * `engine` (the taint engine's SARIF). Mutates `output` in place; anything that is not a SARIF log
 * is left as it is.
 */
export function withQualorRules(
  output: unknown,
  manifest: QualorManifest,
  o: { engine?: boolean } = {},
): void {
  if (!isObject(output) || !Array.isArray(output['runs'])) return;
  const byId = new Map(manifest.rules.map((r) => [r.id, r]));
  for (const run of output['runs']) {
    if (!isObject(run)) continue;
    const tool = run['tool'];
    const driver = isObject(tool) ? tool['driver'] : undefined;
    if (isObject(driver)) qualorDriver(driver, manifest, byId);
    for (const result of Array.isArray(run['results']) ? run['results'] : []) {
      qualorResult(result, o.engine === true);
    }
  }
}

/** The OpenGrep version a SARIF log names, or null. */
function opengrepVersion(output: unknown): string | null {
  if (!isObject(output) || !Array.isArray(output['runs'])) return null;
  const run: unknown = output['runs'][0];
  const tool = isObject(run) ? run['tool'] : undefined;
  const driver = isObject(tool) ? tool['driver'] : undefined;
  return isObject(driver) && typeof driver['semanticVersion'] === 'string'
    ? driver['semanticVersion']
    : null;
}

/**
 * config.md §6: the pack in QUALOR_RULES_DIR, else the image's, checked against its manifest; or
 * why the qualor engine skips (the image's pack is not there) or cannot run. `env` is the
 * analyzer's (or, in `qualor dotnet end`, the CLI's) environment.
 */
export function locateQualorPack(
  root: string,
  env: Readonly<Record<string, string | undefined>>,
  defaultDir: string = DEFAULT_QUALOR_RULES_DIR,
): QualorPack | { skip: string } | { unavailable: string } {
  const fromEnv = env['QUALOR_RULES_DIR'];
  const dir = fromEnv || defaultDir;
  if (!path.isAbsolute(dir) || isInside(root, dir)) {
    return { unavailable: 'QUALOR_RULES_DIR must be an absolute path outside the repository' };
  }
  // Ruling G6: the image's pack missing on a plain host is a skip; a named directory that does
  // not exist is a configuration problem.
  if (!existsSync(dir)) {
    return fromEnv
      ? { unavailable: 'QUALOR_RULES_DIR does not exist' }
      : { skip: QUALOR_RULES_NOT_INSTALLED };
  }
  const pack = loadQualorPack(dir);
  return 'problem' in pack ? { unavailable: pack.problem } : pack;
}

/** The report warning of R-4 when the taint engine did not replace the OpenGrep C# rules. */
export const TAINT_ENGINE_FALLBACK = 'TAINT_ENGINE_FALLBACK';

/**
 * Fixed texts per reason: the engine's own output (its stderr, the files it names) goes to the
 * log only, never into the report (config.md §6).
 */
const FALLBACK_TEXT: Record<TaintFallbackReason, string> = {
  'no-engine': 'the rules pack has no Roslyn taint engine',
  'engine-mismatch': 'its files do not match the rules pack manifest',
  'no-inputs': 'the build recorded no compiler inputs',
  budget: 'the analysis did not complete within its time or memory budget',
  crash: 'the engine failed',
  'dotnet-missing': 'dotnet is not installed',
  load: 'the sources of a project could not be loaded',
};

/** The report warning of R-E42: projects the engine analysed with load or compile errors. */
export const TAINT_ENGINE_PROJECT_ERRORS = 'TAINT_ENGINE_PROJECT_ERRORS';

function taintProblemWarning(taint: TaintRun | null): NormalizeWarning[] {
  if (taint?.kind !== 'ok' || taint.problems === undefined) return [];
  const { projects, unresolvedReferences } = taint.problems;
  const refs = unresolvedReferences > 0 ? ` (${unresolvedReferences} unresolved reference(s))` : '';
  return [
    {
      code: TAINT_ENGINE_PROJECT_ERRORS,
      message: `Qualor's Roslyn taint engine analysed ${projects} project(s) with load or compile errors${refs}; their findings may be incomplete`,
      count: projects,
    },
  ];
}

/** R-4: the report warning naming why the OpenGrep C# rules ran in the engine's place. */
export function taintFallbackWarning(
  reason: TaintFallbackReason,
  manifest?: QualorManifest,
  opengrepMissing: boolean | 'oversized' = false,
): NormalizeWarning {
  // A pack without C# rules (before 2026.10.5) leaves nothing to analyse the C# files.
  const csharpRules =
    manifest === undefined || manifest.rules.some((r) => r.id.startsWith('csharp/'));
  const then = fallbackOutcome(csharpRules, opengrepMissing);
  return {
    code: TAINT_ENGINE_FALLBACK,
    message: `Qualor's Roslyn taint engine did not run (${reason}: ${FALLBACK_TEXT[reason]}); ${then}`,
    count: 1,
  };
}

/** What analysed the C# files in the engine's place, for `taintFallbackWarning`. */
function fallbackOutcome(csharpRules: boolean, opengrepMissing: boolean | 'oversized'): string {
  if (!csharpRules) {
    return "the rules pack has no OpenGrep C# rules, so Qualor's C# security rules did not run";
  }
  if (opengrepMissing === true) {
    return "OpenGrep is not installed, so Qualor's C# security rules did not run";
  }
  if (opengrepMissing === 'oversized') {
    return "all C# files are larger than 1 MiB, so Qualor's C# security rules did not run";
  }
  return 'the OpenGrep C# rules analysed the C# files';
}

/** `value` when it is an array, else an empty one (an absent or malformed SARIF property). */
function arrayOf(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

/** The array property `key` of a SARIF object, or an empty one. */
function arrayProperty(o: unknown, key: string): unknown[] {
  return isObject(o) ? arrayOf(o[key]) : [];
}

/** Two SARIF locations on the same file and line. */
function sameLine(a: unknown, b: unknown): boolean {
  const key = (l: unknown) => {
    const physical = isObject(l) ? l['physicalLocation'] : undefined;
    const artifact = isObject(physical) ? physical['artifactLocation'] : undefined;
    const region = isObject(physical) ? physical['region'] : undefined;
    return JSON.stringify([
      isObject(artifact) ? artifact['uri'] : null,
      isObject(artifact) ? artifact['uriBaseId'] : null,
      isObject(region) ? region['startLine'] : null,
    ]);
  };
  return key(a) === key(b);
}

/**
 * Spec §4.2: the engine's path from source to sink (`codeFlows[].threadFlows[].locations[]
 * .location`, SARIF §3.38) becomes the result's related locations, ahead of the other sources it
 * already lists there; the step on the sink's own line is the primary location already.
 */
function flowAsRelated(result: Record<string, unknown>): void {
  const primary: unknown = arrayOf(result['locations'])[0];
  const steps = arrayOf(result['codeFlows'])
    .flatMap(flowLocations)
    .filter((location) => !sameLine(location, primary));
  if (steps.length === 0) return;
  result['relatedLocations'] = [...steps, ...arrayOf(result['relatedLocations'])];
}

/** The locations of a code flow's steps (`threadFlows[].locations[].location`), in order. */
function flowLocations(flow: unknown): Record<string, unknown>[] {
  const locations: Record<string, unknown>[] = [];
  for (const thread of arrayProperty(flow, 'threadFlows')) {
    for (const step of arrayProperty(thread, 'locations')) {
      const location = isObject(step) ? step['location'] : undefined;
      if (isObject(location)) locations.push(location);
    }
  }
  return locations;
}

/** The taint engine's SARIF made Qualor's, and the engine version it names. */
interface TaintEngineLog {
  sarif: Record<string, unknown>;
  version: string;
}

/**
 * 6B-C# R: the taint engine's SARIF made Qualor's, as OpenGrep's is (`withQualorRules`: ids
 * `csharp/<name>`, title, kind and severity from the manifest), with the manifest's CWE as the
 * rules' tags, the flows as related locations and a version naming the engine and the pack.
 * Works on a copy: `qualor dotnet end`'s run stays as it was.
 */
function taintEngineLog(
  log: SarifLog,
  manifest: QualorManifest,
  root: string,
  tests: ReadonlySet<string>,
): TaintEngineLog {
  const sarif = structuredClone(log) as Record<string, unknown>;
  dropResultsOn(sarif, tests, root);
  withQualorRules(sarif, manifest, { engine: true });
  const byId = new Map(manifest.rules.map((r) => [r.id, r]));
  const declared = manifest.dotnetEngine;
  const engineVersion =
    declared !== undefined && !('invalid' in declared) ? declared.version : 'unknown';
  const version = `qualor-taint ${engineVersion} + qualor-rules ${manifest.version}`;
  for (const run of arrayOf(sarif['runs'])) {
    if (!isObject(run)) continue;
    const tool = run['tool'];
    const driver = isObject(tool) ? tool['driver'] : undefined;
    if (isObject(driver)) withEngineDriver(driver, version, byId);
    for (const result of arrayOf(run['results'])) {
      if (isObject(result)) flowAsRelated(result);
    }
  }
  return { sarif, version };
}

/** The engine run's driver: the version naming engine and pack, the manifest's CWE as tags. */
function withEngineDriver(
  driver: Record<string, unknown>,
  version: string,
  byId: ReadonlyMap<string, QualorManifest['rules'][number]>,
): void {
  driver['version'] = version;
  for (const rule of arrayOf(driver['rules'])) {
    if (!isObject(rule) || typeof rule['id'] !== 'string') continue;
    const entry = byId.get(rule['id']);
    const properties = isObject(rule['properties']) ? rule['properties'] : {};
    // The CWE as OpenGrep's rules carry it (their tags), for the report's `cwe`.
    if (entry !== undefined && !Array.isArray(properties['tags'])) {
      rule['properties'] = { ...properties, tags: [...entry.cwe, 'security'] };
    }
  }
}

/** The repository path of an OpenGrep result's first location, or null. */
function resultPath(result: Record<string, unknown>, root: string): string | null {
  const locations = result['locations'];
  const first: unknown = Array.isArray(locations) ? locations[0] : undefined;
  const physical = isObject(first) ? first['physicalLocation'] : undefined;
  const artifact = isObject(physical) ? physical['artifactLocation'] : undefined;
  const uri = isObject(artifact) ? artifact['uri'] : undefined;
  if (typeof uri !== 'string') return null;
  try {
    const rel = uri.startsWith('file:')
      ? path.relative(root, fileURLToPath(uri)).split(path.sep).join('/')
      : decodeURIComponent(uri).replace(/^(\.\/)+/, '');
    return rel;
  } catch {
    return null;
  }
}

/** Removes the results whose first location is a file in `tests` (keys as `pathKey`). */
function dropResultsOn(output: unknown, tests: ReadonlySet<string>, root: string): void {
  if (tests.size === 0 || !isObject(output) || !Array.isArray(output['runs'])) return;
  for (const run of output['runs']) {
    if (!isObject(run) || !Array.isArray(run['results'])) continue;
    run['results'] = run['results'].filter((r) => {
      const rel = isObject(r) ? resultPath(r, root) : null;
      return rel === null || !tests.has(pathKey(rel));
    });
  }
}

/**
 * R-4 in a scan with other files too: OpenGrep's C# results on the files the engine analysed are
 * dropped (OpenGrep selects the files itself when they do not fit one command line, those among
 * them) and the engine's runs follow OpenGrep's, so the engine version stays OpenGrep's with the
 * pack.
 */
function withTaintEngineRuns(
  output: unknown,
  engine: Record<string, unknown>,
  root: string,
  byEngine: (rel: string) => boolean,
): void {
  if (!isObject(output) || !Array.isArray(output['runs'])) return;
  for (const run of output['runs']) {
    if (!isObject(run) || !Array.isArray(run['results'])) continue;
    run['results'] = run['results'].filter((r) => {
      if (!isObject(r) || typeof r['ruleId'] !== 'string' || !r['ruleId'].startsWith('csharp/')) {
        return true;
      }
      const rel = resultPath(r, root);
      return rel === null || !byEngine(rel);
    });
  }
  const runs: unknown[] = Array.isArray(engine['runs']) ? engine['runs'] : [];
  output['runs'].push(...runs);
}

/** The engine's run alone, when it analysed every file in scope. */
function engineOnly(engine: TaintEngineLog, taint: TaintRun | null): Preparation {
  const warned = taintProblemWarning(taint);
  return { collected: { ...engine, ...(warned.length > 0 && { warnings: warned }) } };
}

/**
 * Whether the named files fit one command line of `tool` of `budget` bytes, warning when they do
 * not. Each argument costs its bytes, the terminating NUL and a pointer in argv (8 bytes).
 */
function fitsCommandLine(
  files: readonly string[],
  budget: number,
  ctx: AnalyzerContext,
  tool: 'OpenGrep' | 'ast-grep' = 'OpenGrep',
): boolean {
  const fits = files.reduce((n, f) => n + Buffer.byteLength(f) + 1 + 8, 0) <= budget;
  if (!fits) {
    ctx.log.warn(
      `qualor: ${files.length} files do not fit one command line; ${tool} selects the files itself and findings outside the scan's scope are dropped`,
    );
  }
  return fits;
}

/** The taint engine's report warnings: its projects with errors, and why it did not run. */
function taintWarnings(
  taint: TaintRun | null,
  manifest: QualorManifest,
  opengrepMissing: boolean | 'oversized',
): NormalizeWarning[] {
  const warnings = taintProblemWarning(taint);
  if (taint?.kind === 'fallback') {
    warnings.push(taintFallbackWarning(taint.reason, manifest, opengrepMissing));
  }
  return warnings;
}

/** OpenGrep's targets: the named files, or `.` with the scan's excludes when they do not fit. */
function opengrepTargets(
  explicit: boolean,
  files: readonly string[],
  ctx: AnalyzerContext,
): string[] {
  if (explicit) return ['--', ...files];
  return [
    // OpenGrep parses vendored and minified bundles very slowly: tell it what a scan never
    // analyses (their findings are dropped afterwards anyway).
    ...excludeFlags(ctx.config, ctx.log),
    // Below `.` the tool skips files over 1,000,000 bytes silently; named files are always
    // scanned.
    '--max-target-bytes',
    String(MAX_ANALYZED_BYTES),
    '--x-ignore-semgrepignore-files',
    '.',
  ];
}

/** Warns when OpenGrep is not the version the rules pack is tested with. */
function warnOtherOpengrep(output: unknown, manifest: QualorManifest, ctx: AnalyzerContext): void {
  const ranWith = opengrepVersion(output);
  if (ranWith !== null && ranWith !== manifest.opengrep) {
    ctx.log.warn(
      `qualor: the rules pack ${manifest.version} is tested with OpenGrep ${manifest.opengrep}, not ${ranWith}`,
    );
  }
}

/** OpenGrep's names for the languages of the pack's rules (the manifest's per-rule `languages`). */
const OPENGREP_LANGUAGE: Readonly<Partial<Record<Language, string>>> = {
  javascript: 'javascript',
  typescript: 'typescript',
  python: 'python',
  java: 'java',
  go: 'go',
  csharp: 'csharp',
};

/**
 * The absolute rule files of the pack whose manifest `languages` include OpenGrep's name of one of
 * `languages`, sorted by rule path (a JavaScript file takes the `js` rules, which name both
 * JavaScript and TypeScript).
 */
export function qualorRuleConfigs(pack: QualorPack, languages: ReadonlySet<Language>): string[] {
  const names = new Set<string>();
  for (const l of languages) {
    const name = OPENGREP_LANGUAGE[l];
    if (name !== undefined) names.add(name);
  }
  return [
    ...new Set(
      pack.manifest.rules.filter((r) => r.languages.some((l) => names.has(l))).map((r) => r.path),
    ),
  ]
    .sort(compareCodeUnits)
    .map((rel) => path.join(pack.dir, ...rel.split('/')));
}

const OPENGREP_BYTES_PER_JOB = 512 * 1024 * 1024;
const MAX_OPENGREP_JOBS = 8;

/**
 * Parallel OpenGrep jobs: bounded by `availableParallelism()`, container memory (at least 512 MiB
 * per worker), and `MAX_OPENGREP_JOBS` so concurrent analyzers do not oversubscribe CPU or OOM.
 */
export function opengrepJobs(): number {
  const constrained =
    typeof process.constrainedMemory === 'function' ? process.constrainedMemory() : 0;
  const memBytes = constrained > 0 ? Math.min(totalmem(), constrained) : totalmem();
  const memJobs = Math.max(1, Math.floor(memBytes / OPENGREP_BYTES_PER_JOB));
  return Math.max(1, Math.min(MAX_OPENGREP_JOBS, availableParallelism(), memJobs));
}

function extraConfigArgBytes(configs: readonly string[]): number {
  if (configs.length <= 1) return 0;
  return configs
    .slice(1)
    .reduce((n, c) => n + Buffer.byteLength('--config') + 9 + Buffer.byteLength(c) + 9, 0);
}

function skipOrEngineOnly(
  engine: TaintEngineLog | null,
  taint: TaintRun | null,
  manifest: QualorManifest,
  skip: string,
  reason: boolean | 'oversized',
): Preparation {
  if (engine !== null) return engineOnly(engine, taint);
  const warnings = taintWarnings(taint, manifest, reason);
  return { skip, ...(warnings.length > 0 && { warnings }) };
}

/** The scan's files of the pack's languages, and the main ones among them (the targets). */
interface QualorScope {
  ofLanguages: readonly ScopeFile[];
  inScope: readonly ScopeFile[];
}

/** A scope file's repository path, `/`-separated. */
const relativePath = (root: string, f: ScopeFile) =>
  path.relative(root, f.absPath).split(path.sep).join('/');

function resolveDotnetTaint(
  ctx: AnalyzerContext,
  manifest: QualorManifest,
  tests: ReadonlySet<string>,
): { taint: TaintRun | null; engine: TaintEngineLog | null; byEngine: (rel: string) => boolean } {
  // R-4: the taint engine's complete run replaces the OpenGrep C# rules for the .cs files.
  const taint = ctx.dotnet?.kind === 'collected' ? ctx.dotnet.taint : null;
  if (taint?.kind !== 'ok') return { taint, engine: null, byEngine: () => false };
  const engine = taintEngineLog(taint.sarif, manifest, ctx.root, tests);
  // Only the files the engine analysed (those of a compilation the build recorded) leave
  // OpenGrep: a .cs file of no built project keeps the OpenGrep C# rules (fix round 1, I2).
  const analysed = new Set(taint.sources.map(pathKey));
  return { taint, engine, byEngine: (rel) => analysed.has(pathKey(rel)) };
}

/**
 * The security rules' preparation, as before 0.18-7: the pack's OpenGrep rules of the files'
 * languages on the in-scope main files of at most 1 MiB, with the taint engine's findings in place
 * of the OpenGrep C# rules under `qualor dotnet end` (R-4).
 */
function securityPreparation(
  ctx: AnalyzerContext,
  pack: QualorPack,
  { ofLanguages, inScope }: QualorScope,
  o: { budget: number; jobs: number; ruleSubset: 'all' | 'file-languages' | undefined },
): Preparation {
  const relOf = (f: ScopeFile) => relativePath(ctx.root, f);
  const tests = new Set(ofLanguages.filter((f) => f.kind === 'test').map((f) => pathKey(relOf(f))));
  const { taint, engine, byEngine } = resolveDotnetTaint(ctx, pack.manifest, tests);
  const forOpengrep = inScope
    .map((f) => ({ f, rel: relOf(f) }))
    .filter(({ f, rel }) => engine === null || f.language !== 'csharp' || !byEngine(rel));
  if (engine !== null && forOpengrep.length === 0) return engineOnly(engine, taint);
  // Cap explicit OpenGrep targets at 1 MiB, matching the `--max-target-bytes` fallback bound.
  const kept = forOpengrep.filter(({ f }) => f.size <= MAX_ANALYZED_BYTES);
  const skippedLarge = forOpengrep.length - kept.length;
  if (skippedLarge > 0) {
    ctx.log.warn(`qualor: ${skippedLarge} file(s) larger than 1 MiB were not analysed`);
  }
  if (kept.length === 0) {
    return skipOrEngineOnly(
      engine,
      taint,
      pack.manifest,
      'no main files in scope (all are larger than 1 MiB)',
      'oversized',
    );
  }
  const matchedConfigs = qualorRuleConfigs(pack, new Set(kept.map(({ f }) => f.language)));
  if (matchedConfigs.length === 0) {
    return skipOrEngineOnly(
      engine,
      taint,
      pack.manifest,
      'the rules pack has no rules for this language',
      false,
    );
  }
  // Every rule applies: the rules directory, unless each rule file is to be named.
  const configs =
    o.ruleSubset !== 'file-languages' && matchedConfigs.length === pack.manifest.rules.length
      ? [path.join(pack.dir, 'rules')]
      : matchedConfigs;
  // Plan 6B-1: only the OpenGrep the pack is tested with, never Semgrep.
  const opengrep = ctx.resolveBinary('opengrep');
  // The engine's findings stand without OpenGrep (Task 24), whatever happens to its run.
  const salvage = engine === null ? undefined : { sarif: engine.sarif, version: engine.version };
  const fallbackWarnings = taintWarnings(taint, pack.manifest, opengrep === null);
  if (opengrep === null) {
    return {
      unavailable: OPENGREP_NOT_INSTALLED,
      ...(salvage && { salvage }),
      ...(fallbackWarnings.length > 0 && { warnings: fallbackWarnings }),
    };
  }
  return buildOpengrepRun({
    ctx,
    opengrep,
    pack,
    configs,
    files: kept.map(({ rel }) => rel),
    budget: o.budget,
    jobs: o.jobs,
    tests,
    engine,
    byEngine,
    salvage,
    fallbackWarnings,
  });
}

const YAML_ALIAS_RE = /(?:^|[\s:,[{])[*&][A-Za-z0-9_-]+|^[ \t]*<<[ \t]*:/m;
const expandedYamlCache = new Map<string, string>();
const MAX_EXPANDED_YAML_CACHE = 512;

/** True when a rule file uses YAML anchors, aliases, or merge keys that OCaml osemgrep rejects. */
export function hasYamlAliases(text: string): boolean {
  return YAML_ALIAS_RE.test(text);
}

function expandYamlText(cacheKey: string, raw: string): string {
  const cached = expandedYamlCache.get(cacheKey);
  if (cached !== undefined) return cached;
  const parsed: unknown = parseYaml(raw, { merge: true });
  const expanded = stringifyYaml(parsed, { aliasDuplicateObjects: false, lineWidth: 0 });
  if (expandedYamlCache.size >= MAX_EXPANDED_YAML_CACHE) {
    const oldest = expandedYamlCache.keys().next().value;
    if (oldest !== undefined) expandedYamlCache.delete(oldest);
  }
  expandedYamlCache.set(cacheKey, expanded);
  return expanded;
}

function writeExpandedRuleFile(
  srcFile: string,
  dstFile: string,
  raw: string,
  shaByPath: ReadonlyMap<string, string>,
): void {
  const digest = shaByPath.get(srcFile) ?? createHash('sha256').update(raw).digest('hex');
  const expanded = expandYamlText(`${srcFile}\0${digest}`, raw);
  mkdirSync(path.dirname(dstFile), { recursive: true });
  writeFileSync(dstFile, expanded, 'utf8');
}

function mirrorExpandedDir(
  srcDir: string,
  dstDir: string,
  shaByPath: ReadonlyMap<string, string>,
): void {
  mkdirSync(dstDir, { recursive: true });
  for (const entry of readdirSync(srcDir, { withFileTypes: true })) {
    const src = path.join(srcDir, entry.name);
    const dst = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      mirrorExpandedDir(src, dst, shaByPath);
    } else if (entry.name.endsWith('.yml') || entry.name.endsWith('.yaml')) {
      const raw = readFileSync(src, 'utf8');
      if (hasYamlAliases(raw)) writeExpandedRuleFile(src, dst, raw, shaByPath);
      else copyFileSync(src, dst);
    } else {
      copyFileSync(src, dst);
    }
  }
}

/**
 * Rewrites rule configs containing YAML anchors/aliases into `workDir/opengrep-rules` so native
 * OCaml `opengrep-core` parses every rule cleanly without modifying the verified pack on disk.
 */
function prepareNativeOpengrepConfigs(
  configs: readonly string[],
  pack: QualorPack,
  workDir: string,
): string[] {
  const shaByPath = new Map<string, string>();
  for (const r of pack.manifest.rules) {
    shaByPath.set(path.join(pack.dir, ...r.path.split('/')), r.sha256);
  }
  const outRoot = path.join(workDir, 'opengrep-rules');
  return configs.map((cfg) => {
    if (statSync(cfg).isDirectory()) {
      const rel = path.relative(pack.dir, cfg);
      const dstDir =
        rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel)
          ? path.join(outRoot, rel)
          : path.join(outRoot, path.basename(cfg));
      mirrorExpandedDir(cfg, dstDir, shaByPath);
      return dstDir;
    }
    const raw = readFileSync(cfg, 'utf8');
    if (!hasYamlAliases(raw)) return cfg;
    const rel = path.relative(pack.dir, cfg);
    const dstFile =
      rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel)
        ? path.join(outRoot, rel)
        : path.join(outRoot, path.basename(cfg));
    writeExpandedRuleFile(cfg, dstFile, raw, shaByPath);
    return dstFile;
  });
}

function buildOpengrepRun(params: {
  ctx: AnalyzerContext;
  opengrep: string;
  pack: QualorPack;
  configs: readonly string[];
  files: readonly string[];
  budget: number;
  jobs: number;
  tests: ReadonlySet<string>;
  engine: TaintEngineLog | null;
  byEngine: (rel: string) => boolean;
  salvage: { sarif: Record<string, unknown>; version: string | null } | undefined;
  fallbackWarnings: readonly NormalizeWarning[];
}): Preparation {
  const { ctx, opengrep, pack, configs, files, budget, jobs, tests, engine, byEngine } = params;
  const effectiveConfigs = isNativeOpengrepCore(opengrep)
    ? prepareNativeOpengrepConfigs(configs, pack, ctx.workDir)
    : configs;
  // Named files are scanned whatever .gitignore, .semgrepignore or OpenGrep's own ignores say.
  const explicit = fitsCommandLine(
    files,
    Math.max(0, budget - extraConfigArgBytes(effectiveConfigs)),
    ctx,
  );
  const out = path.join(ctx.workDir, 'qualor.sarif');
  return {
    run: {
      command: opengrep,
      args: [
        'scan',
        ...effectiveConfigs.flatMap((c) => ['--config', c]),
        // Taint followed through the file's own functions, as the pack is tested (plan 6B-6).
        ...(pack.manifest.taintIntrafile === true ? ['--taint-intrafile'] : []),
        '-j',
        String(jobs),
        '--sarif',
        '--output',
        out,
        ...offlineFlags('opengrep'),
        ...opengrepTargets(explicit, files, ctx),
      ],
      cwd: ctx.root,
      env: deadProxyEnv(),
      dropEnv: isOpengrepVariable,
      sarifPath: out,
      exclusive: OPENGREP_GROUP,
      // Like the semgrep engine: exit 0 with or without findings; anything else is a failure.
      okExitCodes: [0],
      version: null,
      transform: (output: unknown) => {
        warnOtherOpengrep(output, pack.manifest, ctx);
        withQualorRules(output, pack.manifest);
        dropResultsOn(output, tests, ctx.root);
        if (engine !== null) withTaintEngineRuns(output, engine.sarif, ctx.root, byEngine);
        return output;
      },
      ...(params.salvage !== undefined && { salvage: params.salvage }),
      ...(params.fallbackWarnings.length > 0 && { warnings: [...params.fallbackWarnings] }),
    },
  };
}

/**
 * The taint engine's findings (its collected run, when it analysed every file) with the quality
 * rules: ast-grep is then the run, the engine's runs first and kept whatever ast-grep does, its
 * version the engine's as before. The reasons are the composed run's: a failure names ast-grep,
 * and the kept findings are Qualor's security rules' (`MAIN_KEPT_NOTE`).
 */
function collectedWithQuality(
  collected: Extract<Preparation, { collected: unknown }>['collected'],
  quality: AstGrepCommand | { unavailable: string },
): Preparation {
  const salvage = {
    sarif: collected.sarif,
    version: collected.version,
    note: MAIN_KEPT_NOTE,
    runName: 'ast-grep',
  };
  const warnings = collected.warnings !== undefined ? { warnings: collected.warnings } : {};
  if ('unavailable' in quality) return { unavailable: quality.unavailable, salvage, ...warnings };
  const convert = quality.transform;
  return {
    run: {
      ...quality,
      version: collected.version,
      salvage,
      ...warnings,
      transform: (output: unknown, stdout: string, stderr?: string) => ({
        version: '2.1.0',
        runs: [
          ...arrayProperty(collected.sarif, 'runs'),
          ...arrayProperty(convert?.(output, stdout, stderr), 'runs'),
        ],
      }),
    },
  };
}

/**
 * The quality rules as the whole run when the security rules have nothing to run (no OpenGrep rule
 * of the files' languages, or every file over 1 MiB, and no taint engine findings); the skip's
 * warnings stay with it. ast-grep reading no target leaves the skip as it was.
 */
function qualityAlone(
  part: AstGrepCommand | { unavailable: string } | { empty: unknown },
  skipped: Extract<Preparation, { skip: string }>,
): Preparation {
  const warnings = skipped.warnings ?? [];
  if ('empty' in part) return skipped;
  if ('unavailable' in part) {
    return { unavailable: part.unavailable, ...(warnings.length > 0 && { warnings }) };
  }
  return { run: { ...part, ...(warnings.length > 0 && { warnings }) } };
}

type QualityPart = Awaited<ReturnType<typeof qualityCommand>>;

/** The quality rules as the whole run (`part: 'quality'`). */
function qualityOnly(run: QualityPart): Preparation {
  // ast-grep reads no target (logged): the rules ran on no file.
  if ('empty' in run) return { collected: { sarif: run.empty, version: null } };
  return 'unavailable' in run ? run : { run };
}

/**
 * The security rules' preparation with the quality rules joined to it, as far as both ran. The
 * quality command is built only when something can use it.
 */
async function securityWithQuality(
  security: Preparation,
  quality: () => Promise<QualityPart>,
): Promise<Preparation> {
  if ('skip' in security) return qualityAlone(await quality(), security);
  if (!('collected' in security) && !('run' in security)) return security;
  const part = await quality();
  // ast-grep reads no target (logged): the security rules' run, as without a quality rule.
  if ('empty' in part) return security;
  if ('collected' in security) return collectedWithQuality(security.collected, part);
  return {
    run: security.run,
    part: {
      name: 'ast-grep',
      run: part,
      mainKeptNote: MAIN_KEPT_NOTE,
      partKeptNote: PART_KEPT_NOTE,
    },
  };
}

export function createQualorAnalyzer(
  o: {
    defaultDir?: string;
    maxTargetArgBytes?: number;
    /** Only this pack directory; QUALOR_RULES_DIR is not read. */
    packDir?: string;
    /** 'file-languages': one --config per manifest rule whose `languages` meet the files' languages. Default 'all'. */
    ruleSubset?: 'all' | 'file-languages';
    /**
     * 0.18-7: 'security' runs the OpenGrep rules (and the taint engine's findings) as before;
     * 'quality' the ast-grep code quality rules alone (variant 'quality'); 'all' (default) both,
     * the quality rules as the run's part when one applies.
     */
    part?: 'all' | 'security' | 'quality';
    /** OpenGrep's `-j`; default `opengrepJobs()`. */
    jobs?: number;
  } = {},
): Analyzer {
  const defaultDir = o.defaultDir ?? DEFAULT_QUALOR_RULES_DIR;
  const budget = o.maxTargetArgBytes ?? MAX_TARGET_ARG_BYTES;
  const jobs = Math.max(1, Math.floor(o.jobs ?? opengrepJobs()));
  const mode = o.part ?? 'all';
  const prepare = async (ctx: AnalyzerContext): Promise<Preparation> => {
    const pack = locateQualorPack(
      ctx.root,
      o.packDir === undefined ? ctx.env : {},
      o.packDir ?? defaultDir,
    );
    if (!('manifest' in pack)) return pack;
    const ofLanguages = ctx.files.filter((f) => QUALOR_LANGUAGES.includes(f.language));
    if (ofLanguages.length === 0) {
      return { skip: 'no JavaScript, TypeScript, Python, Java, Go or C# files in scope' };
    }
    // The rules analyse application code: test files (`tests.include`) are not targets.
    const inScope = ofLanguages.filter((f) => f.kind === 'main');
    if (inScope.length === 0) return { skip: 'no main files in scope' };
    const plan =
      mode === 'security' ? null : qualityPlan(pack, new Set(inScope.map((f) => f.language)));
    const quality = (p: NonNullable<typeof plan>) =>
      qualityCommand(ctx, p, {
        pack,
        files: inScope.map((f) => ({ rel: relativePath(ctx.root, f), language: f.language })),
        fits: (targets) => fitsCommandLine(targets, budget, ctx, 'ast-grep'),
      });
    if (mode === 'quality') {
      return plan === null ? { skip: NO_QUALITY_RULES } : qualityOnly(await quality(plan));
    }
    const security = securityPreparation(
      ctx,
      pack,
      { ofLanguages, inScope },
      { budget, jobs, ruleSubset: o.ruleSubset },
    );
    // No quality rule applies (a pack older than 0.18-7 has none): exactly as before.
    if (plan === null) return security;
    return securityWithQuality(security, () => quality(plan));
  };
  return {
    id: 'qualor',
    languages: QUALOR_LANGUAGES,
    // The rules apply to these languages only (report-format §5), so language profiles govern them.
    ruleLanguages: QUALOR_LANGUAGES,
    ...(mode === 'quality' && { variant: 'quality' }),
    prepare: async (ctx) => {
      const prep = await prepare(ctx);
      // Plan 6B-6: never unpacking OpenGrep at the same time as another qualor scan.
      if ('run' in prep && prep.run.exclusive === OPENGREP_GROUP) {
        await warmOpengrep(ctx, prep.run.command);
      }
      return prep;
    },
  };
}

export const qualorAnalyzer = createQualorAnalyzer();
