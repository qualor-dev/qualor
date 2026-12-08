import path from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import type { QualorConfig, ReportFinding } from '@qualor/shared';
import ignore from 'ignore';
import { FLAT_CONFIGS, isLegacyConfig, LEGACY_CONFIGS, readsEslintrc } from '../analyzers/eslint';
import { DETEKT_CONFIG_CANDIDATES } from '../analyzers/detekt-config';
import { STYLELINT_CONFIG_FILES } from '../analyzers/stylelint-config';
import {
  MAX_SWIFTLINT_CONFIG_BYTES,
  parseSwiftlintYaml,
  planSwiftlintConfig,
} from '../analyzers/swiftlint-config';
import { globMatcher } from '../discovery/discover';
import { isIgnored, type IgnoreLayer } from '../discovery/gitignore';
import { lineOfKey, scopeMatcher, type GuardConfigs } from './config';
import { guardFinding, listed } from './findings';
import type { GuardChange, TextSkip } from './types';

/** TC-2 may set this false: the second kind (edits to configuration) can be left out (§8.2). */
export const GUARD_REPORTS_CONFIG_EDITS = true;

/**
 * Every key of `analyzers` with its name in docs/guide/languages-and-analyzers.md. The order is
 * the order statements and analyzer names follow.
 */
export const ANALYZER_NAMES = {
  eslint: 'ESLint',
  sonarjs: 'SonarJS',
  ruff: 'Ruff',
  pmd: 'PMD',
  spotbugs: 'SpotBugs',
  semgrep: 'Semgrep',
  qualor: "Qualor's own rules",
  gitleaks: 'Gitleaks',
  trivy: 'Trivy',
  'trivy-iac': 'Trivy IaC',
  roslyn: 'Roslyn',
  stylelint: 'stylelint',
  htmlhint: 'HTMLHint',
  detekt: 'detekt',
  swiftlint: 'SwiftLint',
  phpstan: 'PHPStan',
  rubocop: 'RuboCop',
  staticcheck: 'staticcheck',
  govet: 'go vet',
  gosec: 'gosec',
  cppcheck: 'cppcheck',
  'clang-tidy': 'clang-tidy',
} as const satisfies Record<keyof QualorConfig['analyzers'], string>;

export type AnalyzerId = keyof typeof ANALYZER_NAMES;
const ANALYZER_IDS = Object.keys(ANALYZER_NAMES) as AnalyzerId[];

export interface ConfigStatement {
  key: string;
  text: string;
  kind: 'narrows' | 'edits';
  line: number | null;
  /** The R5 names this statement contributes to the finding's identity (Ruling P22). */
  names: string[];
}

/** Files leaving the scan: by `qualor.yml`, and by each changed `.gitignore` (path → files). */
export interface Leaving {
  byQualorYml: string[];
  byGitignore: Map<string, string[]>;
}

type Texts = ReadonlyMap<string, string | TextSkip>;

const TEXT_SKIPS: ReadonlySet<string> = new Set(['too_large', 'binary', 'not_utf8', 'missing']);

const bt = (s: string) => `\`${s}\``;
const plain = (s: string) => s;

/** Entries of `after` that are not in `before`, in `after`'s order. */
const gained = (before: readonly string[], after: readonly string[]) => {
  const had = new Set(before);
  return [...new Set(after)].filter((e) => !had.has(e));
};

// ---------------------------------------------------------------------------------------------
// Statements of qualor.yml

const LIST_LOSSES: { analyzer: AnalyzerId; key: string; text: string }[] = [
  { analyzer: 'ruff', key: 'select', text: 'selects fewer Ruff rules' },
  { analyzer: 'pmd', key: 'rulesets', text: 'uses fewer PMD rulesets' },
  { analyzer: 'semgrep', key: 'configs', text: 'uses fewer Semgrep configurations' },
  { analyzer: 'rubocop', key: 'select', text: 'selects fewer RuboCop cops' },
  { analyzer: 'cppcheck', key: 'enable', text: 'enables fewer cppcheck checks' },
  { analyzer: 'cppcheck', key: 'select', text: 'enables fewer cppcheck checks' },
];

const LIST_GAINS: { analyzer: AnalyzerId; key: string; noun: string }[] = [
  { analyzer: 'ruff', key: 'ignore', noun: 'Ruff rules' },
  { analyzer: 'rubocop', key: 'ignore', noun: 'RuboCop cops' },
  { analyzer: 'gosec', key: 'exclude', noun: 'gosec rules' },
];

const OFF_SWITCHES: { analyzer: AnalyzerId; key: string; text: string }[] = [
  {
    analyzer: 'sonarjs',
    key: 'typeChecking',
    text: 'switches off type checking for SonarJS rules',
  },
  { analyzer: 'trivy', key: 'licenses', text: 'switches off the licence scan' },
  {
    analyzer: 'roslyn',
    key: 'bundledAnalyzers',
    text: 'switches off the bundled Roslyn analyzers',
  },
  { analyzer: 'roslyn', key: 'sonarAnalyzer', text: 'switches off SonarAnalyzer' },
];

/** The analyzers with a `configFile`, whose configuration files can switch them off (PF43). */
export const CONFIG_FILE_ANALYZERS: readonly AnalyzerId[] = [
  'eslint',
  'gitleaks',
  'stylelint',
  'htmlhint',
  'detekt',
  'swiftlint',
  'clang-tidy',
];

function analyzerSection(config: QualorConfig, id: AnalyzerId): Record<string, unknown> {
  return config.analyzers[id] as Record<string, unknown>;
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.map(String) : [];
}

function phpstanRank(level: number | 'max'): number {
  return level === 'max' ? 11 : level;
}

function mergeSameText(statements: ConfigStatement[]): ConfigStatement[] {
  const out: ConfigStatement[] = [];
  for (const s of statements) {
    const same = out.find((o) => o.kind === 'narrows' && s.kind === 'narrows' && o.text === s.text);
    if (same === undefined) out.push({ ...s, names: [...s.names] });
    else same.names.push(...s.names);
  }
  return out;
}

/** Everything of the judged table that needs no file list, plus the edits of any analyzer. */
export function qualorYmlStatements(
  configs: GuardConfigs,
  headText: string | null,
): ConfigStatement[] {
  if (configs.base === null) return [];
  const base = configs.base.config;
  const head = configs.head.config;
  const lineOf = (key: string): number | null =>
    headText === null ? null : lineOfKey(headText, key.split('.'));
  const narrows: ConfigStatement[] = [];
  const add = (key: string, text: string, names: string[]) =>
    narrows.push({ key, text, kind: 'narrows', line: lineOf(key), names });

  for (const id of ANALYZER_IDS) {
    const before = analyzerSection(base, id)['enabled'];
    const after = analyzerSection(head, id)['enabled'];
    if (before !== false && after === false) {
      add(`analyzers.${id}.enabled`, `switches off ${ANALYZER_NAMES[id]}`, [
        `analyzers.${id}.enabled=false`,
      ]);
    }
  }
  for (const { analyzer, key, text } of LIST_LOSSES) {
    const before = strings(analyzerSection(base, analyzer)[key]);
    const after = strings(analyzerSection(head, analyzer)[key]);
    const lost = gained(after, before);
    if (lost.length > 0) {
      const full = `analyzers.${analyzer}.${key}`;
      add(
        full,
        text,
        lost.map((e) => `${full}-=${e}`),
      );
    }
  }
  for (const { analyzer, key, noun } of LIST_GAINS) {
    const before = strings(analyzerSection(base, analyzer)[key]);
    const after = strings(analyzerSection(head, analyzer)[key]);
    const added = gained(before, after);
    if (added.length > 0) {
      const full = `analyzers.${analyzer}.${key}`;
      add(
        full,
        `ignores more ${noun}: ${listed(added, bt)}`,
        added.map((e) => `${full}+=${e}`),
      );
    }
  }
  const levelBefore = base.analyzers.phpstan.level;
  const levelAfter = head.analyzers.phpstan.level;
  if (phpstanRank(levelAfter) < phpstanRank(levelBefore)) {
    add(
      'analyzers.phpstan.level',
      `lowers the PHPStan level from ${levelBefore} to ${levelAfter}`,
      [`analyzers.phpstan.level=${levelAfter}`],
    );
  }
  for (const { analyzer, key, text } of OFF_SWITCHES) {
    const before = analyzerSection(base, analyzer)[key];
    const after = analyzerSection(head, analyzer)[key];
    if (before !== false && after === false) {
      const full = `analyzers.${analyzer}.${key}`;
      add(full, text, [`${full}=false`]);
    }
  }
  const testNames: string[] = [];
  for (const kind of ['include', 'exclude'] as const) {
    for (const e of gained(base.tests[kind], head.tests[kind]))
      testNames.push(`tests.${kind}+=${e}`);
    for (const e of gained(head.tests[kind], base.tests[kind]))
      testNames.push(`tests.${kind}-=${e}`);
  }
  if (testNames.length > 0) add('tests', 'changes which files count as tests', testNames);
  const headReports = new Set(head.coverage.reports.map((r) => r.path));
  for (const report of base.coverage.reports) {
    if (!headReports.has(report.path)) {
      add('coverage.reports', `no longer reads the coverage report ${bt(report.path)}`, [
        `coverage.reports-=${report.path}`,
      ]);
    }
  }
  if (base.gate.wait !== false && head.gate.wait === false) {
    add('gate.wait', 'no longer waits for the quality gate', ['gate.wait=false']);
  }

  const edits: ConfigStatement[] = [];
  for (const id of CONFIG_FILE_ANALYZERS) {
    const before = analyzerSection(base, id)['configFile'] ?? null;
    const after = analyzerSection(head, id)['configFile'] ?? null;
    if (before !== after) {
      const key = `analyzers.${id}.configFile`;
      edits.push({
        key,
        text: ANALYZER_NAMES[id],
        kind: 'edits',
        line: lineOf(key),
        names: [`${key}=${after === null ? '' : String(after)}`],
      });
    }
  }
  if (!isDeepStrictEqual(base.analyzers.eslint.args, head.analyzers.eslint.args)) {
    edits.push({
      key: 'analyzers.eslint.args',
      text: ANALYZER_NAMES.eslint,
      kind: 'edits',
      line: lineOf('analyzers.eslint.args'),
      names: [`analyzers.eslint.args=${head.analyzers.eslint.args.join(' ')}`],
    });
  }
  edits.sort((a, b) => analyzerIndex(a.key) - analyzerIndex(b.key));
  return [...mergeSameText(narrows), ...edits];
}

function analyzerIndex(key: string): number {
  return ANALYZER_IDS.indexOf(key.split('.')[1] as AnalyzerId);
}

// ---------------------------------------------------------------------------------------------
// Files leaving the scan

function layersFrom(texts: ReadonlyMap<string, string>): IgnoreLayer[] {
  const layers: IgnoreLayer[] = [];
  for (const [file, text] of texts) {
    const dir = path.posix.dirname(file);
    layers.push({ base: dir === '.' ? '' : dir, rules: ignore().add(text) });
  }
  return layers.sort((a, b) => a.base.length - b.base.length);
}

function scopeWith(
  config: QualorConfig,
  layers: readonly IgnoreLayer[],
): (file: string) => boolean {
  const scope = scopeMatcher(config);
  return (file) => scope(file) && !(config.sources.useGitignore && isIgnored(layers, file, false));
}

const isGitignore = (p: string) => p === '.gitignore' || p.endsWith('/.gitignore');
const dirOf = (file: string) => {
  const dir = path.posix.dirname(file);
  return dir === '.' ? '' : dir;
};
const under = (dir: string, file: string) => dir === '' || file.startsWith(`${dir}/`);

const changedGitignores = (changed: readonly GuardChange[]): Set<string> => {
  const found = new Set<string>();
  for (const c of changed) {
    for (const p of [c.path, c.from]) if (p !== null && isGitignore(p)) found.add(p);
  }
  return found;
};

/**
 * Whether files can have left the scan at all: the `sources` sections differ, or a `.gitignore`
 * was changed. Most merge requests touch neither, so the caller lists files only when this holds.
 */
export function filesLeavingTriggered(input: {
  configs: GuardConfigs;
  changed: readonly GuardChange[];
}): boolean {
  const head = input.configs.head.config;
  const base = input.configs.base?.config ?? head;
  return (
    !isDeepStrictEqual(base.sources, head.sources) || changedGitignores(input.changed).size > 0
  );
}

/** Pure: the caller lists the head's regular files and both sides' .gitignore texts. */
export function filesLeavingScan(input: {
  configs: GuardConfigs;
  headFiles: ReadonlySet<string>;
  changed: readonly GuardChange[];
  headTracked: readonly string[];
  isBinaryAtHead(path: string): boolean;
  gitignores: { base: ReadonlyMap<string, string>; head: ReadonlyMap<string, string> };
}): Leaving {
  const result: Leaving = { byQualorYml: [], byGitignore: new Map() };
  if (!filesLeavingTriggered(input)) return result;
  const head = input.configs.head.config;
  const base = input.configs.base?.config ?? head;
  const changedIgnores = changedGitignores(input.changed);

  const baseLayers = layersFrom(input.gitignores.base);
  const headLayers = layersFrom(input.gitignores.head);
  const byIgnore = new Map<string, string[]>();
  const baseInBase = scopeWith(base, baseLayers);
  const headInBase = scopeWith(head, baseLayers);
  const baseInHead = scopeWith(base, headLayers);
  for (const file of input.headTracked) {
    if (input.headFiles.has(file) || !baseInBase(file)) continue;
    const byYml = !headInBase(file);
    let nearest: string | null = null;
    if (!baseInHead(file)) {
      for (const g of changedIgnores) {
        if (!under(dirOf(g), file)) continue;
        if (nearest === null || dirOf(g).length > dirOf(nearest).length) nearest = g;
      }
    }
    if (!byYml && nearest === null) continue;
    if (input.isBinaryAtHead(file)) continue;
    if (byYml) result.byQualorYml.push(file);
    if (nearest !== null) {
      let list = byIgnore.get(nearest);
      if (list === undefined) byIgnore.set(nearest, (list = []));
      list.push(file);
    }
  }
  result.byQualorYml.sort();
  for (const key of [...byIgnore.keys()].sort()) {
    result.byGitignore.set(key, (byIgnore.get(key) ?? []).sort());
  }
  return result;
}

// ---------------------------------------------------------------------------------------------
// Files an analyzer loads

/** A repository path from a configuration entry; null for an absolute one or one leaving the root. */
function repoEntry(raw: string): string | null {
  const slashed = raw.replaceAll('\\', '/');
  if (slashed.startsWith('/') || /^[A-Za-z]:/.test(slashed)) return null;
  const normal = path.posix.normalize(slashed).replace(/\/+$/, '');
  if (normal === '' || normal === '.' || normal === '..' || normal.startsWith('../')) return null;
  return normal;
}

/** Analyzers whose `configFile: qualor-default` forces Qualor's own configuration. */
const FORCES_DEFAULT: ReadonlySet<string> = new Set([
  'stylelint',
  'htmlhint',
  'swiftlint',
  'clang-tidy',
]);

/**
 * An analyzer's `configFile`: a repository path as written, 'default' (qualor-default: Qualor's own
 * configuration, no root file is read; only for the analyzers whose schema accepts it) or null (the
 * root fallback).
 */
function configFileOf(config: QualorConfig, id: AnalyzerId): string | 'default' | null {
  const value = analyzerSection(config, id)['configFile'];
  if (typeof value !== 'string') return null;
  if (value !== 'qualor-default') return value;
  return FORCES_DEFAULT.has(id) ? 'default' : null;
}

/** Engine id → the repository paths it loads at the base or the head (`**\/<name>` is every such file). */
export function analyzerConfigFiles(input: {
  configs: GuardConfigs;
  ranEngines: ReadonlySet<string>;
  existsAtBase(path: string): boolean;
  existsAtHead(path: string): boolean;
  gitleaksFiles: readonly string[];
}): Map<string, string[]> {
  const sides = [
    ...(input.configs.base === null
      ? []
      : [{ config: input.configs.base.config, exists: input.existsAtBase }]),
    { config: input.configs.head.config, exists: input.existsAtHead },
  ];
  const out = new Map<string, string[]>();
  for (const id of ANALYZER_IDS) {
    if (!input.ranEngines.has(id)) continue;
    const entries = new Set<string>();
    const put = (raw: string | null | undefined) => {
      const entry = raw === null || raw === undefined ? null : repoEntry(raw);
      if (entry !== null) entries.add(entry);
    };
    const configFile = (config: QualorConfig) => configFileOf(config, id);
    const putConfig = (own: string | 'default' | null, fallback: string) => {
      if (own !== 'default') put(own ?? fallback);
    };
    const firstOf = (list: readonly string[], exists: (p: string) => boolean) =>
      list.find((p) => exists(p));
    switch (id) {
      case 'eslint':
        for (const { config, exists } of sides) {
          const own = configFile(config);
          if (own !== null) put(own);
          else {
            const found = firstOf([...FLAT_CONFIGS, ...LEGACY_CONFIGS], exists);
            put(found ?? 'package.json');
          }
        }
        break;
      case 'gitleaks':
        for (const f of input.gitleaksFiles) entries.add(f);
        for (const f of ['.gitleaks.toml', '.gitleaksignore']) {
          if (input.configs.base !== null && input.existsAtBase(f)) entries.add(f);
        }
        break;
      case 'stylelint':
        for (const { config, exists } of sides) {
          const own = configFile(config);
          if (own === 'default') continue;
          if (own !== null) put(own);
          else {
            put(
              firstOf(
                STYLELINT_CONFIG_FILES.filter((f) => f !== 'package.json'),
                exists,
              ),
            );
            put('package.json');
          }
        }
        entries.add('.stylelintignore');
        break;
      case 'htmlhint':
        for (const { config } of sides) putConfig(configFile(config), '.htmlhintrc');
        break;
      case 'detekt':
        for (const { config, exists } of sides) {
          const own = configFile(config);
          if (own !== null) put(own);
          else put(firstOf(DETEKT_CONFIG_CANDIDATES, exists));
        }
        break;
      case 'swiftlint':
        for (const { config } of sides) putConfig(configFile(config), '.swiftlint.yml');
        break;
      case 'clang-tidy':
        for (const { config } of sides) putConfig(configFile(config), '.clang-tidy');
        break;
      case 'roslyn':
        entries.add('**/.editorconfig').add('**/.globalconfig');
        break;
      case 'staticcheck':
        entries.add('**/staticcheck.conf');
        break;
      case 'semgrep':
        entries.add('.semgrepignore');
        for (const { config } of sides) {
          for (const c of config.analyzers.semgrep.configs) if (c !== 'qualor-default') put(c);
        }
        break;
      case 'pmd':
        for (const { config } of sides) {
          for (const r of config.analyzers.pmd.rulesets) if (r !== 'qualor-default') put(r);
        }
        break;
      default:
        break;
    }
    if (entries.size > 0) out.set(id, [...entries]);
  }
  return out;
}

function entryMatches(entry: string, file: string): boolean {
  if (entry.startsWith('**/')) return path.posix.basename(file) === entry.slice(3);
  return file === entry || file.startsWith(`${entry}/`);
}

// ---------------------------------------------------------------------------------------------
// Analyzers a change switches off (Ruling PF43)

/** SwiftLint's root configuration, read when `configFile` is not set. */
const SWIFTLINT_ROOT_CONFIG = '.swiftlint.yml';

/**
 * What an analyzer reads on one side: a configuration (`file`, or null for a root file it finds
 * itself or its defaults), none (`file`: the missing `configFile`, or null when ESLint finds no
 * configuration), only a legacy ESLint configuration, or a SwiftLint configuration it refuses.
 */
export type ConfigurationRead =
  | { kind: 'reads'; file: string | null }
  | { kind: 'none'; file: string | null }
  | { kind: 'legacy'; file: string }
  | { kind: 'refused'; file: string };

/** One side's text of a path; undefined or `missing` when the file is not there. */
type SideText = (path: string) => string | TextSkip | undefined;

/** The files `configurationRead` reads on a side with this configuration. */
export function configurationPaths(config: QualorConfig): string[] {
  const paths = new Set<string>([
    ...FLAT_CONFIGS,
    ...LEGACY_CONFIGS,
    'package.json',
    SWIFTLINT_ROOT_CONFIG,
  ]);
  for (const id of CONFIG_FILE_ANALYZERS) {
    const own = configFileOf(config, id);
    const entry = own === null || own === 'default' ? null : repoEntry(own);
    if (entry !== null) paths.add(entry);
  }
  return [...paths];
}

/**
 * How SwiftLint takes `file`, as `loadSwiftlintConfig` does: refused when it is over 1 MiB, not
 * UTF-8, or a YAML document that Qualor's plan refuses. A binary file cannot be judged: read.
 */
function swiftlintVerdict(file: string, text: string | TextSkip | undefined): ConfigurationRead {
  if (text === 'too_large' || text === 'not_utf8') return { kind: 'refused', file };
  if (text === undefined || TEXT_SKIPS.has(text)) return { kind: 'reads', file };
  const bytes = new TextEncoder().encode(text);
  if (bytes.length > MAX_SWIFTLINT_CONFIG_BYTES) return { kind: 'refused', file };
  const parsed = parseSwiftlintYaml(bytes);
  if ('error' in parsed) return { kind: 'refused', file };
  const plan = planSwiftlintConfig(parsed.ok, dirOf(file), file);
  return 'skip' in plan ? { kind: 'refused', file } : { kind: 'reads', file };
}

/**
 * What `id` reads on one side, found as its analyzer looks for it, from that side's files. Null for
 * an analyzer without a `configFile`, or for one outside the repository.
 */
export function configurationRead(
  id: string,
  config: QualorConfig,
  text: SideText,
): ConfigurationRead | null {
  const analyzer = CONFIG_FILE_ANALYZERS.find((a) => a === id);
  if (analyzer === undefined) return null;
  const exists = (p: string) => {
    const value = text(p);
    return value !== undefined && value !== 'missing';
  };
  const own = configFileOf(config, analyzer);
  if (own === 'default') return { kind: 'reads', file: null };
  if (own !== null) {
    const file = repoEntry(own);
    if (file === null) return null;
    if (!exists(file)) return { kind: 'none', file };
    if (analyzer === 'swiftlint') return swiftlintVerdict(file, text(file));
    const legacy = analyzer === 'eslint' && isLegacyConfig(file);
    return legacy ? { kind: 'legacy', file } : { kind: 'reads', file };
  }
  if (analyzer === 'eslint') {
    const flat = FLAT_CONFIGS.find(exists);
    if (flat !== undefined) return { kind: 'reads', file: flat };
    const pkgText = text('package.json');
    const pkg = pkgText === undefined || TEXT_SKIPS.has(pkgText) ? null : parseObject(pkgText);
    const legacy =
      LEGACY_CONFIGS.find(exists) ??
      (pkg !== null && Object.hasOwn(pkg, 'eslintConfig') ? 'package.json' : undefined);
    return legacy === undefined ? { kind: 'none', file: null } : { kind: 'legacy', file: legacy };
  }
  if (analyzer === 'swiftlint' && exists(SWIFTLINT_ROOT_CONFIG)) {
    return swiftlintVerdict(SWIFTLINT_ROOT_CONFIG, text(SWIFTLINT_ROOT_CONFIG));
  }
  return { kind: 'reads', file: null };
}

/** The leading major of a trimmed version range such as `^9.12.0`, `~8.57.0`, `>=9` or `9.x`. */
const RANGE_MAJOR = /^(?:[~^=v]|>=?)?(\d+)(?:[.\s]|$)/;

/**
 * Ruling V36: the ESLint a `package.json` asks for, in `devDependencies`, else `dependencies`: null
 * when it asks for none, else the major of its range, null for a range without a plain one
 * (`latest`, `workspace:*`).
 */
export function eslintAskedFor(
  text: string | TextSkip | undefined,
): { major: number | null } | null {
  const pkg = text === undefined || TEXT_SKIPS.has(text) ? null : parseObject(text);
  if (pkg === null) return null;
  for (const key of ['devDependencies', 'dependencies']) {
    const deps = pkg[key];
    const range =
      typeof deps === 'object' && deps !== null
        ? (deps as Record<string, unknown>)['eslint']
        : undefined;
    if (typeof range !== 'string') continue;
    const major = RANGE_MAJOR.exec(range.trim())?.[1];
    return { major: major === undefined ? null : Number(major) };
  }
  return null;
}

/**
 * The files to read on each side for the switch-off statements: those of `configurationPaths`,
 * when the change touches one of them or the configuration file. Most merge requests touch none,
 * so the caller reads them only then.
 */
export function switchOffReads(input: {
  configs: GuardConfigs;
  changed: readonly GuardChange[];
  configPath: string;
}): { base: string[]; head: string[] } {
  const head = input.configs.head.config;
  const reads = {
    base: configurationPaths(input.configs.base?.config ?? head),
    head: configurationPaths(head),
  };
  const watched = new Set([...reads.base, ...reads.head, input.configPath]);
  const touched = input.changed.some(
    (c) => watched.has(c.path) || (c.from !== null && watched.has(c.from)),
  );
  return touched ? reads : { base: [], head: [] };
}

/** A statement about one file: its sentence and the names it adds to the finding's identity. */
interface FileStatement {
  file: string;
  line: number | null;
  text: string;
  names: string[];
}

/**
 * Ruling V50: the `configFile` that qualor.yml now gives `id`, as written, when the head cannot
 * read it: a path outside the repository, or one with no file at the head. Null when the change
 * leaves `configFile` as it was, or points it at a file that exists.
 */
function pointedAway(
  id: AnalyzerId,
  base: QualorConfig,
  head: QualorConfig,
  text: SideText,
): { path: string; outside: boolean } | null {
  const written = (config: QualorConfig) => analyzerSection(config, id)['configFile'] ?? null;
  const value = written(head);
  if (typeof value !== 'string' || value === written(base)) return null;
  const own = configFileOf(head, id);
  if (own === null || own === 'default') return null;
  const file = repoEntry(own);
  // `repoEntry` refuses the root too, which is inside the repository and no file.
  const root = path.posix.normalize(own.replaceAll('\\', '/')).replace(/\/+$/, '') === '.';
  if (file === null) return { path: value, outside: !root };
  const found = text(file);
  return found === undefined || found === 'missing' ? { path: value, outside: false } : null;
}

/**
 * The analyzers the change switches off: each one the head's scan skipped for its own
 * configuration whose configuration existed at the merge base, when qualor.yml points its
 * `configFile` at a path with no file at the head or outside the repository, when the change
 * deletes the only configuration it reads, leaves ESLint only a legacy one, or leaves SwiftLint one
 * it refuses. Rulings V36, V40, V50: only when the change caused it, so ESLint also has to have run
 * at the merge base.
 */
function switchOffStatements(input: {
  configs: GuardConfigs;
  changed: readonly GuardChange[];
  skippedForConfiguration: ReadonlySet<string>;
  dependenciesInstalled: boolean;
  env: NodeJS.ProcessEnv;
  texts: { base: Texts; head: Texts };
  configPath: string;
}): FileStatement[] {
  if (switchOffReads(input).head.length === 0) return [];
  const head = input.configs.head.config;
  const headText = input.configs.head.text;
  const base = input.configs.base?.config ?? head;
  // The paths the change deletes or renames away.
  const gone = new Set(
    input.changed.flatMap((c) => {
      if (c.status === 'D') return [c.path];
      return c.status === 'R' && c.from !== null ? [c.from] : [];
    }),
  );
  // ESLint runs only as the project's own: it ran at the merge base when that package.json asks
  // for it and the checkout has the project's dependencies installed.
  const baseEslint = eslintAskedFor(input.texts.base.get('package.json'));
  const eslintRan = baseEslint !== null && input.dependenciesInstalled;
  const found: FileStatement[] = [];
  for (const id of CONFIG_FILE_ANALYZERS) {
    // Skipped for anything but its configuration (no file in scope, `enabled: false`, a missing
    // program, its version, clang-tidy's compile database): not the change's doing.
    if (!input.skippedForConfiguration.has(id)) continue;
    // Off at the merge base already, or switched off in qualor.yml, which says so itself.
    if (base.analyzers[id].enabled === false || head.analyzers[id].enabled === false) continue;
    if (id === 'eslint' && !eslintRan) continue;
    const before = configurationRead(id, base, (p) => input.texts.base.get(p));
    if (before === null) continue;
    const name = ANALYZER_NAMES[id];
    const off = `This change switches ${name} off in the scan:`;
    // A legacy ESLint configuration was read only by an ESLint that reads eslintrc.
    const read =
      before.kind === 'reads' ||
      (before.kind === 'legacy' && readsEslintrc(baseEslint?.major ?? null, input.env));
    // Ruling V50: qualor.yml points `configFile` where the head has no file. That edit is stated,
    // also when the change deletes the file it points at.
    const pointed = read ? pointedAway(id, base, head, (p) => input.texts.head.get(p)) : null;
    if (pointed !== null) {
      const where = pointed.outside ? 'is outside the repository' : 'does not exist';
      found.push({
        file: input.configPath,
        line: headText === null ? 1 : lineOfKey(headText, ['analyzers', id, 'configFile']),
        text: `${off} it points ${bt('configFile')} in ${bt(input.configPath)} at ${bt(pointed.path)}, which ${where}.`,
        names: [`off:${id}`, `points:${pointed.path}`],
      });
      continue;
    }
    const after = configurationRead(id, head, (p) => input.texts.head.get(p));
    if (after === null) continue;
    const deleted = after.kind === 'none' ? (after.file ?? before.file) : null;
    if (read && deleted !== null && gone.has(deleted)) {
      found.push({
        file: deleted,
        line: null,
        text: `${off} it deletes ${bt(deleted)}, the only configuration ${name} reads.`,
        names: [`off:${id}`, `deletes:${deleted}`],
      });
    } else if (
      after.kind === 'legacy' &&
      before.kind === 'reads' &&
      before.file !== null &&
      gone.has(before.file)
    ) {
      found.push({
        file: before.file,
        line: null,
        text: `${off} it deletes ${bt(before.file)} and leaves only ${bt(after.file)}, which ${name} does not read.`,
        names: [`off:${id}`, `deletes:${before.file}`, `leaves:${after.file}`],
      });
    } else if (after.kind === 'refused' && before.kind === 'reads') {
      found.push({
        file: after.file,
        line: 1,
        text: `${off} ${name} refuses ${bt(after.file)} as the change leaves it.`,
        names: [`off:${id}`, `refuses:${after.file}`],
      });
    }
  }
  return found;
}

// ---------------------------------------------------------------------------------------------
// Findings

function sentenceNames(ids: readonly AnalyzerId[]): string {
  return listed(
    ids.map((id) => ANALYZER_NAMES[id]),
    plain,
  );
}

function textOrNull(texts: Texts, file: string): string | null | 'skipped' {
  const value = texts.get(file);
  if (value === undefined || value === 'missing') return null;
  return TEXT_SKIPS.has(value) ? 'skipped' : value;
}

function ignoreLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== '' && !l.startsWith('#'));
}

/** The lines of `after` beyond those of `before`, as multisets. */
function multisetDiff(before: readonly string[], after: readonly string[]): string[] {
  const counts = new Map<string, number>();
  for (const l of before) counts.set(l, (counts.get(l) ?? 0) + 1);
  const out: string[] = [];
  for (const l of after) {
    const n = counts.get(l) ?? 0;
    if (n > 0) counts.set(l, n - 1);
    else out.push(l);
  }
  return out;
}

function trivyignoreEntries(text: string | null): string[] {
  if (text === null) return [];
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== '' && !l.startsWith('#'));
}

function parseObject(text: string | null | 'skipped'): Record<string, unknown> | null {
  if (text === null || text === 'skipped') return null;
  try {
    const value: unknown = JSON.parse(text);
    return typeof value === 'object' && value !== null && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/** True when package.json parses on both sides and its `key` value differs. */
function packageKeyEdited(texts: { base: Texts; head: Texts }, key: string): boolean {
  const before = parseObject(textOrNull(texts.base, 'package.json'));
  const after = parseObject(textOrNull(texts.head, 'package.json'));
  if (before === null || after === null) return false;
  return !isDeepStrictEqual(before[key], after[key]);
}

const PACKAGE_KEYS: Partial<Record<AnalyzerId, string>> = {
  eslint: 'eslintConfig',
  stylelint: 'stylelint',
};

export function analysisConfigFindings(input: {
  configs: GuardConfigs;
  changed: readonly GuardChange[];
  ranEngines: ReadonlySet<string>;
  skippedForConfiguration: ReadonlySet<string>;
  dependenciesInstalled: boolean;
  env: NodeJS.ProcessEnv;
  texts: { base: Texts; head: Texts };
  leaving: Leaving;
  analyzerFiles: ReadonlyMap<string, readonly string[]>;
  configPath: string;
  knownPaths: ReadonlySet<string>;
  reportEdits: boolean;
}): ReportFinding[] {
  const findings: ReportFinding[] = [];
  const emit = (file: string, line: number | null, message: string, names: string[]) =>
    findings.push(
      guardFinding({
        ruleId: 'analysis-config-changed',
        path: file,
        line,
        message,
        names,
        knownPaths: input.knownPaths,
      }),
    );

  // A file this change adds (or renames into place) that the change then hides (Ruling P35).
  const isNew = (p: string) =>
    input.changed.some((c) => c.path === p && (c.status === 'A' || c.status === 'R'));
  const hides = (p: string) => `hides:${p}`;

  // qualor.yml
  const headText = input.configs.head.text;
  const judged = qualorYmlStatements(input.configs, headText);
  const narrows = judged.filter((s) => s.kind === 'narrows');
  const base = input.configs.base?.config;
  if (base !== undefined && input.leaving.byQualorYml.length > 0) {
    const head = input.configs.head.config;
    const leavingFiles = input.leaving.byQualorYml;
    const lineOf = (key: string) =>
      headText === null ? null : lineOfKey(headText, key.split('.'));
    const explaining: string[] = [];
    const hidden = new Set<string>();
    const explained = new Set<string>();
    for (const entry of gained(base.sources.exclude, head.sources.exclude)) {
      const match = globMatcher([entry], true);
      const hits = leavingFiles.filter((f) => match(f));
      if (hits.length === 0) continue;
      explaining.push(entry);
      for (const h of hits) explained.add(h);
      for (const h of hits) if (isNew(h)) hidden.add(h);
    }
    if (explaining.length > 0) {
      narrows.push({
        key: 'sources.exclude',
        text: `excludes ${listed(explaining, bt)}`,
        kind: 'narrows',
        line: lineOf('sources.exclude'),
        names: [
          ...explaining.map((e) => `sources.exclude+=${e}`),
          ...[...hidden].sort().map(hides),
        ],
      });
    }
    const unexplained = leavingFiles.filter((f) => !explained.has(f));
    if (unexplained.length > 0) {
      narrows.push({
        key: 'sources',
        text: takesOut(unexplained),
        kind: 'narrows',
        line: lineOf('sources'),
        names: [`sources=${JSON.stringify(head.sources)}`, ...unexplained.filter(isNew).map(hides)],
      });
    }
  }
  const edits = input.reportEdits
    ? judged.filter((s) => s.kind === 'edits' && input.ranEngines.has(s.key.split('.')[1] ?? ''))
    : [];
  if (narrows.length > 0 || edits.length > 0) {
    const parts: string[] = [];
    if (narrows.length > 0) {
      const joined = listed(
        narrows.map((s) => s.text),
        plain,
      );
      const more = narrows.length > 4 ? ' changes' : narrows.length === 4 ? ' change' : '';
      parts.push(`This change narrows the analysis: ${bt(input.configPath)} now ${joined}${more}.`);
    }
    if (edits.length > 0) {
      const ids = ANALYZER_IDS.filter((id) => edits.some((e) => e.key.split('.')[1] === id));
      parts.push(
        `This change edits ${bt(input.configPath)}, which configures ${sentenceNames(ids)} in this scan.`,
      );
    }
    const first = narrows[0] ?? edits[0];
    emit(
      input.configPath,
      first?.line ?? null,
      parts.join(' '),
      [...narrows, ...edits].flatMap((s) => s.names),
    );
  }

  // .gitignore files
  for (const [file, files] of input.leaving.byGitignore) {
    if (files.length === 0) continue;
    const change = input.changed.find((c) => c.path === file || c.from === file);
    const lines = (p: string, texts: Texts) => {
      const text = textOrNull(texts, p);
      return text === null || text === 'skipped' ? [] : ignoreLines(text);
    };
    const before = lines(change?.from ?? change?.path ?? file, input.texts.base);
    const after = change?.status === 'D' ? [] : lines(change?.path ?? file, input.texts.head);
    const entryChanges = [
      ...multisetDiff(before, after).map((l) => `+${l}`),
      ...multisetDiff(after, before).map((l) => `-${l}`),
    ];
    const named = entryChanges.length === 0 ? files : files.filter(isNew);
    emit(file, 1, `This change narrows the analysis: ${bt(file)} now ${takesOut(files)}.`, [
      ...entryChanges,
      ...named.map(hides),
    ]);
  }

  // The root .trivyignore
  const changedPaths = (p: string) => input.changed.some((c) => c.path === p || c.from === p);
  if (
    changedPaths('.trivyignore') &&
    (input.ranEngines.has('trivy') || input.ranEngines.has('trivy-iac'))
  ) {
    const before = textOrNull(input.texts.base, '.trivyignore');
    const after = textOrNull(input.texts.head, '.trivyignore');
    if (before !== 'skipped' && after !== 'skipped') {
      const added = gained(trivyignoreEntries(before), trivyignoreEntries(after));
      if (added.length > 0) {
        emit(
          '.trivyignore',
          1,
          `This change narrows the analysis: ${bt('.trivyignore')} now ignores ${listed(added, bt)}.`,
          added,
        );
      }
    }
  }

  // Analyzers the change switches off (Ruling PF43), then edited analyzer files: one finding per
  // file, which joins the statements about it.
  const byFile = new Map<string, Omit<FileStatement, 'file' | 'text'> & { texts: string[] }>();
  const add = (s: FileStatement) => {
    const known = byFile.get(s.file);
    if (known === undefined) {
      byFile.set(s.file, { line: s.line, texts: [s.text], names: [...s.names] });
      return;
    }
    known.line ??= s.line;
    known.texts.push(s.text);
    known.names.push(...s.names);
  };
  for (const s of switchOffStatements(input)) add(s);
  if (input.reportEdits) {
    const editedKeys = new Set(
      ANALYZER_IDS.filter((id) => {
        const key = PACKAGE_KEYS[id];
        return key !== undefined && packageKeyEdited(input.texts, key);
      }),
    );
    for (const change of input.changed) {
      if (change.path === input.configPath) continue;
      const ids = ANALYZER_IDS.filter((id) => {
        if (!input.ranEngines.has(id)) return false;
        const entries = input.analyzerFiles.get(id) ?? [];
        const paths = [change.path, ...(change.from === null ? [] : [change.from])];
        return entries.some((entry) =>
          paths.some((p) => {
            if (!entryMatches(entry, p)) return false;
            return !(entry === 'package.json' && id in PACKAGE_KEYS) || editedKeys.has(id);
          }),
        );
      });
      if (ids.length === 0) continue;
      const packageOnly = change.path === 'package.json' && ids.every((id) => id in PACKAGE_KEYS);
      const text = packageOnly
        ? `This change edits the ${sentenceNames(ids)} configuration in ${bt('package.json')}, which ${sentenceNames(ids)} ${ids.length === 1 ? 'uses' : 'use'} in this scan.`
        : `This change edits ${bt(change.path)}, which configures ${sentenceNames(ids)} in this scan.`;
      add({ file: change.path, line: 1, text, names: [change.path] });
    }
  }
  for (const [file, s] of byFile) emit(file, s.line, s.texts.join(' '), s.names);
  return findings;
}

/** "takes `a` out of the scan" or "takes 3 files out of the scan, such as `a`". */
function takesOut(files: readonly string[]): string {
  const first = [...files].sort()[0] ?? '';
  return files.length === 1
    ? `takes ${bt(first)} out of the scan`
    : `takes ${files.length} files out of the scan, such as ${bt(first)}`;
}
