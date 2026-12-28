import path from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import {
  compareCodeUnits,
  type ArchitectureConfig,
  type QualorConfig,
  type ReportFinding,
} from '@qualor/shared';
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
import {
  isMissing,
  isUnreadable,
  skipOf,
  textOrNull,
  type FileText,
  type GuardChange,
} from './types';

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

type Texts = ReadonlyMap<string, FileText>;

const bt = (s: string) => `\`${s}\``;
const plain = (s: string) => s;

/** The entries of `list` that are not in `other`, once each, in `list`'s order. */
const entriesNotIn = (list: readonly string[], other: readonly string[]) => {
  const had = new Set(other);
  return [...new Set(list)].filter((e) => !had.has(e));
};

/** Entries of `after` that are not in `before`, in `after`'s order. */
const gained = (before: readonly string[], after: readonly string[]) => entriesNotIn(after, before);

/** Entries of `before` that are not in `after`, in `before`'s order. */
const lost = (before: readonly string[], after: readonly string[]) => entriesNotIn(before, after);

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

/** A statement about a key of qualor.yml, before its kind and line. */
interface KeyStatement {
  key: string;
  text: string;
  names: string[];
}

/** The line of a dotted `key` in the head's qualor.yml; null without its text. */
function keyLine(headText: string | null, key: string): number | null {
  return headText === null ? null : lineOfKey(headText, key.split('.'));
}

/** Analyzers on at the merge base that the head switches off. */
function switchedOffAnalyzers(base: QualorConfig, head: QualorConfig): KeyStatement[] {
  const found: KeyStatement[] = [];
  for (const id of ANALYZER_IDS) {
    const before = analyzerSection(base, id)['enabled'];
    const after = analyzerSection(head, id)['enabled'];
    if (before !== false && after === false) {
      found.push({
        key: `analyzers.${id}.enabled`,
        text: `switches off ${ANALYZER_NAMES[id]}`,
        names: [`analyzers.${id}.enabled=false`],
      });
    }
  }
  return found;
}

/** The lists of LIST_LOSSES that lose entries. */
function shorterLists(base: QualorConfig, head: QualorConfig): KeyStatement[] {
  const found: KeyStatement[] = [];
  for (const { analyzer, key, text } of LIST_LOSSES) {
    const removed = lost(
      strings(analyzerSection(base, analyzer)[key]),
      strings(analyzerSection(head, analyzer)[key]),
    );
    if (removed.length > 0) {
      const full = `analyzers.${analyzer}.${key}`;
      found.push({ key: full, text, names: removed.map((e) => `${full}-=${e}`) });
    }
  }
  return found;
}

/** The ignore lists of LIST_GAINS that gain entries. */
function longerIgnoreLists(base: QualorConfig, head: QualorConfig): KeyStatement[] {
  const found: KeyStatement[] = [];
  for (const { analyzer, key, noun } of LIST_GAINS) {
    const added = gained(
      strings(analyzerSection(base, analyzer)[key]),
      strings(analyzerSection(head, analyzer)[key]),
    );
    if (added.length > 0) {
      const full = `analyzers.${analyzer}.${key}`;
      found.push({
        key: full,
        text: `ignores more ${noun}: ${listed(added, bt)}`,
        names: added.map((e) => `${full}+=${e}`),
      });
    }
  }
  return found;
}

/** A lower PHPStan level. */
function lowerPhpstanLevel(base: QualorConfig, head: QualorConfig): KeyStatement[] {
  const levelBefore = base.analyzers.phpstan.level;
  const levelAfter = head.analyzers.phpstan.level;
  if (phpstanRank(levelAfter) < phpstanRank(levelBefore)) {
    return [
      {
        key: 'analyzers.phpstan.level',
        text: `lowers the PHPStan level from ${levelBefore} to ${levelAfter}`,
        names: [`analyzers.phpstan.level=${levelAfter}`],
      },
    ];
  }
  return [];
}

/** The switches of OFF_SWITCHES that the head turns off. */
function switchesTurnedOff(base: QualorConfig, head: QualorConfig): KeyStatement[] {
  const found: KeyStatement[] = [];
  for (const { analyzer, key, text } of OFF_SWITCHES) {
    const before = analyzerSection(base, analyzer)[key];
    const after = analyzerSection(head, analyzer)[key];
    if (before !== false && after === false) {
      const full = `analyzers.${analyzer}.${key}`;
      found.push({ key: full, text, names: [`${full}=false`] });
    }
  }
  return found;
}

/** Any change of which files count as tests. */
function testsChanged(base: QualorConfig, head: QualorConfig): KeyStatement[] {
  const names: string[] = [];
  for (const kind of ['include', 'exclude'] as const) {
    for (const e of gained(base.tests[kind], head.tests[kind])) names.push(`tests.${kind}+=${e}`);
    for (const e of lost(base.tests[kind], head.tests[kind])) names.push(`tests.${kind}-=${e}`);
  }
  return names.length === 0
    ? []
    : [{ key: 'tests', text: 'changes which files count as tests', names }];
}

/** The coverage reports of the merge base that the head no longer reads. */
function coverageReportsDropped(base: QualorConfig, head: QualorConfig): KeyStatement[] {
  const headReports = new Set(head.coverage.reports.map((r) => r.path));
  return base.coverage.reports
    .filter((report) => !headReports.has(report.path))
    .map((report) => ({
      key: 'coverage.reports',
      text: `no longer reads the coverage report ${bt(report.path)}`,
      names: [`coverage.reports-=${report.path}`],
    }));
}

/** `gate.wait` turned off. */
function gateNoLongerWaited(base: QualorConfig, head: QualorConfig): KeyStatement[] {
  if (base.gate.wait !== false && head.gate.wait === false) {
    return [
      {
        key: 'gate.wait',
        text: 'no longer waits for the quality gate',
        names: ['gate.wait=false'],
      },
    ];
  }
  return [];
}

/** The rules of the merge base's layers that allow more, or are gone while the layer is not. */
function looserRules(before: ArchitectureConfig, after: ArchitectureConfig): KeyStatement[] {
  const found: KeyStatement[] = [];
  const rules = new Map(Object.entries(after.rules));
  for (const [layer, allowed] of Object.entries(before.rules)) {
    const now = rules.get(layer);
    if (now !== undefined) {
      const added = gained([...allowed, layer], now);
      if (added.length === 0) continue;
      found.push({
        key: `architecture.rules.${layer}`,
        text: `lets ${bt(layer)} depend on ${listed(added, bt)}`,
        names: added.map((name) => `architecture.rules.${layer}+=${name}`),
      });
    } else if (Object.hasOwn(after.layers, layer)) {
      found.push({
        key: 'architecture.rules',
        text: `no longer checks what ${bt(layer)} depends on`,
        names: [`architecture.rules-=${layer}`],
      });
    }
  }
  return found;
}

/** Layers that are gone or hold other files. */
function otherLayerFiles(before: ArchitectureConfig, after: ArchitectureConfig): KeyStatement[] {
  const found: KeyStatement[] = [];
  const layers = new Map(Object.entries(after.layers));
  for (const [layer, globs] of Object.entries(before.layers)) {
    const now = layers.get(layer);
    if (now === undefined) {
      found.push({
        key: 'architecture.layers',
        text: `removes the layer ${bt(layer)}`,
        names: [`architecture.layers-=${layer}`],
      });
      continue;
    }
    const key = `architecture.layers.${layer}`;
    const names = [
      ...gained(globs, now).map((glob) => `${key}+=${glob}`),
      ...lost(globs, now).map((glob) => `${key}-=${glob}`),
    ];
    if (names.length > 0) {
      found.push({ key, text: `changes which files are in the layer ${bt(layer)}`, names });
    }
  }
  return found;
}

/** A file is in the first layer that matches it, so an earlier layer takes files from the others. */
function otherLayerOrder(before: ArchitectureConfig, after: ArchitectureConfig): KeyStatement[] {
  const old = Object.keys(before.layers);
  const now = Object.keys(after.layers);
  const kept = now.filter((layer) => old.includes(layer));
  const found: KeyStatement[] = [];
  Object.entries(after.layers).forEach(([layer, globs], i) => {
    const next = now.slice(i + 1).find((other) => old.includes(other));
    if (old.includes(layer) || next === undefined) return;
    found.push({
      key: `architecture.layers.${layer}`,
      text: `adds the layer ${bt(layer)} (${listed(globs, bt)}) before ${bt(next)}`,
      // With its globs: an accepted layer that later takes more files is another fact.
      names: globs.map((glob) => `architecture.layers.${layer}<${next}=${glob}`),
    });
  });
  if (
    !isDeepStrictEqual(
      kept,
      old.filter((layer) => kept.includes(layer)),
    )
  ) {
    found.push({
      key: 'architecture.layers',
      text: 'changes the order of the layers',
      names: [`architecture.layers=${kept.join(',')}`],
    });
  }
  return found;
}

/** Architecture rules that check less than at the merge base, or may. */
function weakerArchitecture(base: QualorConfig, head: QualorConfig): KeyStatement[] {
  const before = base.architecture;
  const after = head.architecture;
  if (before === undefined || Object.keys(before.rules).length === 0) return [];
  if (after === undefined) {
    const text = 'removes the architecture rules';
    return [{ key: 'architecture', text, names: ['architecture-='] }];
  }
  return [
    ...looserRules(before, after),
    ...otherLayerFiles(before, after),
    ...otherLayerOrder(before, after),
  ];
}

/** The narrowings of qualor.yml that need no file list, in the order the message states them. */
const NARROWINGS: readonly ((base: QualorConfig, head: QualorConfig) => KeyStatement[])[] = [
  switchedOffAnalyzers,
  shorterLists,
  longerIgnoreLists,
  lowerPhpstanLevel,
  switchesTurnedOff,
  testsChanged,
  coverageReportsDropped,
  gateNoLongerWaited,
  weakerArchitecture,
];

/** The edits of an analyzer's configuration in qualor.yml: its `configFile`, and ESLint's `args`. */
function configurationEdits(base: QualorConfig, head: QualorConfig): KeyStatement[] {
  const edits: KeyStatement[] = [];
  for (const id of CONFIG_FILE_ANALYZERS) {
    const before = analyzerSection(base, id)['configFile'] ?? null;
    const after = analyzerSection(head, id)['configFile'] ?? null;
    if (before !== after) {
      const key = `analyzers.${id}.configFile`;
      edits.push({
        key,
        text: ANALYZER_NAMES[id],
        names: [`${key}=${after === null ? '' : String(after)}`],
      });
    }
  }
  if (!isDeepStrictEqual(base.analyzers.eslint.args, head.analyzers.eslint.args)) {
    edits.push({
      key: 'analyzers.eslint.args',
      text: ANALYZER_NAMES.eslint,
      names: [`analyzers.eslint.args=${head.analyzers.eslint.args.join(' ')}`],
    });
  }
  return edits;
}

/** Everything of the judged table that needs no file list, plus the edits of any analyzer. */
export function qualorYmlStatements(
  configs: GuardConfigs,
  headText: string | null,
): ConfigStatement[] {
  if (configs.base === null) return [];
  const base = configs.base.config;
  const head = configs.head.config;
  const placed = (kind: ConfigStatement['kind'], s: KeyStatement): ConfigStatement => ({
    key: s.key,
    text: s.text,
    kind,
    line: keyLine(headText, s.key),
    names: s.names,
  });
  const narrows = NARROWINGS.flatMap((narrowing) => narrowing(base, head)).map((s) =>
    placed('narrows', s),
  );
  const edits = configurationEdits(base, head).map((s) => placed('edits', s));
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

/** The changed .gitignore nearest above `file`: the one in its deepest folder; null for none. */
function nearestGitignore(changedIgnores: ReadonlySet<string>, file: string): string | null {
  let nearest: string | null = null;
  for (const g of changedIgnores) {
    if (!under(dirOf(g), file)) continue;
    if (nearest === null || dirOf(g).length > dirOf(nearest).length) nearest = g;
  }
  return nearest;
}

/** Whether a file is in scope under one side's configuration and one side's .gitignore files. */
interface LeavingScopes {
  baseInBase(file: string): boolean;
  headInBase(file: string): boolean;
  baseInHead(file: string): boolean;
}

/**
 * Why a file the head's scan leaves out left it: the head's qualor.yml (`byYml`), the nearest
 * changed .gitignore (`gitignore`), or both. Null when the merge base's scan left it out too, or
 * when neither took it out.
 */
function leavingReason(
  file: string,
  scopes: LeavingScopes,
  changedIgnores: ReadonlySet<string>,
): { byYml: boolean; gitignore: string | null } | null {
  if (!scopes.baseInBase(file)) return null;
  const byYml = !scopes.headInBase(file);
  const gitignore = scopes.baseInHead(file) ? null : nearestGitignore(changedIgnores, file);
  return byYml || gitignore !== null ? { byYml, gitignore } : null;
}

/** The files of each .gitignore by path, the paths and each list in code-unit order. */
function sortedByGitignore(byIgnore: ReadonlyMap<string, string[]>): Map<string, string[]> {
  const sorted = new Map<string, string[]>();
  for (const key of [...byIgnore.keys()].sort(compareCodeUnits)) {
    sorted.set(key, (byIgnore.get(key) ?? []).sort(compareCodeUnits));
  }
  return sorted;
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
  if (!filesLeavingTriggered(input)) return { byQualorYml: [], byGitignore: new Map() };
  const head = input.configs.head.config;
  const base = input.configs.base?.config ?? head;
  const changedIgnores = changedGitignores(input.changed);

  const baseLayers = layersFrom(input.gitignores.base);
  const headLayers = layersFrom(input.gitignores.head);
  const scopes: LeavingScopes = {
    baseInBase: scopeWith(base, baseLayers),
    headInBase: scopeWith(head, baseLayers),
    baseInHead: scopeWith(base, headLayers),
  };
  const byQualorYml: string[] = [];
  const byIgnore = new Map<string, string[]>();
  for (const file of input.headTracked) {
    if (input.headFiles.has(file)) continue;
    const reason = leavingReason(file, scopes, changedIgnores);
    if (reason === null || input.isBinaryAtHead(file)) continue;
    if (reason.byYml) byQualorYml.push(file);
    if (reason.gitignore !== null) {
      const list = byIgnore.get(reason.gitignore) ?? [];
      list.push(file);
      byIgnore.set(reason.gitignore, list);
    }
  }
  byQualorYml.sort(compareCodeUnits);
  return { byQualorYml, byGitignore: sortedByGitignore(byIgnore) };
}

// ---------------------------------------------------------------------------------------------
// Files an analyzer loads

function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) end--;
  return end === value.length ? value : value.slice(0, end);
}

/** A repository path from a configuration entry; null for an absolute one or one leaving the root. */
function repoEntry(raw: string): string | null {
  const slashed = raw.replaceAll('\\', '/');
  if (slashed.startsWith('/') || /^[A-Za-z]:/.test(slashed)) return null;
  const normal = stripTrailingSlashes(path.posix.normalize(slashed));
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
 * Whether `configFile: qualor-default` makes `id` read Qualor's own configuration and no root file
 * (only the analyzers whose schema accepts it).
 */
function usesQualorDefault(config: QualorConfig, id: AnalyzerId): boolean {
  return FORCES_DEFAULT.has(id) && analyzerSection(config, id)['configFile'] === 'qualor-default';
}

/**
 * An analyzer's `configFile`: a repository path as written, or null for the root fallback and for
 * `qualor-default` (see `usesQualorDefault`). A file named `default` stays a path.
 */
function configFileOf(config: QualorConfig, id: AnalyzerId): string | null {
  const value = analyzerSection(config, id)['configFile'];
  return typeof value === 'string' && value !== 'qualor-default' ? value : null;
}

/** One side of a scan as `analyzerConfigFiles` reads it: its configuration and its files. */
interface ListedSide {
  config: QualorConfig;
  exists(path: string): boolean;
}

/** What a lister reads, and the entries it adds the files of one analyzer to, in order. */
interface Listing {
  /** The merge base's side first, when it has a configuration, then the head's. */
  sides: readonly ListedSide[];
  /** Whether the merge base has a configuration. */
  hasBase: boolean;
  existsAtBase(path: string): boolean;
  gitleaksFiles: readonly string[];
  entries: Set<string>;
}

/** Adds a configured path as its repository entry; nothing for none or one outside the repository. */
function putEntry(entries: Set<string>, raw: string | null | undefined): void {
  const entry = raw === null || raw === undefined ? null : repoEntry(raw);
  if (entry !== null) entries.add(entry);
}

const firstOf = (list: readonly string[], exists: (p: string) => boolean) =>
  list.find((p) => exists(p));

/** ESLint: its `configFile`, else the first root configuration, else package.json. */
function eslintEntries({ sides, entries }: Listing): void {
  for (const { config, exists } of sides) {
    putEntry(
      entries,
      configFileOf(config, 'eslint') ??
        firstOf([...FLAT_CONFIGS, ...LEGACY_CONFIGS], exists) ??
        'package.json',
    );
  }
}

/** Gitleaks: the files the scan hands it, and the root files of the merge base. */
function gitleaksEntries({ hasBase, existsAtBase, gitleaksFiles, entries }: Listing): void {
  for (const f of gitleaksFiles) entries.add(f);
  for (const f of ['.gitleaks.toml', '.gitleaksignore']) {
    if (hasBase && existsAtBase(f)) entries.add(f);
  }
}

/**
 * stylelint: its `configFile`, else the first root configuration and package.json, nothing of the
 * two under qualor-default; and .stylelintignore.
 */
function stylelintEntries({ sides, entries }: Listing): void {
  for (const { config, exists } of sides) {
    if (usesQualorDefault(config, 'stylelint')) continue;
    const own = configFileOf(config, 'stylelint');
    if (own !== null) putEntry(entries, own);
    else {
      putEntry(
        entries,
        firstOf(
          STYLELINT_CONFIG_FILES.filter((f) => f !== 'package.json'),
          exists,
        ),
      );
      putEntry(entries, 'package.json');
    }
  }
  entries.add('.stylelintignore');
}

/** An analyzer that reads its `configFile`, else `rootFile`, and neither under qualor-default. */
function ownOrRootEntry(id: AnalyzerId, rootFile: string): (listing: Listing) => void {
  return ({ sides, entries }) => {
    for (const { config } of sides) {
      if (!usesQualorDefault(config, id)) putEntry(entries, configFileOf(config, id) ?? rootFile);
    }
  };
}

/** detekt: its `configFile`, else the first of its root candidates. */
function detektEntries({ sides, entries }: Listing): void {
  for (const { config, exists } of sides) {
    putEntry(entries, configFileOf(config, 'detekt') ?? firstOf(DETEKT_CONFIG_CANDIDATES, exists));
  }
}

/** An analyzer that loads the same entries whatever its configuration. */
function fixedEntries(...fixed: string[]): (listing: Listing) => void {
  return ({ entries }) => {
    for (const entry of fixed) entries.add(entry);
  };
}

/** Semgrep: .semgrepignore and the configurations of the repository it is given. */
function semgrepEntries({ sides, entries }: Listing): void {
  entries.add('.semgrepignore');
  for (const { config } of sides) {
    for (const c of config.analyzers.semgrep.configs) {
      if (c !== 'qualor-default') putEntry(entries, c);
    }
  }
}

/** PMD: the rulesets of the repository it is given. */
function pmdEntries({ sides, entries }: Listing): void {
  for (const { config } of sides) {
    for (const r of config.analyzers.pmd.rulesets) if (r !== 'qualor-default') putEntry(entries, r);
  }
}

/** How each analyzer that loads files of the repository lists them; the others load none. */
const ENTRY_LISTERS: Partial<Record<AnalyzerId, (listing: Listing) => void>> = {
  eslint: eslintEntries,
  gitleaks: gitleaksEntries,
  stylelint: stylelintEntries,
  htmlhint: ownOrRootEntry('htmlhint', '.htmlhintrc'),
  detekt: detektEntries,
  swiftlint: ownOrRootEntry('swiftlint', '.swiftlint.yml'),
  'clang-tidy': ownOrRootEntry('clang-tidy', '.clang-tidy'),
  roslyn: fixedEntries('**/.editorconfig', '**/.globalconfig'),
  staticcheck: fixedEntries('**/staticcheck.conf'),
  semgrep: semgrepEntries,
  pmd: pmdEntries,
};

/** Engine id → the repository paths it loads at the base or the head (`**\/<name>` is every such file). */
export function analyzerConfigFiles(input: {
  configs: GuardConfigs;
  ranEngines: ReadonlySet<string>;
  existsAtBase(path: string): boolean;
  existsAtHead(path: string): boolean;
  gitleaksFiles: readonly string[];
}): Map<string, string[]> {
  const base = input.configs.base;
  const sides: ListedSide[] = [
    ...(base === null ? [] : [{ config: base.config, exists: input.existsAtBase }]),
    { config: input.configs.head.config, exists: input.existsAtHead },
  ];
  const out = new Map<string, string[]>();
  for (const id of ANALYZER_IDS) {
    const lister = ENTRY_LISTERS[id];
    if (!input.ranEngines.has(id) || lister === undefined) continue;
    const entries = new Set<string>();
    lister({
      sides,
      hasBase: base !== null,
      existsAtBase: input.existsAtBase,
      gitleaksFiles: input.gitleaksFiles,
      entries,
    });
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
type SideText = (path: string) => FileText | undefined;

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
    const entry = own === null ? null : repoEntry(own);
    if (entry !== null) paths.add(entry);
  }
  return [...paths];
}

/**
 * How SwiftLint takes `file`, as `loadSwiftlintConfig` does: refused when it is over 1 MiB, not
 * UTF-8, or a YAML document that Qualor's plan refuses. A binary file cannot be judged: read.
 */
function swiftlintVerdict(file: string, read: FileText | undefined): ConfigurationRead {
  const skip = skipOf(read);
  if (skip === 'too_large' || skip === 'not_utf8') return { kind: 'refused', file };
  const text = textOrNull(read);
  if (text === null) return { kind: 'reads', file };
  const bytes = new TextEncoder().encode(text);
  if (bytes.length > MAX_SWIFTLINT_CONFIG_BYTES) return { kind: 'refused', file };
  const parsed = parseSwiftlintYaml(bytes);
  if ('error' in parsed) return { kind: 'refused', file };
  const plan = planSwiftlintConfig(parsed.ok, dirOf(file), file);
  return 'skip' in plan ? { kind: 'refused', file } : { kind: 'reads', file };
}

/** Whether the side has a file at `p`. */
function hasFile(text: SideText, p: string): boolean {
  const value = text(p);
  return value !== undefined && !isMissing(value);
}

/** What an analyzer reads through the `configFile` it is given (`own`, as written). */
function namedConfigurationRead(
  analyzer: AnalyzerId,
  own: string,
  text: SideText,
): ConfigurationRead | null {
  const file = repoEntry(own);
  if (file === null) return null;
  if (!hasFile(text, file)) return { kind: 'none', file };
  if (analyzer === 'swiftlint') return swiftlintVerdict(file, text(file));
  const legacy = analyzer === 'eslint' && isLegacyConfig(file);
  return legacy ? { kind: 'legacy', file } : { kind: 'reads', file };
}

/** What ESLint finds without a `configFile`: a flat configuration, else a legacy one, else none. */
function eslintRootRead(text: SideText): ConfigurationRead {
  const exists = (p: string) => hasFile(text, p);
  const flat = FLAT_CONFIGS.find(exists);
  if (flat !== undefined) return { kind: 'reads', file: flat };
  const pkg = parseObject(textOrNull(text('package.json')));
  const legacy =
    LEGACY_CONFIGS.find(exists) ??
    (pkg !== null && Object.hasOwn(pkg, 'eslintConfig') ? 'package.json' : undefined);
  return legacy === undefined ? { kind: 'none', file: null } : { kind: 'legacy', file: legacy };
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
  if (usesQualorDefault(config, analyzer)) return { kind: 'reads', file: null };
  const own = configFileOf(config, analyzer);
  if (own !== null) return namedConfigurationRead(analyzer, own, text);
  if (analyzer === 'eslint') return eslintRootRead(text);
  if (analyzer === 'swiftlint' && hasFile(text, SWIFTLINT_ROOT_CONFIG)) {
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
export function eslintAskedFor(text: FileText | undefined): { major: number | null } | null {
  const pkg = parseObject(textOrNull(text));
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
  if (own === null) return null;
  const file = repoEntry(own);
  // `repoEntry` refuses the root too, which is inside the repository and no file.
  const root = stripTrailingSlashes(path.posix.normalize(own.replaceAll('\\', '/'))) === '.';
  if (file === null) return { path: value, outside: !root };
  return hasFile(text, file) ? null : { path: value, outside: false };
}

/** What the switch-off statement of each analyzer reads, the same for all of them. */
interface SwitchOffContext {
  base: QualorConfig;
  head: QualorConfig;
  headText: string | null;
  texts: { base: Texts; head: Texts };
  skippedForConfiguration: ReadonlySet<string>;
  /** The paths the change deletes or renames away. */
  gone: ReadonlySet<string>;
  /** The ESLint the merge base's package.json asks for. */
  baseEslint: { major: number | null } | null;
  /** Whether ESLint ran at the merge base. */
  eslintRan: boolean;
  env: NodeJS.ProcessEnv;
  configPath: string;
}

/** The paths the change deletes or renames away. */
function removedPaths(changed: readonly GuardChange[]): Set<string> {
  return new Set(
    changed.flatMap((c) => {
      if (c.status === 'D') return [c.path];
      return c.status === 'R' && c.from !== null ? [c.from] : [];
    }),
  );
}

/** Whether the change can have switched `id` off: the head skipped it for its configuration only. */
function switchedOffByConfiguration(id: AnalyzerId, ctx: SwitchOffContext): boolean {
  // Skipped for anything but its configuration (no file in scope, `enabled: false`, a missing
  // program, its version, clang-tidy's compile database): not the change's doing.
  if (!ctx.skippedForConfiguration.has(id)) return false;
  // Off at the merge base already, or switched off in qualor.yml, which says so itself.
  if (ctx.base.analyzers[id].enabled === false || ctx.head.analyzers[id].enabled === false) {
    return false;
  }
  return id !== 'eslint' || ctx.eslintRan;
}

const switchesOff = (id: AnalyzerId) =>
  `This change switches ${ANALYZER_NAMES[id]} off in the scan:`;

/** Ruling V50: the statement that qualor.yml points `configFile` where the head has no file. */
function pointedStatement(
  id: AnalyzerId,
  pointed: { path: string; outside: boolean },
  ctx: SwitchOffContext,
): FileStatement {
  const where = pointed.outside ? 'is outside the repository' : 'does not exist';
  return {
    file: ctx.configPath,
    line: ctx.headText === null ? 1 : lineOfKey(ctx.headText, ['analyzers', id, 'configFile']),
    text: `${switchesOff(id)} it points ${bt('configFile')} in ${bt(ctx.configPath)} at ${bt(pointed.path)}, which ${where}.`,
    names: [`off:${id}`, `points:${pointed.path}`],
  };
}

/**
 * The statement that the change leaves `id` no configuration it reads: it deletes the only one,
 * leaves ESLint only a legacy one, or leaves SwiftLint one it refuses. Null for none of these.
 */
function removalStatement(
  id: AnalyzerId,
  sides: { before: ConfigurationRead; after: ConfigurationRead; read: boolean },
  gone: ReadonlySet<string>,
): FileStatement | null {
  const { before, after, read } = sides;
  const name = ANALYZER_NAMES[id];
  const off = switchesOff(id);
  const deleted = after.kind === 'none' ? (after.file ?? before.file) : null;
  if (read && deleted !== null && gone.has(deleted)) {
    return {
      file: deleted,
      line: null,
      text: `${off} it deletes ${bt(deleted)}, the only configuration ${name} reads.`,
      names: [`off:${id}`, `deletes:${deleted}`],
    };
  }
  if (
    after.kind === 'legacy' &&
    before.kind === 'reads' &&
    before.file !== null &&
    gone.has(before.file)
  ) {
    return {
      file: before.file,
      line: null,
      text: `${off} it deletes ${bt(before.file)} and leaves only ${bt(after.file)}, which ${name} does not read.`,
      names: [`off:${id}`, `deletes:${before.file}`, `leaves:${after.file}`],
    };
  }
  if (after.kind === 'refused' && before.kind === 'reads') {
    return {
      file: after.file,
      line: 1,
      text: `${off} ${name} refuses ${bt(after.file)} as the change leaves it.`,
      names: [`off:${id}`, `refuses:${after.file}`],
    };
  }
  return null;
}

/** The statement that the change switches `id` off; null when it does not. */
function switchOffStatement(id: AnalyzerId, ctx: SwitchOffContext): FileStatement | null {
  if (!switchedOffByConfiguration(id, ctx)) return null;
  const before = configurationRead(id, ctx.base, (p) => ctx.texts.base.get(p));
  if (before === null) return null;
  // A legacy ESLint configuration was read only by an ESLint that reads eslintrc.
  const read =
    before.kind === 'reads' ||
    (before.kind === 'legacy' && readsEslintrc(ctx.baseEslint?.major ?? null, ctx.env));
  // Ruling V50: qualor.yml points `configFile` where the head has no file. That edit is stated,
  // also when the change deletes the file it points at.
  const pointed = read ? pointedAway(id, ctx.base, ctx.head, (p) => ctx.texts.head.get(p)) : null;
  if (pointed !== null) return pointedStatement(id, pointed, ctx);
  const after = configurationRead(id, ctx.head, (p) => ctx.texts.head.get(p));
  if (after === null) return null;
  return removalStatement(id, { before, after, read }, ctx.gone);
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
  // ESLint runs only as the project's own: it ran at the merge base when that package.json asks
  // for it and the checkout has the project's dependencies installed.
  const baseEslint = eslintAskedFor(input.texts.base.get('package.json'));
  const ctx: SwitchOffContext = {
    base: input.configs.base?.config ?? head,
    head,
    headText: input.configs.head.text,
    texts: input.texts,
    skippedForConfiguration: input.skippedForConfiguration,
    gone: removedPaths(input.changed),
    baseEslint,
    eslintRan: baseEslint !== null && input.dependenciesInstalled,
    env: input.env,
    configPath: input.configPath,
  };
  const found: FileStatement[] = [];
  for (const id of CONFIG_FILE_ANALYZERS) {
    const statement = switchOffStatement(id, ctx);
    if (statement !== null) found.push(statement);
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

function ignoreLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== '' && !l.startsWith('#'));
}

/** The lines of `list` beyond those of `other`, as multisets. */
function linesBeyond(list: readonly string[], other: readonly string[]): string[] {
  const counts = new Map<string, number>();
  for (const l of other) counts.set(l, (counts.get(l) ?? 0) + 1);
  const out: string[] = [];
  for (const l of list) {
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

function parseObject(text: string | null): Record<string, unknown> | null {
  if (text === null) return null;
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
  const before = parseObject(textOrNull(texts.base.get('package.json')));
  const after = parseObject(textOrNull(texts.head.get('package.json')));
  if (before === null || after === null) return false;
  return !isDeepStrictEqual(before[key], after[key]);
}

const PACKAGE_KEYS: Partial<Record<AnalyzerId, string>> = {
  eslint: 'eslintConfig',
  stylelint: 'stylelint',
};

/** What `analysisConfigFindings` reads: both sides of the change and what the head's scan did. */
interface AnalysisConfigInput {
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
}

/** Whether the change adds `path` or renames a file into place there (Ruling P35). */
type IsNew = (path: string) => boolean;

const hides = (p: string) => `hides:${p}`;

/** "takes `a` out of the scan" or "takes 3 files out of the scan, such as `a`". */
function takesOut(files: readonly string[]): string {
  const first = files.toSorted(compareCodeUnits)[0] ?? '';
  return files.length === 1
    ? `takes ${bt(first)} out of the scan`
    : `takes ${files.length} files out of the scan, such as ${bt(first)}`;
}

/** The added excludes that match files leaving the scan, and the files they match. */
function explainedByExcludes(
  added: readonly string[],
  leavingFiles: readonly string[],
): { entries: string[]; files: Set<string> } {
  const entries: string[] = [];
  const files = new Set<string>();
  for (const entry of added) {
    const match = globMatcher([entry], true);
    const hits = leavingFiles.filter((f) => match(f));
    if (hits.length === 0) continue;
    entries.push(entry);
    for (const h of hits) files.add(h);
  }
  return { entries, files };
}

/**
 * The statements about the files qualor.yml takes out of the scan: the added excludes that match
 * them, then `sources` for the others. The new files among them join the identity.
 */
function leavingStatements(
  configs: GuardConfigs,
  leavingFiles: readonly string[],
  isNew: IsNew,
): ConfigStatement[] {
  const base = configs.base?.config;
  if (base === undefined || leavingFiles.length === 0) return [];
  const head = configs.head.config;
  const headText = configs.head.text;
  const statements: ConfigStatement[] = [];
  const explained = explainedByExcludes(
    gained(base.sources.exclude, head.sources.exclude),
    leavingFiles,
  );
  if (explained.entries.length > 0) {
    const hidden = [...explained.files].filter(isNew).sort(compareCodeUnits);
    statements.push({
      key: 'sources.exclude',
      text: `excludes ${listed(explained.entries, bt)}`,
      kind: 'narrows',
      line: keyLine(headText, 'sources.exclude'),
      names: [...explained.entries.map((e) => `sources.exclude+=${e}`), ...hidden.map(hides)],
    });
  }
  const unexplained = leavingFiles.filter((f) => !explained.files.has(f));
  if (unexplained.length > 0) {
    statements.push({
      key: 'sources',
      text: takesOut(unexplained),
      kind: 'narrows',
      line: keyLine(headText, 'sources'),
      names: [`sources=${JSON.stringify(head.sources)}`, ...unexplained.filter(isNew).map(hides)],
    });
  }
  return statements;
}

/** The noun after the "and N more" that `listed` writes for four statements or more. */
function moreNoun(count: number): string {
  if (count > 4) return ' changes';
  return count === 4 ? ' change' : '';
}

/** The finding on qualor.yml: what it narrows, then which analyzers' configuration it edits. */
function qualorYmlDrafts(input: AnalysisConfigInput, isNew: IsNew): FileStatement[] {
  const judged = qualorYmlStatements(input.configs, input.configs.head.text);
  const narrows = [
    ...judged.filter((s) => s.kind === 'narrows'),
    ...leavingStatements(input.configs, input.leaving.byQualorYml, isNew),
  ];
  const edits = input.reportEdits
    ? judged.filter((s) => s.kind === 'edits' && input.ranEngines.has(s.key.split('.')[1] ?? ''))
    : [];
  if (narrows.length === 0 && edits.length === 0) return [];
  const parts: string[] = [];
  if (narrows.length > 0) {
    const joined = listed(
      narrows.map((s) => s.text),
      plain,
    );
    const more = moreNoun(narrows.length);
    parts.push(`This change narrows the analysis: ${bt(input.configPath)} now ${joined}${more}.`);
  }
  if (edits.length > 0) {
    const ids = ANALYZER_IDS.filter((id) => edits.some((e) => e.key.split('.')[1] === id));
    parts.push(
      `This change edits ${bt(input.configPath)}, which configures ${sentenceNames(ids)} in this scan.`,
    );
  }
  const first = narrows[0] ?? edits[0];
  return [
    {
      file: input.configPath,
      line: first?.line ?? null,
      text: parts.join(' '),
      names: [...narrows, ...edits].flatMap((s) => s.names),
    },
  ];
}

/** The entries of a .gitignore on one side; none when it is missing or unreadable. */
function ignoreLinesAt(texts: Texts, p: string): string[] {
  const text = textOrNull(texts.get(p));
  return text === null ? [] : ignoreLines(text);
}

/** One finding per changed .gitignore that takes files out of the scan. */
function gitignoreDrafts(input: AnalysisConfigInput, isNew: IsNew): FileStatement[] {
  const drafts: FileStatement[] = [];
  for (const [file, files] of input.leaving.byGitignore) {
    if (files.length === 0) continue;
    const change = input.changed.find((c) => c.path === file || c.from === file);
    const before = ignoreLinesAt(input.texts.base, change?.from ?? change?.path ?? file);
    const after =
      change?.status === 'D' ? [] : ignoreLinesAt(input.texts.head, change?.path ?? file);
    const entryChanges = [
      ...linesBeyond(after, before).map((l) => `+${l}`),
      ...linesBeyond(before, after).map((l) => `-${l}`),
    ];
    const named = entryChanges.length === 0 ? files : files.filter(isNew);
    drafts.push({
      file,
      line: 1,
      text: `This change narrows the analysis: ${bt(file)} now ${takesOut(files)}.`,
      names: [...entryChanges, ...named.map(hides)],
    });
  }
  return drafts;
}

/** The finding on the root .trivyignore while Trivy ran: the entries the change adds to it. */
function trivyignoreDrafts(input: AnalysisConfigInput): FileStatement[] {
  const changed = input.changed.some((c) => c.path === '.trivyignore' || c.from === '.trivyignore');
  const ran = input.ranEngines.has('trivy') || input.ranEngines.has('trivy-iac');
  if (!changed || !ran) return [];
  const before = input.texts.base.get('.trivyignore');
  const after = input.texts.head.get('.trivyignore');
  if (isUnreadable(before) || isUnreadable(after)) return [];
  const added = gained(
    trivyignoreEntries(textOrNull(before)),
    trivyignoreEntries(textOrNull(after)),
  );
  if (added.length === 0) return [];
  return [
    {
      file: '.trivyignore',
      line: 1,
      text: `This change narrows the analysis: ${bt('.trivyignore')} now ignores ${listed(added, bt)}.`,
      names: added,
    },
  ];
}

/** Whether a change of `file` edits what `id` loads through `entry`: package.json only through its key. */
function editsThrough(
  entry: string,
  file: string,
  id: AnalyzerId,
  editedKeys: ReadonlySet<AnalyzerId>,
): boolean {
  if (!entryMatches(entry, file)) return false;
  return !(entry === 'package.json' && id in PACKAGE_KEYS) || editedKeys.has(id);
}

/** The analyzers that ran and load a file the change edits. */
function analyzersEditedBy(
  change: GuardChange,
  input: AnalysisConfigInput,
  editedKeys: ReadonlySet<AnalyzerId>,
): AnalyzerId[] {
  const paths = [change.path, ...(change.from === null ? [] : [change.from])];
  return ANALYZER_IDS.filter((id) => {
    if (!input.ranEngines.has(id)) return false;
    const entries = input.analyzerFiles.get(id) ?? [];
    return entries.some((entry) => paths.some((p) => editsThrough(entry, p, id, editedKeys)));
  });
}

/** The sentence that the change edits `file`, which configures the analyzers `ids`. */
function editSentence(file: string, ids: readonly AnalyzerId[]): string {
  const names = sentenceNames(ids);
  const packageOnly = file === 'package.json' && ids.every((id) => id in PACKAGE_KEYS);
  if (!packageOnly) return `This change edits ${bt(file)}, which configures ${names} in this scan.`;
  const verb = ids.length === 1 ? 'uses' : 'use';
  return `This change edits the ${names} configuration in ${bt('package.json')}, which ${names} ${verb} in this scan.`;
}

/** One statement per changed file, besides qualor.yml, that an analyzer which ran loads. */
function editStatements(input: AnalysisConfigInput): FileStatement[] {
  const editedKeys = new Set(
    ANALYZER_IDS.filter((id) => {
      const key = PACKAGE_KEYS[id];
      return key !== undefined && packageKeyEdited(input.texts, key);
    }),
  );
  const found: FileStatement[] = [];
  for (const change of input.changed) {
    if (change.path === input.configPath) continue;
    const ids = analyzersEditedBy(change, input, editedKeys);
    if (ids.length === 0) continue;
    found.push({
      file: change.path,
      line: 1,
      text: editSentence(change.path, ids),
      names: [change.path],
    });
  }
  return found;
}

/**
 * Analyzers the change switches off (Ruling PF43), then edited analyzer files: one finding per
 * file, which joins the statements about it.
 */
function analyzerFileDrafts(input: AnalysisConfigInput): FileStatement[] {
  const statements = [
    ...switchOffStatements(input),
    ...(input.reportEdits ? editStatements(input) : []),
  ];
  const byFile = new Map<string, Omit<FileStatement, 'file' | 'text'> & { texts: string[] }>();
  for (const s of statements) {
    const known = byFile.get(s.file);
    if (known === undefined) {
      byFile.set(s.file, { line: s.line, texts: [s.text], names: [...s.names] });
      continue;
    }
    known.line ??= s.line;
    known.texts.push(s.text);
    known.names.push(...s.names);
  }
  return [...byFile].map(([file, s]) => ({
    file,
    line: s.line,
    text: s.texts.join(' '),
    names: s.names,
  }));
}

export function analysisConfigFindings(input: AnalysisConfigInput): ReportFinding[] {
  // A file this change adds (or renames into place) that the change then hides (Ruling P35).
  const isNew: IsNew = (p) =>
    input.changed.some((c) => c.path === p && (c.status === 'A' || c.status === 'R'));
  const drafts = [
    ...qualorYmlDrafts(input, isNew),
    ...gitignoreDrafts(input, isNew),
    ...trivyignoreDrafts(input),
    ...analyzerFileDrafts(input),
  ];
  return drafts.map((d) =>
    guardFinding({
      ruleId: 'analysis-config-changed',
      path: d.file,
      line: d.line,
      message: d.text,
      names: d.names,
      knownPaths: input.knownPaths,
    }),
  );
}
