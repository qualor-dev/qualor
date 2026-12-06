import { closeSync, lstatSync, openSync, readFileSync, readSync } from 'node:fs';
import path from 'node:path';
import {
  GUARD_ENGINE,
  type NormalizeWarning,
  type Report,
  type ReportEngine,
  type ReportFinding,
} from '@qualor/shared';
import { gitleaksRepoFiles } from '../analyzers/gitleaks';
import { withoutFreeText } from '../analyzers/normalize';
import { maskSecrets, prepareSecrets } from '../review/redact';
import type { Settings } from '../config/settings';
import { detectLanguage } from '../discovery/languages';
import type { ScopeFile } from '../discovery/discover';
import type { Git } from '../git/git';
import { VERSION } from '../index';
import { hasRealParseErrors } from '../metrics/errors';
import { FAMILY_RULES, familyOf } from '../metrics/rules';
import { loadParsers, type GrammarId, type Parsers } from '../parse/grammars';
import { serverKnowsGuard } from '../scan/version';
import {
  analysisConfigFindings,
  analyzerConfigFiles,
  filesLeavingScan,
  filesLeavingTriggered,
  GUARD_REPORTS_CONFIG_EDITS,
  type Leaving,
} from './analysis-config';
import { guardConfigs, repoConfigPath, testFileUnder, type GuardConfigs } from './config';
import { GUARD_RULES, isLeftOut } from './findings';
import {
  addedAtHead,
  readGuardChanges,
  readTextsAt,
  readWorkingText,
  regularFilesAt,
  removalHunks,
  removedAtBase,
} from './git';
import {
  addedMarkers,
  isProse,
  markersIn,
  proseMarkers,
  suppressionFinding,
  withCode,
  withoutMoved,
  withoutNarrowed,
  type Coded,
  type Marker,
} from './suppressions';
import { deletionReported, testFindings, type TestFileChange, type TestSide } from './test-rules';
import { extractTests, TEST_GRAMMARS } from './tests';
import { UNREADABLE_WORDS, type GuardChange, type Hunk, type TextSkip } from './types';

/** Everything the rules need, read by the caller: a scan reads the head from disk, TC-2's replay from a commit. */
export interface GuardSides {
  changes: readonly GuardChange[];
  configs: GuardConfigs;
  /** Repo-relative, from `repoConfigPath`. */
  configPath: string;
  /** files[]: located findings must be in it. */
  headFiles: ReadonlySet<string>;
  ranEngines: ReadonlySet<string>;
  texts(side: 'base' | 'head', paths: readonly string[]): Promise<Map<string, string | TextSkip>>;
  hunks(paths: readonly string[]): Promise<Map<string, Hunk[]>>;
  headTracked(): Promise<string[]>;
  isBinaryAtHead(path: string): boolean;
  gitignores(): Promise<{ base: Map<string, string>; head: Map<string, string> }>;
  analyzerFiles: ReadonlyMap<string, readonly string[]>;
  reportEdits: boolean;
}

/**
 * Ruling P48: the pass knows every language by its file name. `languages` in either side's
 * qualor.yml narrows the analysis, never what test protection reads.
 */
const languageOf = (filePath: string): { language: string | null; grammar: GrammarId | null } =>
  detectLanguage(filePath, 'auto');

export interface GuardPass {
  engine: ReportEngine;
  findings: ReportFinding[];
  warnings: NormalizeWarning[];
}

/** A failure's reason keeps its first line and this much of it (a git error can run to kilobytes). */
const MAX_REASON_CHARS = 300;

const elapsed = (started: number): number => Math.max(0, Math.round(performance.now() - started));

const NO_MERGE_BASE = "no merge base: the target branch's history is not in this checkout";
const SERVER_TOO_OLD = 'the server is older than 0.19';

const isSkip = (value: string): value is TextSkip =>
  value === 'too_large' || value === 'binary' || value === 'not_utf8' || value === 'missing';

const GITIGNORE = /(?:^|\/)\.gitignore$/;
const ROOT_FILES: ReadonlySet<string> = new Set(['.trivyignore', 'package.json']);

type Texts = Map<string, string | TextSkip>;

/** Parses `text`, runs `use` on the root and frees the tree; null when the parse timed out. */
function withTree<T>(
  parsers: Parsers,
  grammar: GrammarId,
  text: string,
  use: (root: Parameters<typeof hasRealParseErrors>[0], parseErrors: boolean) => T,
): T | null {
  const tree = parsers.parse(grammar, text);
  if (tree === null) return null;
  try {
    const parseErrors = hasRealParseErrors(
      tree.rootNode,
      FAMILY_RULES[familyOf(grammar)].benignMissing,
    );
    return use(tree.rootNode, parseErrors);
  } finally {
    tree.delete();
  }
}

function testSide(parsers: Parsers, filePath: string, texts: Texts): TestSide {
  const grammar = languageOf(filePath).grammar;
  if (grammar === null || !TEST_GRAMMARS.has(grammar)) {
    return { path: filePath, tests: null, skipped: null };
  }
  const text = texts.get(filePath);
  if (text === undefined) return { path: filePath, tests: null, skipped: 'missing' };
  if (isSkip(text)) return { path: filePath, tests: null, skipped: text };
  const parsed = withTree(parsers, grammar, text, (root, parseErrors) =>
    parseErrors ? 'parse_error' : extractTests(grammar, root, text),
  );
  if (parsed === null) return { path: filePath, tests: null, skipped: 'parse_timeout' };
  if (parsed === 'parse_error') return { path: filePath, tests: null, skipped: 'parse_error' };
  return { path: filePath, tests: parsed, skipped: null };
}

const hasTestPatterns = (grammar: GrammarId | null): boolean =>
  grammar !== null && TEST_GRAMMARS.has(grammar);

/**
 * Ruling P47: a change of a test file whose head the test rules do not read counts as a deletion
 * of its base: the head path is no test under either configuration, or the head has no grammar
 * with test patterns and another grammar than the base (`a.spec.ts` to `a.spec.ts.bak`). A rename
 * within one grammar without patterns (Ruby to Ruby) is a test file renamed, not one that left.
 */
function leavesTheTestRules(change: GuardChange, isTest: (p: string) => boolean): boolean {
  const basePath = change.from ?? change.path;
  if ((change.status !== 'M' && change.status !== 'R') || !isTest(basePath)) return false;
  if (!isTest(change.path)) return true;
  const head = languageOf(change.path).grammar;
  return !hasTestPatterns(head) && head !== languageOf(basePath).grammar;
}

/** The sides of one test change as the test rules see them (Rulings P16, P47, P49). */
function testFileChange(
  change: GuardChange,
  o: { parsers: Parsers; baseTexts: Texts; headTexts: Texts; leaves: boolean },
): TestFileChange {
  const basePath = change.from ?? change.path;
  const of = (p: string) => {
    const info = languageOf(p);
    return { language: info.language, grammar: info.grammar };
  };
  const baseSide = () => testSide(o.parsers, basePath, o.baseTexts);
  const headSide = () => testSide(o.parsers, change.path, o.headTexts);
  if (change.status === 'A') return { change, base: null, head: headSide(), ...of(change.path) };
  if (change.status === 'D') return { change, base: baseSide(), head: null, ...of(change.path) };
  if (change.status === 'T') {
    // A regular file at the head means the base was the link or the submodule: an addition.
    const head = o.headTexts.get(change.path);
    const regular = change.headRegular ?? (head !== undefined && head !== 'missing');
    if (regular) {
      return { change, base: null, head: headSide(), ...of(change.path) };
    }
    return { change, base: baseSide(), head: null, leaves: 'type_changed', ...of(change.path) };
  }
  if (o.leaves) return { change, base: baseSide(), head: null, leaves: 'renamed', ...of(basePath) };
  return { change, base: baseSide(), head: headSide(), ...of(change.path) };
}

function markersOf(parsers: Parsers, filePath: string, text: string): Marker[] {
  if (isProse(filePath)) return proseMarkers(text);
  const grammar = languageOf(filePath).grammar;
  if (grammar === null) return markersIn(null, null, text);
  return (
    withTree(parsers, grammar, text, (root) => markersIn(grammar, root, text)) ??
    markersIn(null, null, text)
  );
}

/** One changed file's markers: both sides, and those the change adds. */
interface MarkerChange {
  change: GuardChange;
  /** The file's text at the head. */
  text: string;
  base: Marker[];
  head: Marker[];
  added: Marker[];
}

/** Each marker of a file's text with the code under it (Ruling PF33). */
function coded(filePath: string, text: string, markers: readonly Marker[]): Coded[] {
  return withCode(text, isProse(filePath) ? 'prose' : languageOf(filePath).grammar, markers);
}

/**
 * The markers of the files the change deletes, read at the merge base, each with its code: from
 * the texts read already, the others read now. An unreadable file has none.
 */
async function deletedMarkers(
  sides: GuardSides,
  parsers: Parsers,
  baseTexts: Texts,
): Promise<Coded[]> {
  const paths = sides.changes.filter((c) => c.status === 'D').map((c) => c.path);
  const unread = paths.filter((p) => !baseTexts.has(p));
  const read =
    unread.length === 0 ? new Map<string, string | TextSkip>() : await sides.texts('base', unread);
  return paths.flatMap((p) => {
    const text = baseTexts.get(p) ?? read.get(p);
    return text === undefined || isSkip(text) ? [] : coded(p, text, markersOf(parsers, p, text));
  });
}

/** Added files first, then the others, each group in path order (Ruling PF31). */
function addedFirst(a: MarkerChange, b: MarkerChange): number {
  const added = Number(b.change.status === 'A') - Number(a.change.status === 'A');
  if (added !== 0) return added;
  if (a.change.path === b.change.path) return 0;
  return a.change.path < b.change.path ? -1 : 1;
}

/**
 * The suppression findings of the changed files of the scan (Rulings PF17, PF20, PF31 to PF33). A
 * file gains the markers its head has more of than its base. When the base already holds a
 * marker's text, the file's diff decides which copies the change wrote. A gained marker is not new
 * when the same place of the same hunk removes a marker that hides all it hides. Nor is a marker
 * that moves from a file the change deletes: by its text into a file the change adds, and into a
 * file the change keeps only a line marker, with its code.
 */
async function suppressionFindings(
  sides: GuardSides,
  parsers: Parsers,
  o: { changes: readonly GuardChange[]; baseTexts: Texts; headTexts: Texts },
): Promise<ReportFinding[]> {
  const files: MarkerChange[] = [];
  for (const change of o.changes) {
    const basePath = change.from ?? change.path;
    // A type change from a link or a submodule has no base text: compared as an addition (P56).
    let baseText = change.status === 'A' ? '' : o.baseTexts.get(basePath);
    if (change.status === 'T' && baseText === 'missing') baseText = '';
    const headText = o.headTexts.get(change.path);
    if (baseText === undefined || headText === undefined) continue;
    if (isSkip(baseText) || isSkip(headText)) continue;
    const base = markersOf(parsers, basePath, baseText);
    const head = markersOf(parsers, change.path, headText);
    files.push({ change, text: headText, base, head, added: addedMarkers(base, head) });
  }

  // The diff only of the files that gain a marker whose text the base already holds, or that gain
  // and lose markers, which may be one marker edited.
  const diffed = files.filter((f) => {
    if (f.added.length === 0) return false;
    const texts = new Set(f.base.map((m) => m.text));
    return f.added.some((m) => texts.has(m.text)) || addedMarkers(f.head, f.base).length > 0;
  });
  if (diffed.length > 0) {
    const hunks = await sides.hunks(
      diffed.flatMap(({ change }) =>
        change.from === null ? [change.path] : [change.path, change.from],
      ),
    );
    for (const f of diffed) {
      const fileHunks = hunks.get(f.change.path);
      if (fileHunks === undefined) continue;
      const added = addedMarkers(f.base, f.head, (line) => addedAtHead(fileHunks, line));
      const lost = addedMarkers(f.head, f.base, (line) => removedAtBase(fileHunks, line));
      f.added = withoutNarrowed(added, lost, fileHunks);
    }
  }

  // The deleted files are read only when a file gains markers that may have moved.
  const gaining = files.filter((f) => f.added.length > 0).sort(addedFirst);
  const deleted = gaining.length > 0 ? await deletedMarkers(sides, parsers, o.baseTexts) : [];
  if (deleted.length > 0) {
    const kept = withoutMoved(
      gaining.map((f) => ({
        path: f.change.path,
        added: f.change.status === 'A',
        markers: coded(f.change.path, f.text, f.added),
      })),
      deleted,
    );
    for (const f of gaining) f.added = kept.get(f.change.path) ?? f.added;
  }
  return files.flatMap((f) => suppressionFinding(f.change.path, f.added, sides.headFiles) ?? []);
}

function skipWarnings(side: 'base' | 'head', texts: Texts): NormalizeWarning[] {
  const where = side === 'base' ? 'the merge base' : 'the head';
  const warnings: NormalizeWarning[] = [];
  for (const [file, text] of texts) {
    if (!isSkip(text) || text === 'missing') continue;
    warnings.push({
      code: 'GUARD_FILE_SKIPPED',
      message: `test protection skipped ${file} at ${where}: ${UNREADABLE_WORDS[text]}`,
      count: 1,
    });
  }
  return warnings;
}

/**
 * The findings of the rules that ship over one merge request: the findings of the rules left out
 * (Rulings PF21, PF30) are dropped. The scan and TC-2's replay read this.
 */
export async function guardFindings(
  sides: GuardSides,
  parsers: Parsers,
): Promise<{ findings: ReportFinding[]; warnings: NormalizeWarning[] }> {
  const { findings, warnings } = await allGuardFindings(sides, parsers);
  return { findings: findings.filter((f) => !isLeftOut(f.ruleId)), warnings };
}

/**
 * The three rule groups over one merge request: its tests, its suppressions, its configuration.
 * The findings of every rule the engine computes, the left-out rules' included: their code stays
 * for a later release, and its tests read them here.
 */
export async function allGuardFindings(
  sides: GuardSides,
  parsers: Parsers,
): Promise<{ findings: ReportFinding[]; warnings: NormalizeWarning[] }> {
  const { changes, configs, headFiles } = sides;
  const isTest = testFileUnder(configs);
  const testChanges = changes.filter((c) => isTest(c.path) || (c.from !== null && isTest(c.from)));
  const suppressionChanges = changes.filter((c) => c.status !== 'D' && headFiles.has(c.path));
  const configChanges = changes.filter((c) =>
    [c.path, c.from].some((p) => p !== null && (ROOT_FILES.has(p) || GITIGNORE.test(p))),
  );

  // One read per side: no base for an addition, no head for a deletion, a rename's base at `from`.
  const baseWanted = new Set<string>();
  const headWanted = new Set<string>();
  const parsedAsTests = (p: string) => hasTestPatterns(languageOf(p).grammar);
  const leftTests = new Set(testChanges.filter((c) => leavesTheTestRules(c, isTest)));
  /** The head of a test change the rules read: not for a deletion or a file that left them. */
  const headNeeded = (c: GuardChange): boolean => {
    if (c.status === 'D' || leftTests.has(c)) return false;
    // A type change's direction comes from its modes: the head is read only as a regular file.
    if (c.status === 'T') {
      return c.headRegular !== false && deletionReported(languageOf(c.path).grammar);
    }
    return parsedAsTests(c.path);
  };
  // Ruling P36: a test change's side is read only when its grammar has test patterns, or when the
  // suppression or configuration group needs the path.
  for (const c of [...suppressionChanges, ...configChanges]) {
    if (c.status !== 'A') baseWanted.add(c.from ?? c.path);
    if (c.status !== 'D') headWanted.add(c.path);
  }
  for (const c of testChanges) {
    if (c.status !== 'A' && parsedAsTests(c.from ?? c.path)) baseWanted.add(c.from ?? c.path);
    if (headNeeded(c)) headWanted.add(c.path);
  }
  const [baseTexts, headTexts] = await Promise.all([
    sides.texts('base', [...baseWanted]),
    sides.texts('head', [...headWanted]),
  ]);
  const warnings = [...skipWarnings('base', baseTexts), ...skipWarnings('head', headTexts)];
  const findings: ReportFinding[] = [];

  // 1. Test files.
  const files: TestFileChange[] = testChanges.map((change) =>
    testFileChange(change, { parsers, baseTexts, headTexts, leaves: leftTests.has(change) }),
  );
  const moved = files.filter(
    (f) =>
      (f.change.status === 'M' || f.change.status === 'R') &&
      (f.base?.tests ?? null) !== null &&
      (f.head?.tests ?? null) !== null,
  );
  const hunks =
    moved.length === 0
      ? new Map<string, Hunk[]>()
      : await sides.hunks(
          moved.flatMap((f) =>
            f.change.from === null ? [f.change.path] : [f.change.path, f.change.from],
          ),
        );
  const tests = testFindings(files, { knownPaths: headFiles, hunks });
  findings.push(...tests.findings);
  warnings.push(...tests.warnings);

  // 2. Suppressions, in the changed files of the scan.
  findings.push(
    ...(await suppressionFindings(sides, parsers, {
      changes: suppressionChanges,
      baseTexts,
      headTexts,
    })),
  );

  // 3. Configuration. Listing every tracked file is the pass's largest cost: only when needed.
  let leaving: Leaving = { byQualorYml: [], byGitignore: new Map() };
  if (filesLeavingTriggered({ configs, changed: changes })) {
    const [headTracked, gitignores] = await Promise.all([sides.headTracked(), sides.gitignores()]);
    leaving = filesLeavingScan({
      configs,
      headFiles,
      changed: changes,
      headTracked,
      isBinaryAtHead: (p) => sides.isBinaryAtHead(p),
      gitignores,
    });
  }
  findings.push(
    ...analysisConfigFindings({
      configs,
      changed: changes,
      ranEngines: sides.ranEngines,
      texts: { base: baseTexts, head: headTexts },
      leaving,
      analyzerFiles: sides.analyzerFiles,
      configPath: sides.configPath,
      knownPaths: headFiles,
      reportEdits: sides.reportEdits,
    }),
  );
  return { findings, warnings };
}

function engineOf(
  status: ReportEngine['status'],
  reason: string | null,
  durationMs: number,
): ReportEngine {
  return {
    id: GUARD_ENGINE,
    kind: 'builtin',
    version: VERSION,
    status,
    reason,
    durationMs,
    rules: status === 'ok' ? [...GUARD_RULES] : [],
  };
}

/** The engine of a pass that did not run: `skipped` with the reason, no findings. */
function skippedPass(reason: string): GuardPass {
  return { engine: engineOf('skipped', reason, 0), findings: [], warnings: [] };
}

/** An error inside the pass: the engine `failed`, no findings, the scan goes on (Ruling P33). */
export function failedGuardPass(error: unknown, durationMs = 0): GuardPass {
  const raw = error instanceof Error ? error.message : String(error);
  const message = `test protection failed: ${(raw.split('\n')[0] ?? '').slice(0, MAX_REASON_CHARS)}`;
  return {
    engine: engineOf('failed', message, durationMs),
    findings: [],
    warnings: [{ code: 'GUARD_FAILED', message, count: 1 }],
  };
}

/** Runs a pass (a test may swap it) so that a throw never reaches the scan. */
export async function guardPassSafely(
  run: (input: GuardPassInput) => Promise<GuardPass | null>,
  input: GuardPassInput,
): Promise<GuardPass | null> {
  const started = performance.now();
  try {
    return await run(input);
  } catch (error) {
    return failedGuardPass(error, elapsed(started));
  }
}

export interface GuardPassInput {
  git: Git;
  root: string;
  scm: Report['scm'];
  settings: Settings;
  env: NodeJS.ProcessEnv;
  /** The head's files[] with their kind. */
  files: readonly ScopeFile[];
  ranEngines: ReadonlySet<string>;
  serverVersion: string | null;
  parsers?: Parsers;
}

const isRegularFile = (abs: string): boolean => {
  try {
    return lstatSync(abs).isFile();
  } catch {
    return false;
  }
};

/** Whether a NUL byte is among the first 8000 bytes; true on any read error. */
function binaryAt(abs: string): boolean {
  let fd: number | null = null;
  try {
    fd = openSync(abs, 'r');
    const buffer = Buffer.alloc(8000);
    const n = readSync(fd, buffer, 0, buffer.length, 0);
    return buffer.subarray(0, n).includes(0);
  } catch {
    return true;
  } finally {
    if (fd !== null) closeSync(fd);
  }
}

const textOrNull = (value: string | TextSkip | undefined): string | null | 'skipped' => {
  if (value === undefined || value === 'missing') return null;
  return isSkip(value) ? 'skipped' : value;
};

/** The sides of a scan: the merge base from git objects, the head from the working tree. */
async function scanSides(
  input: GuardPassInput,
  base: string,
): Promise<{ sides: GuardSides; warnings: NormalizeWarning[] }> {
  const { git, root, settings, env } = input;
  const abs = (repoPath: string) => path.join(root, ...repoPath.split('/'));
  const configPath = repoConfigPath(root, settings.configPath);
  const baseFiles = new Set(await regularFilesAt(git, base));

  let baseText: string | null = null;
  let baseReadable = configPath !== null;
  let headText: string | null = null;
  if (configPath !== null) {
    const read = textOrNull((await readTextsAt(git, base, [configPath])).get(configPath));
    if (read === 'skipped') baseReadable = false;
    else baseText = read;
    const head = textOrNull(readWorkingText(root, configPath));
    headText = head === 'skipped' ? null : head;
  } else if (settings.configPath !== null) {
    try {
      headText = readFileSync(settings.configPath, 'utf8');
    } catch {
      headText = null;
    }
  }
  const { configs, warnings } = guardConfigs({ baseText, headText, baseReadable, env });

  let tracked: Promise<string[]> | undefined;
  const headTracked = () =>
    (tracked ??= regularFilesAt(git, null).then((all) => all.filter((p) => isRegularFile(abs(p)))));
  const keepText = (map: Texts): Map<string, string> =>
    new Map([...map].filter((e): e is [string, string] => !isSkip(e[1])));

  const sides: GuardSides = {
    changes: await readGuardChanges(git, base, null),
    configs,
    configPath: configPath ?? 'qualor.yml',
    headFiles: new Set(input.files.map((f) => f.path)),
    ranEngines: input.ranEngines,
    texts: async (side, paths) =>
      side === 'base'
        ? readTextsAt(git, base, paths)
        : new Map(paths.map((p) => [p, readWorkingText(root, p)] as const)),
    hunks: (paths) => removalHunks(git, base, null, paths),
    headTracked,
    isBinaryAtHead: (p) => binaryAt(abs(p)),
    gitignores: async () => {
      const baseIgnores = [...baseFiles].filter((p) => GITIGNORE.test(p));
      const headIgnores = (await headTracked()).filter((p) => GITIGNORE.test(p));
      return {
        base: keepText(await readTextsAt(git, base, baseIgnores)),
        head: keepText(new Map(headIgnores.map((p) => [p, readWorkingText(root, p)] as const))),
      };
    },
    analyzerFiles: new Map(),
    reportEdits: GUARD_REPORTS_CONFIG_EDITS,
  };
  sides.analyzerFiles = analyzerConfigFiles({
    configs,
    ranEngines: input.ranEngines,
    existsAtBase: (p) => baseFiles.has(p),
    existsAtHead: (p) => isRegularFile(abs(p)),
    gitleaksFiles: gitleaksRepoFiles(root, settings.config, env),
  });
  return { sides, warnings };
}

/**
 * The test protection pass of a merge request scan, on the working tree against the merge base.
 * Null: not a merge request scan, so the report has no `guard` engine.
 */
export async function runGuardPass(input: GuardPassInput): Promise<GuardPass | null> {
  if (input.scm.mergeRequest === null) return null;
  const { baseline } = input.scm;
  if (baseline.kind !== 'merge_base' || baseline.status !== 'ok' || baseline.revision === null) {
    return skippedPass(NO_MERGE_BASE);
  }
  if (!serverKnowsGuard(input.serverVersion)) return skippedPass(SERVER_TOO_OLD);

  const started = performance.now();
  try {
    const { sides, warnings: configWarnings } = await scanSides(input, baseline.revision);
    const parsers = input.parsers ?? (await loadParsers());
    try {
      const { findings, warnings } = await guardFindings(sides, parsers);
      return {
        engine: engineOf('ok', null, elapsed(started)),
        findings,
        warnings: [...configWarnings, ...warnings],
      };
    } finally {
      if (input.parsers === undefined) parsers.delete();
    }
  } catch (error) {
    return failedGuardPass(error, elapsed(started));
  }
}

/**
 * Ruling P37: a guard message quotes text of the scanned files, so it is masked with the scan's
 * secret texts like every other engine's; with the secrets unknown it is the rule's static text.
 */
export function maskGuardFindings(
  findings: readonly ReportFinding[],
  redaction: { texts: readonly string[]; unknown: boolean },
): ReportFinding[] {
  if (redaction.unknown) return withoutFreeText({ rules: [...GUARD_RULES] }, findings);
  const secrets = prepareSecrets(redaction.texts);
  if (secrets.length === 0) return [...findings];
  return findings.map((f) => ({ ...f, message: maskSecrets(f.message, secrets).text }));
}
