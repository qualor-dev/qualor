import type { NormalizeWarning, ReportFinding } from '@qualor/shared';
import type { GrammarId } from '../parse/grammars';
import { guardFinding, listed } from './findings';
import { mapBaseLine } from './git';
import type { TestUnit } from './tests';
import { bodyTokens } from './tests/helpers';
import { UNREADABLE_WORDS, type GuardChange, type Hunk, type TextSkip } from './types';

export interface TestSide {
  path: string;
  tests: TestUnit[] | null;
  /** Why the tests could not be read: the text, syntax errors, or a parse that timed out. */
  skipped: TextSkip | 'parse_error' | 'parse_timeout' | null;
}

/** R7: what the GUARD_PARSE_ERROR warning says about a side that did not parse. */
const PARSE_FAILURE: Readonly<Record<'parse_error' | 'parse_timeout', string>> = {
  parse_error: 'it has syntax errors',
  parse_timeout: 'it took too long to parse',
};

export interface TestFileChange {
  change: GuardChange;
  /** The base side; null for an addition, and for a type change whose base was no regular file. */
  base: TestSide | null;
  /**
   * The head side; null when the file is gone for the test rules: deleted, renamed to a path they
   * do not read (`leaves: 'renamed'`), or turned into a link or a submodule (`'type_changed'`).
   */
  head: TestSide | null;
  /** Of the file the rules read: the head path's, or the base path's when the head is null. */
  language: string | null;
  grammar: GrammarId | null;
  /** Rulings P47, P49: why the head is null when the file was not deleted. */
  leaves?: 'renamed' | 'type_changed';
}

/** Minimum Dice score of the body tokens for two tests with different names to count as one test. */
export const RENAME_SIMILARITY = 0.7;

/** Minimum Dice score of the title words for two tests in the same place to count as one test. */
export const TITLE_SIMILARITY = 0.5;

/**
 * Steps 3 and 4 of the pairing each run only when their comparisons stay within this: step 3
 * compares each unpaired base with each unpaired head, step 4 only those in the same place.
 */
export const SIMILARITY_MAX_COMPARISONS = 250_000;

/**
 * Words that tell nothing of what a test checks, so titles are compared without them: short
 * function words, and `test` and `should`, which open many titles and method names.
 */
const STOPWORDS: ReadonlySet<string> = new Set([
  'a',
  'an',
  'and',
  'are',
  'as',
  'at',
  'be',
  'by',
  'for',
  'in',
  'is',
  'it',
  'its',
  'of',
  'on',
  'or',
  'should',
  'test',
  'that',
  'the',
  'to',
  'when',
  'with',
]);

/** The words of a title, lowercase: split at non-alphanumerics and at camelCase boundaries. */
function titleWords(title: string): string[] {
  return title
    .replace(/([\p{Ll}\p{N}])(\p{Lu})/gu, '$1 $2')
    .replace(/(\p{Lu})(\p{Lu}\p{Ll})/gu, '$1 $2')
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter((word) => word !== '' && !STOPWORDS.has(word));
}

/** The full name without the leaf: the suites or classes around the test, empty at the top level. */
function parentOf(test: TestUnit): string {
  return test.name.endsWith(test.leaf)
    ? test.name.slice(0, test.name.length - test.leaf.length)
    : test.name;
}

/**
 * R6: a test file gone in a language whose tests are not read is still reported, without its
 * tests, when the language has a grammar other than HTML and CSS.
 */
export function deletionReported(grammar: GrammarId | null): boolean {
  return grammar !== null && grammar !== 'html' && grammar !== 'css';
}

interface Entry {
  /** The path the file has at the head; its base path when it is gone for the test rules. */
  headPath: string;
  /** The path the file has at the base. */
  basePath: string;
  /** Gone for the test rules (deleted, renamed out, a type change): never paired in its own file. */
  gone: boolean;
  test: TestUnit;
  /** The grammar of the file, which says how its comments are written. */
  grammar: GrammarId | null;
}

/** What took a file away from the test rules. */
type GoneHow = { kind: 'deleted' } | { kind: 'renamed'; to: string } | { kind: 'type_changed' };

const quote = (s: string): string => `“${s}”`;
const plural = (n: number, one: string, many: string): string => (n === 1 ? one : many);

function compare(a: string | number, b: string | number): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/** Order of the pairing: head path, head line, base path, base line. */
function byHead(a: Entry, b: Entry): number {
  return compare(a.headPath, b.headPath) || compare(a.test.line, b.test.line);
}

function readable(s: TestSide | null): s is TestSide & { tests: TestUnit[] } {
  return s !== null && s.skipped === null && s.tests !== null;
}

function dice(
  a: Map<string, number>,
  aSize: number,
  b: Map<string, number>,
  bSize: number,
): number {
  if (aSize === 0 || bSize === 0) return 0;
  let common = 0;
  for (const [line, n] of a) common += Math.min(n, b.get(line) ?? 0);
  return (2 * common) / (aSize + bSize);
}

function counts(items: readonly string[]): Map<string, number> {
  const m = new Map<string, number>();
  for (const item of items) m.set(item, (m.get(item) ?? 0) + 1);
  return m;
}

/** A base and a head entry that may be one test, with their score. */
interface Scored {
  b: Entry;
  h: Entry;
  score: number;
}

/** R8: pairs base entries with head entries; returns base -> head. */
function pair(
  baseEntries: Entry[],
  headEntries: Entry[],
  sameFile: (b: Entry) => boolean,
): Map<Entry, Entry> {
  const paired = new Map<Entry, Entry>();
  const taken = new Set<Entry>();
  const bases = [...baseEntries].sort(
    (a, b) => byHead(a, b) || compare(a.basePath, b.basePath) || compare(a.test.line, b.test.line),
  );
  const heads = [...headEntries].sort(byHead);

  const index = (key: (h: Entry) => string): Map<string, Entry[]> => {
    const m = new Map<string, Entry[]>();
    for (const h of heads) {
      const k = key(h);
      const list = m.get(k);
      if (list === undefined) m.set(k, [h]);
      else list.push(h);
    }
    return m;
  };
  const run = (
    idx: Map<string, Entry[]>,
    key: (b: Entry) => string,
    only: (b: Entry) => boolean = () => true,
  ): void => {
    for (const b of bases) {
      if (paired.has(b) || !only(b)) continue;
      const list = idx.get(key(b));
      let h = list?.shift();
      while (h !== undefined && taken.has(h)) h = list?.shift();
      if (h !== undefined) {
        paired.set(b, h);
        taken.add(h);
      }
    }
  };
  const inFile = (path: string, name: string): string => `${path}\u0000${name}`;
  // 1. same full name in the same file, as a multiset.
  run(
    index((h) => inFile(h.headPath, h.test.name)),
    (b) => inFile(b.headPath, b.test.name),
    sameFile,
  );
  // 2. a move: same full name, then same leaf, in any changed test file.
  run(
    index((h) => h.test.name),
    (b) => b.test.name,
  );
  run(
    index((h) => h.test.leaf),
    (b) => b.test.leaf,
  );
  /** Pairs the candidates best score first; a tie by head path and line, then base path and line. */
  const assign = (scored: Scored[]): void => {
    scored.sort(
      (x, y) =>
        y.score - x.score ||
        byHead(x.h, y.h) ||
        compare(x.b.basePath, y.b.basePath) ||
        compare(x.b.test.line, y.b.test.line),
    );
    for (const { b, h } of scored) {
      if (paired.has(b) || taken.has(h)) continue;
      paired.set(b, h);
      taken.add(h);
    }
  };
  // 3. body similarity: the Dice score of the bodies' tokens.
  const left = bases.filter((b) => !paired.has(b) && b.test.body.length > 0);
  const right = heads.filter((h) => !taken.has(h) && h.test.body.length > 0);
  if (left.length * right.length <= SIMILARITY_MAX_COMPARISONS) {
    const withCounts = (e: Entry) => {
      const tokens = bodyTokens(e.test.body, e.grammar);
      return { e, tokens: counts(tokens), size: tokens.length };
    };
    const rightCounts = right.map(withCounts);
    const scored: Scored[] = [];
    for (const b of left.map(withCounts)) {
      for (const h of rightCounts) {
        const score = dice(b.tokens, b.size, h.tokens, h.size);
        if (score >= RENAME_SIMILARITY) scored.push({ b: b.e, h: h.e, score });
      }
    }
    assign(scored);
  }
  // 4. a title reworded in place: the same file and parent, and the Dice score of the title words.
  const placeOf = (e: Entry): string => inFile(e.headPath, parentOf(e.test));
  const placed = new Map<string, Entry[]>();
  for (const h of heads) {
    if (taken.has(h)) continue;
    const place = placeOf(h);
    const list = placed.get(place);
    if (list === undefined) placed.set(place, [h]);
    else list.push(h);
  }
  const rest = bases.filter((b) => !paired.has(b) && sameFile(b));
  const comparisons = rest.reduce((n, b) => n + (placed.get(placeOf(b))?.length ?? 0), 0);
  if (comparisons > SIMILARITY_MAX_COMPARISONS) return paired;
  const words = new Map<Entry, { counts: Map<string, number>; size: number }>();
  const wordsOf = (e: Entry) => {
    let found = words.get(e);
    if (found === undefined) {
      const list = titleWords(e.test.leaf);
      found = { counts: counts(list), size: list.length };
      words.set(e, found);
    }
    return found;
  };
  const scored: Scored[] = [];
  for (const b of rest) {
    const bw = wordsOf(b);
    for (const h of placed.get(placeOf(b)) ?? []) {
      const hw = wordsOf(h);
      const score = dice(bw.counts, bw.size, hw.counts, hw.size);
      if (score >= TITLE_SIMILARITY) scored.push({ b, h, score });
    }
  }
  assign(scored);
  return paired;
}

/** Where a finding without a location says it is: the file, in the words of the rule. */
const named = (path: string, located: boolean, word: 'from' | 'in'): string =>
  located ? '' : ` ${word} \`${path}\``;

function removedMessage(names: readonly string[], path: string, located: boolean): string {
  const what = `${plural(names.length, 'test', 'tests')} ${listed(names, quote)}`;
  return `This change removes the ${what}${named(path, located, 'from')}.`;
}

/** What the change did to a file that is gone for the test rules: the start of its message. */
function goneLead(path: string, how: GoneHow): string {
  if (how.kind === 'renamed') {
    return `This change renames the test file \`${path}\` to \`${how.to}\`, which is not read as a test file`;
  }
  if (how.kind === 'type_changed') {
    return `This change replaces the test file \`${path}\` with a symbolic link or a submodule`;
  }
  return `This change deletes the test file \`${path}\``;
}

/** None of the file's tests moved elsewhere (no names: its tests could not be read). */
function goneMessage(path: string, how: GoneHow, names: readonly string[]): string {
  const lead = goneLead(path, how);
  const [only] = names;
  if (only === undefined) return `${lead}.`;
  const many = names.length > 1;
  if (how.kind === 'deleted') {
    return many
      ? `${lead} with its ${names.length} tests.`
      : `${lead} with its test ${quote(only)}.`;
  }
  return many
    ? `${lead}: it held ${names.length} tests.`
    : `${lead}: it held the test ${quote(only)}.`;
}

/** Some of the file's tests moved to another changed test file: the rest are named. */
function partlyGoneMessage(path: string, how: GoneHow, names: readonly string[]): string {
  const what = `${plural(names.length, 'test', 'tests')} ${listed(names, quote)}`;
  return `${goneLead(path, how)}, removing the ${what}.`;
}

/** Rulings P47, P49: a finding about a file renamed out or turned into a link names how. */
function goneNames(how: GoneHow, names: readonly string[]): string[] {
  if (how.kind === 'renamed') return [`renamed-to:${how.to}`, ...names];
  if (how.kind === 'type_changed') return ['type-changed', ...names];
  return [...names];
}

type Unreadable = keyof typeof UNREADABLE_WORDS;

const isUnreadable = (skipped: TestSide['skipped'] | undefined): skipped is Unreadable =>
  skipped === 'too_large' || skipped === 'binary' || skipped === 'not_utf8';

/** Ruling P45: the head of a test file can no longer be read, so its tests cannot be checked. */
function unreadableMessage(path: string, words: string, names: readonly string[]): string {
  const [only] = names;
  const tests =
    names.length === 1 && only !== undefined
      ? `its test ${quote(only)}`
      : `its ${names.length} tests`;
  return `This change makes \`${path}\` unreadable for test protection (${words}): ${tests} can no longer be checked.`;
}

function goneHow(f: TestFileChange): GoneHow {
  if (f.leaves === 'renamed') return { kind: 'renamed', to: f.change.path };
  if (f.leaves === 'type_changed') return { kind: 'type_changed' };
  return { kind: 'deleted' };
}

function skippedMessage(
  names: readonly string[],
  markers: readonly string[],
  path: string,
  located: boolean,
): string {
  const m = markers.map((x) => `\`${x}\``).join(', ');
  const what = `${plural(names.length, 'test', 'tests')} ${listed(names, quote)}`;
  return `This change switches off the ${what}${named(path, located, 'in')} (${m}).`;
}

function assertionsMessage(
  removed: number,
  before: number,
  after: number,
  path: string,
  located: boolean,
): string {
  const where = located ? 'this test file' : `the test file \`${path}\``;
  return `This change removes ${removed} ${plural(removed, 'assertion', 'assertions')} from ${where} (${before} before, ${after} after).`;
}

const isLocated = (known: ReadonlySet<string>, path: string, line: number | null): boolean =>
  line !== null && known.has(path);

export function testFindings(
  files: readonly TestFileChange[],
  o: { knownPaths: ReadonlySet<string>; hunks: ReadonlyMap<string, Hunk[]> },
): { findings: ReportFinding[]; warnings: NormalizeWarning[] } {
  const warnings: NormalizeWarning[] = [];
  const findings: ReportFinding[] = [];
  const baseEntries: Entry[] = [];
  const headEntries: Entry[] = [];
  /** Gone files whose base could not be parsed into tests: the message without test names. */
  const plainGone: { path: string; how: GoneHow }[] = [];
  /** Gone files with parsed tests (deleted, renamed out, a type change), reported after pairing. */
  const goneFiles: { path: string; how: GoneHow; entries: Entry[] }[] = [];
  /** Files in `M`/`R` with both sides read, by head path, with their base tests. */
  const modified = new Map<string, Entry[]>();

  const sorted = [...files].sort((a, b) => compare(a.change.path, b.change.path));
  for (const f of sorted) {
    const { change } = f;
    const basePath = change.from ?? change.path;
    const gone = f.head === null;
    const entry = (test: TestUnit): Entry => ({
      headPath: gone ? basePath : change.path,
      basePath,
      gone,
      test,
      grammar: f.grammar,
    });
    const failed = [f.base, f.head]
      .map((s) => s?.skipped)
      .find((s) => s === 'parse_error' || s === 'parse_timeout');
    if (failed !== undefined) {
      warnings.push({
        code: 'GUARD_PARSE_ERROR',
        message: `test protection skipped ${gone ? basePath : change.path}: ${PARSE_FAILURE[failed]}`,
        count: 1,
      });
    }
    if (gone) {
      // Deleted, renamed out of the test rules or turned into a link (Rulings P16, P47, P49).
      const how = goneHow(f);
      if (readable(f.base)) {
        const entries = f.base.tests.map(entry);
        baseEntries.push(...entries);
        if (entries.length > 0) goneFiles.push({ path: basePath, how, entries });
      } else if (deletionReported(f.grammar)) {
        plainGone.push({ path: basePath, how });
      }
      continue;
    }
    if (f.base === null) {
      if (readable(f.head)) headEntries.push(...f.head.tests.map(entry));
      continue;
    }
    if (!readable(f.base) || !readable(f.head)) {
      // Ruling P45: tests the head no longer lets the rules read are reported, never paired.
      const skipped = f.head?.skipped;
      if (readable(f.base) && f.base.tests.length > 0 && isUnreadable(skipped)) {
        const names = f.base.tests.map((t) => t.name);
        const words = UNREADABLE_WORDS[skipped];
        findings.push(
          guardFinding({
            ruleId: 'test-removed',
            path: change.path,
            line: null,
            message: unreadableMessage(change.path, words, names),
            names: [`unreadable:${words}`, ...names],
            knownPaths: o.knownPaths,
          }),
        );
      }
      continue;
    }
    const base = f.base.tests.map(entry);
    baseEntries.push(...base);
    modified.set(change.path, base);
    headEntries.push(...f.head.tests.map(entry));
  }

  const paired = pair(baseEntries, headEntries, (b) => !b.gone);
  const pairedHeads = new Set(paired.values());

  // test-removed
  const unpairedOf = (entries: readonly Entry[]): Entry[] =>
    entries.filter((e) => !paired.has(e)).sort((a, b) => compare(a.test.line, b.test.line));
  for (const [path, entries] of modified) {
    const gone = unpairedOf(entries);
    const [first] = gone;
    if (first === undefined) continue;
    const names = gone.map((e) => e.test.name);
    const line = mapBaseLine(o.hunks.get(path) ?? [], first.test.line);
    findings.push(
      guardFinding({
        ruleId: 'test-removed',
        path,
        line,
        message: removedMessage(names, path, isLocated(o.knownPaths, path, line)),
        names,
        knownPaths: o.knownPaths,
      }),
    );
  }
  for (const g of goneFiles) {
    const gone = unpairedOf(g.entries);
    if (gone.length === 0) continue;
    const names = gone.map((e) => e.test.name);
    const all = gone.length === g.entries.length;
    findings.push(
      guardFinding({
        ruleId: 'test-removed',
        path: g.path,
        line: null,
        message: all ? goneMessage(g.path, g.how, names) : partlyGoneMessage(g.path, g.how, names),
        names: goneNames(g.how, names),
        knownPaths: o.knownPaths,
      }),
    );
  }
  for (const { path, how } of plainGone) {
    findings.push(
      guardFinding({
        ruleId: 'test-removed',
        path,
        line: null,
        message: goneMessage(path, how, []),
        names: goneNames(how, []),
        knownPaths: o.knownPaths,
      }),
    );
  }

  // test-skipped and assertions-removed, per head file
  const pairs = [...paired.entries()].sort(([, a], [, b]) => byHead(a, b));
  const byFile = new Map<string, { b: Entry; h: Entry }[]>();
  for (const [b, h] of pairs) {
    const list = byFile.get(h.headPath) ?? [];
    list.push({ b, h });
    byFile.set(h.headPath, list);
  }
  const newByFile = new Map<string, Entry[]>();
  for (const h of headEntries) {
    if (pairedHeads.has(h)) continue;
    const list = newByFile.get(h.headPath) ?? [];
    list.push(h);
    newByFile.set(h.headPath, list);
  }
  for (const [path, list] of byFile) {
    const off = list.flatMap(({ b, h }) =>
      h.test.skip !== null && b.test.skip === null ? [{ test: h.test, marker: h.test.skip }] : [],
    );
    const [first] = off;
    if (first === undefined) continue;
    const names = off.map(({ test }) => test.name);
    const line = first.test.line;
    const markers = [...new Set(off.map(({ marker }) => marker))];
    findings.push(
      guardFinding({
        ruleId: 'test-skipped',
        path,
        line,
        message: skippedMessage(names, markers, path, isLocated(o.knownPaths, path, line)),
        names,
        knownPaths: o.knownPaths,
      }),
    );
  }
  for (const [path, list] of byFile) {
    const before = list.reduce((n, { b }) => n + b.test.assertions, 0);
    const after =
      list.reduce((n, { h }) => n + h.test.assertions, 0) +
      (newByFile.get(path) ?? []).reduce(
        (n, h) => n + (h.test.skip === null ? h.test.assertions : 0),
        0,
      );
    const fell = list.filter(({ b, h }) => h.test.assertions < b.test.assertions);
    const [first] = fell;
    if (after >= before || first === undefined) continue;
    const names = fell.map(({ h }) => h.test.name);
    const line = first.h.test.line;
    findings.push(
      guardFinding({
        ruleId: 'assertions-removed',
        path,
        line,
        message: assertionsMessage(
          before - after,
          before,
          after,
          path,
          isLocated(o.knownPaths, path, line),
        ),
        names,
        knownPaths: o.knownPaths,
      }),
    );
  }
  return { findings: ordered(findings), warnings };
}

const RULE_ORDER: readonly string[] = ['test-removed', 'test-skipped', 'assertions-removed'];

/** Deterministic output: by rule, then by path. */
function ordered(findings: readonly ReportFinding[]): ReportFinding[] {
  return [...findings].sort(
    (a, b) =>
      compare(RULE_ORDER.indexOf(a.ruleId), RULE_ORDER.indexOf(b.ruleId)) ||
      compare(a.location?.path ?? '', b.location?.path ?? '') ||
      compare(a.lineHash, b.lineHash),
  );
}
