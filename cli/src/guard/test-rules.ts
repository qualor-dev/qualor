import type { NormalizeWarning, ReportFinding } from '@qualor/shared';
import type { GrammarId } from '../parse/grammars';
import { guardFinding, listed } from './findings';
import { mapBaseLine } from './git';
import type { TestUnit } from './tests';
import type { GuardChange, Hunk, TextSkip } from './types';

export interface TestSide {
  path: string;
  tests: TestUnit[] | null;
  skipped: TextSkip | 'parse_error' | null;
}

export interface TestFileChange {
  change: GuardChange;
  base: TestSide | null;
  head: TestSide | null;
  language: string | null;
  grammar: GrammarId | null;
}

/** Minimum Dice score for a base and a head test with different names to count as one test. */
export const RENAME_SIMILARITY = 0.7;

interface Entry {
  /** The path the file has at the head (the deleted path for `D`). */
  headPath: string;
  /** The path the file has at the base. */
  basePath: string;
  status: GuardChange['status'];
  test: TestUnit;
}

const quote = (s: string): string => `“${s}”`;
const plural = (n: number, one: string, many: string): string => (n === 1 ? one : many);

function compare(a: string | number, b: string | number): number {
  return a < b ? -1 : a > b ? 1 : 0;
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

function counts(lines: readonly string[]): Map<string, number> {
  const m = new Map<string, number>();
  for (const l of lines) m.set(l, (m.get(l) ?? 0) + 1);
  return m;
}

/** R8: pairs base entries with head entries; returns base -> head. */
function pair(
  baseEntries: Entry[],
  headEntries: Entry[],
  sameFile: (b: Entry, h: Entry) => boolean,
): Map<Entry, Entry> {
  const paired = new Map<Entry, Entry>();
  const taken = new Set<Entry>();
  const bases = [...baseEntries].sort(
    (a, b) => byHead(a, b) || compare(a.basePath, b.basePath) || compare(a.test.line, b.test.line),
  );
  const heads = [...headEntries].sort(byHead);

  const run = (accept: (b: Entry, h: Entry) => boolean): void => {
    for (const b of bases) {
      if (paired.has(b)) continue;
      const h = heads.find((c) => !taken.has(c) && accept(b, c));
      if (h !== undefined) {
        paired.set(b, h);
        taken.add(h);
      }
    }
  };
  // 1. same full name in the same file, as a multiset.
  run((b, h) => sameFile(b, h) && b.test.name === h.test.name);
  // 2. a move: same full name, then same leaf, in any changed test file.
  run((b, h) => b.test.name === h.test.name);
  run((b, h) => b.test.leaf === h.test.leaf);
  // 3. body similarity, best score first.
  const left = bases.filter((b) => !paired.has(b) && b.test.body.length > 0);
  const right = heads.filter((h) => !taken.has(h) && h.test.body.length > 0);
  const counted = new Map<Entry, Map<string, number>>();
  for (const e of [...left, ...right]) counted.set(e, counts(e.test.body));
  const scored: { b: Entry; h: Entry; score: number }[] = [];
  for (const b of left) {
    for (const h of right) {
      const score = dice(
        counted.get(b) as Map<string, number>,
        b.test.body.length,
        counted.get(h) as Map<string, number>,
        h.test.body.length,
      );
      if (score >= RENAME_SIMILARITY) scored.push({ b, h, score });
    }
  }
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
  return paired;
}

function removedMessage(names: readonly string[]): string {
  return `This change removes the ${plural(names.length, 'test', 'tests')} ${listed(names, quote)}.`;
}

function deletedMessage(path: string, names: readonly string[]): string {
  if (names.length === 0) return `This change deletes the test file \`${path}\`.`;
  const tests =
    names.length === 1 ? `its test ${quote(names[0] as string)}` : `its ${names.length} tests`;
  return `This change deletes the test file \`${path}\` with ${tests}.`;
}

function skippedMessage(names: readonly string[], markers: readonly string[]): string {
  const m = markers.map((x) => `\`${x}\``).join(', ');
  return `This change switches off the ${plural(names.length, 'test', 'tests')} ${listed(names, quote)} (${m}).`;
}

function assertionsMessage(removed: number, before: number, after: number): string {
  return `This change removes ${removed} ${plural(removed, 'assertion', 'assertions')} from this test file (${before} before, ${after} after).`;
}

export function testFindings(
  files: readonly TestFileChange[],
  o: { knownPaths: ReadonlySet<string>; hunks: ReadonlyMap<string, Hunk[]> },
): { findings: ReportFinding[]; warnings: NormalizeWarning[] } {
  const warnings: NormalizeWarning[] = [];
  const findings: ReportFinding[] = [];
  const baseEntries: Entry[] = [];
  const headEntries: Entry[] = [];
  /** Deleted files whose base could not be parsed into tests: the plain deletion message. */
  const plainDeletes: string[] = [];
  /** Deleted files with parsed tests, to report after pairing. */
  const deleted: { path: string; entries: Entry[] }[] = [];
  /** Files in `M`/`R` with both sides read, by head path, with their base tests. */
  const modified = new Map<string, Entry[]>();

  const sorted = [...files].sort((a, b) => compare(a.change.path, b.change.path));
  for (const f of sorted) {
    const { change } = f;
    const basePath = change.from ?? change.path;
    const entry = (test: TestUnit): Entry => ({
      headPath: change.path,
      basePath,
      status: change.status,
      test,
    });
    const sides = [f.base, f.head];
    if (sides.some((s) => s?.skipped === 'parse_error')) {
      warnings.push({
        code: 'GUARD_PARSE_ERROR',
        message: `Test protection skipped ${change.path}: it has syntax errors.`,
        count: 1,
      });
    }
    if (change.status === 'D') {
      if (readable(f.base)) {
        const entries = f.base.tests.map(entry);
        baseEntries.push(...entries);
        if (entries.length === 0) plainDeletes.push(change.path);
        else deleted.push({ path: change.path, entries });
      } else if (f.grammar !== null && f.grammar !== 'html' && f.grammar !== 'css') {
        plainDeletes.push(change.path);
      }
      continue;
    }
    if (change.status === 'A') {
      if (readable(f.head)) headEntries.push(...f.head.tests.map(entry));
      continue;
    }
    if (!readable(f.base) || !readable(f.head)) continue;
    const base = f.base.tests.map(entry);
    baseEntries.push(...base);
    modified.set(change.path, base);
    headEntries.push(...f.head.tests.map(entry));
  }

  const paired = pair(
    baseEntries,
    headEntries,
    (b, h) => b.status !== 'D' && b.status !== 'A' && b.headPath === h.headPath,
  );
  const pairedHeads = new Set(paired.values());

  // test-removed
  const unpairedOf = (entries: readonly Entry[]): Entry[] =>
    entries.filter((e) => !paired.has(e)).sort((a, b) => compare(a.test.line, b.test.line));
  for (const [path, entries] of modified) {
    const gone = unpairedOf(entries);
    if (gone.length === 0) continue;
    const names = gone.map((e) => e.test.name);
    const first = gone[0] as Entry;
    findings.push(
      guardFinding({
        ruleId: 'test-removed',
        path,
        line: mapBaseLine(o.hunks.get(path) ?? [], first.test.line),
        message: removedMessage(names),
        names,
        knownPaths: o.knownPaths,
      }),
    );
  }
  for (const d of deleted) {
    const gone = unpairedOf(d.entries);
    if (gone.length === 0) continue;
    const names = gone.map((e) => e.test.name);
    const all = gone.length === d.entries.length;
    findings.push(
      guardFinding({
        ruleId: 'test-removed',
        path: d.path,
        line: null,
        message: all ? deletedMessage(d.path, names) : removedMessage(names),
        names,
        knownPaths: o.knownPaths,
      }),
    );
  }
  for (const path of plainDeletes) {
    findings.push(
      guardFinding({
        ruleId: 'test-removed',
        path,
        line: null,
        message: deletedMessage(path, []),
        names: [],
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
    const off = list.filter(({ b, h }) => h.test.skip !== null && b.test.skip === null);
    if (off.length === 0) continue;
    const names = off.map(({ h }) => h.test.name);
    const markers = [...new Set(off.map(({ h }) => h.test.skip as string))];
    findings.push(
      guardFinding({
        ruleId: 'test-skipped',
        path,
        line: (off[0] as { h: Entry }).h.test.line,
        message: skippedMessage(names, markers),
        names,
        knownPaths: o.knownPaths,
      }),
    );
  }
  for (const [path, list] of byFile) {
    const before = list.reduce((n, { b }) => n + b.test.assertions, 0);
    const after =
      list.reduce((n, { h }) => n + h.test.assertions, 0) +
      (newByFile.get(path) ?? []).reduce((n, h) => n + h.test.assertions, 0);
    if (after >= before) continue;
    const fell = list.filter(({ b, h }) => h.test.assertions < b.test.assertions);
    const names = fell.map(({ h }) => h.test.name);
    findings.push(
      guardFinding({
        ruleId: 'assertions-removed',
        path,
        line: (fell[0] as { h: Entry }).h.test.line,
        message: assertionsMessage(before - after, before, after),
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
