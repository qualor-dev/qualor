import { createHash } from 'node:crypto';
import { cutAtGrapheme, type ReportFile } from '@qualor/shared';
import { intersectRanges, mergeRanges } from '../measures/compute';
import type { MaskedText } from '../review/masked-files';
import type { FileFacts } from './facts';
import { lexTestFile } from './lex';
import {
  MAX_EXCERPT_LINE_CHARS,
  MAX_EXCERPT_LINES,
  type Coverage,
  type RowNote,
  type RowStatus,
  type StoredRow,
} from './stored';
import type { TraceClaim } from './trace';

export type FileCoverage = NonNullable<ReportFile['coverage']>;

export interface VerifyInput {
  claims: readonly TraceClaim[];
  /** null: the file is absent from the snapshot or omitted. */
  snapshotText(path: string): Promise<{ stored: string; masked: MaskedText } | null>;
  /** The lines the snapshot's change added or changed in the file; null where none is known. */
  changedLines(path: string): ReadonlySet<number> | null;
  /** A path the AI settings exclude (`excludePaths`): the tools never read it, so no code there counts. */
  excluded(path: string): boolean;
  /** The cited code and test paths, as the check's analysis scanned them. */
  facts: ReadonlyMap<string, FileFacts>;
  coverageKnown: boolean;
}

type Range = [number, number];

/** How well the tests of the scanned run cover the cited lines. */
export function coverageOf(
  lines: [number, number],
  coverage: FileCoverage | null,
): { coverage: Coverage; uncovered: Range[] } {
  if (coverage === null) return { coverage: 'unknown', uncovered: [] };
  const cited: Range[] = [lines];
  const covered = intersectRanges(cited, mergeRanges(coverage.covered));
  const uncovered = intersectRanges(cited, mergeRanges(coverage.uncovered));
  if (covered.length === 0 && uncovered.length === 0) return { coverage: 'unknown', uncovered: [] };
  if (covered.length === 0) return { coverage: 'uncovered', uncovered };
  const conditionMissed = coverage.branches.some(
    ([line, total, hit]) => line >= lines[0] && line <= lines[1] && hit < total,
  );
  if (uncovered.length === 0 && !conditionMissed) return { coverage: 'covered', uncovered };
  return { coverage: 'partly', uncovered };
}

/** The hex sha256 of a file's text, as `branch_files` keeps it of the scanned file. */
export const sha256Of = (text: string): string =>
  createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');

/** An excerpt line as it is stored: without its carriage return, and cut with `…`. */
function excerptLine(line: string): string {
  const text = line.replace(/\r$/u, '');
  if (text.length <= MAX_EXCERPT_LINE_CHARS) return text;
  // Enough for the cut to land on the right character, and a minified line is not taken apart.
  return cutAtGrapheme(text.slice(0, 2 * MAX_EXCERPT_LINE_CHARS + 2), MAX_EXCERPT_LINE_CHARS);
}

/** The text with each run of whitespace as one space, and where each kept character was. */
function collapse(text: string): { text: string; at: number[] } {
  let out = '';
  const at: number[] = [];
  let space = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text.charAt(i);
    if (/\s/u.test(ch)) {
      space = true;
      continue;
    }
    if (space && out !== '') {
      out += ' ';
      at.push(i - 1);
    }
    space = false;
    out += ch;
    at.push(i);
  }
  return { text: out, at };
}

/** A test name of fewer characters never counts (K48). */
const MIN_TEST_NAME_CHARS = 4;
/**
 * Words of the test frameworks, which most test files hold: a test named by one of them, in any
 * case, never counts (K48).
 */
const FRAMEWORK_WORDS: ReadonlySet<string> = new Set([
  'after',
  'afterall',
  'aftereach',
  'assert',
  'before',
  'beforeall',
  'beforeeach',
  'context',
  'describe',
  'example',
  'expect',
  'fact',
  'feature',
  'fixture',
  'given',
  'jest',
  'junit',
  'mocha',
  'mock',
  'nunit',
  'only',
  'pytest',
  'rspec',
  'scenario',
  'setup',
  'should',
  'skip',
  'spec',
  'suite',
  'teardown',
  'test',
  'test_case',
  'testcase',
  'testing',
  'tests',
  'then',
  'theory',
  'todo',
  'unittest',
  'vitest',
  'when',
  'xunit',
]);
const IDENTIFIER = /^[\p{L}_$][\p{L}\p{N}_$]*$/u;
const IDENTIFIER_CHAR = /[\p{L}\p{N}_$]/u;
/** How far before a name its declaration is looked for, in characters of the collapsed text. */
const DECLARATION_WINDOW = 200;
/**
 * What declares the name that follows as a function or method: `def`, `func` (with a Go method's
 * receiver between), `function`, `fun`, `fn`, `void`, `sub`, or the `Task` of an async C# test.
 */
const DECLARED_BY =
  /(?:^|[^\p{L}\p{N}_$])(?:def|func|function|fun|fn|void|sub|Task)(?: \([^()]*\))? $/u;
/** A GoogleTest macro before its second argument, the test's name: `TEST(Suite, Name)`. */
const MACRO_BEFORE =
  /(?:^|[^\p{L}\p{N}_$])(?:TEST|TEST_F|TEST_P|TYPED_TEST|TYPED_TEST_P) ?\( ?[\p{L}_$][\p{L}\p{N}_$]* ?, ?$/u;
const MACRO_AFTER = /^ ?\)/u;

/**
 * Whether the name, found at `at` of the collapsed code, is a whole identifier declared as a test
 * function or method, or named as a test by a GoogleTest macro (K48). The code holds no comment
 * and no literal (K53).
 */
function namesTest(code: string, at: number, name: string): boolean {
  const after = code.charAt(at + name.length);
  if (!IDENTIFIER.test(name) || IDENTIFIER_CHAR.test(after)) return false;
  const declaration = code.slice(Math.max(0, at - DECLARATION_WINDOW), at);
  if (DECLARED_BY.test(declaration)) return true;
  const next = code.slice(at + name.length, at + name.length + 2);
  return MACRO_BEFORE.test(declaration) && MACRO_AFTER.test(next);
}

/** A literal's content with each run of whitespace as one space. */
const runsAsSpace = (text: string): string => text.replace(/\s+/gu, ' ');

/** The offset of the first character that is not whitespace, from `from`. */
function firstSolid(text: string, from: number): number {
  let i = from;
  while (i < text.length && /\s/u.test(text.charAt(i))) i += 1;
  return i;
}

/**
 * The line (from 1) where the test file holds the named test, or null (R8, K48, K53). The name and
 * the file are compared with each run of whitespace as one space, in the same case. A name under 4
 * characters, or a word of the test frameworks, is never found. It is found as the whole content of
 * a string literal (as written, or without the escapes of the literal's own quote and of the
 * backslash), or as a whole identifier that code declares as a test. The match nearest the start of
 * the file wins.
 */
function findTest(path: string, stored: string, name: string): number | null {
  const wanted = collapse(name).text;
  if ([...wanted].length < MIN_TEST_NAME_CHARS) return null;
  if (FRAMEWORK_WORDS.has(wanted.toLowerCase())) return null;
  const lexed = lexTestFile(path, stored);
  let offset = -1;
  for (const literal of lexed.literals) {
    const quote = stored.charAt(literal.start - 1);
    const unescaped = literal.content.replace(/\\(.)/gu, (m, c: string) =>
      c === '\\' || c === quote ? c : m,
    );
    if (runsAsSpace(literal.content) === wanted || runsAsSpace(unescaped) === wanted) {
      offset = firstSolid(stored, literal.start);
      break;
    }
  }
  const collapsed = collapse(lexed.code);
  let found = collapsed.text.indexOf(wanted);
  while (found !== -1 && !namesTest(collapsed.text, found, wanted)) {
    found = collapsed.text.indexOf(wanted, found + 1);
  }
  if (found !== -1) {
    const inCode = collapsed.at[found] ?? 0;
    if (offset === -1 || inCode < offset) offset = inCode;
  }
  if (offset === -1) return null;
  let line = 1;
  for (let i = 0; i < offset; i++) if (stored.charCodeAt(i) === 10) line += 1;
  return line;
}

type Snapshot = { stored: string; masked: MaskedText } | null;

/** Checks each claim of the trace against the snapshot, the scanned tests and their coverage. */
export async function verifyClaims(input: VerifyInput): Promise<StoredRow[]> {
  const snapshots = new Map<string, Promise<Snapshot>>();
  const snapshot = (path: string): Promise<Snapshot> => {
    let found = snapshots.get(path);
    if (found === undefined) {
      found = input.snapshotText(path);
      snapshots.set(path, found);
    }
    return found;
  };
  const rows: StoredRow[] = [];
  for (const claim of input.claims) rows.push(await verifyClaim(input, claim, snapshot));
  return rows;
}

type SnapshotOf = (path: string) => Promise<Snapshot>;
type CodeEntry = StoredRow['code'][number];
type CitedCode = TraceClaim['code'][number];
type ReadFile = NonNullable<Snapshot>;

/** The coverage of a cited range: known only when the scanned file is the one in the snapshot. */
function judgeCoverage(
  input: VerifyInput,
  cited: CitedCode,
  file: ReadFile,
): { coverage: Coverage; uncovered: Range[] } {
  const facts = input.facts.get(cited.path);
  const scannedHere =
    input.coverageKnown &&
    facts !== undefined &&
    facts.coverage !== null &&
    sha256Of(file.stored) === facts.sha256;
  if (!scannedHere) return { coverage: 'unknown', uncovered: [] };
  return coverageOf([cited.startLine, cited.endLine], facts?.coverage ?? null);
}

/** True when any line of the cited range was added or changed by the snapshot's change. */
function touchesChange(changed: ReadonlySet<number> | null, cited: CitedCode): boolean {
  if (changed === null) return false;
  for (let line = cited.startLine; line <= cited.endLine; line++) {
    if (changed.has(line)) return true;
  }
  return false;
}

/** The first lines of the cited range, as they are stored. */
function excerptOf(file: ReadFile, cited: CitedCode): string[] {
  const last = Math.min(cited.endLine, cited.startLine + MAX_EXCERPT_LINES - 1);
  const lines: string[] = [];
  for (let line = cited.startLine; line <= last; line++) {
    lines.push(excerptLine(file.masked.line(line - 1)));
  }
  return lines;
}

/** The stored row of one cited range, or null where the range cannot be checked. */
async function verifyCited(
  input: VerifyInput,
  cited: CitedCode,
  snapshot: SnapshotOf,
): Promise<CodeEntry | null> {
  // The model cannot have read code its tools refuse to read.
  if (input.excluded(cited.path)) return null;
  const file = await snapshot(cited.path);
  if (file === null || cited.endLine > file.masked.lineCount) return null;
  const judged = judgeCoverage(input, cited, file);
  return {
    path: cited.path,
    startLine: cited.startLine,
    endLine: cited.endLine,
    inChange: touchesChange(input.changedLines(cited.path), cited),
    coverage: judged.coverage,
    uncovered: judged.uncovered,
    excerpt: { startLine: cited.startLine, lines: excerptOf(file, cited) },
  };
}

/** The tests the claim names that are test files of the scan and hold a test of that name. */
async function verifyTests(
  input: VerifyInput,
  claim: TraceClaim,
  snapshot: SnapshotOf,
): Promise<{ tests: StoredRow['tests']; unreadable: boolean }> {
  const tests: StoredRow['tests'] = [];
  let unreadable = false;
  for (const named of claim.tests) {
    if (input.facts.get(named.path)?.kind !== 'test') continue;
    const file = await snapshot(named.path);
    if (file === null) {
      unreadable = true;
      continue;
    }
    const line = findTest(named.path, file.stored, named.name);
    if (line !== null) tests.push({ path: named.path, name: named.name, line });
  }
  return { tests, unreadable };
}

/** What the checks found does to the model's status: downgrades it and says why. */
function judgeStatus(
  input: VerifyInput,
  claim: TraceClaim,
  found: { code: StoredRow['code']; tests: StoredRow['tests']; unreadable: boolean },
): { status: RowStatus; notes: Set<RowNote> } {
  const { code, tests, unreadable } = found;
  const notes = new Set<RowNote>();
  let status: RowStatus = claim.status;
  if (claim.status === 'cant_check' && !claim.answered) notes.add('not_answered');
  if (status === 'tested' || status === 'done_no_test' || status === 'partly_done') {
    if (code.length === 0) {
      status = 'not_found';
      notes.add('code_not_found');
    }
  }
  if (status === 'tested') {
    if (tests.length === 0) {
      status = 'done_no_test';
      notes.add(unreadable ? 'test_not_readable' : 'test_not_found');
    }
    if (code.some((c) => c.coverage === 'uncovered' || c.coverage === 'partly')) {
      status = 'done_no_test';
      notes.add('lines_not_covered');
    }
  }
  if (
    status === 'tested' &&
    (!input.coverageKnown || code.every((c) => c.coverage === 'unknown'))
  ) {
    notes.add('coverage_unknown');
  }
  return { status, notes };
}

async function verifyClaim(
  input: VerifyInput,
  claim: TraceClaim,
  snapshot: SnapshotOf,
): Promise<StoredRow> {
  const code: StoredRow['code'] = [];
  for (const cited of claim.code) {
    const entry = await verifyCited(input, cited, snapshot);
    if (entry !== null) code.push(entry);
  }
  const { tests, unreadable } = await verifyTests(input, claim, snapshot);
  const { status, notes } = judgeStatus(input, claim, { code, tests, unreadable });
  return {
    id: claim.id,
    status,
    claim: { status: claim.status, code: claim.code, tests: claim.tests, reason: claim.reason },
    code,
    tests,
    notes: [...notes],
    reason: claim.reason,
  };
}
