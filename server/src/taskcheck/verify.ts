import { createHash } from 'node:crypto';
import type { ReportFile } from '@qualor/shared';
import { intersectRanges, mergeRanges } from '../measures/compute';
import type { MaskedText } from '../review/masked-files';
import type { FileFacts } from './facts';
import {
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

const sha256Of = (text: string): string =>
  createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');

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

/** The line (from 1) where the test name first appears in the file, or null. */
function findTest(stored: string, name: string): number | null {
  const wanted = collapse(name).text;
  if (wanted === '') return null;
  const collapsed = collapse(stored);
  const found = collapsed.text.indexOf(wanted);
  if (found === -1) return null;
  const offset = collapsed.at[found] ?? 0;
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

async function verifyClaim(
  input: VerifyInput,
  claim: TraceClaim,
  snapshot: (path: string) => Promise<Snapshot>,
): Promise<StoredRow> {
  const code: StoredRow['code'] = [];
  for (const cited of claim.code) {
    const file = await snapshot(cited.path);
    if (file === null || cited.endLine > file.masked.lineCount) continue;
    const facts = input.facts.get(cited.path);
    const judged =
      input.coverageKnown &&
      facts !== undefined &&
      facts.coverage !== null &&
      sha256Of(file.stored) === facts.sha256
        ? coverageOf([cited.startLine, cited.endLine], facts.coverage)
        : { coverage: 'unknown' as const, uncovered: [] };
    const changed = input.changedLines(cited.path);
    let inChange = false;
    if (changed !== null) {
      for (let line = cited.startLine; line <= cited.endLine && !inChange; line++) {
        inChange = changed.has(line);
      }
    }
    const last = Math.min(cited.endLine, cited.startLine + MAX_EXCERPT_LINES - 1);
    const lines: string[] = [];
    for (let line = cited.startLine; line <= last; line++) {
      lines.push(file.masked.line(line - 1).replace(/\r$/u, ''));
    }
    code.push({
      path: cited.path,
      startLine: cited.startLine,
      endLine: cited.endLine,
      inChange,
      coverage: judged.coverage,
      uncovered: judged.uncovered,
      excerpt: { startLine: cited.startLine, lines },
    });
  }

  const tests: StoredRow['tests'] = [];
  let unreadable = false;
  for (const named of claim.tests) {
    if (input.facts.get(named.path)?.kind !== 'test') continue;
    const file = await snapshot(named.path);
    if (file === null) {
      unreadable = true;
      continue;
    }
    const line = findTest(file.stored, named.name);
    if (line !== null) tests.push({ path: named.path, name: named.name, line });
  }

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
