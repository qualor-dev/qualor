import { describe, expect, it } from 'vitest';
import {
  MAX_EXCERPT_LINE_CHARS,
  MAX_EXCERPT_LINES,
  OPEN_STATUSES,
  ROW_STATUSES,
  rowCounts,
  storedRequirementsSchema,
  storedRowSchema,
  type RowStatus,
  type StoredRow,
} from './stored';

const cite = (startLine: number, endLine: number) => ({ path: 'src/a.ts', startLine, endLine });

function row(over: Partial<StoredRow> = {}): StoredRow {
  return {
    id: 'r1',
    status: 'tested',
    claim: {
      status: 'tested',
      code: [cite(1, 5)],
      tests: [{ path: 'a.test.ts', name: 't' }],
      reason: null,
    },
    code: [],
    tests: [],
    notes: [],
    reason: null,
    ...over,
  };
}

const withStatus = (status: RowStatus): StoredRow => row({ status });

describe('stored rows', () => {
  it('rows over the caps are refused', () => {
    expect(storedRowSchema.safeParse(row()).success).toBe(true);
    const claim = row().claim;
    const refused = (over: Partial<StoredRow['claim']>) =>
      storedRowSchema.safeParse({ ...row(), claim: { ...claim, ...over } }).success;
    expect(refused({ code: [cite(1, 1), cite(2, 2), cite(3, 3)] })).toBe(true);
    expect(refused({ code: [cite(1, 1), cite(2, 2), cite(3, 3), cite(4, 4)] })).toBe(false);
    expect(refused({ code: [cite(1, 40)] })).toBe(true);
    expect(refused({ code: [cite(1, 41)] })).toBe(false);
    // The bound is twice the cap: zod counts code points here, and twice also holds for units.
    expect(refused({ reason: 'x'.repeat(600) })).toBe(true);
    expect(refused({ reason: 'x'.repeat(601) })).toBe(false);
    expect(storedRowSchema.safeParse(row({ reason: 'x'.repeat(601) })).success).toBe(false);
  });

  it('excerpts over the caps are refused: 20 lines, each of at most 1 000 code points', () => {
    const excerpted = (lines: string[]) =>
      storedRowSchema.safeParse(
        row({
          code: [
            {
              path: 'src/a.ts',
              startLine: 1,
              endLine: 21,
              inChange: true,
              coverage: 'unknown',
              uncovered: [],
              excerpt: { startLine: 1, lines },
            },
          ],
        }),
      ).success;
    expect(excerpted(Array.from({ length: MAX_EXCERPT_LINES }, () => 'x'))).toBe(true);
    expect(excerpted(Array.from({ length: MAX_EXCERPT_LINES + 1 }, () => 'x'))).toBe(false);
    // 500 code points outside the BMP are within the bound, whether zod counts them or their units.
    expect(excerpted(['\u{1F600}'.repeat(MAX_EXCERPT_LINE_CHARS)])).toBe(true);
    expect(excerpted(['x'.repeat(2 * MAX_EXCERPT_LINE_CHARS + 1)])).toBe(false);
  });

  it('a text, a quote and a reason at their caps in emoji are stored', () => {
    // Regression guard: emoji at the cap are stored, whichever unit a zod counts.
    const emoji = (n: number) => '\u{1F600}'.repeat(n);
    expect(
      storedRequirementsSchema.safeParse({
        items: [{ id: 'r1', task: '', text: emoji(160), quote: emoji(400) }],
        more: false,
        dropped: 0,
        nextId: 2,
      }).success,
    ).toBe(true);
    expect(storedRowSchema.safeParse(row({ reason: emoji(300) })).success).toBe(true);
    expect(
      storedRowSchema.safeParse({ ...row(), claim: { ...row().claim, reason: emoji(300) } })
        .success,
    ).toBe(true);
    expect(
      storedRequirementsSchema.safeParse({
        items: [{ id: 'r1', task: '', text: 'x'.repeat(321), quote: 'x' }],
        more: false,
        dropped: 0,
        nextId: 2,
      }).success,
    ).toBe(false);
  });

  it('rowCounts counts by status, and open means done_no_test, partly_done and not_found', () => {
    const rows = [
      'tested',
      'tested',
      'done_no_test',
      'partly_done',
      'not_found',
      'not_found',
      'not_found',
      'cant_check',
    ].map((status) => withStatus(status as RowStatus));
    expect(rowCounts(rows)).toEqual({
      total: 8,
      tested: 2,
      doneNoTest: 1,
      partlyDone: 1,
      notFound: 3,
      cantCheck: 1,
    });
    expect(rowCounts([])).toEqual({
      total: 0,
      tested: 0,
      doneNoTest: 0,
      partlyDone: 0,
      notFound: 0,
      cantCheck: 0,
    });
    expect(ROW_STATUSES.filter((status) => OPEN_STATUSES.has(status))).toEqual([
      'done_no_test',
      'partly_done',
      'not_found',
    ]);
  });
});
