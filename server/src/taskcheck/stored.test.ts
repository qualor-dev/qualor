import { describe, expect, it } from 'vitest';
import {
  OPEN_STATUSES,
  ROW_STATUSES,
  rowCounts,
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
    expect(refused({ reason: 'x'.repeat(300) })).toBe(true);
    expect(refused({ reason: 'x'.repeat(301) })).toBe(false);
    expect(storedRowSchema.safeParse(row({ reason: 'x'.repeat(301) })).success).toBe(false);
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
