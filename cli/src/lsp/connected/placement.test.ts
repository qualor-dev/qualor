import { contextHash, lineHash, splitSourceLines } from '@qualor/shared';
import { describe, expect, it } from 'vitest';
import { placeIssue } from './placement';

// Copied from server/test/tracking-fixtures.ts: the CLI does not import server files.
const SOURCE = `export interface Refund {
  amount: number;
  currency: string;
}

export function refundCap(orders: readonly Refund[]): number {
  let total = 0;
  for (const order of orders) {
    total += order.amount;
  }
  console.log(total);
  return total;
}

export function isLarge(refund: Refund): boolean {
  return refund.amount > 1000;
}
`;

function insertAbove(source: string, count: number): string {
  const inserted = Array.from({ length: count }, (_, i) => `// inserted line ${i + 1}`);
  return `${inserted.join('\n')}\n${source}`;
}

function mixedEndings(source: string): string {
  let n = 0;
  return source.replace(/\n/g, () => (n++ % 2 === 0 ? '\r\n' : '\n'));
}

/** An issue as the server stored it: hashes computed on the analysed (LF) text. */
function issueAt(start: number, end: number | null = start, text = SOURCE) {
  const lines = splitSourceLines(text);
  const last = end ?? start;
  return {
    startLine: start as number | null,
    endLine: end,
    lineHash: lineHash(lines, start, last) as string | null,
    contextHash: contextHash(lines, start, last) as string | null,
  };
}

const lines = (text: string) => splitSourceLines(text);

describe('placeIssue', () => {
  it('keeps an issue on its line when the line is unchanged', () => {
    expect(placeIssue(issueAt(11), lines(SOURCE))).toEqual({
      kind: 'placed',
      startLine: 11,
      endLine: 11,
    });
  });

  it('moves an issue down by the lines inserted above it, within 20 lines', () => {
    expect(placeIssue(issueAt(11), lines(insertAbove(SOURCE, 7)))).toEqual({
      kind: 'placed',
      startLine: 18,
      endLine: 18,
    });
  });

  it('moves an issue up when lines above it were removed', () => {
    const shorter = SOURCE.split('\n').slice(2).join('\n');
    expect(placeIssue(issueAt(11), lines(shorter))).toEqual({
      kind: 'placed',
      startLine: 9,
      endLine: 9,
    });
  });

  it('follows it exactly 20 lines but not 21', () => {
    expect(placeIssue(issueAt(11), lines(insertAbove(SOURCE, 20))).kind).toBe('placed');
    expect(placeIssue(issueAt(11), lines(insertAbove(SOURCE, 21))).kind).toBe('unplaced');
  });

  it('needs the context hash too when the line moved', () => {
    const changed = SOURCE.replace('total += order.amount;', 'total += order.value;');
    expect(placeIssue(issueAt(11), lines(insertAbove(changed, 3))).kind).toBe('unplaced');
  });

  it('places an issue analysed on LF text in a CRLF buffer, with a BOM, and with mixed endings', () => {
    for (const buf of [SOURCE.replaceAll('\n', '\r\n'), `\uFEFF${SOURCE}`, mixedEndings(SOURCE)]) {
      expect(placeIssue(issueAt(11), splitSourceLines(buf))).toEqual({
        kind: 'placed',
        startLine: 11,
        endLine: 11,
      });
    }
    const moved = `\uFEFF${insertAbove(SOURCE, 3).replaceAll('\n', '\r\n')}`;
    expect(placeIssue(issueAt(11), splitSourceLines(moved))).toEqual({
      kind: 'placed',
      startLine: 14,
      endLine: 14,
    });
  });

  it('places a multi-line issue as a whole span', () => {
    const issue = issueAt(8, 10);
    expect(placeIssue(issue, lines(SOURCE))).toEqual({ kind: 'placed', startLine: 8, endLine: 10 });
    expect(placeIssue(issue, lines(insertAbove(SOURCE, 4)))).toEqual({
      kind: 'placed',
      startLine: 12,
      endLine: 14,
    });
  });

  it('is unplaced after the flagged line was edited', () => {
    const edited = SOURCE.replace('console.log(total);', 'console.info(total);');
    expect(placeIssue(issueAt(11), lines(edited)).kind).toBe('unplaced');
    expect(placeIssue(issueAt(11), lines(insertAbove(edited, 2))).kind).toBe('unplaced');
  });

  it('is unplaced without hashes, without a start line, or past the end of a shorter buffer', () => {
    expect(placeIssue({ ...issueAt(11), lineHash: null }, lines(SOURCE)).kind).toBe('unplaced');
    expect(placeIssue({ ...issueAt(11), contextHash: null }, lines(SOURCE)).kind).toBe('unplaced');
    expect(placeIssue({ ...issueAt(11), startLine: null }, lines(SOURCE)).kind).toBe('unplaced');
    expect(placeIssue(issueAt(11), lines('a\nb\n')).kind).toBe('unplaced');
    expect(placeIssue(issueAt(11), []).kind).toBe('unplaced');
  });
});
