import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { MaskedText } from '../review/masked-files';
import type { FileFacts } from './facts';
import { storedRowSchema } from './stored';
import type { TraceClaim } from './trace';
import { coverageOf, verifyClaims, type FileCoverage, type VerifyInput } from './verify';

const sha = (text: string): string =>
  createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');
const lineCountOf = (text: string): number => text.split('\n').length;

const CODE = Array.from({ length: 20 }, (_, i) => `code ${i + 1}`).join('\n');
const TEST = "describe('x', () => {\n  it('exports   as csv', () => {});\n});";

const FULL: FileCoverage = { covered: [[10, 12]], uncovered: [], branches: [] };

function claim(over: Partial<TraceClaim> = {}): TraceClaim {
  return {
    id: 'r1',
    status: 'tested',
    code: [{ path: 'src/a.ts', startLine: 10, endLine: 12 }],
    tests: [{ path: 'src/a.test.ts', name: 'exports as csv' }],
    reason: null,
    answered: true,
    ...over,
  };
}

function input(over: Partial<VerifyInput> = {}, coverage: FileCoverage | null = FULL): VerifyInput {
  const texts: Record<string, string> = { 'src/a.ts': CODE, 'src/a.test.ts': TEST };
  const facts = new Map<string, FileFacts>([
    ['src/a.ts', { kind: 'main', sha256: sha(CODE), coverage }],
    ['src/a.test.ts', { kind: 'test', sha256: sha(TEST), coverage: null }],
  ]);
  return {
    claims: [claim()],
    snapshotText: (path) => {
      const stored = texts[path];
      return Promise.resolve(
        stored === undefined
          ? null
          : { stored, masked: MaskedText.of(stored, lineCountOf(stored)) },
      );
    },
    changedLines: () => null,
    facts,
    coverageKnown: true,
    ...over,
  };
}

async function one(over: Partial<VerifyInput> = {}, coverage: FileCoverage | null = FULL) {
  const [row] = await verifyClaims(input(over, coverage));
  expect(row).toBeDefined();
  storedRowSchema.parse(row);
  return row!;
}

describe('coverageOf', () => {
  it('lists cited uncovered lines and does not list unmeasured ones', () => {
    const result = coverageOf([10, 14], {
      covered: [[10, 11]],
      uncovered: [[12, 12]],
      branches: [],
    });
    expect(result).toEqual({ coverage: 'partly', uncovered: [[12, 12]] });
  });
  it('is unknown without coverage or without measured lines', () => {
    expect(coverageOf([1, 3], null).coverage).toBe('unknown');
    expect(coverageOf([1, 3], { covered: [[7, 8]], uncovered: [], branches: [] }).coverage).toBe(
      'unknown',
    );
  });
});

describe('verifyClaims', () => {
  it('a tested claim with a real test and covered lines stays tested', async () => {
    const row = await one();
    expect(row.status).toBe('tested');
    expect(row.notes).toEqual([]);
    expect(row.tests).toEqual([{ path: 'src/a.test.ts', name: 'exports as csv', line: 2 }]);
    expect(row.code[0]).toMatchObject({ coverage: 'covered', uncovered: [], inChange: false });
    expect(row.code[0]?.excerpt).toEqual({
      startLine: 10,
      lines: ['code 10', 'code 11', 'code 12'],
    });
  });

  it('a tested claim whose test name is not in the test file becomes done_no_test with test_not_found', async () => {
    const row = await one({
      claims: [claim({ tests: [{ path: 'src/a.test.ts', name: 'Exports As CSV' }] })],
    });
    expect(row.status).toBe('done_no_test');
    expect(row.notes).toEqual(['test_not_found']);
    expect(row.claim.status).toBe('tested');
  });

  it('a tested claim whose test file is not a test in branch_files becomes done_no_test', async () => {
    const facts = new Map(input().facts);
    facts.set('src/a.test.ts', { kind: 'main', sha256: sha(TEST), coverage: null });
    const row = await one({ facts });
    expect(row.status).toBe('done_no_test');
    expect(row.notes).toEqual(['test_not_found']);
  });

  it('a test file missing from the snapshot gives test_not_readable', async () => {
    const base = input();
    const row = await one({
      snapshotText: (path) =>
        path === 'src/a.test.ts' ? Promise.resolve(null) : base.snapshotText(path),
    });
    expect(row.status).toBe('done_no_test');
    expect(row.notes).toEqual(['test_not_readable']);
  });

  it('a throw line not covered makes the row done_no_test with the uncovered line listed', async () => {
    const row = await one({}, { covered: [[10, 11]], uncovered: [[12, 12]], branches: [] });
    expect(row.status).toBe('done_no_test');
    expect(row.notes).toEqual(['lines_not_covered']);
    expect(row.code[0]).toMatchObject({ coverage: 'partly', uncovered: [[12, 12]] });
  });

  it('an uncovered condition on a covered line makes coverage partly', async () => {
    const row = await one({}, { covered: [[10, 12]], uncovered: [], branches: [[11, 2, 1]] });
    expect(row.code[0]?.coverage).toBe('partly');
    expect(row.status).toBe('done_no_test');
  });

  it('a scanned file that differs from the head file gives coverage unknown', async () => {
    const crlf = input();
    const facts = new Map(crlf.facts);
    facts.set('src/a.ts', {
      kind: 'main',
      sha256: sha(CODE.replaceAll('\n', '\r\n')),
      coverage: FULL,
    });
    const row = await one({ facts });
    expect(row.code[0]?.coverage).toBe('unknown');
    expect(row.status).toBe('tested');
    expect(row.notes).toEqual(['coverage_unknown']);
  });

  it('citations outside the snapshot or past the file end are dropped and the row becomes not_found', async () => {
    const row = await one({
      claims: [
        claim({
          code: [
            { path: 'src/missing.ts', startLine: 1, endLine: 2 },
            { path: 'src/a.ts', startLine: 18, endLine: 25 },
          ],
        }),
      ],
    });
    expect(row.code).toEqual([]);
    expect(row.status).toBe('not_found');
    expect(row.notes).toEqual(['code_not_found']);
  });

  it('inChange follows the changed lines', async () => {
    const hit = await one({ changedLines: () => new Set([11]) });
    expect(hit.code[0]?.inChange).toBe(true);
    const miss = await one({ changedLines: () => new Set([3]) });
    expect(miss.code[0]?.inChange).toBe(false);
    const none = await one({ changedLines: () => null });
    expect(none.code[0]?.inChange).toBe(false);
  });

  it('without coverage data every tested row carries coverage_unknown', async () => {
    const row = await one({ coverageKnown: false });
    expect(row.status).toBe('tested');
    expect(row.notes).toEqual(['coverage_unknown']);
    expect(row.code[0]?.coverage).toBe('unknown');
  });

  it('keeps not_found and cant_check, and notes an unanswered claim', async () => {
    const rows = await verifyClaims(
      input({
        claims: [
          claim({ id: 'r1', status: 'not_found', tests: [] }),
          claim({ id: 'r2', status: 'cant_check', answered: false, code: [], tests: [] }),
        ],
      }),
    );
    expect(rows.map((r) => r.status)).toEqual(['not_found', 'cant_check']);
    expect(rows[0]?.notes).toEqual([]);
    expect(rows[0]?.code).toHaveLength(1);
    expect(rows[1]?.notes).toEqual(['not_answered']);
  });

  it('a done_no_test claim with no kept code becomes not_found', async () => {
    const row = await one({ claims: [claim({ status: 'done_no_test', code: [], tests: [] })] });
    expect(row.status).toBe('not_found');
    expect(row.notes).toEqual(['code_not_found']);
  });
});
