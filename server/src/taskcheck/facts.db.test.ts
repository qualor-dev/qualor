import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestDatabase, type TestDatabase } from '../../test/db';
import { first } from '../db/rows';
import { analyses, branches, branchFiles, organizations, projects } from '../db/schema';
import { analysisHasCoverage, branchFileFacts } from './facts';

describe('branch file facts', () => {
  let t: TestDatabase;
  let projectId: string;
  let branchId: string;
  const newAnalysis = async () =>
    first(await t.db.insert(analyses).values({ projectId }).returning()).id;

  beforeAll(async () => {
    t = await createTestDatabase();
    const organizationId = first(
      await t.db.insert(organizations).values({ key: 'tv', name: 'TV' }).returning(),
    ).id;
    projectId = first(
      await t.db
        .insert(projects)
        .values({ organizationId, key: 'tv/api', name: 'api' })
        .returning(),
    ).id;
    branchId = first(
      await t.db
        .insert(branches)
        .values({ projectId, kind: 'merge_request', name: '7' })
        .returning(),
    ).id;
  });
  afterAll(async () => {
    await t.close();
  });

  it('branchFileFacts returns rows of the given analysis only', async () => {
    const older = await newAnalysis();
    const newer = await newAnalysis();
    const coverage = { covered: [[1, 2]], uncovered: [], branches: [] };
    await t.db.insert(branchFiles).values([
      {
        branchId,
        path: 'a.ts',
        language: 'ts',
        kind: 'main',
        sha256: 'h1',
        coverage,
        analysisId: older,
      },
      {
        branchId,
        path: 'b.test.ts',
        language: 'ts',
        kind: 'test',
        sha256: 'h2',
        analysisId: older,
      },
      { branchId, path: 'c.ts', language: 'ts', kind: 'main', sha256: 'h3', analysisId: newer },
    ]);
    const facts = await branchFileFacts(t.db, branchId, older, [
      'a.ts',
      'b.test.ts',
      'c.ts',
      'none.ts',
    ]);
    expect([...facts.keys()].sort()).toEqual(['a.ts', 'b.test.ts']);
    expect(facts.get('a.ts')).toEqual({ kind: 'main', sha256: 'h1', coverage });
    expect(facts.get('b.test.ts')).toEqual({ kind: 'test', sha256: 'h2', coverage: null });
    expect(await branchFileFacts(t.db, branchId, older, [])).toEqual(new Map());
    expect(await analysisHasCoverage(t.db, branchId, older)).toBe(true);
    expect(await analysisHasCoverage(t.db, branchId, newer)).toBe(false);
  });
});
