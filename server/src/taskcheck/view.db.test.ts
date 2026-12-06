import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createTestDatabase, type TestDatabase } from '../../test/db';
import { first } from '../db/rows';
import { analyses, branches, organizations, projects, taskChecks } from '../db/schema';
import type { StoredRequirements, StoredRow, StoredSources } from './stored';
import { loadTaskCheck, newestTaskCheck } from './view';

const SOURCES: StoredSources = {
  subject: 'tasks',
  tasks: [
    {
      source: 'github',
      key: '#12',
      title: 'Add export',
      url: 'https://example.test/12',
      sha256: 'a'.repeat(64),
      cut: false,
      edited: false,
    },
  ],
  notRead: [{ source: 'jira', key: 'PROJ-1', reason: 'restricted' }],
  problems: [{ source: 'gitlab', reason: 'timeout' }],
  description: null,
  jira: false,
};
const REQUIREMENTS: StoredRequirements = {
  items: [{ id: 'r1', task: '#12', text: 'Export as CSV', quote: 'export as CSV' }],
  more: false,
  dropped: 0,
  nextId: 2,
};
const ROW: StoredRow = {
  id: 'r1',
  status: 'done_no_test',
  claim: { status: 'done_no_test', code: [], tests: [], reason: null },
  code: [],
  tests: [],
  notes: ['test_not_found'],
  reason: null,
};

describe('task check reader', () => {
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

  it('loadTaskCheck reads a stored check, and a corrupt rows column reads as no rows', async () => {
    const analysisId = await newAnalysis();
    const carriedFrom = first(
      await t.db
        .insert(taskChecks)
        .values({ projectId, branchId, analysisId: await newAnalysis() })
        .returning(),
    ).id;
    await t.db.insert(taskChecks).values({
      projectId,
      branchId,
      analysisId,
      status: 'done',
      headSha: 'e'.repeat(40),
      diffDigest: 'd'.repeat(64),
      requestedBy: 'sam',
      finishedAt: new Date('2026-12-06T10:00:00Z'),
      sources: SOURCES,
      requirements: REQUIREMENTS,
      rows: [ROW],
      outside: [{ path: 'src/x.ts', text: 'also changed' }],
      requirementsTotal: 1,
      doneNoTest: 1,
      coverageKnown: true,
      carriedFrom,
    });
    expect(await loadTaskCheck(t.db, analysisId)).toMatchObject({
      analysisId,
      branchId,
      status: 'done',
      reason: null,
      headSha: 'e'.repeat(40),
      diffDigest: 'd'.repeat(64),
      requestedBy: 'sam',
      finishedAt: new Date('2026-12-06T10:00:00Z'),
      sources: SOURCES,
      requirements: REQUIREMENTS,
      rows: [ROW],
      outside: [{ path: 'src/x.ts', text: 'also changed' }],
      counts: { total: 1, tested: 0, doneNoTest: 1, partlyDone: 0, notFound: 0, cantCheck: 0 },
      coverageKnown: true,
      carried: true,
    });

    // One row that does not parse is left out and logged; the others stay.
    await t.db
      .update(taskChecks)
      .set({ rows: [ROW, { id: 'r2', status: 'nonsense' }] })
      .where(eq(taskChecks.analysisId, analysisId));
    const warn = vi.fn();
    expect((await loadTaskCheck(t.db, analysisId, { warn }))?.rows).toEqual([ROW]);
    expect(warn).toHaveBeenCalledTimes(1);

    await t.db
      .update(taskChecks)
      .set({ rows: { not: 'a list' }, sources: 'junk', requirements: 5, outside: null })
      .where(eq(taskChecks.analysisId, analysisId));
    expect(await loadTaskCheck(t.db, analysisId)).toMatchObject({
      rows: [],
      sources: null,
      requirements: null,
      outside: [],
    });
    expect(await loadTaskCheck(t.db, await newAnalysis())).toBeNull();
  });

  it("newestTaskCheck follows the branch's newest analysis", async () => {
    const older = await newAnalysis();
    const newer = await newAnalysis();
    await t.db
      .insert(taskChecks)
      .values({ projectId, branchId, analysisId: older, status: 'done' });
    expect(await newestTaskCheck(t.db, branchId)).toBeNull();
    await t.db.update(branches).set({ lastAnalysisId: older }).where(eq(branches.id, branchId));
    expect(await newestTaskCheck(t.db, branchId)).toMatchObject({ analysisId: older });
    await t.db.update(branches).set({ lastAnalysisId: newer }).where(eq(branches.id, branchId));
    expect(await newestTaskCheck(t.db, branchId)).toBeNull();
    await t.db
      .insert(taskChecks)
      .values({ projectId, branchId, analysisId: newer, status: 'waiting' });
    expect(await newestTaskCheck(t.db, branchId)).toMatchObject({
      analysisId: newer,
      status: 'waiting',
    });
  });
});
