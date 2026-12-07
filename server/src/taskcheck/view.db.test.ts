import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createTestDatabase, type TestDatabase } from '../../test/db';
import { first } from '../db/rows';
import { analyses, branches, organizations, projects, taskChecks } from '../db/schema';
import type { StoredRequirements, StoredRow, StoredSources } from './stored';
import { loadTaskCheck, newestListing, newestTaskCheck, previousDoneTaskCheck } from './view';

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

  it('a check waiting after Check again shows no requirements', async () => {
    const own = first(
      await t.db
        .insert(branches)
        .values({ projectId, kind: 'merge_request', name: '9' })
        .returning(),
    ).id;
    const analysisId = await newAnalysis();
    await t.db.insert(taskChecks).values({
      projectId,
      branchId: own,
      analysisId,
      status: 'waiting',
      requirements: REQUIREMENTS,
    });
    // The listing is kept on the row for the ids, and shown for no state but a finished check.
    expect(await loadTaskCheck(t.db, analysisId)).toMatchObject({
      status: 'waiting',
      requirements: null,
    });
    expect(await newestListing(t.db, own)).toEqual(REQUIREMENTS);
    for (const status of ['running', 'superseded'] as const) {
      await t.db.update(taskChecks).set({ status }).where(eq(taskChecks.analysisId, analysisId));
      expect((await loadTaskCheck(t.db, analysisId))?.requirements).toBeNull();
    }
    // A check that ended without a listing of its own shows none either (U9), and the kept one
    // still gives the ids.
    for (const ended of [
      { status: 'failed', reason: 'bad_answer' },
      { status: 'skipped', reason: 'budget_spent' },
    ] as const) {
      await t.db.update(taskChecks).set(ended).where(eq(taskChecks.analysisId, analysisId));
      expect((await loadTaskCheck(t.db, analysisId))?.requirements).toBeNull();
      expect(await newestListing(t.db, own)).toEqual(REQUIREMENTS);
    }
    await t.db
      .update(taskChecks)
      .set({ status: 'done', reason: null })
      .where(eq(taskChecks.analysisId, analysisId));
    expect((await loadTaskCheck(t.db, analysisId))?.requirements).toEqual(REQUIREMENTS);
  });

  it('newestListing takes the listing of the newest check that holds one, of any status', async () => {
    const own = first(
      await t.db
        .insert(branches)
        .values({ projectId, kind: 'merge_request', name: '10' })
        .returning(),
    ).id;
    expect(await newestListing(t.db, own)).toBeNull();
    const listing = (nextId: number): StoredRequirements => ({ ...REQUIREMENTS, nextId });
    const check = async (status: 'done' | 'running' | 'waiting', requirements: unknown) =>
      t.db.insert(taskChecks).values({
        projectId,
        branchId: own,
        analysisId: await newAnalysis(),
        status,
        requirements,
      });
    await check('done', listing(3));
    await check('running', listing(5));
    // The newest holds none: the one before it gives the ids.
    await check('waiting', null);
    expect(await newestListing(t.db, own)).toEqual(listing(5));
    // One that does not parse is no listing.
    await check('waiting', 5);
    expect(await newestListing(t.db, own)).toBeNull();
  });

  it("previousDoneTaskCheck takes the branch's check that was done last, but the one given", async () => {
    const own = first(
      await t.db
        .insert(branches)
        .values({ projectId, kind: 'merge_request', name: '8' })
        .returning(),
    ).id;
    const check = async (status: 'done' | 'failed' | 'running', finishedAt: string | null) =>
      first(
        await t.db
          .insert(taskChecks)
          .values({
            projectId,
            branchId: own,
            analysisId: await newAnalysis(),
            status,
            ...(status === 'failed' ? { reason: 'bad_answer' as const } : {}),
            finishedAt: finishedAt === null ? null : new Date(finishedAt),
          })
          .returning(),
      ).id;
    const current = await check('running', null);
    expect(await previousDoneTaskCheck(t.db, own, current)).toBeNull();
    const earlier = await check('done', '2026-12-06T10:00:00Z');
    const later = await check('done', '2026-12-06T11:00:00Z');
    // A check that failed later is not the previous done one, nor is the current one.
    await check('failed', '2026-12-06T12:00:00Z');
    expect(await previousDoneTaskCheck(t.db, own, current)).toMatchObject({ id: later });
    expect(await previousDoneTaskCheck(t.db, own, later)).toMatchObject({ id: earlier });
    // Two done at the same time: the one made last.
    const twin = await check('done', '2026-12-06T11:00:00Z');
    expect(await previousDoneTaskCheck(t.db, own, current)).toMatchObject({ id: twin });
    // Another branch's checks are not this one's.
    expect((await previousDoneTaskCheck(t.db, branchId, current))?.id).not.toBe(twin);
  });
});
