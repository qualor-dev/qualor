import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestDatabase, type TestDatabase } from '../../test/db';
import { first } from '../db/rows';
import { analyses, branches, organizations, projects, taskChecks } from '../db/schema';
import type { StoredRequirements, StoredRow, StoredSources } from './stored';
import { loadTaskCheckSummary } from './summary';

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
  notRead: [],
  problems: [],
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
  notes: [],
  reason: null,
};

describe('loadTaskCheckSummary', () => {
  let t: TestDatabase;
  let projectId: string;
  let branchId: string;

  const newAnalysis = async () =>
    first(await t.db.insert(analyses).values({ projectId }).returning()).id;
  const store = async (values: Partial<typeof taskChecks.$inferInsert>) => {
    const analysisId = await newAnalysis();
    await t.db.insert(taskChecks).values({ projectId, branchId, analysisId, ...values });
    return analysisId;
  };
  const DONE = {
    status: 'done',
    headSha: 'e'.repeat(40),
    sources: SOURCES,
    requirements: REQUIREMENTS,
    rows: [ROW],
    outside: [{ path: 'src/x.ts', text: 'also changed' }],
    coverageKnown: true,
  } satisfies Partial<typeof taskChecks.$inferInsert>;

  beforeAll(async () => {
    t = await createTestDatabase();
    const organizationId = first(
      await t.db.insert(organizations).values({ key: 'ts', name: 'TS' }).returning(),
    ).id;
    projectId = first(
      await t.db
        .insert(projects)
        .values({ organizationId, key: 'ts/api', name: 'api' })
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

  it('says nothing for an analysis without a check, a superseded one, or a skip the comment never shows', async () => {
    expect(await loadTaskCheckSummary(t.db, await newAnalysis())).toBeNull();
    expect(await loadTaskCheckSummary(t.db, await store({ status: 'superseded' }))).toBeNull();
    for (const reason of ['inactive', 'closed'] as const) {
      const analysisId = await store({ status: 'skipped', reason });
      expect(await loadTaskCheckSummary(t.db, analysisId), reason).toBeNull();
    }
  });

  it('is pending while the check waits or runs', async () => {
    for (const status of ['waiting', 'running'] as const) {
      expect(await loadTaskCheckSummary(t.db, await store({ status }))).toEqual({
        kind: 'pending',
      });
    }
  });

  it('gives a skip its reason, its detail and what was read of the task', async () => {
    expect(
      await loadTaskCheckSummary(
        t.db,
        await store({
          status: 'skipped',
          reason: 'budget_spent',
          detail: 'share_too_small',
          sources: SOURCES,
        }),
      ),
    ).toEqual({
      kind: 'skipped',
      reason: 'budget_spent',
      detail: 'share_too_small',
      sources: SOURCES,
    });
    expect(
      await loadTaskCheckSummary(t.db, await store({ status: 'skipped', reason: 'draft' })),
    ).toEqual({ kind: 'skipped', reason: 'draft', detail: null, sources: null });
  });

  it('gives a failure its reason', async () => {
    expect(
      await loadTaskCheckSummary(t.db, await store({ status: 'failed', reason: 'time_limit' })),
    ).toEqual({ kind: 'failed', reason: 'time_limit' });
  });

  it('gives a done check as stored, and latest only for the branch’s newest analysis', async () => {
    const older = await store(DONE);
    const newer = await newAnalysis();
    await t.db.update(branches).set({ lastAnalysisId: older }).where(eq(branches.id, branchId));
    const expected = {
      kind: 'done',
      headSha: 'e'.repeat(40),
      sources: SOURCES,
      requirements: REQUIREMENTS,
      rows: [ROW],
      outside: [{ path: 'src/x.ts', text: 'also changed' }],
      coverageKnown: true,
    };
    expect(await loadTaskCheckSummary(t.db, older)).toEqual({ ...expected, latest: true });
    await t.db.update(branches).set({ lastAnalysisId: newer }).where(eq(branches.id, branchId));
    expect(await loadTaskCheckSummary(t.db, older)).toEqual({ ...expected, latest: false });
  });

  it('says nothing of a done check whose commit, sources or requirements are damaged', async () => {
    expect(await loadTaskCheckSummary(t.db, await store({ ...DONE, headSha: null }))).toBeNull();
    expect(
      await loadTaskCheckSummary(t.db, await store({ ...DONE, sources: { junk: true } })),
    ).toBeNull();
    expect(
      await loadTaskCheckSummary(t.db, await store({ ...DONE, requirements: 'junk' })),
    ).toBeNull();
  });
});
