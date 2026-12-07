import { eq, inArray } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestDatabase, type TestDatabase } from '../../test/db';
import { checkViolation, refusal, type Refusal } from '../../test/refusals';
import { PG_UNIQUE_VIOLATION } from '../db/errors';
import { first } from '../db/rows';
import {
  analyses,
  branches,
  organizations,
  projects,
  reviewRuns,
  TASK_CHECK_FAILURE_REASONS,
  TASK_CHECK_SKIP_REASONS,
  TASK_CHECK_STATUSES,
  taskChecks,
  type TaskCheckFailureReason,
  type TaskCheckSkipReason,
  type TaskCheckStatus,
} from '../db/schema';

const DEADLINE = new Date('2026-12-06T09:00:00Z');

type CheckInsert = typeof taskChecks.$inferInsert;

/** The reason a check in `status` must carry (null where the status takes none). */
function reasonFor(status: TaskCheckStatus): TaskCheckSkipReason | TaskCheckFailureReason | null {
  if (status === 'skipped') return 'draft';
  if (status === 'failed') return 'internal';
  return null;
}

/** The reasons a check in `status` may carry (null where the status takes none). */
function reasonsAllowedFor(status: TaskCheckStatus): readonly (string | null)[] {
  if (status === 'skipped') return TASK_CHECK_SKIP_REASONS;
  if (status === 'failed') return TASK_CHECK_FAILURE_REASONS;
  return [null];
}

describe('task_checks (migration 0039_task_checks)', () => {
  let t: TestDatabase;
  let organizationId: string;
  let projectId: string;
  let branchId: string;

  const newAnalysis = async () =>
    first(await t.db.insert(analyses).values({ projectId }).returning()).id;
  const check = async (over: Partial<CheckInsert> = {}) =>
    first(
      await t.db
        .insert(taskChecks)
        .values({
          projectId,
          branchId,
          analysisId: over.analysisId ?? (await newAnalysis()),
          ...over,
        })
        .returning(),
    );
  /** The refusal of a check of `analysisId`, or null when accepted; the check is removed again. */
  const tryCheck = async (
    analysisId: string,
    over: Partial<CheckInsert>,
  ): Promise<Refusal | null> => {
    const outcome = await refusal(
      t.db.insert(taskChecks).values({ projectId, branchId, analysisId, ...over }),
    );
    await t.db.delete(taskChecks).where(eq(taskChecks.analysisId, analysisId));
    return outcome;
  };

  beforeAll(async () => {
    t = await createTestDatabase();
    organizationId = first(
      await t.db.insert(organizations).values({ key: 'tc', name: 'TC' }).returning(),
    ).id;
    projectId = first(
      await t.db
        .insert(projects)
        .values({ organizationId, key: 'tc/api', name: 'api' })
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

  it('a check per analysis: a second row for one analysis is refused', async () => {
    const stored = await check();
    expect(stored).toMatchObject({
      status: 'waiting',
      reason: null,
      coverageKnown: false,
      requirementsTotal: 0,
      modelCalls: 0,
      inputTokens: 0,
      costMicroUsd: null,
      sources: null,
      carriedFrom: null,
      runId: null,
    });
    expect(
      await refusal(
        t.db.insert(taskChecks).values({ projectId, branchId, analysisId: stored.analysisId }),
      ),
    ).toEqual({ code: PG_UNIQUE_VIOLATION, constraint: 'task_checks_analysis_id_unique' });
  });

  it('a skipped check needs a skip reason and a done check none', async () => {
    const analysisId = await newAnalysis();
    for (const status of TASK_CHECK_STATUSES) {
      expect(await tryCheck(analysisId, { status, reason: reasonFor(status) }), status).toBeNull();
    }
    for (const status of ['cancelled', 'Done', '']) {
      expect(await tryCheck(analysisId, { status: status as never }), status).toEqual(
        checkViolation('task_checks_status_check'),
      );
    }
    const reasons: (string | null)[] = [
      null,
      ...TASK_CHECK_SKIP_REASONS,
      ...TASK_CHECK_FAILURE_REASONS,
      'nonsense',
      '',
    ];
    for (const status of TASK_CHECK_STATUSES) {
      const allowed = reasonsAllowedFor(status);
      for (const reason of reasons) {
        expect(
          await tryCheck(analysisId, { status, reason: reason as never }),
          `${status} with ${String(reason)}`,
        ).toEqual(allowed.includes(reason) ? null : checkViolation('task_checks_reason_by_status'));
      }
    }
  });

  it('deleting the analysis deletes the check; deleting the run keeps it with run_id null', async () => {
    const analysisId = await newAnalysis();
    const stored = await check({ analysisId });
    await t.db.delete(analyses).where(eq(analyses.id, analysisId));
    expect(
      await t.db
        .select()
        .from(taskChecks)
        .where(inArray(taskChecks.id, [stored.id])),
    ).toEqual([]);

    const otherAnalysis = await newAnalysis();
    const reviewRun = first(
      await t.db
        .insert(reviewRuns)
        .values({ projectId, branchId, analysisId: otherAnalysis, deadlineAt: DEADLINE })
        .returning(),
    );
    const linked = await check({ runId: reviewRun.id });
    const carrying = await check({ carriedFrom: linked.id });
    expect(linked.runId).toBe(reviewRun.id);
    await t.db.delete(reviewRuns).where(eq(reviewRuns.id, reviewRun.id));
    const keptRows = await t.db.select().from(taskChecks).where(eq(taskChecks.id, linked.id));
    expect(first(keptRows).runId).toBeNull();
    await t.db.delete(taskChecks).where(eq(taskChecks.id, linked.id));
    const rows = await t.db.select().from(taskChecks).where(eq(taskChecks.id, carrying.id));
    expect(first(rows).carriedFrom).toBeNull();
  });

  it('deleting the branch, or the project, deletes its checks', async () => {
    const idsOf = async (ids: string[]) =>
      (await t.db.select({ id: taskChecks.id }).from(taskChecks).where(inArray(taskChecks.id, ids)))
        .map((row) => row.id)
        .sort();
    const own = first(
      await t.db
        .insert(projects)
        .values({ organizationId, key: 'tc/own', name: 'own' })
        .returning(),
    ).id;
    const ownBranch = first(
      await t.db
        .insert(branches)
        .values({ projectId: own, kind: 'merge_request', name: '1' })
        .returning(),
    ).id;
    const otherBranch = first(
      await t.db
        .insert(branches)
        .values({ projectId: own, kind: 'merge_request', name: '2' })
        .returning(),
    ).id;
    const make = async (branch: string) => {
      const analysis = first(await t.db.insert(analyses).values({ projectId: own }).returning()).id;
      return first(
        await t.db
          .insert(taskChecks)
          .values({ projectId: own, branchId: branch, analysisId: analysis })
          .returning(),
      ).id;
    };
    const onFirst = await make(ownBranch);
    const onSecond = await make(otherBranch);
    expect(await idsOf([onFirst, onSecond])).toEqual([onFirst, onSecond].sort());

    await t.db.delete(branches).where(eq(branches.id, ownBranch));
    expect(await idsOf([onFirst, onSecond])).toEqual([onSecond]);

    await t.db.delete(projects).where(eq(projects.id, own));
    expect(await idsOf([onFirst, onSecond])).toEqual([]);
  });

  it('detail over 200 characters is refused', async () => {
    const analysisId = await newAnalysis();
    expect(await tryCheck(analysisId, { detail: 'x'.repeat(200) })).toBeNull();
    expect(await tryCheck(analysisId, { detail: 'x'.repeat(201) })).toEqual(
      checkViolation('task_checks_detail_length'),
    );
  });
});
