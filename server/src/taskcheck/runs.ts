import { and, eq, inArray, ne, sql, type SQL } from 'drizzle-orm';
import type { Db, Executor, Tx } from '../db/client';
import { first } from '../db/rows';
import {
  branches,
  projects,
  reviewSnapshots,
  taskChecks,
  type ReviewRunStatus,
  type ReviewSkipReason,
  type TaskCheckFailureReason,
  type TaskCheckSkipReason,
  type TaskCheckStatus,
} from '../db/schema';
import { readLlmSettings } from '../llm/settings';
import { enqueue } from '../queue/queue';
import type { WorkerLogger } from '../queue/worker';
import type { RunEnd } from '../review/run-ends';
import { decorateLatestAnalysis, lockBranchQueue, reviewRunKey } from '../scm/queue';
import type { CheckOutcome } from './check';
import type { CheckLedger } from './ledger';
import { taskCheckActive } from './settings';
import {
  rowCounts,
  storedOutsideSchema,
  storedRequirementsSchema,
  storedRowSchema,
  storedSourcesSchema,
  type StoredSources,
} from './stored';

/*
 * The rows of the task checks (TC-4, R1, R2, R4, R10). The ingestion stage makes one `waiting` next
 * to each review run it makes while Task check is on, and supersedes the branch's older checks that
 * still wait or run. The AI review job's step (step.ts) starts it and stores its outcome while it is
 * still the start of it the step made, still `running`, and of the branch's newest analysis: a
 * check of an older analysis ends `superseded`, with nothing stored and nothing decorated. A run
 * that ends while its check waits or runs ends the check with it (`endChecksOfRun`, which `endRun`
 * calls). Every end sets `finished_at`. A run that waits again for a late snapshot takes its check
 * back to `waiting` with it (`restartCheckOfRun`).
 *
 * "Check again" (`requestTaskCheck`) starts the newest analysis' check afresh, of no run, and
 * queues a job of its own (job.ts), which runs the same step.
 *
 * A check's end that stores takes the branch's decoration lock first and then the check's row, as
 * ingestion and a review run's end take them (run-ends.ts).
 */

type Logger = Pick<WorkerLogger, 'warn'>;

/** The queue of a check's own job: "Check again" (job.ts). */
export const TASK_CHECK_QUEUE = 'task-check';
/**
 * A check's own job is tried twice at most. The second try is for an error before the check
 * started, or for a lease that expired: it finds the check running and ends it failed (K35), so a
 * check is never run twice into more spend.
 */
export const TASK_CHECK_MAX_ATTEMPTS = 2;

/** The statuses of a check that has not ended. */
const ACTIVE = ['waiting', 'running'] as const satisfies readonly TaskCheckStatus[];

/** The skip reasons of a run its check ends with (R4); a run skipped for any other leaves it alone. */
const PASSED_ON = [
  'inactive',
  'snapshot_rejected',
  'no_snapshot',
  'closed',
  'draft',
] as const satisfies readonly (TaskCheckSkipReason & ReviewSkipReason)[];

const passedOn = (reason: string | null): reason is (typeof PASSED_ON)[number] =>
  reason !== null && (PASSED_ON as readonly string[]).includes(reason);

/** A check of an analysis, by its row: what its ends and its decoration name. */
export interface CheckRef {
  id: string;
  analysisId: string;
  branchId: string;
}

/** A check the step started: its `started_at` names that start of it. */
export interface StartedCheck {
  id: string;
  startedAt: Date;
}

/** How a check ends without an outcome of its own. */
export type CheckEnd =
  | { status: 'superseded' }
  | { status: 'skipped'; reason: TaskCheckSkipReason; detail?: string | null }
  | { status: 'failed'; reason: TaskCheckFailureReason };

/** The columns of an end, as its log line names them too. */
export function endFields(end: CheckEnd): {
  status: CheckEnd['status'];
  reason: TaskCheckSkipReason | TaskCheckFailureReason | null;
  detail: string | null;
} {
  return {
    status: end.status,
    reason: end.status === 'superseded' ? null : end.reason,
    detail: end.status === 'skipped' ? (end.detail ?? null) : null,
  };
}

/**
 * The check is the start of it the step made, as `startedAtIs` asks it of a run (run-ends.ts): a
 * check started again since ("Check again") is another job's, and nothing of this one goes on it.
 */
export const checkStartedAtIs = (startedAt: Date): SQL =>
  sql`date_trunc('milliseconds', ${taskChecks.startedAt}) = ${startedAt.toISOString()}::timestamptz`;

/**
 * The analysis' check, `waiting`: next to its review run, in the ingestion's transaction, or of no
 * run, for the person who asked for it ("Check again").
 */
export async function createTaskCheck(
  tx: Tx,
  input: {
    analysisId: string;
    projectId: string;
    branchId: string;
    runId: string | null;
    requestedBy?: string;
  },
): Promise<string> {
  const created = await tx
    .insert(taskChecks)
    .values({ ...input, status: 'waiting' })
    .returning({ id: taskChecks.id });
  return first(created).id;
}

/**
 * Supersedes the branch's checks that still wait or run, but `exceptId` (the new analysis' own,
 * when it has one): a newer analysis replaces them. They end at once. A running one stores nothing:
 * its store finds it superseded (`storeCheckOutcome`). Answers how many.
 */
export async function supersedeTaskChecks(
  tx: Executor,
  branchId: string,
  exceptId: string | null,
): Promise<number> {
  const ended = await tx
    .update(taskChecks)
    .set({ status: 'superseded', reason: null, detail: null, finishedAt: sql`now()` })
    .where(
      and(
        eq(taskChecks.branchId, branchId),
        exceptId === null ? undefined : ne(taskChecks.id, exceptId),
        inArray(taskChecks.status, [...ACTIVE]),
      ),
    )
    .returning({ id: taskChecks.id });
  return ended.length;
}

/**
 * How a check ends with its run (R4, K14): a run skipped as `inactive`, `snapshot_rejected`,
 * `no_snapshot`, `closed` or `draft` skips the check for the same reason, with the run's detail; a
 * run that failed, for any reason, fails it `internal`; a superseded run supersedes it. Null for any
 * other end, and for a run that has not ended: an empty or unchanged diff, or a day spent for the
 * reviewers, says nothing of the task. Asked of an end, or of a run's row as it is now (the sweep).
 */
export function checkEndOfRun(run: {
  status: ReviewRunStatus;
  reason?: string | null;
  detail?: string | null;
}): CheckEnd | null {
  if (run.status === 'superseded') return { status: 'superseded' };
  if (run.status === 'failed') return { status: 'failed', reason: 'internal' };
  const reason = run.reason ?? null;
  if (run.status === 'skipped' && passedOn(reason)) {
    return { status: 'skipped', reason, detail: run.detail ?? null };
  }
  return null;
}

/**
 * The run ended: its check, while it waits or runs, ends with it, as `checkEndOfRun` maps the run's
 * end; any other end leaves it to its step. A check that ended keeps its end. In the transaction
 * that ended the run, which decorates the analysis for both.
 */
export async function endChecksOfRun(tx: Executor, runId: string, end: RunEnd): Promise<void> {
  const ending = checkEndOfRun(end);
  if (ending === null) return;
  await tx
    .update(taskChecks)
    .set({ ...endFields(ending), finishedAt: sql`now()` })
    .where(and(eq(taskChecks.runId, runId), inArray(taskChecks.status, [...ACTIVE])));
}

/**
 * The run waits again for a snapshot that came after all (`wakeReviewRun`): its check, which ended
 * with it for want of a snapshot, waits again too, so that the run's step runs it. Only a check
 * that ended `skipped: no_snapshot`; any other end stays. In the transaction that restarts the run,
 * after the run's row.
 */
export async function restartCheckOfRun(tx: Executor, runId: string): Promise<void> {
  await tx
    .update(taskChecks)
    .set({ status: 'waiting', reason: null, detail: null, finishedAt: null })
    .where(
      and(
        eq(taskChecks.runId, runId),
        eq(taskChecks.status, 'skipped'),
        eq(taskChecks.reason, 'no_snapshot'),
      ),
    );
}

/** The check `where` names while it waits, if it does; with `lock`, its row is held to the end of `db`'s transaction. */
async function waitingWhere(
  db: Executor,
  where: SQL,
  o: { lock: boolean },
): Promise<CheckRef | null> {
  const query = db
    .select({
      id: taskChecks.id,
      analysisId: taskChecks.analysisId,
      branchId: taskChecks.branchId,
    })
    .from(taskChecks)
    .where(and(where, eq(taskChecks.status, 'waiting')))
    .limit(1);
  const [found] = o.lock ? await query.for('update') : await query;
  return found ?? null;
}

/** The run's check that waits for the step, if any; with `lock`, its row is held to the end of `db`'s transaction. */
export function waitingCheckOf(
  db: Executor,
  runId: string,
  o: { lock: boolean },
): Promise<CheckRef | null> {
  return waitingWhere(db, eq(taskChecks.runId, runId), o);
}

/** The check `checkId` while it waits for its own job (job.ts), as `waitingCheckOf` finds a run's. */
export function waitingCheck(
  db: Executor,
  checkId: string,
  o: { lock: boolean },
): Promise<CheckRef | null> {
  return waitingWhere(db, eq(taskChecks.id, checkId), o);
}

/** How a check the step does not start ends. */
export type WaitingEnd =
  | { status: 'skipped'; reason: 'inactive'; detail: string }
  | { status: 'failed'; reason: 'provider_error' | 'internal' };

/**
 * Ends the check while it is in one of `from`, as `end`; what it spent stays as it is. Answers
 * whether it did: the caller decorates.
 */
export async function endCheck(
  tx: Executor,
  checkId: string,
  from: readonly TaskCheckStatus[],
  end: CheckEnd,
): Promise<boolean> {
  const ended = await tx
    .update(taskChecks)
    .set({ ...endFields(end), finishedAt: sql`now()` })
    .where(and(eq(taskChecks.id, checkId), inArray(taskChecks.status, [...from])))
    .returning({ id: taskChecks.id });
  return ended.length > 0;
}

/** Ends the check while it waits, as `end`. Answers whether it did: the caller decorates. */
export function endWaitingCheck(tx: Executor, checkId: string, end: CheckEnd): Promise<boolean> {
  return endCheck(tx, checkId, ['waiting'], end);
}

/**
 * The check is `running` from now, with its start and the head commit it checks; answers that
 * start, or null when it no longer waits.
 */
export async function startTaskCheck(
  tx: Executor,
  checkId: string,
  headSha: string,
): Promise<Date | null> {
  const [started] = await tx
    .update(taskChecks)
    .set({ status: 'running', startedAt: sql`now()`, headSha })
    .where(and(eq(taskChecks.id, checkId), eq(taskChecks.status, 'waiting')))
    .returning({ startedAt: taskChecks.startedAt });
  return started?.startedAt ?? null;
}

/** What the check spent, written on it while it is still the start of it the step made. */
export async function writeCheckSpend(
  db: Executor,
  check: StartedCheck,
  ledger: CheckLedger,
): Promise<void> {
  await db
    .update(taskChecks)
    .set(ledger.spendColumns())
    .where(and(eq(taskChecks.id, check.id), checkStartedAtIs(check.startedAt)));
}

/** The stored sources, as the reader parses them: what does not parse is never stored. */
const storedSources = (sources: StoredSources | null): StoredSources | null =>
  sources === null ? null : storedSourcesSchema.parse(sources);

/** The columns of an outcome the check ends with. */
function outcomeColumns(
  outcome: Exclude<CheckOutcome, { kind: 'stopped' }>,
): Partial<typeof taskChecks.$inferInsert> {
  switch (outcome.kind) {
    case 'done': {
      const rows = outcome.rows.map((row) => storedRowSchema.parse(row));
      const counts = rowCounts(rows);
      return {
        status: 'done',
        reason: null,
        detail: null,
        sources: storedSources(outcome.sources),
        requirements: storedRequirementsSchema.parse(outcome.requirements),
        rows,
        outside: storedOutsideSchema.parse(outcome.outside),
        requirementsTotal: counts.total,
        tested: counts.tested,
        doneNoTest: counts.doneNoTest,
        partlyDone: counts.partlyDone,
        notFound: counts.notFound,
        cantCheck: counts.cantCheck,
        coverageKnown: outcome.coverageKnown,
        diffDigest: outcome.diffDigest,
        carriedFrom: outcome.carriedFrom,
      };
    }
    case 'skipped':
      return {
        status: 'skipped',
        reason: outcome.reason,
        detail: outcome.detail,
        sources: storedSources(outcome.sources),
      };
    case 'failed':
      return {
        status: 'failed',
        reason: outcome.reason,
        detail: null,
        sources: storedSources(outcome.sources),
      };
  }
}

/**
 * Ends the started check as `end`, with what it spent, while it is the start of it the step made,
 * still `running`, and of the branch's newest analysis; answers true, and the caller decorates.
 * Otherwise answers false: a check that something else ended keeps that end, with this spend on it;
 * one of an older analysis ends `superseded`, nothing stored; one started again since is another
 * job's, and is left as it is. With no `end` (a stop) only the spend is written: the run's own end
 * ends the check (R4).
 */
async function endStartedCheck(
  db: Db,
  check: StartedCheck,
  ledger: CheckLedger,
  end: Partial<typeof taskChecks.$inferInsert> | null,
): Promise<boolean> {
  return db.transaction(async (tx) => {
    const [ref] = await tx
      .select({ branchId: taskChecks.branchId })
      .from(taskChecks)
      .where(eq(taskChecks.id, check.id));
    if (ref === undefined) return false;
    await lockBranchQueue(tx, ref.branchId);
    const [row] = await tx
      .select({ status: taskChecks.status, analysisId: taskChecks.analysisId })
      .from(taskChecks)
      .where(and(eq(taskChecks.id, check.id), checkStartedAtIs(check.startedAt)))
      .for('update');
    if (row === undefined) return false;
    const mine = eq(taskChecks.id, check.id);
    const spend = ledger.spendColumns();
    if (end === null || row.status !== 'running') {
      await tx.update(taskChecks).set(spend).where(mine);
      return false;
    }
    // Not the branch's row: ingestion takes it before the decoration lock this holds.
    const [branch] = await tx
      .select({ newest: branches.lastAnalysisId })
      .from(branches)
      .where(eq(branches.id, ref.branchId));
    if (branch?.newest !== row.analysisId) {
      await tx
        .update(taskChecks)
        .set({ ...spend, status: 'superseded', reason: null, detail: null, finishedAt: sql`now()` })
        .where(mine);
      return false;
    }
    await tx
      .update(taskChecks)
      .set({ ...spend, ...end, finishedAt: sql`now()` })
      .where(mine);
    return true;
  });
}

/**
 * Stores the check's outcome under the guard of `endStartedCheck` (still this start, still
 * running, the analysis still the newest). What is stored passes the schemas the reader parses it
 * with, and the counters are the rows' (`rowCounts`): a value that does not pass rejects, and
 * nothing is stored. A stopped outcome stores nothing: the check stays running, with its spend, for
 * its run's end to end (R4). Answers whether it stored.
 */
export async function storeCheckOutcome(
  db: Db,
  check: StartedCheck,
  outcome: CheckOutcome,
  ledger: CheckLedger,
): Promise<boolean> {
  return endStartedCheck(
    db,
    check,
    ledger,
    outcome.kind === 'stopped' ? null : outcomeColumns(outcome),
  );
}

/**
 * Ends the started check as the stop of its own job says (K3, job.ts), with what it spent, under
 * the guard of `endStartedCheck`: one whose analysis is no longer the newest ends `superseded`
 * instead. Answers whether it ended it as `end`.
 */
export function endStoppedCheck(
  db: Db,
  check: StartedCheck,
  ledger: CheckLedger,
  end: CheckEnd,
): Promise<boolean> {
  return endStartedCheck(db, check, ledger, endFields(end));
}

/**
 * Fails the started check, `internal`, under the guard of `endStartedCheck`: the step failed.
 * Answers whether it did.
 */
export function failStartedCheck(
  db: Db,
  check: StartedCheck,
  ledger: CheckLedger,
): Promise<boolean> {
  return endStartedCheck(db, check, ledger, { status: 'failed', reason: 'internal', detail: null });
}

/**
 * Skips the started check, `inactive`, under the guard of `endStartedCheck`: Task check is no
 * longer on for the project, `detail` says why, and nothing of its outcome is stored (K42).
 * Answers whether it did.
 */
export function skipStartedCheck(
  db: Db,
  check: StartedCheck,
  ledger: CheckLedger,
  detail: string,
): Promise<boolean> {
  return endStartedCheck(db, check, ledger, { status: 'skipped', reason: 'inactive', detail });
}

/**
 * Queues the decoration of the check's analysis, so that the summary shows how the check ended
 * (`decorateLatestAnalysis`: only while the analysis is the branch's newest). Once the end is
 * committed, or in its transaction.
 */
export async function decorateCheck(db: Executor, check: CheckRef, logger: Logger): Promise<void> {
  await decorateLatestAnalysis(
    db,
    { analysisId: check.analysisId, branchId: check.branchId },
    { name: 'Task check', ids: { checkId: check.id } },
    logger,
  );
}

/** What "Check again" did: queued the check, or why it did not (TC-5's route answers by it). */
export type CheckRequest =
  'queued' | 'in_progress' | 'no_snapshot' | 'inactive' | 'not_merge_request';

/**
 * A check "Check again" starts afresh (R2, K36): waiting for its own job, of no run (the run's end
 * no longer ends it), with every result, end, start and spend of the earlier check cleared. What
 * the earlier check spent stays in its `llm_requests` rows, which the day's budget counts. The
 * requirements listing is kept, so that the next listing takes its ids from it (K49); the view
 * shows a listing only for a done check, and a done re-run stores its own (view.ts).
 */
const AFRESH = {
  status: 'waiting',
  runId: null,
  carriedFrom: null,
  reason: null,
  detail: null,
  headSha: null,
  diffDigest: null,
  sources: null,
  rows: null,
  outside: null,
  requirementsTotal: 0,
  tested: 0,
  doneNoTest: 0,
  partlyDone: 0,
  notFound: 0,
  cantCheck: 0,
  coverageKnown: false,
  providerHost: null,
  model: null,
  modelCalls: 0,
  toolCalls: 0,
  inputTokens: 0,
  outputTokens: 0,
  costMicroUsd: null,
  startedAt: null,
  finishedAt: null,
} as const satisfies Partial<typeof taskChecks.$inferInsert>;

/**
 * "Check again" (R2): the task check of the branch's newest analysis starts afresh for
 * `requestedBy`, in a job of its own (job.ts), with the merge request's review jobs' concurrency
 * key, so it runs after a review job queued before it and never beside one. In order: a branch that
 * is no merge request's answers `not_merge_request`; Task check not on for the project, `inactive`;
 * a check that waits or runs, `in_progress`; no ready snapshot of the analysis, `no_snapshot`.
 * Otherwise the analysis' check is reset (`AFRESH`), or made when it has none, its job is queued and
 * the analysis' decoration with it, so that the summary says the check is in progress instead of
 * how the earlier one ended: `queued`.
 *
 * In the caller's transaction, which takes the branch's decoration lock here and then the check's
 * row: the reset and its job are one step (K39), so the sweep never finds the check waiting without
 * a job, and a request that fails keeps the earlier result.
 */
export async function requestTaskCheck(
  tx: Tx,
  input: { branchId: string; requestedBy: string },
  logger: Logger,
): Promise<CheckRequest> {
  const { branchId, requestedBy } = input;
  await lockBranchQueue(tx, branchId);
  const [branch] = await tx
    .select({
      kind: branches.kind,
      projectId: branches.projectId,
      analysisId: branches.lastAnalysisId,
    })
    .from(branches)
    .where(eq(branches.id, branchId));
  if (branch?.kind !== 'merge_request') return 'not_merge_request';
  const [project] = await tx
    .select({
      id: projects.id,
      organizationId: projects.organizationId,
      scmConnectionId: projects.scmConnectionId,
    })
    .from(projects)
    .where(eq(projects.id, branch.projectId));
  if (project === undefined || !taskCheckActive(await readLlmSettings(tx), project).active) {
    return 'inactive';
  }
  const { analysisId } = branch;
  if (analysisId === null) return 'no_snapshot';
  const [existing] = await tx
    .select({ id: taskChecks.id, status: taskChecks.status })
    .from(taskChecks)
    .where(eq(taskChecks.analysisId, analysisId))
    .for('update');
  if (existing !== undefined && (ACTIVE as readonly TaskCheckStatus[]).includes(existing.status)) {
    return 'in_progress';
  }
  const [snapshot] = await tx
    .select({ id: reviewSnapshots.id })
    .from(reviewSnapshots)
    .where(and(eq(reviewSnapshots.analysisId, analysisId), eq(reviewSnapshots.status, 'ready')));
  if (snapshot === undefined) return 'no_snapshot';

  let checkId: string;
  if (existing === undefined) {
    checkId = await createTaskCheck(tx, {
      analysisId,
      projectId: branch.projectId,
      branchId,
      runId: null,
      requestedBy,
    });
  } else {
    checkId = existing.id;
    await tx
      .update(taskChecks)
      .set({ ...AFRESH, requestedBy })
      .where(eq(taskChecks.id, checkId));
  }
  await queueCheckJob(tx, { id: checkId, branchId });
  await decorateCheck(tx, { id: checkId, analysisId, branchId }, logger);
  return 'queued';
}

/**
 * Queues the check's own job (job.ts), at `runAt` (now when left out), with the concurrency key of
 * its merge request's review jobs. By a transaction that holds the check's row.
 */
export async function queueCheckJob(
  db: Executor,
  check: { id: string; branchId: string },
  runAt?: SQL,
): Promise<void> {
  await enqueue(db, {
    queue: TASK_CHECK_QUEUE,
    payload: { checkId: check.id },
    concurrencyKey: reviewRunKey(check.branchId),
    maxAttempts: TASK_CHECK_MAX_ATTEMPTS,
    ...(runAt === undefined ? {} : { runAt }),
  });
}
