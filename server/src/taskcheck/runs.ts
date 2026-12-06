import { and, eq, inArray, ne, sql, type SQL } from 'drizzle-orm';
import type { Db, Executor, Tx } from '../db/client';
import { first } from '../db/rows';
import {
  branches,
  taskChecks,
  type ReviewSkipReason,
  type TaskCheckSkipReason,
} from '../db/schema';
import type { WorkerLogger } from '../queue/worker';
import type { RunEnd } from '../review/run-ends';
import { decorateLatestAnalysis, lockBranchQueue } from '../scm/queue';
import type { CheckOutcome } from './check';
import type { CheckLedger } from './ledger';
import {
  rowCounts,
  storedOutsideSchema,
  storedRequirementsSchema,
  storedRowSchema,
  storedSourcesSchema,
  type StoredSources,
} from './stored';

/*
 * The rows of the task checks the AI review job runs (TC-4, R1, R4, R10). The ingestion stage makes
 * one `waiting` next to each review run it makes while Task check is on, and supersedes the
 * branch's older checks that still wait or run. The job's step (step.ts) starts it and stores its
 * outcome while it is still the start of it the step made, still `running`, and of the branch's
 * newest analysis: a check of an older analysis ends `superseded`, with nothing stored and nothing
 * decorated. A run that ends while its check waits or runs ends the check with it (`endChecksOfRun`,
 * which `endRun` calls). Every end sets `finished_at`.
 *
 * A check's end that stores takes the branch's decoration lock first and then the check's row, as
 * ingestion and a review run's end take them (run-ends.ts).
 */

type Logger = Pick<WorkerLogger, 'warn'>;

/** The statuses of a check that has not ended. */
const ACTIVE = ['waiting', 'running'] as const;

/** The skip reasons of a run its check ends with (R4); a run skipped for any other leaves it alone. */
const PASSED_ON = [
  'inactive',
  'snapshot_rejected',
  'no_snapshot',
  'closed',
  'draft',
] as const satisfies readonly (TaskCheckSkipReason & ReviewSkipReason)[];

const passedOn = (reason: ReviewSkipReason): reason is (typeof PASSED_ON)[number] =>
  (PASSED_ON as readonly string[]).includes(reason);

/** A check the step started: its `started_at` names that start of it. */
export interface StartedCheck {
  id: string;
  startedAt: Date;
}

/**
 * The check is the start of it the step made, as `startedAtIs` asks it of a run (run-ends.ts): a
 * check started again since ("Check again") is another job's, and nothing of this one goes on it.
 */
const checkStartedAtIs = (startedAt: Date): SQL =>
  sql`date_trunc('milliseconds', ${taskChecks.startedAt}) = ${startedAt.toISOString()}::timestamptz`;

/** The analysis' check, `waiting` next to its review run. In the ingestion's transaction. */
export async function createTaskCheck(
  tx: Tx,
  input: { analysisId: string; projectId: string; branchId: string; runId: string | null },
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
 * The run ended: its check, while it waits or runs, ends with it (R4). A run skipped as `inactive`,
 * `snapshot_rejected`, `no_snapshot`, `closed` or `draft` skips the check for the same reason, with
 * the run's detail; a run that failed, for any reason, fails it `internal`; a superseded run
 * supersedes it. Any other end leaves it to its step: an empty or unchanged diff, or a day spent
 * for the reviewers, says nothing of the task. A check that ended keeps its end. In the transaction
 * that ended the run, which decorates the analysis for both.
 */
export async function endChecksOfRun(tx: Executor, runId: string, end: RunEnd): Promise<void> {
  let ending: Pick<typeof taskChecks.$inferInsert, 'status' | 'reason' | 'detail'>;
  if (end.status === 'superseded') {
    ending = { status: 'superseded', reason: null, detail: null };
  } else if (end.status === 'failed') {
    ending = { status: 'failed', reason: 'internal', detail: null };
  } else if (passedOn(end.reason)) {
    ending = { status: 'skipped', reason: end.reason, detail: end.detail ?? null };
  } else {
    return;
  }
  await tx
    .update(taskChecks)
    .set({ ...ending, finishedAt: sql`now()` })
    .where(and(eq(taskChecks.runId, runId), inArray(taskChecks.status, [...ACTIVE])));
}

/** The run's check that waits for the step, if any; with `lock`, its row is held to the end of `db`'s transaction. */
export async function waitingCheckOf(
  db: Executor,
  runId: string,
  o: { lock: boolean },
): Promise<{ id: string; analysisId: string; branchId: string } | null> {
  const query = db
    .select({
      id: taskChecks.id,
      analysisId: taskChecks.analysisId,
      branchId: taskChecks.branchId,
    })
    .from(taskChecks)
    .where(and(eq(taskChecks.runId, runId), eq(taskChecks.status, 'waiting')))
    .limit(1);
  const [found] = o.lock ? await query.for('update') : await query;
  return found ?? null;
}

/** How a check the step does not start ends. */
export type WaitingEnd =
  | { status: 'skipped'; reason: 'inactive'; detail: string }
  | { status: 'failed'; reason: 'provider_error' | 'internal' };

/** Ends the check while it waits, as `end`. Answers whether it did: the caller decorates. */
export async function endWaitingCheck(
  tx: Executor,
  checkId: string,
  end: WaitingEnd,
): Promise<boolean> {
  const ended = await tx
    .update(taskChecks)
    .set({
      status: end.status,
      reason: end.reason,
      detail: end.status === 'skipped' ? end.detail : null,
      finishedAt: sql`now()`,
    })
    .where(and(eq(taskChecks.id, checkId), eq(taskChecks.status, 'waiting')))
    .returning({ id: taskChecks.id });
  return ended.length > 0;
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
 * with, and the counters are the rows' (`rowCounts`). A stopped outcome stores nothing: the check
 * stays running, with its spend, for its run's end to end (R4). Answers whether it stored.
 */
export function storeCheckOutcome(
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
 * committed.
 */
export async function decorateCheck(
  db: Executor,
  check: { id: string; analysisId: string; branchId: string },
  logger: Logger,
): Promise<void> {
  await decorateLatestAnalysis(
    db,
    { analysisId: check.analysisId, branchId: check.branchId },
    { name: 'Task check', ids: { checkId: check.id } },
    logger,
  );
}
