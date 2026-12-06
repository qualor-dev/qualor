import { and, eq, inArray, isNull, ne, notInArray, or, sql, type SQL } from 'drizzle-orm';
import { z } from 'zod';
import type { Db, Executor } from '../db/client';
import { pgErrorCode } from '../db/errors';
import {
  branches,
  jobs,
  projects,
  reviewRuns,
  reviewSnapshots,
  scmConnections,
  taskChecks,
  type ReviewRunStatus,
  type TaskCheckStatus,
} from '../db/schema';
import { readLlmSettings } from '../llm/settings';
import type { JobHandlers, WorkerLogger } from '../queue/worker';
import type { ReviewJobDeps } from '../review/job';
import { changesReadOnce, checkTokensLeft } from '../review/job-context';
import { sameProvider, settingsNow, type StopReason, type StopState } from '../review/job-stop';
import { deleteBranchSnapshots } from '../review/lifecycle';
import { MaskedFiles } from '../review/masked-files';
import { Masker } from '../review/masker';
import { errorClass } from '../review/run-ends';
import { liveJobOf, REVIEW_AFTER_STOP_SECONDS } from '../review/runs';
import {
  effectiveReviewBudgets,
  reviewActive,
  reviewProvider,
  type ReviewProvider,
} from '../review/settings';
import { openSnapshotReader } from '../review/snapshot-reader';
import { readMergeRequestState } from '../scm/mr-state';
import { lockBranchQueue, tryLockBranchQueue } from '../scm/queue';
import {
  checkEndOfRun,
  checkStartedAtIs,
  decorateCheck,
  endCheck,
  endFields,
  endWaitingCheck,
  queueCheckJob,
  TASK_CHECK_QUEUE,
  waitingCheck,
  type CheckEnd,
  type CheckRef,
  type StartedCheck,
} from './runs';
import { logCheckEnd, runCheckStep, type CheckScope } from './step';

/*
 * The `task-check` job (TC-4, R2): one task check alone, after "Check again" (`requestTaskCheck`,
 * runs.ts), with the concurrency key of its merge request's review jobs. In order:
 * 1. a check that is not `waiting` is left as it is; one found `running` was left so by a try of
 *    this job that died, and ends `failed: internal` (K35);
 * 2. an analysis that is no longer its branch's newest: `superseded`; the server stopping, the job
 *    is queued again a few seconds on and the check waits for it, as the review job's run does (K43);
 * 3. the merge request as its provider says it is now: merged or closed, the branch's snapshots are
 *    deleted and the check is `skipped: closed`; a draft is checked, as a person asked for it (K37);
 *    no answer, the check goes on;
 * 4. no ready snapshot of the analysis: `skipped: no_snapshot`;
 * 5. the core of the review job's step (step.ts) on that snapshot, a masker and masked files of its
 *    own, with Tokens per review and what the day has left (R9, K40), and a fresh trace (K38); a
 *    server that began to stop since step 2 leaves the check waiting there too, before it starts.
 *
 * The job's stop check (`checkOnlyStop`) is asked before each of the check's calls and once more
 * after the last. A stop ends the started check as K3 lists (`stopEnd`): superseded `superseded`;
 * review switched off or the provider changed `skipped: inactive`; the snapshot gone `skipped:
 * no_snapshot`, or `superseded` when the analysis is no longer the newest; the server stopping
 * `failed: internal`. Task check's own switch-off is the core's (K42).
 *
 * Every end but `superseded` queues the decoration of the analysis. An exception before the core
 * (steps 1 to 4, and what step 5 reads before it) leaves the check waiting and fails the job into
 * its second try, which decides again; on that last try the check ends `failed: internal`. The core
 * never throws: it ends the check however it ends, and the job completes. A check whose job is gone
 * for good is ended by the sweep (`reconcileStuckTaskChecks`). Nothing the model said and no text of
 * a task is logged: ids and codes.
 */

const payloadSchema = z.object({ checkId: z.uuid() });

/** What steps 1 and 2 decided, in the transaction that holds the check's row. */
type Decision =
  | { kind: 'checking'; check: CheckRef; scope: CheckScope }
  | { kind: 'ended'; check: CheckRef; end: CheckEnd }
  | { kind: 'none' };

/**
 * A waiting check its job did not start because the server is stopping (K43): its job comes again a
 * few seconds on, for another replica, or for this server once it is up again, as the review job's
 * run does (`queueAfterStop`, review/runs.ts). Not at once, so that a worker of the stopping server
 * that is still polling does not take it straight back. By a transaction that holds the check's row.
 */
async function queueAfterStop(tx: Executor, check: CheckRef): Promise<void> {
  await queueCheckJob(tx, check, sql`now() + make_interval(secs => ${REVIEW_AFTER_STOP_SECONDS})`);
}

/**
 * Steps 1 and 2, holding the check's row, and what the core needs of its merge request. A check
 * that ends here is decorated in the same transaction, unless it is superseded. A stopping server
 * leaves it waiting for its job, queued again (K43).
 */
async function decide(deps: ReviewJobDeps, checkId: string, tx: Executor): Promise<Decision> {
  // A check's branch never changes. Its decoration lock is taken before the check's row, as the
  // check's ends take them (runs.ts).
  const [ref] = await tx
    .select({ branchId: taskChecks.branchId })
    .from(taskChecks)
    .where(eq(taskChecks.id, checkId));
  if (ref === undefined) return { kind: 'none' };
  await lockBranchQueue(tx, ref.branchId);
  const [found] = await tx
    .select({
      id: taskChecks.id,
      analysisId: taskChecks.analysisId,
      branchId: taskChecks.branchId,
      projectId: taskChecks.projectId,
      status: taskChecks.status,
    })
    .from(taskChecks)
    .where(eq(taskChecks.id, checkId))
    .for('update');
  if (found === undefined) return { kind: 'none' };
  const check: CheckRef = { id: found.id, analysisId: found.analysisId, branchId: found.branchId };
  const ended = async (end: CheckEnd): Promise<Decision> => {
    if (!(await endCheck(tx, check.id, [found.status], end))) return { kind: 'none' };
    if (end.status !== 'superseded') await decorateCheck(tx, check, deps.logger);
    return { kind: 'ended', check, end };
  };
  // A try of this job that died left it running: the shared concurrency key keeps every other job
  // of the branch out, and the review job's step takes only its run's checks. What that try spent
  // is on the check as far as it wrote it, and stays so (K35).
  if (found.status === 'running') return ended({ status: 'failed', reason: 'internal' });
  if (found.status !== 'waiting') return { kind: 'none' };

  const [branch] = await tx
    .select({ name: branches.name, newest: branches.lastAnalysisId })
    .from(branches)
    .where(eq(branches.id, check.branchId));
  if (branch === undefined || branch.newest !== check.analysisId) {
    return ended({ status: 'superseded' });
  }
  if (deps.shutdown.aborted) {
    // A stopping server starts no check: it waits for the server that takes its job next.
    await queueAfterStop(tx, check);
    return { kind: 'none' };
  }
  const [project] = await tx
    .select({
      organizationId: projects.organizationId,
      scmConnectionId: projects.scmConnectionId,
    })
    .from(projects)
    .where(eq(projects.id, found.projectId));
  if (project === undefined) return { kind: 'none' };
  const [connection] =
    project.scmConnectionId === null
      ? []
      : await tx
          .select({ provider: scmConnections.provider })
          .from(scmConnections)
          .where(eq(scmConnections.id, project.scmConnectionId));
  return {
    kind: 'checking',
    check,
    scope: {
      organizationId: project.organizationId,
      projectId: found.projectId,
      branchId: check.branchId,
      mergeRequestId: branch.name,
      scm: connection?.provider ?? 'gitlab',
      runId: null,
    },
  };
}

/**
 * The job's stop check, asked of the started check before each of its calls to the provider and
 * once more after the last: the server is stopping; the check is no longer this start of it or no
 * longer running (the sweep ended it, say), or its analysis is no longer the branch's newest
 * (superseded); review is no longer on for the project, or the provider is no longer the one the
 * job began with (inactive, R10); or the snapshot the job opened is gone (a newer push, or the merge
 * request merged or closed, R16). The masker's signal is aborted with the stop.
 */
function checkOnlyStop(
  deps: ReviewJobDeps,
  of: {
    analysisId: string;
    projectId: string;
    snapshotId: string;
    provider: ReviewProvider | null;
  },
  controller: AbortController,
  state: StopState,
): (check: StartedCheck) => Promise<boolean> {
  const { db } = deps;
  return async (check) => {
    if (state.stop !== null) return true;
    if (deps.shutdown.aborted) {
      state.stop = { kind: 'shutdown' };
      controller.abort();
      return true;
    }
    const [now] = await db
      .select({
        status: taskChecks.status,
        newest: branches.lastAnalysisId,
        snapshot: sql<boolean>`EXISTS (SELECT 1 FROM ${reviewSnapshots} WHERE ${reviewSnapshots.id} = ${of.snapshotId})`,
      })
      .from(taskChecks)
      .innerJoin(branches, eq(branches.id, taskChecks.branchId))
      .where(and(eq(taskChecks.id, check.id), checkStartedAtIs(check.startedAt)));
    if (now?.status !== 'running' || now.newest !== of.analysisId) {
      state.stop = { kind: 'superseded' };
    } else {
      const { settings, project } = await settingsNow(db, of.projectId);
      const active = project === null ? null : reviewActive(settings, project);
      if (!active?.active) {
        state.stop = { kind: 'inactive', detail: active?.reason ?? 'project_deleted' };
      } else if (of.provider === null || !sameProvider(reviewProvider(settings), of.provider)) {
        state.stop = { kind: 'inactive', detail: 'provider_changed' };
      } else if (!now.snapshot) {
        state.stop = { kind: 'snapshot_deleted' };
      }
    }
    if (state.stop !== null) controller.abort();
    return state.stop !== null;
  };
}

class CheckOnlyJob {
  /** Why the job's stop check said stop, once it does. */
  private readonly state: StopState = { stop: null };

  constructor(
    private readonly deps: ReviewJobDeps,
    private readonly checkId: string,
    /** Whether this is the job's last try (its attempts are spent with it). */
    private readonly lastTry: boolean,
  ) {}

  async run(): Promise<void> {
    try {
      await this.check();
    } catch (err) {
      const fields = {
        checkId: this.checkId,
        errorClass: errorClass(err),
        code: pgErrorCode(err) ?? null,
      };
      if (!this.lastTry) {
        // Nothing was started: the check waits as it did, and the job's next try decides it.
        this.deps.logger.warn(fields, 'Task check not decided; its job is tried again');
        throw err;
      }
      this.deps.logger.error(fields, 'Task check failed');
      // The last try: nothing will try again, so the check ends here rather than be left to the
      // sweep.
      const [check] = await this.deps.db
        .select({
          id: taskChecks.id,
          analysisId: taskChecks.analysisId,
          branchId: taskChecks.branchId,
        })
        .from(taskChecks)
        .where(eq(taskChecks.id, this.checkId));
      if (check !== undefined) {
        await this.endWaiting(check, { status: 'failed', reason: 'internal' });
      }
    }
  }

  private async check(): Promise<void> {
    const decided = await this.deps.db.transaction((tx) => decide(this.deps, this.checkId, tx));
    if (decided.kind === 'ended') {
      logCheckEnd(this.deps.logger, decided.check.id, endFields(decided.end));
      return;
    }
    if (decided.kind === 'checking') await this.checkWaiting(decided.check, decided.scope);
  }

  /** Steps 3 to 5, as the review job sets its review up (K12). */
  private async checkWaiting(check: CheckRef, scope: CheckScope): Promise<void> {
    const { db } = this.deps;
    const state = await readMergeRequestState(
      { db, scm: this.deps.scm },
      scope.projectId,
      scope.mergeRequestId,
    );
    if (state !== null && state.state !== 'open') {
      // R16: a merge request that is merged or closed keeps no copy of its repository.
      await deleteBranchSnapshots(db, check.branchId);
      return this.endWaiting(check, { status: 'skipped', reason: 'closed' });
    }

    const [snapshot] = await db
      .select({ id: reviewSnapshots.id })
      .from(reviewSnapshots)
      .where(
        and(eq(reviewSnapshots.analysisId, check.analysisId), eq(reviewSnapshots.status, 'ready')),
      );
    const opened = snapshot === undefined ? null : await openSnapshotReader(db, snapshot.id);
    if (snapshot === undefined || opened === null) {
      // Deleted since "Check again" found it ready: a newer push, or the snapshot's retention.
      return this.endWaiting(check, { status: 'skipped', reason: 'no_snapshot' });
    }
    const { reader, release } = changesReadOnce(opened);
    const controller = new AbortController();
    // A stop of the server gives up the masking at once, whatever is masked: the check ends.
    const masker = new Masker({ signal: AbortSignal.any([controller.signal, this.deps.shutdown]) });
    try {
      const files = new MaskedFiles(reader, { masker });
      const settings = await readLlmSettings(db);
      const shouldStop = checkOnlyStop(
        this.deps,
        {
          analysisId: check.analysisId,
          projectId: scope.projectId,
          snapshotId: snapshot.id,
          provider: reviewProvider(settings),
        },
        controller,
        this.state,
      );
      // R9: the check's share of Tokens per review, as the settings are now, no more than what the
      // day has left with the running reviews and checks reserved, never this check itself (K40).
      const perReview = effectiveReviewBudgets(settings, scope.organizationId).maxTokensPerReview;
      const budgetLeft = await checkTokensLeft(db, {
        organizationId: scope.organizationId,
        projectId: scope.projectId,
        settings,
        checkId: check.id,
      });
      await runCheckStep(
        this.deps,
        {
          scope,
          waiting: (executor, o) => waitingCheck(executor, check.id, o),
          freshTrace: true,
          stopEnd: () => this.stopEnd(),
          queueAfterStop,
        },
        { reader, masker, files, shouldStop, perReview, budgetLeft },
      );
    } finally {
      // The patches were read for the check's context: nothing else reads them.
      release();
      await masker.close();
    }
  }

  /** How the job's stop ends the started check (K3). */
  private stopEnd(): CheckEnd {
    const stop: StopReason | null =
      this.state.stop ?? (this.deps.shutdown.aborted ? { kind: 'shutdown' } : null);
    if (stop?.kind === 'superseded') return { status: 'superseded' };
    // Review switched off for the project, or the provider changed.
    if (stop?.kind === 'inactive') {
      return { status: 'skipped', reason: 'inactive', detail: stop.detail };
    }
    // The guard of the check's ends supersedes it instead when its analysis is no longer the newest.
    if (stop?.kind === 'snapshot_deleted') return { status: 'skipped', reason: 'no_snapshot' };
    // The server is stopping: the check did not finish.
    return { status: 'failed', reason: 'internal' };
  }

  /**
   * Ends the check while it waits, as `end`, or `superseded` when its analysis is no longer the
   * branch's newest; with its decoration unless it is superseded, in one transaction that takes the
   * branch's decoration lock before the check's row. The end is logged once committed.
   */
  private async endWaiting(check: CheckRef, end: CheckEnd): Promise<void> {
    const { db, logger } = this.deps;
    const ended = await db.transaction(async (tx): Promise<CheckEnd | null> => {
      await lockBranchQueue(tx, check.branchId);
      const [branch] = await tx
        .select({ newest: branches.lastAnalysisId })
        .from(branches)
        .where(eq(branches.id, check.branchId));
      const final: CheckEnd = branch?.newest === check.analysisId ? end : { status: 'superseded' };
      if (!(await endWaitingCheck(tx, check.id, final))) return null;
      if (final.status !== 'superseded') await decorateCheck(tx, check, logger);
      return final;
    });
    if (ended !== null) logCheckEnd(logger, check.id, endFields(ended));
  }
}

/**
 * The `task-check` queue's handler: main.ts runs it on the review worker, with the reviews' own
 * circuit (R40). A payload that does not parse never will: the job completes. The job fails into its
 * retry only for an error before its check started, and never on its last try; once the check
 * started, it ends however it ends and the job completes, so a check is never run twice. A server
 * that stops before the check started completes the job, its next one queued (K43).
 */
export function taskCheckHandlers(deps: ReviewJobDeps): JobHandlers {
  return {
    [TASK_CHECK_QUEUE]: async (job) => {
      const parsed = payloadSchema.safeParse(job.payload);
      if (!parsed.success) {
        deps.logger.warn(
          { jobId: job.id, queue: job.queue },
          'malformed task check job payload; completing without retry',
        );
        return;
      }
      await new CheckOnlyJob(deps, parsed.data.checkId, job.attempts >= job.maxAttempts).run();
    },
  };
}

/** How many checks one sweep looks at; the next sweep, 30 seconds on, takes the rest. */
const SWEEP_BATCH = 100;

type SweepLogger = Pick<WorkerLogger, 'info' | 'warn'>;

/**
 * Whether a job will look at the check (an id and a run id, or the columns of an outer query): the
 * review job of its run (`liveJobOf`; a null run has none), or a `task-check` job of its own, queued
 * or running. Compared as text, so that a malformed payload never fails the query.
 */
const liveJobFor = (check: { id: SQL; runId: SQL }): SQL =>
  sql`(${liveJobOf(check.runId)} OR EXISTS (SELECT 1 FROM ${jobs}
                 WHERE ${jobs.queue} = ${TASK_CHECK_QUEUE}
                   AND ${jobs.status} IN ('queued', 'running')
                   AND ${jobs.payload} ->> 'checkId' = (${check.id})::text))`;

/**
 * Whether the check's run leaves it to the sweep (K34): a running check's run is not running, a
 * waiting check's run neither waits nor runs, and a check of no run has none to wait for.
 */
const runLeavesIt = (check: TaskCheckStatus, run: ReviewRunStatus | null): boolean =>
  run === null || (run !== 'running' && (check === 'running' || run !== 'waiting'));

/**
 * One check of the sweep, in a transaction of its own: the branch's decoration lock, then the
 * check's row, then a look for its job once more (a job queued meanwhile is seen) and at its run as
 * it is now. It waits for neither lock: a check whose branch or row another transaction holds is
 * left to the next sweep, so the worker it runs on never stalls. The check ends as its run ended
 * (K14), else `failed: internal`, and its end is decorated unless it is superseded. Answers the end,
 * or null when it left the check.
 */
async function reconcileCheck(
  db: Db,
  candidate: { id: string; branchId: string },
  logger: SweepLogger,
): Promise<CheckEnd | null> {
  return db.transaction(async (tx) => {
    if (!(await tryLockBranchQueue(tx, candidate.branchId))) return null;
    const [locked] = await tx
      .select({
        id: taskChecks.id,
        analysisId: taskChecks.analysisId,
        branchId: taskChecks.branchId,
        status: taskChecks.status,
        runId: taskChecks.runId,
      })
      .from(taskChecks)
      .where(
        and(eq(taskChecks.id, candidate.id), inArray(taskChecks.status, ['waiting', 'running'])),
      )
      .for('update', { skipLocked: true });
    if (locked === undefined) return null;
    // Under the check's lock, in a statement of its own: it sees a job queued until now.
    const liveJob = liveJobFor({ id: sql`${locked.id}`, runId: sql`${locked.runId}` });
    const live = await tx.execute<{ live: boolean }>(sql`SELECT ${liveJob} AS live`);
    if (live.rows[0]?.live === true) return null;
    const [run] =
      locked.runId === null
        ? []
        : await tx
            .select({
              status: reviewRuns.status,
              reason: reviewRuns.reason,
              detail: reviewRuns.detail,
            })
            .from(reviewRuns)
            .where(eq(reviewRuns.id, locked.runId));
    if (!runLeavesIt(locked.status, run?.status ?? null)) return null;
    // What a job spent is on the check as far as it wrote it, and stays so.
    const end: CheckEnd = (run === undefined ? null : checkEndOfRun(run)) ?? {
      status: 'failed',
      reason: 'internal',
    };
    if (!(await endCheck(tx, locked.id, [locked.status], end))) return null;
    if (end.status !== 'superseded') await decorateCheck(tx, locked, logger);
    return end;
  });
}

/**
 * The checks no job will look at again (K34): a running one whose job is gone (its lease expired
 * on both tries, say) and whose run is not running, and a waiting one whose run neither waits nor
 * runs and for which no job is queued (a database failure in the review job's step can leave it).
 * Their job is the review job of their run, or a `task-check` job of their own. After every reap of
 * the review worker (main.ts, every 30 seconds), each ends here, never through a job: as its run
 * ended (K14), else `failed: internal`, so the merge request's summary never says the check is in
 * progress for good. Decided by whether a job is there, never by the check's age. A check whose
 * transaction fails is said once (its id and the error's class) and left to the next sweep; the
 * checks after it are swept all the same. Answers how many it ended.
 */
export async function reconcileStuckTaskChecks(db: Db, logger: SweepLogger): Promise<number> {
  const runLeavesItSql = or(
    and(
      eq(taskChecks.status, 'running'),
      or(isNull(reviewRuns.id), ne(reviewRuns.status, 'running')),
    ),
    and(
      eq(taskChecks.status, 'waiting'),
      or(isNull(reviewRuns.id), notInArray(reviewRuns.status, ['waiting', 'running'])),
    ),
  );
  const noLiveJob = sql`NOT ${liveJobFor({ id: sql`${taskChecks.id}`, runId: sql`${taskChecks.runId}` })}`;
  const stuck = await db
    .select({ id: taskChecks.id, branchId: taskChecks.branchId })
    .from(taskChecks)
    .leftJoin(reviewRuns, eq(reviewRuns.id, taskChecks.runId))
    .where(and(runLeavesItSql, noLiveJob))
    .orderBy(taskChecks.id)
    .limit(SWEEP_BATCH);
  let ended = 0;
  for (const candidate of stuck) {
    let end: CheckEnd | null;
    try {
      end = await reconcileCheck(db, candidate, logger);
    } catch (err) {
      logger.warn(
        { checkId: candidate.id, errorClass: errorClass(err) },
        'Task check without its job could not be reconciled',
      );
      continue;
    }
    if (end === null) continue;
    ended += 1;
    const { status, reason } = endFields(end);
    logger.warn({ checkId: candidate.id, status, reason }, 'Task check ended without its job');
  }
  return ended;
}
