import type { ScmProvider } from '@qualor/shared';
import { eq } from 'drizzle-orm';
import type { Executor } from '../db/client';
import { pgErrorCode } from '../db/errors';
import { branches } from '../db/schema';
import {
  excludedPathMatcher,
  providerApiKey,
  type StoredLlmSettings,
  type StoredProvider,
} from '../llm/settings';
import type { ReviewJobDeps } from '../review/job';
import type { Running } from '../review/job-start';
import { settingsNow, type SettingsNow } from '../review/job-stop';
import type { MaskBudget, MaskedFiles, MaskedText } from '../review/masked-files';
import type { Masker } from '../review/masker';
import { errorClass } from '../review/run-ends';
import type { SnapshotReader } from '../review/snapshot-reader';
import { DEFAULT_CONTEXT_WINDOW_TOKENS, newToolPolicy } from '../review/tool-conversation';
import { taskCheckAllowance } from '../review/usage';
import { lockBranchQueue } from '../scm/queue';
import { outcomeBeforeCalls, runTaskCheck, type CheckOutcome } from './check';
import { checkContext } from './context';
import { analysisHasCoverage, branchFileFacts } from './facts';
import { CheckLedger } from './ledger';
import { readTaskSources } from './read-tasks';
import {
  decorateCheck,
  endFields,
  endStoppedCheck,
  endWaitingCheck,
  failStartedCheck,
  skipStartedCheck,
  startTaskCheck,
  storeCheckOutcome,
  waitingCheckOf,
  writeCheckSpend,
  type CheckEnd,
  type CheckRef,
  type StartedCheck,
  type WaitingEnd,
} from './runs';
import { taskCheckActive, taskCheckOf } from './settings';
import { newestListing, previousDoneTaskCheck } from './view';

/*
 * The task check's step (TC-4, R1): in the `ai-review` job before the reviewers (`taskCheckStep`),
 * or alone in a job of its own after "Check again" (job.ts); either way on the snapshot, the masker
 * and the masked files the job opened (`runCheckStep`, the core both run). In order:
 * 1. the check, while it waits, and its row locked (none: nothing to do, and nothing ran);
 * 2. Task check no longer on for the project: `skipped: inactive`, the reason its detail; a provider
 *    whose key no longer decrypts: `failed: provider_error` (K11);
 * 3. the server stopping, a job of its own queues its job again and the check waits for it (K43);
 *    else the check is `running`, with its start and the head commit it checks;
 * 4–7. the task is read; a check that ends before its first call (a budget below one answer, say)
 *    ends there, with no context built; else the check's own context is built and the check run
 *    (check.ts) on its share of Tokens per review (R9) in its own time (TASK_CHECK_TIME_BUDGET_MS);
 * 8. its outcome is stored while the check is still this start of it, running and of the branch's
 *    newest analysis; otherwise it is superseded and nothing is stored (runs.ts);
 * 9. the analysis is decorated.
 *
 * Before each of its calls, once more before its outcome is stored, and after an error, the started
 * check asks whether it stops (`checkStopper`). A stop of the job it runs in (a newer push, review
 * switched off, its snapshot deleted, the server stopping) stops it where it is: in the review job
 * it stays running, with what it spent, and the run's end ends it (R4, K3); a job of its own ends
 * it as its stop says (`CheckTarget.stopEnd`). Task check switched off for the project, review
 * still on, ends it `skipped: inactive` as step 2 does, with what it spent and nothing of its
 * outcome, and the review goes on (K42). When both stop it, the job's stop wins. Any other error
 * fails it `internal`. The step never throws: the review goes on however the check ended. Nothing
 * the model said and no text of a task is logged: ids and codes.
 */

/** A check's time, from its first call (R1): never more than the review's own time. */
export const TASK_CHECK_TIME_BUDGET_MS = 10 * 60_000;

/**
 * The check's time on this server: TASK_CHECK_TIME_BUDGET_MS, or QUALOR_AI_REVIEW_MAX_MINUTES when
 * that is less. The review's default time (45 minutes, job.ts) is more than the check's.
 */
function checkTimeBudgetMs(config: ReviewJobDeps['config']): number {
  return config.aiReviewMaxMinutes === null
    ? TASK_CHECK_TIME_BUDGET_MS
    : Math.min(TASK_CHECK_TIME_BUDGET_MS, config.aiReviewMaxMinutes * 60_000);
}

/**
 * The tokens a check may spend (R9): its share of Tokens per review (`taskCheckAllowance`), no more
 * than what the review may spend now. The job takes the same from the reviewers.
 */
export function checkAllowance(perReview: number, budgetLeft: number): number {
  return Math.max(0, Math.min(taskCheckAllowance(perReview), budgetLeft));
}

/** What the step works with: the job's snapshot, masking and stop check, and the review's budgets. */
export interface TaskCheckIo {
  /** The job's reader, its changes read once (`changesReadOnce`): the one `files` reads. */
  reader: SnapshotReader;
  masker: Masker;
  files: MaskedFiles;
  /** The job's stop check, which the reviewers' calls ask too: a stop of the review (K3). */
  shouldStop: () => Promise<boolean>;
  /** Tokens per review. */
  perReview: number;
  /** What the review may spend now (`reviewTokensLeft`). */
  budgetLeft: number;
}

/** Whose check the step runs: what its reads, its ledger and its log lines name. */
export interface CheckScope {
  organizationId: string;
  projectId: string;
  /** The merge request's branch: its decoration lock is taken before the check's row. */
  branchId: string;
  /** The merge request's id: its branch's name. */
  mergeRequestId: string;
  /** The SCM provider of the merge request: the nouns of the prompts. */
  scm: ScmProvider;
  /** The review run the check runs in, for its error line; null in a job of its own. */
  runId: string | null;
}

/** The check the core runs, and what its caller decides of it. */
export interface CheckTarget {
  scope: CheckScope;
  /** The check while it waits for the step; with `lock`, its row held to the end of `db`'s transaction. */
  waiting: (db: Executor, o: { lock: boolean }) => Promise<CheckRef | null>;
  /** Trace again even when the previous check's trace could be reused: "Check again" (K38). */
  freshTrace: boolean;
  /**
   * How a stop of the job (K3) ends the started check: null leaves it running, with what it spent,
   * for its review run's end to end (R4).
   */
  stopEnd: () => CheckEnd | null;
  /**
   * The server is stopping before the check starts (K43): a job of its own queues its job again, in
   * the opening's transaction, and the check waits for it. Left out (the review job), the check
   * starts all the same, and the job's stop stops it (`stopEnd`).
   */
  queueAfterStop?: (tx: Executor, check: CheckRef) => Promise<void>;
}

/**
 * What the core works with: as `TaskCheckIo`, the job's stop check asked of the started check, and
 * `budgetLeft` what the job may spend now (`checkTokensLeft` in a job of its own).
 */
export interface CheckIo extends Omit<TaskCheckIo, 'shouldStop'> {
  shouldStop: (check: StartedCheck) => Promise<boolean>;
}

type Logger = ReviewJobDeps['logger'];

/** Why a started check stops: the job it runs in stops (K3), or Task check is no longer on (K42). */
type CheckStop = { kind: 'job' } | { kind: 'inactive'; detail: string };

/** A started check's stop: why it stops now, if it does, and whether it does, which its calls ask. */
interface CheckStopper {
  reason: () => Promise<CheckStop | null>;
  shouldStop: () => Promise<boolean>;
}

/** A check the step started, with what it runs on. */
interface Started {
  check: CheckRef & StartedCheck;
  settings: StoredLlmSettings;
  provider: StoredProvider;
  providerKey: string | null;
  sourceBranch: string | null;
  ledger: CheckLedger;
  stop: CheckStopper;
}

type Opening =
  | { kind: 'none' }
  | { kind: 'ended'; check: CheckRef; end: WaitingEnd }
  | { kind: 'started'; started: Omit<Started, 'ledger' | 'stop'> };

/** Why Task check no longer runs for the project, the detail of its `skipped: inactive`; else null. */
function inactiveReason({ settings, project }: SettingsNow): string | null {
  const active = project === null ? null : taskCheckActive(settings, project);
  return active?.active ? null : (active?.reason ?? 'project_deleted');
}

/**
 * The started check's stop. The job's is asked first, and wins: the job's stop check, or the
 * server stopping. Then Task check, as the opening asks it, on the settings as they are now, read
 * as the review's stop check reads them; once found off, it stays off for the check.
 */
function checkStopper(
  deps: ReviewJobDeps,
  projectId: string,
  jobStops: () => Promise<boolean>,
): CheckStopper {
  let inactive: string | null = null;
  const reason = async (): Promise<CheckStop | null> => {
    if (deps.shutdown.aborted || (await jobStops())) return { kind: 'job' };
    inactive ??= inactiveReason(await settingsNow(deps.db, projectId));
    return inactive === null ? null : { kind: 'inactive', detail: inactive };
  };
  return { reason, shouldStop: async () => (await reason()) !== null };
}

/** The log line of a check's end, once it is committed: its id, status, reason and detail (codes). */
export function logCheckEnd(
  logger: Logger,
  checkId: string,
  end: { status: string; reason: string | null; detail?: string | null },
): void {
  const detail = end.detail ?? null;
  logger.info(
    { checkId, status: end.status, reason: end.reason, ...(detail === null ? {} : { detail }) },
    'Task check ended',
  );
}

/** How a stored outcome ended the check, for its log line. */
function endOf(outcome: Exclude<CheckOutcome, { kind: 'stopped' }>) {
  switch (outcome.kind) {
    case 'done':
      return { status: 'done', reason: null };
    case 'skipped':
      return { status: 'skipped', reason: outcome.reason, detail: outcome.detail };
    case 'failed':
      return { status: 'failed', reason: outcome.reason };
  }
}

/**
 * Steps 1 to 3, in one transaction that takes the branch's decoration lock and then the check's
 * row, as the check's ends take them: the waiting check, ended when Task check is no longer on or
 * no call could be made, left waiting for its job when the server is stopping and the target queues
 * it again (K43), else started. The settings are read as they are now, so that the consent is
 * checked against the provider the check calls.
 */
async function openCheck(
  deps: ReviewJobDeps,
  target: CheckTarget,
  headSha: string,
): Promise<Opening> {
  const { scope } = target;
  return deps.db.transaction(async (tx): Promise<Opening> => {
    await lockBranchQueue(tx, scope.branchId);
    const check = await target.waiting(tx, { lock: true });
    if (check === null) return { kind: 'none' };
    const now = await settingsNow(tx, scope.projectId);
    const { settings } = now;
    const ended = async (end: WaitingEnd): Promise<Opening> => {
      await endWaitingCheck(tx, check.id, end);
      return { kind: 'ended', check, end };
    };
    const inactive = inactiveReason(now);
    if (inactive !== null) {
      return ended({ status: 'skipped', reason: 'inactive', detail: inactive });
    }
    const key = providerApiKey(settings, deps.config.secretKey);
    // The key no longer decrypts (QUALOR_SECRET_KEY changed): no call could be made.
    if (!key.ok || settings.provider === null) {
      return ended({ status: 'failed', reason: 'provider_error' });
    }
    if (deps.shutdown.aborted && target.queueAfterStop !== undefined) {
      await target.queueAfterStop(tx, check);
      return { kind: 'none' };
    }
    const startedAt = await startTaskCheck(tx, check.id, headSha);
    if (startedAt === null) return { kind: 'none' };
    const [branch] = await tx
      .select({ sourceBranch: branches.mrSourceBranch })
      .from(branches)
      .where(eq(branches.id, scope.branchId));
    return {
      kind: 'started',
      started: {
        check: { ...check, startedAt },
        settings,
        provider: settings.provider,
        providerKey: key.key,
        sourceBranch: branch?.sourceBranch ?? null,
      },
    };
  });
}

/**
 * The head file's stored text and its masked text, for a row's excerpt; null when either has none.
 * Read, never sent: replacements this hands out are given back, for the call that sends the file.
 */
async function snapshotText(
  io: CheckIo,
  budget: MaskBudget,
  path: string,
): Promise<{ stored: string; masked: MaskedText } | null> {
  const stored = await io.reader.file(path);
  if (stored.kind !== 'text') return null;
  const masked = await io.files.file(path, budget);
  if (masked.kind !== 'text') return null;
  if (masked.redactions > 0) io.files.giveBack(path);
  return { stored: stored.text, masked: masked.text };
}

/** Steps 4 to 7: the task read, the check's own context unless it ends first, and the check on them. */
async function checkOutcome(
  deps: ReviewJobDeps,
  target: CheckTarget,
  io: CheckIo,
  started: Started,
): Promise<CheckOutcome> {
  const { db } = deps;
  const { scope } = target;
  const { check, settings, provider, ledger } = started;
  const allowedJiraProjects = taskCheckOf(settings, scope.organizationId).jiraProjects ?? [];
  const sources = await readTaskSources(
    {
      db,
      scm: deps.scm,
      scmRuntime: deps.scmRuntime,
      jira: deps.jira,
      allowedJiraProjects,
      mask: (text) => io.masker.mask(text),
      signal: deps.shutdown,
    },
    {
      organizationId: scope.organizationId,
      projectId: scope.projectId,
      mergeRequestId: scope.mergeRequestId,
      sourceBranch: started.sourceBranch,
    },
  );
  // Its own tool budget: the reviewers keep theirs.
  const policy = newToolPolicy({
    excludePaths: settings.excludePaths,
    masked: io.files,
    masker: io.masker,
  });
  const allowance = checkAllowance(io.perReview, io.budgetLeft);
  try {
    const previous = await previousDoneTaskCheck(db, check.branchId, check.id, {
      warn: (message) => deps.logger.warn({ checkId: check.id }, message),
    });
    const ids = await newestListing(db, check.branchId);
    const start = {
      sources,
      jiraTicked: allowedJiraProjects.length > 0,
      previous,
      ids,
      share: taskCheckAllowance(io.perReview),
      tokenBudget: allowance,
    };
    // A check that ends before its first call, a budget below one answer among them, needs no context.
    const early = outcomeBeforeCalls(start);
    if (early !== null) return early;
    const built = await checkContext({
      reader: io.reader,
      files: io.files,
      masker: io.masker,
      policy,
      excludePaths: settings.excludePaths,
      allowance,
      window: provider.contextWindowTokens ?? DEFAULT_CONTEXT_WINDOW_TOKENS,
    });
    return await runTaskCheck({
      ...start,
      context: built.context,
      diffDigest: built.diffDigest,
      verify: {
        snapshotText: (path) => snapshotText(io, policy.budget, path),
        storedText: async (path) => {
          const stored = await io.reader.file(path);
          return stored.kind === 'text' ? stored.text : null;
        },
        changedLines: built.changedLines,
        excluded: excludedPathMatcher(settings.excludePaths),
        facts: (paths) => branchFileFacts(db, check.branchId, check.analysisId, paths),
        coverageKnown: await analysisHasCoverage(db, check.branchId, check.analysisId),
      },
      converse: ledger.converseFor({
        reader: io.reader,
        policy,
        shouldStop: started.stop.shouldStop,
        scm: scope.scm,
        contextWindowTokens: provider.contextWindowTokens,
        contextRedactions: built.context.redactions,
      }),
      providerKey: started.providerKey,
      // The ledger's conversations keep Date.now's time.
      deadline: Date.now() + checkTimeBudgetMs(deps.config),
      freshTrace: target.freshTrace,
    });
  } finally {
    // The replacements of the changes went with the check's context, whether or not it was built
    // and sent: the reviewers' context, built from the same masked files, reports them again.
    for (const change of await io.reader.changes()) io.files.giveBack(change.path);
  }
}

/**
 * Task check is no longer on for the project, and the review goes on (K42): the step ends the
 * check `skipped: inactive`, with what it spent and nothing of its outcome, under the guard of its
 * other ends, and decorates as after them. Answers whether it ran: it made a call (K32).
 */
async function endInactive(
  deps: ReviewJobDeps,
  started: Started,
  detail: string,
): Promise<{ ran: boolean }> {
  const { check, ledger } = started;
  if (await skipStartedCheck(deps.db, check, ledger, detail)) {
    await decorateCheck(deps.db, check, deps.logger);
    logCheckEnd(deps.logger, check.id, { status: 'skipped', reason: 'inactive', detail });
  }
  return { ran: ledger.spend().modelCalls > 0 };
}

/**
 * The job the check runs in stops (K3): the review job leaves the check running, with what it
 * spent, for its run's end (R4); a job of its own ends it as its stop says (`stopEnd`), with what it
 * spent, under the guard of its other ends, and decorates unless it was superseded. Answers that the
 * check ran.
 */
async function endByJob(
  deps: ReviewJobDeps,
  target: CheckTarget,
  started: Started,
): Promise<{ ran: boolean }> {
  const { check, ledger } = started;
  const end = target.stopEnd();
  if (end === null) {
    await writeCheckSpend(deps.db, check, ledger);
  } else if (await endStoppedCheck(deps.db, check, ledger, end)) {
    if (end.status !== 'superseded') await decorateCheck(deps.db, check, deps.logger);
    logCheckEnd(deps.logger, check.id, endFields(end));
  }
  return { ran: true };
}

/** Steps 8 and 9: the outcome stored and decorated, unless the check stops. */
async function finishCheck(
  deps: ReviewJobDeps,
  target: CheckTarget,
  started: Started,
  outcome: CheckOutcome,
): Promise<{ ran: boolean }> {
  const { check, ledger } = started;
  // Asked once more after the last call, as the review asks it: a switch-off during that call
  // stores nothing either.
  const stop = await started.stop.reason();
  if (stop?.kind === 'inactive') return endInactive(deps, started, stop.detail);
  if (stop !== null || outcome.kind === 'stopped') return endByJob(deps, target, started);
  if (await storeCheckOutcome(deps.db, check, outcome, ledger)) {
    await decorateCheck(deps.db, check, deps.logger);
    logCheckEnd(deps.logger, check.id, endOf(outcome));
  }
  // K32: a check that made no call took nothing from the reviewers.
  return { ran: ledger.spend().modelCalls > 0 };
}

/**
 * What a thrown error leaves of the step, which never throws. When the started check stops, the
 * error is the stop's: the job's ends it as `endByJob` does (K3); Task check switched off ends it
 * `skipped: inactive` (K42). Otherwise the error is logged, and the check fails `internal`: the
 * started one while it is still this start of it and running, the one that waited while it waits.
 * Answers whether the check ran: it did once it was started, but when Task check ended it, only if
 * it made a call.
 */
async function afterError(
  deps: ReviewJobDeps,
  target: CheckTarget,
  at: { waiting: CheckRef | null; started: Started | null },
  err: unknown,
): Promise<{ ran: boolean }> {
  const { db, logger } = deps;
  const { waiting, started } = at;
  const fields = {
    checkId: waiting?.id ?? null,
    runId: target.scope.runId,
    errorClass: errorClass(err),
    code: pgErrorCode(err) ?? null,
  };
  try {
    if (started !== null) {
      const stop = await started.stop.reason().catch(() => null);
      if (stop?.kind === 'inactive') return await endInactive(deps, started, stop.detail);
      if (stop !== null) return await endByJob(deps, target, started);
    }
    logger.error(fields, 'Task check failed');
    if (started !== null) {
      if (await failStartedCheck(db, started.check, started.ledger)) {
        await decorateCheck(db, started.check, logger);
        logCheckEnd(logger, started.check.id, { status: 'failed', reason: 'internal' });
      }
      return { ran: true };
    }
    if (waiting !== null) {
      const ended = await db.transaction(async (tx) => {
        await lockBranchQueue(tx, waiting.branchId);
        return endWaitingCheck(tx, waiting.id, { status: 'failed', reason: 'internal' });
      });
      if (ended) {
        await decorateCheck(db, waiting, logger);
        logCheckEnd(logger, waiting.id, { status: 'failed', reason: 'internal' });
      }
    }
  } catch (again) {
    logger.error(
      { ...fields, errorClass: errorClass(again), code: pgErrorCode(again) ?? null },
      'Task check not ended after its failure',
    );
  }
  return { ran: started !== null };
}

/**
 * The step's core (K40): `target`'s check, on the snapshot, masking, stop check and budgets of the
 * job it runs in (see the steps above). Answers whether the check ran (K32): it made a call to the
 * provider, or the job stopped it or it failed once it was started. Never throws.
 */
export async function runCheckStep(
  deps: ReviewJobDeps,
  target: CheckTarget,
  io: CheckIo,
): Promise<{ ran: boolean }> {
  const at: { waiting: CheckRef | null; started: Started | null } = {
    waiting: null,
    started: null,
  };
  try {
    // Asked without a lock first: a run with no check (Task check off) takes nothing more.
    at.waiting = await target.waiting(deps.db, { lock: false });
    if (at.waiting === null) return { ran: false };
    const opening = await openCheck(deps, target, io.reader.meta.headSha);
    if (opening.kind === 'none') return { ran: false };
    if (opening.kind === 'ended') {
      await decorateCheck(deps.db, opening.check, deps.logger);
      logCheckEnd(deps.logger, opening.check.id, opening.end);
      return { ran: false };
    }
    const { check, settings, provider } = opening.started;
    at.started = {
      ...opening.started,
      ledger: new CheckLedger({
        db: deps.db,
        config: deps.config,
        runtime: { circuit: deps.llmCircuit },
        settings,
        provider,
        projectId: target.scope.projectId,
        checkId: check.id,
        signal: deps.shutdown,
        logger: deps.logger,
      }),
      stop: checkStopper(deps, target.scope.projectId, () => io.shouldStop(check)),
    };
    const outcome = await checkOutcome(deps, target, io, at.started);
    return await finishCheck(deps, target, at.started, outcome);
  } catch (err) {
    return afterError(deps, target, at, err);
  }
}

/**
 * The run's task check, before its reviewers (R1): the core on the run's waiting check, which a
 * stop of the review leaves to the run's end (K3). Answers whether the check ran (K32); the job then
 * takes the check's allowance from the reviewers (R9). Never throws.
 */
export function taskCheckStep(
  deps: ReviewJobDeps,
  running: Running,
  io: TaskCheckIo,
): Promise<{ ran: boolean }> {
  const { run } = running;
  return runCheckStep(
    deps,
    {
      scope: {
        organizationId: running.organizationId,
        projectId: run.projectId,
        branchId: run.branchId,
        mergeRequestId: running.mergeRequestId,
        scm: running.scm,
        runId: run.id,
      },
      waiting: (db, o) => waitingCheckOf(db, run.id, o),
      freshTrace: false,
      stopEnd: () => null,
    },
    io,
  );
}
