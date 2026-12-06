import { eq } from 'drizzle-orm';
import { pgErrorCode } from '../db/errors';
import { branches } from '../db/schema';
import { providerApiKey, type StoredLlmSettings, type StoredProvider } from '../llm/settings';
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
import { runTaskCheck, type CheckOutcome } from './check';
import { checkContext } from './context';
import { analysisHasCoverage, branchFileFacts } from './facts';
import { CheckLedger } from './ledger';
import { readTaskSources } from './read-tasks';
import {
  decorateCheck,
  endWaitingCheck,
  failStartedCheck,
  skipStartedCheck,
  startTaskCheck,
  storeCheckOutcome,
  waitingCheckOf,
  writeCheckSpend,
  type StartedCheck,
  type WaitingEnd,
} from './runs';
import { taskCheckActive, taskCheckOf } from './settings';
import { previousDoneTaskCheck } from './view';

/*
 * The task check's step in the `ai-review` job (TC-4, R1): before the reviewers, on the snapshot,
 * the masker and the masked files the job opened for them. In order:
 * 1. the run's check, while it waits, and its row locked (none: nothing to do, and nothing ran);
 * 2. Task check no longer on for the project: `skipped: inactive`, the reason its detail; a provider
 *    whose key no longer decrypts: `failed: provider_error` (K11);
 * 3. the check is `running`, with its start and the head commit it checks;
 * 4–7. the task is read, the check's own context built, and the check run (check.ts) on its share
 *    of Tokens per review (R9) in its own time (TASK_CHECK_TIME_BUDGET_MS);
 * 8. its outcome is stored while the check is still this start of it, running and of the branch's
 *    newest analysis; otherwise it is superseded and nothing is stored (runs.ts);
 * 9. the analysis is decorated.
 *
 * Before each of its calls, once more before its outcome is stored, and after an error, the started
 * check asks whether it stops (`checkStopper`). A stop of the review (a newer push, review switched
 * off, its snapshot deleted, the server stopping) stops it where it is: it stays running, with what
 * it spent, and the run's end ends it (R4, K3). Task check switched off for the project, review
 * still on, ends it `skipped: inactive` as step 2 does, with what it spent and nothing of its
 * outcome, and the review goes on (K42). When both stop it, the review's stop wins. Any other error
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

type Logger = ReviewJobDeps['logger'];

/** A check of the run's analysis, by its row. */
interface CheckRef {
  id: string;
  analysisId: string;
  branchId: string;
}

/** Why a started check stops: the review stops (K3), or Task check is no longer on (K42). */
type CheckStop = { kind: 'review' } | { kind: 'inactive'; detail: string };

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
 * The started check's stop. The review's is asked first, and wins: the job's stop check, or the
 * server stopping. Then Task check, as the opening asks it, on the settings as they are now, read
 * as the review's stop check reads them; once found off, it stays off for the check.
 */
function checkStopper(deps: ReviewJobDeps, running: Running, io: TaskCheckIo): CheckStopper {
  let inactive: string | null = null;
  const reason = async (): Promise<CheckStop | null> => {
    if (deps.shutdown.aborted || (await io.shouldStop())) return { kind: 'review' };
    inactive ??= inactiveReason(await settingsNow(deps.db, running.run.projectId));
    return inactive === null ? null : { kind: 'inactive', detail: inactive };
  };
  return { reason, shouldStop: async () => (await reason()) !== null };
}

/** The log line of a check's end, once it is committed: its id, status, reason and detail (codes). */
function logCheckEnd(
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
 * row, as the check's ends take them: the run's waiting check, ended when Task check is no longer
 * on or no call could be made, else started. The settings are read as they are now, so that the
 * consent is checked against the provider the check calls.
 */
async function openCheck(deps: ReviewJobDeps, running: Running, headSha: string): Promise<Opening> {
  const { run } = running;
  return deps.db.transaction(async (tx): Promise<Opening> => {
    await lockBranchQueue(tx, run.branchId);
    const check = await waitingCheckOf(tx, run.id, { lock: true });
    if (check === null) return { kind: 'none' };
    const now = await settingsNow(tx, run.projectId);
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
    const startedAt = await startTaskCheck(tx, check.id, headSha);
    if (startedAt === null) return { kind: 'none' };
    const [branch] = await tx
      .select({ sourceBranch: branches.mrSourceBranch })
      .from(branches)
      .where(eq(branches.id, run.branchId));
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
  io: TaskCheckIo,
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

/** Steps 4 to 7: the task read, the check's own context, and the check on them. */
async function checkOutcome(
  deps: ReviewJobDeps,
  running: Running,
  io: TaskCheckIo,
  started: Started,
): Promise<CheckOutcome> {
  const { db } = deps;
  const { run } = running;
  const { check, settings, provider, ledger } = started;
  const allowedJiraProjects = taskCheckOf(settings, running.organizationId).jiraProjects ?? [];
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
      organizationId: running.organizationId,
      projectId: run.projectId,
      mergeRequestId: running.mergeRequestId,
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
    const built = await checkContext({
      reader: io.reader,
      files: io.files,
      masker: io.masker,
      policy,
      excludePaths: settings.excludePaths,
      allowance,
      window: provider.contextWindowTokens ?? DEFAULT_CONTEXT_WINDOW_TOKENS,
    });
    const previous = await previousDoneTaskCheck(db, check.branchId, check.id, {
      warn: (message) => deps.logger.warn({ checkId: check.id }, message),
    });
    return await runTaskCheck({
      sources,
      jiraTicked: allowedJiraProjects.length > 0,
      previous,
      context: built.context,
      diffDigest: built.diffDigest,
      verify: {
        snapshotText: (path) => snapshotText(io, policy.budget, path),
        changedLines: built.changedLines,
        facts: (paths) => branchFileFacts(db, check.branchId, check.analysisId, paths),
        coverageKnown: await analysisHasCoverage(db, check.branchId, check.analysisId),
      },
      converse: ledger.converseFor({
        reader: io.reader,
        policy,
        shouldStop: started.stop.shouldStop,
        scm: running.scm,
        contextWindowTokens: provider.contextWindowTokens,
        contextRedactions: built.context.redactions,
      }),
      tokenBudget: allowance,
      providerKey: started.providerKey,
      // The ledger's conversations keep Date.now's time.
      deadline: Date.now() + checkTimeBudgetMs(deps.config),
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

/** Steps 8 and 9: the outcome stored and decorated, unless the check stops. */
async function finishCheck(
  deps: ReviewJobDeps,
  started: Started,
  outcome: CheckOutcome,
): Promise<{ ran: boolean }> {
  const { check, ledger } = started;
  // Asked once more after the last call, as the review asks it: a switch-off during that call
  // stores nothing either.
  const stop = await started.stop.reason();
  if (stop?.kind === 'inactive') return endInactive(deps, started, stop.detail);
  if (stop !== null || outcome.kind === 'stopped') {
    // The review's stop is the run's to end (K3).
    await writeCheckSpend(deps.db, check, ledger);
    return { ran: true };
  }
  if (await storeCheckOutcome(deps.db, check, outcome, ledger)) {
    await decorateCheck(deps.db, check, deps.logger);
    logCheckEnd(deps.logger, check.id, endOf(outcome));
  }
  // K32: a check that made no call took nothing from the reviewers.
  return { ran: ledger.spend().modelCalls > 0 };
}

/**
 * What a thrown error leaves of the step, which never throws. When the started check stops, the
 * error is the stop's: the review's leaves it running, with what it spent (K3); Task check switched
 * off ends it `skipped: inactive` (K42). Otherwise the error is logged, and the check fails
 * `internal`: the started one while it is still this start of it and running, the one that waited
 * while it waits. Answers whether the check ran: it did once it was started, but when Task check
 * ended it, only if it made a call.
 */
async function afterError(
  deps: ReviewJobDeps,
  running: Running,
  at: { waiting: CheckRef | null; started: Started | null },
  err: unknown,
): Promise<{ ran: boolean }> {
  const { db, logger } = deps;
  const { waiting, started } = at;
  const fields = {
    checkId: waiting?.id ?? null,
    runId: running.run.id,
    errorClass: errorClass(err),
    code: pgErrorCode(err) ?? null,
  };
  try {
    if (started !== null) {
      const stop = await started.stop.reason().catch(() => null);
      if (stop?.kind === 'inactive') return await endInactive(deps, started, stop.detail);
      if (stop !== null) {
        await writeCheckSpend(db, started.check, started.ledger);
        return { ran: true };
      }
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
 * The run's task check, before its reviewers (R1): see the steps above. Answers whether the check
 * ran (K32): it made a call to the provider, or the review stopped it or it failed once it was
 * started. The job then takes the check's allowance from the reviewers (R9). Never throws.
 */
export async function taskCheckStep(
  deps: ReviewJobDeps,
  running: Running,
  io: TaskCheckIo,
): Promise<{ ran: boolean }> {
  const at: { waiting: CheckRef | null; started: Started | null } = {
    waiting: null,
    started: null,
  };
  try {
    // Asked without a lock first: a run with no check (Task check off) takes nothing more.
    at.waiting = await waitingCheckOf(deps.db, running.run.id, { lock: false });
    if (at.waiting === null) return { ran: false };
    const opening = await openCheck(deps, running, io.reader.meta.headSha);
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
        projectId: running.run.projectId,
        checkId: check.id,
        signal: deps.shutdown,
        logger: deps.logger,
      }),
      stop: checkStopper(deps, running, io),
    };
    const outcome = await checkOutcome(deps, running, io, at.started);
    return await finishCheck(deps, at.started, outcome);
  } catch (err) {
    return afterError(deps, running, at, err);
  }
}
