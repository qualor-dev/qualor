import { eq } from 'drizzle-orm';
import type { Executor } from '../db/client';
import {
  branches,
  TASK_CHECK_FAILURE_REASONS,
  TASK_CHECK_SKIP_REASONS,
  type TaskCheckFailureReason,
  type TaskCheckSkipReason,
} from '../db/schema';
import type { TaskCheckSummaryState } from './render';
import { loadTaskCheck, type TaskCheckView } from './view';

/** The skips the comment says nothing about: Task check is off for the project, or the request is closed. */
const UNSHOWN_SKIPS: readonly string[] = ['inactive', 'closed'];

type ShownSkip = Exclude<TaskCheckSkipReason, 'inactive' | 'closed'>;

const isShownSkip = (reason: string | null): reason is ShownSkip =>
  reason !== null &&
  (TASK_CHECK_SKIP_REASONS as readonly string[]).includes(reason) &&
  !UNSHOWN_SKIPS.includes(reason);

const isFailure = (reason: string | null): reason is TaskCheckFailureReason =>
  reason !== null && (TASK_CHECK_FAILURE_REASONS as readonly string[]).includes(reason);

/** Whether the analysis is the one its branch shows now. */
async function isNewest(db: Executor, view: TaskCheckView): Promise<boolean> {
  const [branch] = await db
    .select({ last: branches.lastAnalysisId })
    .from(branches)
    .where(eq(branches.id, view.branchId));
  return branch?.last === view.analysisId;
}

/**
 * The state of the Task check of one analysis, as the summary comment says it. Null when the comment
 * says nothing: the analysis has no check, it was superseded by a newer one, Task check is off or
 * the request is closed, or what is stored is damaged or of a kind this code does not know.
 */
export async function loadTaskCheckSummary(
  db: Executor,
  analysisId: string,
): Promise<TaskCheckSummaryState | null> {
  const view = await loadTaskCheck(db, analysisId);
  if (view === null) return null;
  switch (view.status) {
    case 'waiting':
    case 'running':
      return { kind: 'pending' };
    case 'skipped':
      return isShownSkip(view.reason)
        ? { kind: 'skipped', reason: view.reason, detail: view.detail, sources: view.sources }
        : null;
    case 'failed':
      return { kind: 'failed', reason: isFailure(view.reason) ? view.reason : 'internal' };
    case 'done': {
      if (view.headSha === null || view.sources === null || view.requirements === null) {
        return null;
      }
      return {
        kind: 'done',
        latest: await isNewest(db, view),
        headSha: view.headSha,
        sources: view.sources,
        requirements: view.requirements,
        rows: view.rows,
        outside: view.outside,
        coverageKnown: view.coverageKnown,
      };
    }
    default:
      return null;
  }
}
