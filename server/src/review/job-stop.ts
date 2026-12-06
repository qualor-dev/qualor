import { and, eq } from 'drizzle-orm';
import type { Executor } from '../db/client';
import {
  branches,
  projects,
  reviewRuns,
  type ReviewRunStatus,
  type TaskCheckStatus,
} from '../db/schema';
import { readLlmSettings, type StoredLlmSettings } from '../llm/settings';
import type { ReviewJobDeps } from './job';
import type { Running } from './job-start';
import { sameModels } from './model-tiers';
import { startedAtIs } from './run-ends';
import { reviewActive, reviewProvider, type ReviewProvider } from './settings';

/** Why the pipeline was told to stop. */
export type StopReason =
  | { kind: 'superseded' }
  | { kind: 'inactive'; detail: string }
  | { kind: 'snapshot_deleted' }
  | { kind: 'shutdown' };

/** What a stop check leaves of its answer: the reason the pipeline was told to stop, once there is one. */
export interface StopState {
  stop: StopReason | null;
}

/**
 * Whether two providers are the same address, host, standard model and set of models: a tier given
 * a model the consent does not name would send the review's data to it, while tiers that only trade
 * the models of the set send it to no model it has not named.
 */
export const sameProvider = (a: ReviewProvider | null, b: ReviewProvider): boolean =>
  a !== null &&
  a.url === b.url &&
  a.host === b.host &&
  a.model === b.model &&
  sameModels(a.models, b.models);

/**
 * The settings as they are now, and the project as `reviewActive` and `taskCheckActive` ask them of
 * it (null once it is deleted).
 */
export interface SettingsNow {
  settings: StoredLlmSettings;
  project: { id: string; organizationId: string; scmConnectionId: string | null } | null;
}

/** What a stop check reads before each call: this one, and the task check's (step.ts). */
export async function settingsNow(db: Executor, projectId: string): Promise<SettingsNow> {
  const settings = await readLlmSettings(db);
  const [project] = await db
    .select({
      id: projects.id,
      organizationId: projects.organizationId,
      scmConnectionId: projects.scmConnectionId,
    })
    .from(projects)
    .where(eq(projects.id, projectId));
  return { settings, project: project ?? null };
}

/** A stopping job's row as the stop ladder reads it: a review run, or a task check of its own job. */
export interface StopRow {
  status: ReviewRunStatus | TaskCheckStatus;
  /** The branch's newest analysis. */
  newest: string | null;
  /** Whether the snapshot the job opened is still there. */
  snapshot: boolean;
}

/** What the stop ladder asks of the job it stops: what differs between the jobs is here. */
export interface StopTarget {
  analysisId: string;
  projectId: string;
  /** The job's row as it is now, while it is still this start of it; undefined once it is not. */
  row: () => Promise<StopRow | undefined>;
  /** Whether `now`, the provider the settings name now, is not the one the job began with (R10). */
  providerChanged: (now: ReviewProvider | null) => boolean;
}

/**
 * The stop ladder (K46), asked before every call to the provider and once more after the last, by
 * the review job (`stopCheck`) and by a task check's own job (`checkOnlyStop`, taskcheck/job.ts). In
 * order: the server is stopping; the job's row is no longer this start of it or no longer running,
 * or its analysis is no longer the branch's newest (superseded); review is no longer on for the
 * project (inactive, its reason); the provider is no longer the one the job began with (inactive,
 * `provider_changed`); the snapshot the job opened is gone (R16). The first that holds is kept in
 * `state` and answers every later ask, and the masker's signal is aborted with it. Answers whether
 * the job stops.
 */
export async function stopLadder(
  deps: Pick<ReviewJobDeps, 'db' | 'shutdown'>,
  target: StopTarget,
  controller: AbortController,
  state: StopState,
): Promise<boolean> {
  if (state.stop !== null) return true;
  if (deps.shutdown.aborted) {
    state.stop = { kind: 'shutdown' };
    controller.abort();
    return true;
  }
  const now = await target.row();
  if (now?.status !== 'running' || now.newest !== target.analysisId) {
    state.stop = { kind: 'superseded' };
  } else {
    const { settings, project } = await settingsNow(deps.db, target.projectId);
    const active = project === null ? null : reviewActive(settings, project);
    if (!active?.active) {
      state.stop = { kind: 'inactive', detail: active?.reason ?? 'project_deleted' };
    } else if (target.providerChanged(reviewProvider(settings))) {
      state.stop = { kind: 'inactive', detail: 'provider_changed' };
    } else if (!now.snapshot) {
      state.stop = { kind: 'snapshot_deleted' };
    }
  }
  if (state.stop !== null) controller.abort();
  return state.stop !== null;
}

/**
 * The review job's stop ladder (`stopLadder`), asked of its run: superseded also when the run was
 * ended and started again, and is another job's now; its provider is the one the run started with;
 * its snapshot is gone when the run's reference to it is null (the merge request was merged or
 * closed, which deletes its snapshots, R16). What the run reads of a snapshot that is gone is
 * nothing, and an outcome built on that is not stored.
 */
export function stopCheck(
  deps: ReviewJobDeps,
  running: Running,
  controller: AbortController,
  state: StopState,
): () => Promise<boolean> {
  const { db } = deps;
  const { run, provider } = running;
  const target: StopTarget = {
    analysisId: run.analysisId,
    projectId: run.projectId,
    row: async () => {
      const [now] = await db
        .select({
          status: reviewRuns.status,
          snapshotId: reviewRuns.snapshotId,
          newest: branches.lastAnalysisId,
        })
        .from(reviewRuns)
        .innerJoin(branches, eq(branches.id, reviewRuns.branchId))
        .where(and(eq(reviewRuns.id, run.id), startedAtIs(run.startedAt)));
      return now === undefined
        ? undefined
        : { status: now.status, newest: now.newest, snapshot: now.snapshotId !== null };
    },
    providerChanged: (now) => !sameProvider(now, provider),
  };
  return () => stopLadder(deps, target, controller, state);
}
