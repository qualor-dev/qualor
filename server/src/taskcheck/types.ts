import type { Executor } from '../db/client';
import type { JiraDeps } from '../jira/connection';
import type { MaskResult } from '../review/masker';
import type { ScmDeps } from '../scm/connections';
import type { ScmErrorReason } from '../scm/provider';
import type { ScmRuntime } from '../scm/runtime';

/** At most this many tasks are read for one merge request; the others are named `over_limit`. */
export const MAX_TASKS = 3;

/**
 * At most this many Jira keys of one merge request are candidates, in the order they are found;
 * the others are left out without a name, as a provider's links past its first page are (S25).
 */
export const MAX_JIRA_KEYS = 20;

export const TASK_SOURCE_KINDS = ['github', 'gitlab', 'azure', 'jira'] as const;
export type TaskSourceKind = (typeof TASK_SOURCE_KINDS)[number];

/** A task read under the access rules (design §7.2): its texts masked and cut. */
export interface ReadTask {
  source: TaskSourceKind;
  /** '#12' (GitHub, GitLab, Azure DevOps) or 'PROJ-412' (Jira, the key Jira gives it now). */
  key: string;
  /** Masked, at most 255 characters. */
  title: string;
  /** The task's web page. */
  url: string;
  /** The masked body, at most 12 000 characters. */
  text: string;
  /** The title or the body was cut. */
  cut: boolean;
  /** Hex sha256 of `${title}\n${text}`. */
  sha256: string;
}

export const NOT_READ_REASONS = [
  'outside_repository',
  'confidential',
  /** The task's own visibility is narrower than the merge request's (Jira security level, GitLab issues access). */
  'restricted',
  'jira_not_allowed',
  'no_jira_connection',
  'over_limit',
  'no_permission',
  'not_found',
  'timeout',
  'unavailable',
] as const;
export type NotReadReason = (typeof NOT_READ_REASONS)[number];

/** A linked task that was not read, named by its key only: never by its title. */
export interface NotReadTask {
  source: TaskSourceKind;
  key: string;
  reason: NotReadReason;
}

export const SOURCE_PROBLEM_REASONS = [
  'no_permission',
  'timeout',
  'unavailable',
  'unsupported',
  'no_jira_connection',
] as const;

/** Why a source's linked tasks could not be read at all. */
export interface SourceProblem {
  source: TaskSourceKind;
  reason: (typeof SOURCE_PROBLEM_REASONS)[number];
}

/** The merge request's own title and description, masked and cut; '' when empty. */
export interface MergeRequestText {
  title: string;
  description: string;
  cut: boolean;
}

export type TaskSources =
  | {
      kind: 'read';
      mergeRequest: MergeRequestText;
      tasks: ReadTask[];
      notRead: NotReadTask[];
      problems: SourceProblem[];
    }
  | { kind: 'failed'; code: 'no_connection' | 'merge_request_unreadable' | 'masking_failed' };

/** A read that failed as a whole. */
export type TaskSourcesFailure = Extract<TaskSources, { kind: 'failed' }>;

export interface TaskTarget {
  organizationId: string;
  projectId: string;
  /** The merge request's id on its provider: the branch's name (an iid, a number, an id). */
  mergeRequestId: string;
  /** `branches.mr_source_branch`; null when unknown. */
  sourceBranch: string | null;
}

export interface TaskSourcesDeps {
  db: Executor;
  scm: ScmDeps;
  scmRuntime: Pick<ScmRuntime, 'githubTokens' | 'githubPacer' | 'azureTokens'>;
  jira: JiraDeps;
  /** The Jira projects ticked in the Task check settings; empty: none. */
  allowedJiraProjects: readonly { id: string; key: string }[];
  /** The review job's masker. */
  mask(text: string): Promise<MaskResult>;
  /** The review job's signal: every SCM client the read builds gives up its requests when it aborts. */
  signal?: AbortSignal;
}

/**
 * A provider's failed linked-task call as its source's problem (ruling S13): a permission it lacks,
 * a time-out, a GraphQL field an older GitHub Enterprise Server lacks; anything else: unavailable.
 */
export function scmProblem(source: TaskSourceKind, reason: ScmErrorReason): SourceProblem {
  switch (reason) {
    case 'permission_missing':
      return { source, reason: 'no_permission' };
    case 'timeout':
      return { source, reason: 'timeout' };
    case 'unsupported':
      return { source, reason: 'unsupported' };
    default:
      return { source, reason: 'unavailable' };
  }
}

/** The connection dependencies with the job's signal given to every client built from them. */
export function withSignal(scm: ScmDeps, signal: AbortSignal | undefined): ScmDeps {
  if (!signal) return scm;
  return {
    ...scm,
    clientOptions: { ...scm.clientOptions, signal },
    githubClientOptions: { ...scm.githubClientOptions, signal },
    azureClientOptions: { ...scm.azureClientOptions, signal },
  };
}
