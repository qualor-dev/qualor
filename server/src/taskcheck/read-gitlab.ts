import { gitlabClientFor, type ScmConnectionRow } from '../scm/connections';
import { GITLAB_MR_IID, type GitLabClosingIssue, type GitLabProject } from '../scm/gitlab/client';
import { ScmError } from '../scm/provider';
import {
  scmProblem,
  withSignal,
  type SourceProblem,
  type TaskSourcesDeps,
  type TaskSourcesFailure,
} from './types';

/** A merge request's text and the issues it closes, as GitLab answers them. */
export interface GitLabRead {
  kind: 'read';
  title: string;
  /** The description; '' when it has none. */
  description: string;
  /** The merge request's project (`project_id`). */
  projectId: number;
  /** Every entry of "List issues that close on merge": GitLab issues and an external tracker's keys. */
  issues: GitLabClosingIssue[];
  /**
   * The project shows its issues to fewer people than its merge requests, or does not say (or its
   * read failed): an issue of the project that is not confidential is then not read.
   */
  issuesNarrower: boolean;
  problem: SourceProblem | null;
}

/**
 * The merge request `iid` of the project `ref` and the issues it closes. A failed read of the
 * issues is the problem; a failed read of the merge request throws its {@link ScmError}. Nothing is
 * sent for an id that is no merge request's.
 */
export async function readGitLab(
  connection: ScmConnectionRow,
  ref: string,
  iid: string,
  deps: Pick<TaskSourcesDeps, 'scm' | 'signal'>,
): Promise<GitLabRead | TaskSourcesFailure> {
  if (!GITLAB_MR_IID.test(iid)) return { kind: 'failed', code: 'merge_request_unreadable' };
  const found = gitlabClientFor(connection, withSignal(deps.scm, deps.signal));
  if ('problem' in found) return { kind: 'failed', code: 'no_connection' };
  const { client } = found;
  const mergeRequest = await client.mergeRequest(ref, iid);
  let issues: GitLabClosingIssue[] = [];
  let problem: SourceProblem | null = null;
  try {
    issues = await client.closesIssues(ref, iid);
  } catch (err) {
    if (!(err instanceof ScmError)) throw err;
    problem = scmProblem('gitlab', err.reason);
  }
  let issuesNarrower = false;
  if (issues.some((issue) => ownOpenIssue(issue, mergeRequest.project_id))) {
    try {
      issuesNarrower = isNarrower(await client.project(ref));
    } catch (err) {
      if (!(err instanceof ScmError)) throw err;
      problem = scmProblem('gitlab', err.reason);
      issuesNarrower = true;
    }
  }
  return {
    kind: 'read',
    title: mergeRequest.title,
    description: mergeRequest.description ?? '',
    projectId: mergeRequest.project_id,
    issues,
    issuesNarrower,
    problem,
  };
}

/** An issue of the merge request's own project that is not confidential. */
function ownOpenIssue(issue: GitLabClosingIssue, projectId: number): boolean {
  const gitlabIssue = issue.kind === 'gitlab'; // provider-guard: a closing issue's tag, not the SCM provider
  return gitlabIssue && issue.projectId === projectId && !issue.confidential;
}

/**
 * Who may see a feature, as a rank: 0 nobody (`disabled`), 1 the project's members (`private`), and
 * for `enabled` the project's own audience: members of a private project, signed-in users of an
 * internal one, anybody for a public one. Undefined when a value is missing or unknown.
 */
function audience(level: string | undefined, visibility: string | undefined): number | undefined {
  if (level === 'disabled') return 0;
  if (level === 'private') return 1;
  if (level !== 'enabled') return undefined;
  switch (visibility) {
    case 'private':
      return 1;
    case 'internal':
      return 2;
    case 'public':
      return 3;
    default:
      return undefined;
  }
}

/**
 * The project's issues are seen by fewer people than its merge requests. Two equal access levels
 * never are; a value that is missing or unknown counts as narrower, so the task is not read.
 */
function isNarrower(
  project: Pick<
    GitLabProject,
    'visibility' | 'issues_access_level' | 'merge_requests_access_level'
  >,
): boolean {
  const issues = project.issues_access_level;
  const mergeRequests = project.merge_requests_access_level;
  if (issues !== undefined && issues === mergeRequests) return false;
  const issuesAudience = audience(issues, project.visibility);
  const mergeRequestsAudience = audience(mergeRequests, project.visibility);
  if (issuesAudience === undefined || mergeRequestsAudience === undefined) return true;
  return issuesAudience < mergeRequestsAudience;
}
