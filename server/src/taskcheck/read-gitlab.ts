import { gitlabClientFor, type ScmConnectionRow } from '../scm/connections';
import { GITLAB_MR_IID, type GitLabClosingIssue } from '../scm/gitlab/client';
import { ScmError } from '../scm/provider';
import {
  scmProblem,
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
  deps: Pick<TaskSourcesDeps, 'scm'>,
): Promise<GitLabRead | TaskSourcesFailure> {
  if (!GITLAB_MR_IID.test(iid)) return { kind: 'failed', code: 'merge_request_unreadable' };
  const found = gitlabClientFor(connection, deps.scm);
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
  return {
    kind: 'read',
    title: mergeRequest.title,
    description: mergeRequest.description ?? '',
    projectId: mergeRequest.project_id,
    issues,
    problem,
  };
}
