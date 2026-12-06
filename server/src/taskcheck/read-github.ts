import type { ScmConnectionRow } from '../scm/connections';
import { GITHUB_PR_NUMBER, type GitHubClosingIssue } from '../scm/github/client';
import { githubClientFor } from '../scm/github/connections';
import { parseRepoRef } from '../scm/github/url';
import { ScmError } from '../scm/provider';
import {
  scmProblem,
  withSignal,
  type SourceProblem,
  type TaskSourcesDeps,
  type TaskSourcesFailure,
} from './types';

/** `closingIssuesReferences(first: 10)`: the most closing issues read of one pull request. */
export const CLOSING_ISSUES_READ = 10;

/** A pull request's text and the issues it closes, as GitHub answers them. */
export interface GitHubRead {
  kind: 'read';
  title: string;
  /** The pull request's body; '' when it has none. */
  description: string;
  /** The database id of the pull request's repository as the closing issues' answer names it. */
  repositoryId: number | null;
  /** Every closing issue read, whichever repository it is in. */
  issues: GitHubClosingIssue[];
  problem: SourceProblem | null;
}

/**
 * The pull request `number` of the repository `ref` and the issues it closes, read with a token of
 * its own that may only read (`useRepository(…, { taskRead: true })`). An App installed before the
 * guide asked for Issues: read has its token refused (a 422): the problem is then `no_permission`,
 * and the pull request's text is read with the decoration's token, which never asks for Issues.
 * A failed read of the closing issues is the problem too. A failed read of the pull request throws
 * its {@link ScmError}. Nothing is sent for an id that is no pull request's.
 */
export async function readGitHub(
  connection: ScmConnectionRow,
  ref: string,
  number: string,
  deps: Pick<TaskSourcesDeps, 'scm' | 'scmRuntime' | 'signal'>,
): Promise<GitHubRead | TaskSourcesFailure> {
  const repository = parseRepoRef(ref);
  if (repository === null || !GITHUB_PR_NUMBER.test(number)) {
    return { kind: 'failed', code: 'merge_request_unreadable' };
  }
  const found = githubClientFor(connection, withSignal(deps.scm, deps.signal), deps.scmRuntime);
  if ('problem' in found) return { kind: 'failed', code: 'no_connection' };
  const { client } = found;
  let problem: SourceProblem | null = null;
  try {
    await client.useRepository(repository, { taskRead: true });
  } catch (err) {
    const refused =
      err instanceof ScmError && err.status === 422 && err.reason === 'permission_missing';
    if (!refused) throw err;
    problem = { source: 'github', reason: 'no_permission' };
    await client.useRepository(repository);
  }
  const pull = await client.pullRequest(number);
  let closing: { repositoryId: number | null; issues: GitHubClosingIssue[] } = {
    repositoryId: null,
    issues: [],
  };
  if (problem === null) {
    try {
      closing = await client.closingIssues(number, CLOSING_ISSUES_READ);
    } catch (err) {
      if (!(err instanceof ScmError)) throw err;
      problem = scmProblem('github', err.reason);
    }
  }
  return {
    kind: 'read',
    title: pull.title,
    description: pull.body ?? '',
    repositoryId: closing.repositoryId,
    issues: closing.issues,
    problem,
  };
}
