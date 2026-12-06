import { AZURE_PR_ID, type AzureWorkItemText } from '../scm/azure/client';
import { azureClientFor } from '../scm/azure/connections';
import type { ScmConnectionRow } from '../scm/connections';
import { ScmError } from '../scm/provider';
import {
  scmProblem,
  withSignal,
  type SourceProblem,
  type TaskSourcesDeps,
  type TaskSourcesFailure,
} from './types';

/** A linked work item's texts as Azure DevOps keeps them (HTML), and its web page. */
export interface AzureTaskItem extends AzureWorkItemText {
  url: string;
}

/** A pull request's text and its linked work items, as Azure DevOps answers them. */
export interface AzureRead {
  kind: 'read';
  title: string;
  /** The description; '' when it has none. */
  description: string;
  /** The name of the repository's project; null when the answer names none. */
  projectName: string | null;
  /** Every linked work item read, whichever project it is in. */
  items: AzureTaskItem[];
  problem: SourceProblem | null;
}

/**
 * The pull request `id` of the repository whose id is the project's ref, and the work items linked
 * to it. A failed read of the work items is the problem; a failed read of the pull request throws
 * its {@link ScmError}. Nothing is sent for an id that is no pull request's.
 */
export async function readAzure(
  connection: ScmConnectionRow,
  ref: string,
  id: string,
  deps: Pick<TaskSourcesDeps, 'scm' | 'scmRuntime' | 'signal'>,
): Promise<AzureRead | TaskSourcesFailure> {
  if (!AZURE_PR_ID.test(id)) return { kind: 'failed', code: 'merge_request_unreadable' };
  const found = azureClientFor(connection, withSignal(deps.scm, deps.signal), deps.scmRuntime);
  if ('problem' in found) return { kind: 'failed', code: 'no_connection' };
  const { client } = found;
  const pull = await client.pullRequest(ref, Number(id));
  let items: AzureTaskItem[] = [];
  let problem: SourceProblem | null = null;
  try {
    const ids = await client.pullRequestWorkItemIds(ref, Number(id));
    items = (await client.workItemTexts(ids)).map((item) => ({
      ...item,
      url: client.workItemWebUrl(item.projectName, item.id),
    }));
  } catch (err) {
    if (!(err instanceof ScmError)) throw err;
    problem = scmProblem('azure', err.reason);
  }
  return {
    kind: 'read',
    title: pull.title,
    description: pull.description ?? '',
    projectName: pull.projectName,
    items,
    problem,
  };
}
