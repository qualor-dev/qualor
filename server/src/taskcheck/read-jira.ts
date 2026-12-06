import type { Executor } from '../db/client';
import { JiraError, type JiraClient, type JiraIssueText } from '../jira/client';
import { connectionOf, jiraClientFor, type JiraDeps } from '../jira/connection';
import type { NotReadReason } from './types';

/** The organisation's Jira connection as the task reads use it. */
export interface JiraReader {
  client: JiraClient;
  /** Where an issue's page is: `<siteUrl>/browse/<key>`. */
  siteUrl: string;
}

/**
 * The organisation's Jira connection, or null when there is none to use: no connection, or one
 * whose token no longer decrypts or whose address the rules no longer allow.
 */
export async function jiraReader(
  db: Executor,
  organizationId: string,
  deps: JiraDeps,
): Promise<JiraReader | null> {
  const row = await connectionOf(db, organizationId);
  if (row === null) return null;
  const found = jiraClientFor(row, deps);
  return 'problem' in found ? null : { client: found.client, siteUrl: row.siteUrl };
}

/** A Jira key's issue as Jira answers it (its key and project now), or why it was not read. */
export type JiraReading =
  | { kind: 'read'; issue: JiraIssueText; url: string }
  | {
      kind: 'failed';
      reason: Extract<NotReadReason, 'not_found' | 'no_permission' | 'timeout' | 'unavailable'>;
    };

/** One issue by key. Whose project it is in is for the caller to check. */
export async function readJiraIssue(reader: JiraReader, key: string): Promise<JiraReading> {
  try {
    const issue = await reader.client.issueText(key);
    const url = `${reader.siteUrl}/browse/${encodeURIComponent(issue.key)}`;
    return { kind: 'read', issue, url };
  } catch (err) {
    if (!(err instanceof JiraError)) throw err;
    switch (err.code) {
      case 'not_found':
        return { kind: 'failed', reason: 'not_found' };
      case 'permission_missing':
        return { kind: 'failed', reason: 'no_permission' };
      case 'timeout':
        return { kind: 'failed', reason: 'timeout' };
      default:
        return { kind: 'failed', reason: 'unavailable' };
    }
  }
}
