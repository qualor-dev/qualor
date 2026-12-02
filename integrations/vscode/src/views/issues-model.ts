import type { BranchIssue, BranchIssuesResult } from '../protocol';
import type { Shown } from '../ui/folder-view';
import type { Row } from './rows';

type GroupBy = 'file' | 'severity';

const SEP = ' · ';
const MAX_LABEL = 200;

const SEVERITY_LABEL: Record<string, string> = {
  blocker: 'Blocker',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

function severityIcon(severity: string): string {
  switch (severity) {
    case 'blocker':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    default:
      return 'info';
  }
}

/** The placeholder child that makes a group expandable; the view replaces it with the issues. */
export const LOADING_ROW = (id: string): Row => ({
  id,
  label: 'Loading…',
  icon: 'loading~spin',
});

const OPEN_ISSUES = { command: 'qualor.openInQualor', arguments: ['issues'] };

function fileGroup(key: string, count: number): Row {
  const slash = key.lastIndexOf('/');
  const dir = slash < 0 ? '' : key.slice(0, slash);
  return {
    id: `issues.group.${key}`,
    label: slash < 0 ? key : key.slice(slash + 1),
    description: dir === '' ? String(count) : `${dir}${SEP}${String(count)}`,
    icon: 'file',
    resourceUri: key,
    data: { group: key },
    children: [LOADING_ROW(`issues.loading.${key}`)],
  };
}

function severityGroup(key: string, count: number): Row {
  return {
    id: `issues.group.${key}`,
    label: SEVERITY_LABEL[key] ?? key,
    description: String(count),
    icon: severityIcon(key),
    data: { group: key },
    children: [LOADING_ROW(`issues.loading.${key}`)],
  };
}

/**
 * The roots of the Issues view: one row per group, then a link to the issues not listed; one row
 * that says so when the branch has no open issue.
 */
export function groupRows(
  r: Extract<BranchIssuesResult, { kind: 'groups' }>,
  groupBy: GroupBy,
  newCodeOnly = false,
): Row[] {
  if (r.total === 0) {
    const where = newCodeOnly ? 'in new code on this branch' : 'on this branch';
    return [{ id: 'issues.empty', label: `No open issues ${where}.`, icon: 'pass' }];
  }
  const rows = r.groups.map((g) =>
    groupBy === 'file' ? fileGroup(g.key, g.count) : severityGroup(g.key, g.count),
  );
  if (r.rest > 0) {
    rows.push({
      id: 'issues.rest',
      label: `${String(r.rest)} more ${r.rest === 1 ? 'issue' : 'issues'} in other files`,
      icon: 'link-external',
      command: OPEN_ISSUES,
    });
  }
  return rows;
}

function oneLine(message: string): string {
  return message.replace(/\s+/g, ' ').trim();
}

function issueRow(i: BranchIssue, groupBy: GroupBy, ai: boolean): Row {
  const message = oneLine(i.message);
  const label = message.length > MAX_LABEL ? `${message.slice(0, MAX_LABEL - 1)}…` : message;
  const line = i.startLine === null ? '' : String(i.startLine);
  let description: string;
  if (groupBy === 'file') {
    description = [line === '' ? '' : `L${line}`, i.ruleKey].filter((p) => p !== '').join(SEP);
  } else {
    description = line === '' ? i.path : `${i.path}:${line}`;
  }
  const trivy = i.engine === 'trivy' ? 'issue.trivy' : 'issue';
  return {
    id: `issues.issue.${i.id}`,
    label,
    description,
    tooltip: `${message}\n${i.ruleKey}\n${i.engine}`,
    icon: severityIcon(i.severity),
    command: { command: 'qualor.issue.open', arguments: [i] },
    contextValue: ai ? `${trivy}.ai` : trivy,
    data: i,
  };
}

/** The children of one group; `total` is the group's count, for a list cut short. */
export function issueRows(
  r: Extract<BranchIssuesResult, { kind: 'issues' }>,
  groupBy: GroupBy,
  total: number,
  ai: boolean,
  group = '',
): Row[] {
  const rows = r.issues.map((i) => issueRow(i, groupBy, ai));
  if (r.truncated) {
    rows.push({
      id: `issues.truncated.${group}`,
      label: `Showing the first ${String(r.issues.length)} of ${String(total)}`,
      icon: 'link-external',
      command: OPEN_ISSUES,
    });
  }
  return rows;
}

/** The count on the view's icon; none when the branch has no open issue. */
export function issuesBadge(
  total: number,
  branch: string,
  newCodeOnly: boolean,
): { value: number; tooltip: string } | undefined {
  if (total <= 0) return undefined;
  const noun = total === 1 ? 'issue' : 'issues';
  const where = newCodeOnly ? `in new code on ${branch}` : `on ${branch}`;
  return { value: total, tooltip: `${String(total)} open ${noun} ${where}` };
}

export type IssuesWelcome = 'signIn' | 'noBranch' | 'starting' | 'unavailable';

/**
 * Which welcome text the Issues view shows, or null for the rows. A gate of trust, confirmation or
 * folder is the Connection view's to explain.
 */
export function issuesWelcome(s: Shown): IssuesWelcome | null {
  if (s.gate === 'starting') return 'starting';
  if (s.gate === 'stopped' || s.gate === 'unavailable') return 'unavailable';
  if (s.gate !== null) return null;
  const b = s.binding;
  if (b === null) return 'signIn';
  if (b.state === 'local' || b.state === 'signedOut') return 'signIn';
  if (b.state === 'error' && b.project === null) return 'signIn';
  return b.project !== null && b.branch === null ? 'noBranch' : null;
}
