import type { BranchIssue, BranchIssuesResult } from '../protocol';
import type { Shown } from '../ui/folder-view';
import type { Row } from './rows';

type GroupBy = 'file' | 'severity';

const SEP = ' · ';
const MAX_LABEL = 200;

export const LOCAL_GROUP_KEY = '__local__';
const LOCAL_ID_PREFIX = 'local:';

/** One local-only diagnostic extracted from the editor's open files. */
export interface LocalDiagnosticEntry {
  docUri: string;
  path: string;
  ruleKey: string;
  engine: string;
  severity: BranchIssue['severity'];
  message: string;
  startLine: number;
  startColumn: number;
  endLine: number;
  endColumn: number;
  folderUri: string;
}

export function isLocalIssue(issue: BranchIssue): boolean {
  return issue.id.startsWith(LOCAL_ID_PREFIX);
}

const SEVERITY_LABEL: Record<string, string> = {
  blocker: 'Blocker',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

const SEVERITY_RANK: Record<string, number> = {
  blocker: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function severityRank(severity: string): number {
  return SEVERITY_RANK[severity] ?? 5;
}

function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

function compareLocalEntries(a: LocalDiagnosticEntry, b: LocalDiagnosticEntry): number {
  const sev = severityRank(a.severity) - severityRank(b.severity);
  if (sev !== 0) return sev;
  const pa = a.path.toLowerCase();
  const pb = b.path.toLowerCase();
  if (pa !== pb) return compareStrings(pa, pb);
  if (a.startLine !== b.startLine) return a.startLine - b.startLine;
  if (a.startColumn !== b.startColumn) return a.startColumn - b.startColumn;
  if (a.ruleKey !== b.ruleKey) return compareStrings(a.ruleKey, b.ruleKey);
  return compareStrings(a.message, b.message);
}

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

function toLocalBranchIssue(entry: LocalDiagnosticEntry, index: number): BranchIssue {
  return {
    id: `${LOCAL_ID_PREFIX}${entry.path}:${String(entry.startLine)}:${String(entry.startColumn)}:${entry.ruleKey}:${String(index)}`,
    ruleKey: entry.ruleKey,
    engine: entry.engine,
    severity: entry.severity,
    message: entry.message,
    path: entry.path,
    startLine: entry.startLine,
    startColumn: entry.startColumn,
    endLine: entry.endLine,
    endColumn: entry.endColumn,
    uri: entry.docUri,
  };
}

function localIssueRow(
  entry: LocalDiagnosticEntry,
  index: number,
  groupBy: GroupBy,
  includePath: boolean,
): Row {
  const i = toLocalBranchIssue(entry, index);
  const message = oneLine(i.message);
  const label = message.length > MAX_LABEL ? `${message.slice(0, MAX_LABEL - 1)}…` : message;
  const line = i.startLine === null ? '' : String(i.startLine);
  let description: string;
  if (includePath) {
    const loc = line === '' ? i.path : `${i.path}:${line}`;
    description =
      groupBy === 'severity' ? `${loc}${SEP}local` : `${loc}${SEP}${i.ruleKey}${SEP}local`;
  } else {
    const loc = line === '' ? i.ruleKey : `L${line}${SEP}${i.ruleKey}`;
    description = `${loc}${SEP}local`;
  }
  return {
    id: `issues.issue.${i.id}`,
    label,
    description,
    tooltip: `${message}\n${i.ruleKey}\n${i.engine} (local)`,
    icon: severityIcon(i.severity),
    command: { command: 'qualor.issue.open', arguments: [i] },
    contextValue: 'issue.local',
    data: i,
  };
}

/** Root rows when unbound/local-only: local diagnostics grouped by file or severity, expanded. */
export function localOnlyGroupRows(
  entries: readonly LocalDiagnosticEntry[],
  groupBy: GroupBy,
): Row[] {
  const sorted = [...entries].sort(compareLocalEntries);
  if (groupBy === 'severity') {
    const bySev = new Map<string, Row[]>();
    sorted.forEach((entry, index) => {
      const key = entry.severity;
      const list = bySev.get(key) ?? [];
      list.push(localIssueRow(entry, index, 'severity', true));
      bySev.set(key, list);
    });
    return [...bySev.entries()]
      .sort(([a], [b]) => severityRank(a) - severityRank(b))
      .map(([key, children]) => ({
        id: `issues.local.group.${key}`,
        label: SEVERITY_LABEL[key] ?? key,
        description: String(children.length),
        icon: severityIcon(key),
        collapsed: false,
        children,
      }));
  }

  const byFile = new Map<string, Row[]>();
  sorted.forEach((entry, index) => {
    const key = entry.path;
    const list = byFile.get(key) ?? [];
    list.push(localIssueRow(entry, index, 'file', false));
    byFile.set(key, list);
  });
  return [...byFile.entries()]
    .sort(([a], [b]) => compareStrings(a.toLowerCase(), b.toLowerCase()))
    .map(([key, children]) => {
      const slash = key.lastIndexOf('/');
      const dir = slash < 0 ? '' : key.slice(0, slash);
      return {
        id: `issues.local.group.${key}`,
        label: slash < 0 ? key : key.slice(slash + 1),
        description:
          dir === '' ? String(children.length) : `${dir}${SEP}${String(children.length)}`,
        icon: 'file',
        resourceUri: key,
        collapsed: false,
        children,
      };
    });
}

/** Top group prepended above server groups when connected and open files have local-only findings. */
export function connectedLocalGroupRow(entries: readonly LocalDiagnosticEntry[]): Row {
  const sorted = [...entries].sort(compareLocalEntries);
  const children = sorted.map((entry, index) => localIssueRow(entry, index, 'file', true));
  return {
    id: `issues.group.${LOCAL_GROUP_KEY}`,
    label: 'Local (open files)',
    description: String(children.length),
    icon: 'edit',
    collapsed: false,
    children,
  };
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

/** Badge when showing only local open-file findings (unbound or zero server issues). */
export function localIssuesBadge(
  localCount: number,
): { value: number; tooltip: string } | undefined {
  if (localCount <= 0) return undefined;
  const noun = localCount === 1 ? 'issue' : 'issues';
  return { value: localCount, tooltip: `${String(localCount)} local ${noun} in open files` };
}

/** Badge combining server branch total and local-only open-file findings. */
export function connectedIssuesBadge(
  serverTotal: number,
  localCount: number,
  branch: string,
  newCodeOnly: boolean,
): { value: number; tooltip: string } | undefined {
  const total = serverTotal + localCount;
  if (total <= 0) return undefined;
  if (localCount <= 0) return issuesBadge(serverTotal, branch, newCodeOnly);
  if (serverTotal <= 0) return localIssuesBadge(localCount);
  const noun = serverTotal === 1 ? 'issue' : 'issues';
  const where = newCodeOnly ? `in new code on ${branch}` : `on ${branch}`;
  return {
    value: total,
    tooltip: `${String(serverTotal)} open ${noun} ${where} (+${String(localCount)} local)`,
  };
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
