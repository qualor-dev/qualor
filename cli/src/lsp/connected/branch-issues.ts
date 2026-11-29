import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { SEVERITIES, type Severity } from '@qualor/shared';
import { staysInside } from '../../analyzers/binary';
import type { ConnectedApi, ServerIssue } from './api';
import type { BranchIssue, BranchIssuesParams, BranchIssuesResult } from './protocol';
import { failure } from './requests';

export interface BranchIssuesContext {
  branchId: string;
  origin: string;
  /** The workspace folder on disk. */
  folderPath: string;
  /** The repository root: the server's issue paths are relative to it. */
  root: string;
  signal: AbortSignal;
  /** Whether a file exists; the file system unless a test injects it. */
  exists?: (p: string) => boolean;
}

/** `startLine` ascending, issues without a line last; the sort is stable. */
const byLine = (a: ServerIssue, b: ServerIssue): number =>
  (a.startLine ?? Infinity) === (b.startLine ?? Infinity)
    ? 0
    : (a.startLine ?? Infinity) < (b.startLine ?? Infinity)
      ? -1
      : 1;

/**
 * The open issues of the bound branch: its groups (`group` null) or one group's issues, one page.
 * An abort rejects with an AbortError; every other failure is a result.
 */
export async function branchIssues(
  api: ConnectedApi,
  p: BranchIssuesParams,
  ctx: BranchIssuesContext,
): Promise<BranchIssuesResult> {
  try {
    return p.group === null ? await groups(api, p, ctx) : await issues(api, p, p.group, ctx);
  } catch (err) {
    if (ctx.signal.aborted || (err instanceof Error && err.name === 'AbortError')) throw err;
    return failure(err, ctx.origin);
  }
}

async function groups(
  api: ConnectedApi,
  p: BranchIssuesParams,
  ctx: BranchIssuesContext,
): Promise<BranchIssuesResult> {
  const s = await api.issueSummary(ctx.branchId, p.newCodeOnly, ctx.signal);
  const total = s.severities.reduce((n, g) => n + g.count, 0);
  if (p.groupBy === 'severity') {
    const list = SEVERITIES.flatMap((key) => {
      const count = s.severities.find((g) => g.key === key)?.count ?? 0;
      return count > 0 ? [{ key, count }] : [];
    });
    return { ok: true, kind: 'groups', branchId: ctx.branchId, total, groups: list, rest: 0 };
  }
  const list = s.paths
    .filter((g) => g.count > 0)
    .sort((a, b) => b.count - a.count || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  const listed = list.reduce((n, g) => n + g.count, 0);
  return {
    ok: true,
    kind: 'groups',
    branchId: ctx.branchId,
    total,
    groups: list,
    rest: Math.max(0, total - listed),
  };
}

async function issues(
  api: ConnectedApi,
  p: BranchIssuesParams,
  group: string,
  ctx: BranchIssuesContext,
): Promise<BranchIssuesResult> {
  const filter = p.groupBy === 'file' ? { path: group } : severityFilter(group);
  const page = await api.issuePage(ctx.branchId, filter, p.newCodeOnly, ctx.signal);
  // `path` is a prefix filter on the server: `src/a.tsx` comes back for `src/a.ts`.
  const kept = p.groupBy === 'file' ? page.issues.filter((i) => i.path === group) : page.issues;
  if (p.groupBy === 'file') kept.sort(byLine);
  const exists = ctx.exists ?? fs.existsSync;
  // The page is in path order, so the group's own rows come first: a page that ends on another
  // file sharing the prefix holds all of them.
  const truncated = page.truncated && (p.groupBy !== 'file' || page.issues.at(-1)?.path === group);
  return {
    ok: true,
    kind: 'issues',
    branchId: ctx.branchId,
    issues: kept.map((i) => toBranchIssue(i, ctx, exists)),
    truncated,
  };
}

function severityFilter(group: string): { severity: Severity } {
  const severity = SEVERITIES.find((s) => s === group);
  if (severity === undefined) throw new RangeError('unknown severity');
  return { severity };
}

function toBranchIssue(
  i: ServerIssue,
  ctx: BranchIssuesContext,
  exists: (p: string) => boolean,
): BranchIssue {
  const file = path.join(ctx.root, i.path);
  return {
    id: i.id,
    ruleKey: i.ruleKey,
    engine: i.engine,
    severity: i.severity,
    message: i.message,
    path: i.path,
    startLine: i.startLine,
    startColumn: i.startColumn,
    endLine: i.endLine,
    endColumn: i.endColumn,
    uri: staysInside(ctx.folderPath, file) && exists(file) ? pathToFileURL(file).href : null,
  };
}
