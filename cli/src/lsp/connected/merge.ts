import { duplicatePrimaries, governingLanguage, type DedupeItem } from '@qualor/shared';
import type { AnalyzeFileResult, LocalEngine, LocalFinding } from '../analyze-file';
import type { ServerIssue } from './api';
import { shownFromLocal, type ShownFinding } from './diagnostic';
import { placeIssue } from './placement';
import { ruleSetting, type ProfileLookup } from './profile';

/** The engines that ran on this text: inScope, a timing recorded, not skipped. A null result: none. */
export function enginesRun(r: AnalyzeFileResult | null): ReadonlySet<LocalEngine> {
  const out = new Set<LocalEngine>();
  if (r === null || !r.inScope) return out;
  const skipped = new Set<string>(r.skipped.map((s) => s.engine));
  for (const e of Object.keys(r.timingsMs) as LocalEngine[]) {
    if (!skipped.has(e)) out.add(e);
  }
  return out;
}

export interface MergeInput {
  relPath: string;
  lines: readonly string[];
  /** DiagnosticsInput.local: null = not analysed locally (no engines, out of scope, pending). */
  result: AnalyzeFileResult | null;
  /** null: not loaded yet; local findings pass through, the profile still applies. */
  issues: readonly ServerIssue[] | null;
  /** null: not loaded yet, no filtering this round. */
  profiles: ProfileLookup | null;
  tier: 'full' | 'limited';
  /** The branch's lastAnalyzedAt, for the stale note. */
  analysisDate: string | null;
}

const staleNote = (date: string): string =>
  ` (from the analysis of ${date}; the line may have changed)`;

function matchIssue(
  f: LocalFinding,
  issues: readonly ServerIssue[],
  used: ReadonlySet<ServerIssue>,
  lines: readonly string[],
  tier: 'full' | 'limited',
): ServerIssue | null {
  const loc = f.finding.location;
  if (loc === null) return null;
  const free = issues.filter((i) => !used.has(i));
  const byPrint = free.find((i) => i.fingerprint !== null && i.fingerprint === f.fingerprint);
  if (byPrint) return byPrint;
  if (tier === 'limited') {
    return free.find((i) => i.ruleKey === f.ruleKey && i.startLine === loc.startLine) ?? null;
  }
  return (
    free.find((i) => {
      if (i.ruleKey !== f.ruleKey || i.lineHash !== f.finding.lineHash) return false;
      const p = placeIssue(i, lines);
      return p.kind === 'placed' && p.startLine === loc.startLine;
    }) ?? null
  );
}

function localAllowed(f: LocalFinding, i: MergeInput): ShownFinding | null {
  const shown = shownFromLocal(f);
  const language = governingLanguage(f.finding.engineId, i.result?.file?.language ?? null);
  const view = i.profiles?.(language) ?? null;
  if (view === null) return shown;
  const setting = ruleSetting(view, f.ruleKey);
  if (!setting.active) return null;
  const kind = i.result?.file?.kind;
  if (setting.scope !== null && setting.scope !== 'all' && setting.scope !== kind) return null;
  shown.severity = setting.severityOverride ?? f.severity;
  return shown;
}

function serverOnly(issue: ServerIssue, i: MergeInput): ShownFinding {
  const base = {
    ruleKey: issue.ruleKey,
    engine: issue.engine,
    message: issue.message,
    severity: issue.severity,
    helpUri: null,
    origin: 'server' as const,
    issueId: issue.id,
    local: null,
    cwe: issue.cwe,
  };
  const withColumns = (startLine: number, endLine: number | null): ShownFinding['location'] => {
    const location: ShownFinding['location'] = { startLine };
    if (issue.startColumn !== null) location.startColumn = issue.startColumn;
    if (endLine !== null) location.endLine = endLine;
    if (issue.endColumn !== null) location.endColumn = issue.endColumn;
    return location;
  };
  if (issue.startLine === null) return { ...base, location: { startLine: 1 } };
  const placed = i.tier === 'full' ? placeIssue(issue, i.lines) : { kind: 'unplaced' as const };
  if (placed.kind === 'placed') {
    return { ...base, location: withColumns(placed.startLine, placed.endLine) };
  }
  const last = Math.max(1, i.lines.length);
  const clamp = (n: number): number => Math.min(last, Math.max(1, n));
  const start = clamp(issue.startLine);
  return {
    ...base,
    location: withColumns(start, issue.endLine === null ? null : clamp(issue.endLine)),
    stale: true,
    message: i.analysisDate === null ? issue.message : issue.message + staleNote(i.analysisDate),
  };
}

export function mergeFile(i: MergeInput): ShownFinding[] {
  const issues = (i.issues ?? []).filter((x) => x.path === i.relPath);
  const used = new Set<ServerIssue>();
  const items: ShownFinding[] = [];

  for (const f of i.result?.findings ?? []) {
    const match = matchIssue(f, issues, used, i.lines, i.tier);
    if (match === null) {
      const shown = localAllowed(f, i);
      if (shown) items.push(shown);
      continue;
    }
    used.add(match);
    if (match.status !== 'open') continue;
    items.push({
      ...shownFromLocal(f),
      severity: match.severity,
      origin: 'both',
      issueId: match.id,
      cwe: [...new Set([...f.cwe, ...match.cwe])],
    });
  }

  const ran = enginesRun(i.result);
  for (const issue of issues) {
    if (used.has(issue) || issue.status !== 'open') continue;
    if ((ran as ReadonlySet<string>).has(issue.engine)) continue;
    items.push(serverOnly(issue, i));
  }

  const dedupe: DedupeItem[] = items.map((it, n) => ({
    id: it.issueId ?? `local:${n}`,
    engineId: it.engine,
    ruleKey: it.ruleKey,
    cwe: it.cwe,
    path: i.relPath,
    startLine: it.location.startLine,
  }));
  const primaries = duplicatePrimaries(dedupe);
  return items
    .filter((_, n) => primaries.get(dedupe[n]?.id ?? '') === null)
    .sort(
      (a, b) =>
        a.location.startLine - b.location.startLine ||
        (a.location.startColumn ?? 0) - (b.location.startColumn ?? 0),
    );
}
