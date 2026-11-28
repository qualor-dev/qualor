import {
  duplicatePrimaries,
  governingLanguage,
  matchFindings,
  type DedupeItem,
  type Quality,
  type Trackable,
} from '@qualor/shared';
import type { AnalyzeFileResult, LocalEngine, LocalFinding } from '../analyze-file';
import type { ServerIssue } from './api';
import { shownFromLocal, type ShownFinding } from './diagnostic';
import { lineHashes, placeIssue, type LineHashes } from './placement';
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

/**
 * Whether a local engine that ran on this text answers for the server's issue: its engine, except
 * that the engine `qualor` is two local engines, its security rules (`qualor`) and its code
 * quality rules (`quality`), told apart by the issue's quality.
 */
function localCovers(ran: ReadonlySet<LocalEngine>, issue: ServerIssue): boolean {
  if (issue.engine === 'qualor')
    return ran.has(
      issue.quality === undefined || issue.quality === 'security' ? 'qualor' : 'quality',
    );
  return (ran as ReadonlySet<string>).has(issue.engine);
}

export interface MergeInput {
  relPath: string;
  lines: readonly string[];
  /**
   * DiagnosticsInput.local. Null: not analysed locally (an invalid qualor.yml, every engine switched
   * off, a failed run, or a run still pending). No engines and out of scope give a result: no
   * engine ran, which `enginesRun` reads as an empty set.
   */
  result: AnalyzeFileResult | null;
  /** null: not loaded yet; local findings pass through, the profile still applies. */
  issues: readonly ServerIssue[] | null;
  /** null: not loaded yet, no filtering this round. */
  profiles: ProfileLookup | null;
  tier: 'full' | 'limited';
  /** The branch's lastAnalyzedAt (ISO); its date part goes into the stale note. */
  analysisDate: string | null;
}

const staleNote = (date: string): string =>
  ` (from the analysis of ${date}; the line may have changed)`;

const trackable = (
  relPath: string,
  t: {
    ruleKey: string;
    lineHash: string;
    contextHash: string;
    line: number;
    column: number | null;
    message: string;
  },
): Trackable => ({ ...t, path: relPath, closed: false });

/**
 * Pairs local findings with the file's issues as the server's tracking does (data-model.md §5.2,
 * `matchFindings`). An issue without hashes (a 0.16-0.17 server) cannot be a Trackable: it pairs
 * by rule and start line with a still unpaired finding, as on a limited server.
 * Returns issue by finding index.
 */
function pairLocals(
  locals: readonly LocalFinding[],
  issues: readonly ServerIssue[],
  relPath: string,
): Map<number, ServerIssue> {
  const out = new Map<number, ServerIssue>();
  const findings: Trackable[] = [];
  const findingAt: number[] = [];
  locals.forEach((f, n) => {
    const loc = f.finding.location;
    if (loc === null) return;
    findingAt.push(n);
    findings.push(
      trackable(relPath, {
        ruleKey: f.ruleKey,
        lineHash: f.finding.lineHash,
        contextHash: f.finding.contextHash,
        line: loc.startLine,
        column: loc.startColumn ?? null,
        message: f.finding.message,
      }),
    );
  });
  const hashed: ServerIssue[] = [];
  const candidates: Trackable[] = [];
  const hashless: ServerIssue[] = [];
  for (const i of issues) {
    if (i.lineHash === null || i.contextHash === null || i.startLine === null) hashless.push(i);
    else {
      hashed.push(i);
      candidates.push(
        trackable(relPath, {
          ruleKey: i.ruleKey,
          lineHash: i.lineHash,
          contextHash: i.contextHash,
          line: i.startLine,
          column: i.startColumn,
          message: i.message,
        }),
      );
    }
  }
  for (const [fi, ci] of matchFindings(findings, candidates)) {
    const at = findingAt[fi];
    const issue = hashed[ci];
    if (at !== undefined && issue) out.set(at, issue);
  }
  const taken = new Set(out.values());
  locals.forEach((f, n) => {
    const line = f.finding.location?.startLine;
    if (out.has(n) || line === undefined) return;
    const m = hashless.find(
      (i) => !taken.has(i) && i.ruleKey === f.ruleKey && i.startLine === line,
    );
    if (m) {
      out.set(n, m);
      taken.add(m);
    }
  });
  return out;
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

function serverOnly(issue: ServerIssue, i: MergeInput, hashes: LineHashes): ShownFinding {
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
  const placed =
    i.tier === 'full' ? placeIssue(issue, i.lines, hashes) : { kind: 'unplaced' as const };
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
    message:
      i.analysisDate === null
        ? issue.message
        : issue.message + staleNote(i.analysisDate.slice(0, 10)),
  };
}

interface Candidate {
  item: ShownFinding;
  /** The server issue's status; 'open' for a local-only or server-only item shown as is. */
  status: ServerIssue['status'];
  /** The start line the server's dedupe groups by: null for an issue without one. */
  dedupeLine: number | null;
  /** The rule's quality, which ranks a qualor quality issue below the incumbent engine's in dedupe. */
  quality: Quality | undefined;
}

export function mergeFile(i: MergeInput): ShownFinding[] {
  const issues = (i.issues ?? []).filter((x) => x.path === i.relPath);
  const locals = i.result?.findings ?? [];
  const pairs = pairLocals(locals, issues, i.relPath);
  const used = new Set<ServerIssue>(pairs.values());
  const cands: Candidate[] = [];

  locals.forEach((f, n) => {
    const match = pairs.get(n);
    if (match === undefined) {
      const shown = localAllowed(f, i);
      if (shown)
        cands.push({
          item: shown,
          status: 'open',
          dedupeLine: shown.location.startLine,
          quality: f.quality,
        });
      return;
    }
    const item: ShownFinding = {
      ...shownFromLocal(f),
      severity: match.severity,
      origin: 'both',
      issueId: match.id,
      cwe: [...new Set([...f.cwe, ...match.cwe])],
    };
    cands.push({
      item,
      status: match.status,
      dedupeLine: item.location.startLine,
      quality: f.quality,
    });
  });

  const ran = enginesRun(i.result);
  // Issues that share candidate lines (a long generated line, issues that moved) hash them once.
  const hashes = lineHashes(i.lines);
  for (const issue of issues) {
    if (used.has(issue) || localCovers(ran, issue)) continue;
    const item = serverOnly(issue, i, hashes);
    // The dedupe line is the line the item is shown at (placed, or the clamped original when
    // stale), as for local items; an issue with no start line stays ungrouped, as on the server.
    cands.push({
      item,
      status: issue.status,
      dedupeLine: issue.startLine === null ? null : item.location.startLine,
      quality: issue.quality,
    });
  }

  // Duplicates are decided over every candidate, a closed verdict included, as the server does;
  // then a verdict hides its item, and a duplicate is never shown on its own.
  const dedupe: DedupeItem[] = cands.map((c, n) => ({
    id: c.item.issueId ?? `local:${n}`,
    engineId: c.item.engine,
    ruleKey: c.item.ruleKey,
    ...(c.quality === undefined ? {} : { quality: c.quality }),
    cwe: c.item.cwe,
    path: i.relPath,
    startLine: c.dedupeLine,
  }));
  const primaries = duplicatePrimaries(dedupe);
  return cands
    .filter((c, n) => c.status === 'open' && primaries.get(dedupe[n]?.id ?? '') === null)
    .map((c) => c.item)
    .sort(
      (a, b) =>
        a.location.startLine - b.location.startLine ||
        (a.location.startColumn ?? 0) - (b.location.startColumn ?? 0),
    );
}
