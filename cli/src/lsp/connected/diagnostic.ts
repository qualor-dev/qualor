import { ruleHelpUri, type Severity } from '@qualor/shared';
import { CodeActionKind, type CodeAction, type Diagnostic } from 'vscode-languageserver';
import type { LocalFinding } from '../analyze-file';
import {
  httpHref,
  lspSeverity,
  reportRangeToLsp,
  toDiagnostic,
  type QualorDiagnosticData,
} from '../diagnostics';

export interface ShownFinding {
  ruleKey: string;
  engine: string;
  message: string;
  severity: Severity;
  /** 1-based, inclusive, on the current text. */
  location: { startLine: number; startColumn?: number; endLine?: number; endColumn?: number };
  helpUri: string | null;
  origin: 'local' | 'server' | 'both';
  issueId?: string;
  stale?: boolean;
  /** The local finding behind a 'local' or 'both' item (plan 3's toDiagnostic converts it); null for 'server'. */
  local: LocalFinding | null;
  cwe: readonly number[];
}

export function shownFromLocal(f: LocalFinding): ShownFinding {
  const loc = f.finding.location;
  const location: ShownFinding['location'] = { startLine: loc?.startLine ?? 1 };
  if (loc?.startColumn !== undefined) location.startColumn = loc.startColumn;
  if (loc?.endLine !== undefined) location.endLine = loc.endLine;
  if (loc?.endColumn !== undefined) location.endColumn = loc.endColumn;
  return {
    ruleKey: f.ruleKey,
    engine: f.finding.engineId,
    message: f.finding.message,
    severity: f.severity,
    location,
    helpUri: f.helpUri,
    origin: 'local',
    local: f,
    cwe: f.cwe,
  };
}

export type DiagnosticContext = Parameters<typeof toDiagnostic>[1];

/** Contracts C6 through plan 3's single conversion; a server-only item has no related information. */
export function shownToDiagnostic(s: ShownFinding, ctx: DiagnosticContext): Diagnostic {
  const tail = {
    ...(s.issueId === undefined ? {} : { issueId: s.issueId }),
    ...(s.stale === true ? { stale: true } : {}),
  };
  if (s.local !== null) {
    const d = toDiagnostic(s.local, ctx);
    const data: QualorDiagnosticData = {
      ...(d.data as QualorDiagnosticData),
      origin: s.origin,
      ...tail,
    };
    return { ...d, severity: lspSeverity(s.severity), data };
  }
  const href = httpHref(s.helpUri ?? ruleHelpUri(s.ruleKey, null));
  const data: QualorDiagnosticData = {
    ruleKey: s.ruleKey,
    engine: s.engine,
    origin: s.origin,
    ...tail,
    folderUri: ctx.folderUri,
  };
  return {
    range: reportRangeToLsp(ctx.index, s.location),
    severity: lspSeverity(s.severity),
    code: s.ruleKey,
    ...(href === null ? {} : { codeDescription: { href } }),
    source: 'Qualor',
    message: s.message,
    data,
  };
}

function action(title: string, command: string, data: QualorDiagnosticData): CodeAction {
  return { title, kind: CodeActionKind.QuickFix, command: { title, command, arguments: [data] } };
}

/**
 * Contracts C7 server actions. Trivy's transitions need a reason the 0.18 client does not collect,
 * so false positive and won't fix are not offered for it; explain is offered whenever AI is available.
 */
export function serverActions(data: QualorDiagnosticData, aiAvailable: boolean): CodeAction[] {
  if (data.issueId === undefined) return [];
  const actions: CodeAction[] = [];
  if (data.engine !== 'trivy') {
    actions.push(action('Qualor: Mark as false positive', 'qualor.markFalsePositive', data));
    actions.push(action("Qualor: Mark as won't fix", 'qualor.markWontFix', data));
  }
  if (aiAvailable) actions.push(action('Qualor: Explain with AI', 'qualor.explain', data));
  return actions;
}
