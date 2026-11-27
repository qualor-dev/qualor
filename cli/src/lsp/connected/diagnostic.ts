import type { Severity } from '@qualor/shared';
import type { LocalFinding } from '../analyze-file';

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
