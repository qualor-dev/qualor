import { folderKey } from '../folders';
import type { BranchIssue } from '../protocol';
import { trimTrailingSlashes } from '../trim-slashes';
import type { LocalDiagnosticEntry } from './issues-model';

/** Minimal diagnostic shape matching both vscode.Diagnostic (with ProtocolDiagnostic.data) and test fixtures. */
export interface RawDiagnostic {
  source?: string;
  severity?: number;
  code?: string | number | { value: string | number };
  message: string;
  range: {
    start: { line: number; character: number };
    end: { line: number; character: number };
  };
  data?: unknown;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null
    ? (value as Record<string, unknown>)
    : undefined;
}

function codeString(code: RawDiagnostic['code']): string {
  if (typeof code === 'string') return code;
  if (typeof code === 'number') return String(code);
  const rec = asRecord(code);
  if (rec !== undefined && (typeof rec.value === 'string' || typeof rec.value === 'number')) {
    return String(rec.value);
  }
  return '';
}

function mapSeverity(severity: number | undefined): BranchIssue['severity'] {
  switch (severity) {
    case 0:
      return 'high';
    case 1:
      return 'medium';
    case 2:
      return 'low';
    case 3:
      return 'info';
    default:
      return 'low';
  }
}

function fileUriPath(uri: string): string | null {
  const m = /^file:(?:\/\/([^/]*))?(\/.*)?$/i.exec(uri);
  if (!m) return null;
  let p = m[2] ?? '/';
  try {
    p = decodeURIComponent(p);
  } catch {
    // Keep the raw path when an escape is malformed.
  }
  return p;
}

function relativePathOf(docUri: string, folderUri: string, platform: NodeJS.Platform): string {
  const docPath = fileUriPath(docUri);
  const rawFolderPath = fileUriPath(folderUri);
  if (docPath !== null && rawFolderPath !== null) {
    const folderPath =
      rawFolderPath.length > 1 ? trimTrailingSlashes(rawFolderPath) || '/' : rawFolderPath;
    const prefix = folderPath === '/' ? '/' : `${folderPath}/`;
    const matches =
      platform === 'win32'
        ? docPath.slice(0, prefix.length).toLowerCase() === prefix.toLowerCase()
        : docPath.startsWith(prefix);
    if (matches) {
      return docPath.slice(prefix.length).replace(/\\/g, '/');
    }
  }
  if (docPath !== null) {
    const trimmed = docPath.replace(/^\/+/, '');
    return trimmed === '' ? docUri : trimmed;
  }
  return docUri;
}

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === 'string' && value !== '' ? value : undefined;
}

function toLocalEntry(
  docUri: string,
  diag: RawDiagnostic,
  folderUri: string,
  targetKey: string,
  targetPrefix: string,
  platform: NodeJS.Platform,
): LocalDiagnosticEntry | null {
  if (diag.source !== 'Qualor') return null;
  const data = asRecord(diag.data);
  const origin = typeof data?.origin === 'string' ? data.origin : undefined;
  if (origin !== undefined && origin !== 'local') return null;

  const diagFolderUri = nonEmptyString(data?.folderUri);
  if (diagFolderUri !== undefined) {
    if (folderKey(diagFolderUri, platform) !== targetKey) return null;
  } else {
    const docKey = folderKey(docUri, platform);
    if (docKey !== targetKey && !docKey.startsWith(targetPrefix)) return null;
  }

  const effectiveFolderUri = diagFolderUri ?? folderUri;
  const ruleKey = nonEmptyString(data?.ruleKey) ?? (codeString(diag.code) || 'qualor');
  const engine = nonEmptyString(data?.engine) ?? 'qualor';

  const startLine = Math.max(1, diag.range.start.line + 1);
  const startColumn = Math.max(1, diag.range.start.character + 1);
  const endLine = Math.max(startLine, diag.range.end.line + 1);
  const endColumn =
    endLine === startLine
      ? Math.max(startColumn, diag.range.end.character)
      : Math.max(0, diag.range.end.character);

  return {
    docUri,
    path: relativePathOf(docUri, effectiveFolderUri, platform),
    ruleKey,
    engine,
    severity: mapSeverity(diag.severity),
    message: diag.message,
    startLine,
    startColumn,
    endLine,
    endColumn,
    folderUri: effectiveFolderUri,
  };
}

/**
 * Extracts open-file Qualor diagnostics that exist only locally (`origin === 'local'` or unset)
 * and belong to `folderUri`. Excludes `'server'` and `'both'` diagnostics to avoid duplicating
 * server-side findings in the Issues view.
 */
export function extractLocalDiagnostics(
  entries: ReadonlyArray<readonly [string, readonly RawDiagnostic[]]>,
  folderUri: string | undefined,
  platform: NodeJS.Platform = process.platform,
): LocalDiagnosticEntry[] {
  if (folderUri === undefined) return [];
  const targetKey = folderKey(folderUri, platform);
  const targetPrefix = targetKey.endsWith('/') ? targetKey : `${targetKey}/`;
  const result: LocalDiagnosticEntry[] = [];

  for (const [docUri, diagnostics] of entries) {
    for (const diag of diagnostics) {
      const entry = toLocalEntry(docUri, diag, folderUri, targetKey, targetPrefix, platform);
      if (entry !== null) result.push(entry);
    }
  }

  return result;
}
