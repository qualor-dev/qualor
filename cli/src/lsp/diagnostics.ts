import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { Severity } from '@qualor/shared';
import {
  DiagnosticSeverity,
  type Diagnostic,
  type DiagnosticRelatedInformation,
  type Position,
  type Range,
} from 'vscode-languageserver';
import { TextDocument } from 'vscode-languageserver-textdocument';
import { z } from 'zod';
import type { LocalFinding } from './analyze-file';
import { relPathOf } from './folders';
import type { DiagnosticsInput } from './host';

/** Contracts C6: what a diagnostic's `data` holds and what a client echoes back in a code action request. */
export interface QualorDiagnosticData {
  ruleKey: string;
  engine: string;
  origin: 'local' | 'server' | 'both';
  issueId?: string;
  stale?: boolean;
  folderUri: string;
}

export const qualorDiagnosticDataSchema: z.ZodType<QualorDiagnosticData> = z
  .object({
    ruleKey: z.string(),
    engine: z.string(),
    origin: z.enum(['local', 'server', 'both']),
    issueId: z.string().optional(),
    stale: z.boolean().optional(),
    folderUri: z.string(),
  })
  .strict();

export function lspSeverity(s: Severity): DiagnosticSeverity {
  switch (s) {
    case 'blocker':
    case 'high':
      return DiagnosticSeverity.Error;
    case 'medium':
      return DiagnosticSeverity.Warning;
    case 'low':
      return DiagnosticSeverity.Information;
    default:
      return DiagnosticSeverity.Hint;
  }
}

/** Report line/column (1-based, UTF-16 units) to an LSP position. */
export interface LineIndex {
  position(line: number, column: number): Position;
}

/**
 * Lines are those of the report (`\r?\n`, as splitSourceLines); positions come from
 * TextDocument.positionAt, which also breaks on a lone CR as the LSP does. A column past the end of
 * a line's content (its terminator excluded) is clamped to that end; a line past the last is clamped
 * to the last.
 */
export function lineIndex(text: string): LineIndex {
  // The text as the client sent it: a leading U+FEFF counts as one character, as TextDocument counts it.
  const starts = [0];
  const ends: number[] = [];
  for (const m of text.matchAll(/\r?\n/g)) {
    ends.push(m.index);
    starts.push(m.index + m[0].length);
  }
  ends.push(text.length);
  const doc = TextDocument.create('file:///index', 'plaintext', 0, text);
  return {
    position(line, column) {
      const i = Math.min(Math.max(line, 1), starts.length) - 1;
      const start = starts[i] ?? 0;
      const end = Math.max(ends[i] ?? text.length, start);
      const offset = Math.min(start + Math.max(column - 1, 0), end);
      return doc.positionAt(offset);
    },
  };
}

interface ReportRange {
  startLine: number;
  startColumn?: number;
  endLine?: number;
  endColumn?: number;
}

/** Report ranges are inclusive at both ends (report-format section 1); no column means the whole line(s). */
export function reportRangeToLsp(index: LineIndex, loc: ReportRange): Range {
  const endLine = loc.endLine ?? loc.startLine;
  return {
    start: index.position(loc.startLine, loc.startColumn ?? 1),
    end: index.position(endLine, loc.endColumn === undefined ? Infinity : loc.endColumn + 1),
  };
}

/** A range in a file whose text is not at hand: no upper clamp, never below 0. */
function rawRange(loc: ReportRange): Range {
  const endLine = loc.endLine ?? loc.startLine;
  const start = {
    line: Math.max(loc.startLine - 1, 0),
    character: Math.max((loc.startColumn ?? 1) - 1, 0),
  };
  const end = {
    line: Math.max(endLine - 1, 0),
    character: Math.max(loc.endColumn ?? (loc.startColumn === undefined ? 0 : start.character), 0),
  };
  return { start, end };
}

/**
 * './src/a.ts' and 'src//a.ts' name 'src/a.ts'; on win32 so does 'src\a.ts'. Elsewhere a backslash
 * is a character of the file name and stays.
 */
export function normalRelPath(p: string, platform: NodeJS.Platform = process.platform): string {
  const n = path.posix.normalize(platform === 'win32' ? p.replaceAll('\\', '/') : p);
  return n.startsWith('./') ? n.slice(2) : n;
}

export function httpHref(helpUri: string | null): string | null {
  if (helpUri === null) return null;
  try {
    const url = new URL(helpUri);
    return url.protocol === 'http:' || url.protocol === 'https:' ? helpUri : null;
  } catch {
    return null;
  }
}

export function toDiagnostic(
  f: LocalFinding,
  ctx: { index: LineIndex; documentUri: string; folderUri: string; root: string; relPath: string },
): Diagnostic {
  const loc = f.finding.location;
  const href = httpHref(f.helpUri);
  const related: DiagnosticRelatedInformation[] = [];
  for (const s of f.finding.secondaryLocations ?? []) {
    let uri: string;
    let range: Range;
    if (normalRelPath(s.path) === ctx.relPath) {
      uri = ctx.documentUri;
      range = reportRangeToLsp(ctx.index, s);
    } else {
      const abs = path.join(ctx.root, s.path);
      if (relPathOf(ctx.root, abs) === null) continue;
      try {
        uri = pathToFileURL(abs).href;
      } catch {
        continue;
      }
      range = rawRange(s);
    }
    related.push({ location: { uri, range }, message: s.message ?? '' });
  }
  const data: QualorDiagnosticData = {
    ruleKey: f.ruleKey,
    engine: f.finding.engineId,
    origin: 'local',
    folderUri: ctx.folderUri,
  };
  return {
    range:
      loc === null
        ? { start: { line: 0, character: 0 }, end: { line: 0, character: 0 } }
        : reportRangeToLsp(ctx.index, loc),
    severity: lspSeverity(f.severity),
    code: f.ruleKey,
    ...(href === null ? {} : { codeDescription: { href } }),
    source: 'Qualor',
    message: f.finding.message,
    ...(related.length > 0 ? { relatedInformation: related } : {}),
    data,
  };
}

export function localDiagnostics(input: DiagnosticsInput): Diagnostic[] {
  if (input.local === null) return [];
  const ctx = {
    index: lineIndex(input.text),
    documentUri: input.document.uri,
    folderUri: input.folder.uri,
    root: input.folder.root,
    relPath: input.document.relPath,
  };
  return input.local.findings.map((f) => toDiagnostic(f, ctx));
}
