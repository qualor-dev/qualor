import type { CodeActionAt } from '../protocol';

/** The scheme of the fixed text the diff shows on the right. */
export const FIX_SCHEME = 'qualor-fix';

/** How much of the explanation the review prompt shows. */
const SHORT_EXPLANATION_CHARS = 300;

/** A line as the server sent it: without a trailing \r. */
function bare(line: string): string {
  return line.endsWith('\r') ? line.slice(0, -1) : line;
}

/** 0-based line where `original` starts in `lines` (each compared without a trailing \r), the occurrence nearest `nearLine` (the earlier on a tie), or null. */
export function locateFix(
  lines: readonly string[],
  original: readonly string[],
  nearLine: number,
): number | null {
  if (original.length === 0) return null;
  const wanted = original.map(bare);
  let best: number | null = null;
  for (let start = 0; start + wanted.length <= lines.length; start++) {
    // Starts only get farther from here on.
    if (best !== null && start - nearLine > Math.abs(best - nearLine)) break;
    if (!wanted.every((line, i) => bare(lines[start + i] ?? '') === line)) continue;
    if (best === null || Math.abs(start - nearLine) < Math.abs(best - nearLine)) best = start;
  }
  return best;
}

/** The text with `count` lines from `start` replaced by `replacement`, joined with `eol`. */
export function applyLines(
  text: string,
  start: number,
  count: number,
  replacement: readonly string[],
  eol: '\n' | '\r\n',
): string {
  // A text that ends with a line break splits into a last '', which stays last.
  const lines = text.split(/\r?\n/);
  lines.splice(start, count, ...replacement);
  return lines.join(eol);
}

export interface LineEdit {
  start: { line: number; character: number };
  end: { line: number; character: number };
  text: string;
}

/**
 * The editor edit that changes a document as applyLines changes its text. `lines` are the
 * document's lines without line breaks (a last '' when it ends with one). The edit spans only the
 * replaced lines; an empty replacement also removes one line break, so no blank line is left.
 */
export function fixEdit(
  lines: readonly string[],
  start: number,
  count: number,
  replacement: readonly string[],
  eol: '\n' | '\r\n',
): LineEdit {
  const last = start + count - 1;
  const endOf = (line: number): { line: number; character: number } => ({
    line,
    character: (lines[line] ?? '').length,
  });
  if (replacement.length > 0) {
    return { start: { line: start, character: 0 }, end: endOf(last), text: replacement.join(eol) };
  }
  if (last + 1 < lines.length) {
    return {
      start: { line: start, character: 0 },
      end: { line: last + 1, character: 0 },
      text: '',
    };
  }
  if (start > 0) return { start: endOf(start - 1), end: endOf(last), text: '' };
  return { start: { line: 0, character: 0 }, end: endOf(last), text: '' };
}

/** The explanation on one line, cut to 300 characters at a word boundary, with `…` when cut. */
export function shortExplanation(explanation: string): string {
  const text = explanation.replace(/\s+/g, ' ').trim();
  if (text.length <= SHORT_EXPLANATION_CHARS) return text;
  // The character after the limit tells whether the cut falls between two words.
  const space = text.slice(0, SHORT_EXPLANATION_CHARS + 1).lastIndexOf(' ');
  let cut = space > 0 ? text.slice(0, space) : text.slice(0, SHORT_EXPLANATION_CHARS);
  // No half of a surrogate pair at the end of a hard cut.
  if (/[\uD800-\uDBFF]$/.test(cut)) cut = cut.slice(0, -1);
  return `${cut}…`;
}

/** Whether a command argument is C7's `{ uri, line }`, the line a 0-based line number. */
export function isCodeActionAt(value: unknown): value is CodeActionAt {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.uri === 'string' &&
    typeof v.line === 'number' &&
    Number.isSafeInteger(v.line) &&
    v.line >= 0
  );
}
