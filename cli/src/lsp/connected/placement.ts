import { contextHash, lineHash } from '@qualor/shared';
import type { ServerIssue } from './api';
import { PLACEMENT_WINDOW } from './limits';

export type Placement =
  { kind: 'placed'; startLine: number; endLine: number } | { kind: 'unplaced' };

const UNPLACED: Placement = { kind: 'unplaced' };

/** `lineHash` and `contextHash` of one text, each computed once per start and end line. */
export interface LineHashes {
  line(startLine: number, endLine: number): string;
  context(startLine: number, endLine: number): string;
}

/** Hashes of `lines` for one merge: issues that share candidate lines hash them once. */
export function lineHashes(lines: readonly string[]): LineHashes {
  const memo = (hash: typeof lineHash) => {
    const known = new Map<string, string>();
    return (startLine: number, endLine: number): string => {
      const key = `${startLine}:${endLine}`;
      let h = known.get(key);
      if (h === undefined) {
        h = hash(lines, startLine, endLine);
        known.set(key, h);
      }
      return h;
    };
  };
  return { line: memo(lineHash), context: memo(contextHash) };
}

/**
 * Places a server issue, found on the text the server analysed, on the editor's current text.
 * `lines` is `splitSourceLines(buffer)`, so CRLF, a BOM and mixed endings hash as at analysis
 * time. Missing hashes or start line (0.16-0.17 servers) mean unplaced. `hashes` are of `lines`.
 */
export function placeIssue(
  issue: Pick<ServerIssue, 'startLine' | 'endLine' | 'lineHash' | 'contextHash'>,
  lines: readonly string[],
  hashes: LineHashes = lineHashes(lines),
): Placement {
  const s = issue.startLine;
  if (s === null || issue.lineHash === null || issue.contextHash === null) return UNPLACED;
  const span = Math.max(0, (issue.endLine ?? s) - s);
  const at = (c: number, withContext: boolean): Placement | null => {
    if (c < 1 || c + span > lines.length) return null;
    if (hashes.line(c, c + span) !== issue.lineHash) return null;
    if (withContext && hashes.context(c, c + span) !== issue.contextHash) return null;
    return { kind: 'placed', startLine: c, endLine: c + span };
  };
  const same = at(s, false);
  if (same) return same;
  for (let d = 1; d <= PLACEMENT_WINDOW; d++) {
    const found = at(s + d, true) ?? at(s - d, true);
    if (found) return found;
  }
  return UNPLACED;
}
