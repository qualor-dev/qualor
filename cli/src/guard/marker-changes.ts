import { addedAtHead, mapBaseLine, removedAtBase } from './git';
import { addedMarkers, ALLOW, narrowings, normalized, type Marker } from './suppressions';
import type { Hunk } from './types';

/** One side of a changed file: its text and its markers. */
export interface MarkerSide {
  text: string;
  markers: readonly Marker[];
}

/** The line a marker hides, 0 when no line below holds code, and that line's code. */
export interface Covered {
  line: number;
  code: string;
}

/** What a change does to the markers of one file (Rulings PF20, PF29, PF47). */
export interface MarkerChanges {
  /** Head markers the base does not account for, nor covers in place: "adds". */
  added: Marker[];
  /** Markers that hide one line, kept in place over code the change edits: "edits a line". */
  edited: Marker[];
  /** Markers that hide one line, taken off one line and put over other code: "moves". */
  moved: Marker[];
  /** Base markers the head does not account for. */
  lost: Marker[];
}

/**
 * Ruling PF47: which line a marker that hides one line hides, as its tool's documentation says.
 * - `own`: its own line.
 * - `code`: its own line, only after code there. Alone on a line it reaches a block or the file.
 * - `statement`: as `code`, after a statement that opens no block (coverage.py).
 * - `next`: the next line that holds code.
 * - `either`: its own line after code, else the next line that holds code.
 */
type LineReach = 'own' | 'code' | 'statement' | 'next' | 'either';

/** The markers that hide one line, by the start of their text. Every other marker hides more. */
const LINE_SCOPED: ReadonlyArray<readonly [RegExp, LineReach]> = [
  [/^noqa(?!\w)/i, 'own'],
  [/^(?:NOSONAR|NOPMD|NOLINT)(?!\w)/, 'own'],
  [/^(?:eslint|stylelint)-disable-line(?![\w-])/, 'own'],
  [/^@phpstan-ignore-line(?![\w-])/, 'own'],
  [/^swiftlint: ?disable:this(?![\w-])/, 'own'],
  [/^(?:nosec|nolint)(?!\w)/, 'code'],
  [/^type: ?ignore(?!\w)/, 'code'],
  [/^rubocop: ?(?:disable|todo)(?![\w-])/, 'code'],
  [/^pragma[: ]? ?no ?cover/i, 'statement'],
  [/^(?:eslint|stylelint)-disable-next-line(?![\w-])/, 'next'],
  [/^NOLINTNEXTLINE(?!\w)/, 'next'],
  [/^@ts-(?:ignore|expect-error)(?![\w-])/, 'next'],
  [/^@phpstan-ignore-next-line(?![\w-])/, 'next'],
  [/^swiftlint: ?disable:next(?![\w-])/, 'next'],
  [/^(?:nosemgrep|ast-grep-ignore|cppcheck-suppress|@phpstan-ignore)(?![\w-])/, 'either'],
];

/** How a marker hides one line; null when it hides more, or sits in code (an annotation). */
function lineReach(marker: Marker): LineReach | null {
  if (marker.kind !== 'comment' && marker.kind !== 'line') return null;
  if (marker.text === ALLOW) return 'own';
  return LINE_SCOPED.find(([start]) => start.test(marker.text))?.[1] ?? null;
}

/** The closer right after a marker: no code. */
const CLOSER_AFTER = /^\s*(?:\*+\/|-->)/;
/** Code that starts a comment: the line holds no code. */
const COMMENT_START = /^(?:\/\/|\/\*|<!--|--(?:\s|$)|#(?:\s|$)|\*(?:\s|\/|$))/;
const CLOSER = /\*\/|-->/;

const holdsCode = (code: string): boolean => code !== '' && !COMMENT_START.test(code);

/** The length of the comment opener that ends `text`: `//`, `/*`, `/**`, `<!--`, `#`, `--`; or 0. */
function openerAtEnd(text: string): number {
  for (const opener of ['<!--', '--', '#']) if (text.endsWith(opener)) return opener.length;
  let at = text.length;
  while (at > 0 && text.charAt(at - 1) === '*') at--;
  if (at < text.length && text.charAt(at - 1) === '/') return text.length - at + 1;
  at = text.length;
  while (at > 0 && text.charAt(at - 1) === '/') at--;
  return text.length - at >= 2 ? text.length - at : 0;
}

/**
 * The text before a marker without the comment opener right before it, and the blanks after the
 * opener. A `#` glued to the marker goes with it, as in Go's `// #nosec`.
 */
function withoutOpener(gap: string): string {
  const glued = gap.endsWith('#') ? gap.slice(0, -1) : gap;
  const rest = glued.trimEnd();
  const opener = openerAtEnd(rest);
  return opener > 0 ? rest.slice(0, rest.length - opener) : glued;
}

/** Where a marker starts on its line, from the text before it; undefined when that is not known. */
function columnOf(marker: Marker): number | undefined {
  const before = marker.before;
  return before === undefined ? undefined : before.length - before.lastIndexOf('\n') - 1;
}

interface Point {
  line: number;
  column: number;
}

/**
 * Where a marker's text ends in the rows, walked from its start: a blank in the text stands for a
 * run of blanks, line breaks included. Undefined when the rows do not hold the text there.
 */
function textEnd(rows: readonly string[], start: Point, text: string): Point | undefined {
  let row = start.line - 1;
  let column = start.column;
  // By UTF-16 code unit, as the rows are indexed.
  for (const char of text.split('')) {
    if (char === ' ') {
      const from = { row, column };
      for (;;) {
        const current = rows[row] ?? '';
        if (column < current.length && /\s/.test(current.charAt(column))) column++;
        else if (column >= current.length && row + 1 < rows.length) {
          row++;
          column = 0;
        } else break;
      }
      if (row === from.row && column === from.column) return undefined;
    } else if (rows[row]?.charAt(column) === char) column++;
    else return undefined;
  }
  return { line: row + 1, column };
}

/**
 * A row's code: the row without its markers, the comment opener right before each and the closer
 * right after each, blanks collapsed. `spans` are the columns each marker starting there covers.
 */
function codeOf(row: string, spans: ReadonlyArray<readonly [number, number]>): string {
  const pieces: string[] = [];
  let at = 0;
  for (const [start, end] of [...spans].sort((a, b) => a[0] - b[0])) {
    if (start < at) continue;
    pieces.push(withoutOpener(row.slice(at, start)));
    at = end + (CLOSER_AFTER.exec(row.slice(end))?.[0].length ?? 0);
  }
  pieces.push(row.slice(at));
  return normalized(pieces.join(' '));
}

/** Whether the comment around a marker is a block comment still open where the marker starts. */
function insideBlock(before: string): boolean {
  const opener = Math.max(before.lastIndexOf('/*'), before.lastIndexOf('<!--'));
  if (opener === -1 || opener < before.lastIndexOf('//')) return false;
  return Math.max(before.lastIndexOf('*/'), before.lastIndexOf('-->')) < opener;
}

/**
 * The last line of the comment that holds a marker: where its text ends, or the closer below it.
 * A marker whose place is not known sits in a block comment opened above (Ruling PF44): its
 * comment ends at the first closer from its line on.
 */
function commentEnd(rows: readonly string[], marker: Marker, end: Point | undefined): number {
  const closerFrom = (line: number): number => {
    for (let at = line; at <= rows.length; at++) if (CLOSER.test(rows[at - 1] ?? '')) return at;
    return 0;
  };
  if (end === undefined) return closerFrom(marker.line) || marker.line;
  const rest = rows[end.line - 1]?.slice(end.column) ?? '';
  if (rest.trim() !== '' || !insideBlock(marker.before ?? '')) return end.line;
  return closerFrom(end.line + 1) || end.line;
}

/** The first line after `line` that holds code: not blank, not a `//` comment. 0 when none. */
function nextCodeLine(rows: readonly string[], line: number): number {
  for (let at = line + 1; at <= rows.length; at++) {
    const row = (rows[at - 1] ?? '').trim();
    if (row !== '' && !row.startsWith('//')) return at;
  }
  return 0;
}

/**
 * Ruling PF47: the markers of a side that hide one line, each with that line and its code. A
 * marker on a line hides its own line. A next-line marker hides the next line that holds code
 * after its comment ends, past blank lines and `//` comments, as TypeScript reads `@ts-ignore`.
 */
export function lineScopes(side: MarkerSide): Map<Marker, Covered> {
  const covered = new Map<Marker, Covered>();
  const scoped = side.markers.flatMap((marker) => {
    const reach = lineReach(marker);
    return reach === null ? [] : [{ marker, reach }];
  });
  if (scoped.length === 0) return covered;

  const rows = side.text.split(/\r?\n/);
  // The columns each marker of a known place covers on its first line, and where its text ends.
  const spans = new Map<number, [number, number][]>();
  const ends = new Map<Marker, Point>();
  for (const marker of side.markers) {
    const column = columnOf(marker);
    if (column === undefined) continue;
    const end = textEnd(rows, { line: marker.line, column }, marker.text);
    if (end === undefined) continue;
    ends.set(marker, end);
    const last = end.line === marker.line ? end.column : (rows[marker.line - 1] ?? '').length;
    spans.set(marker.line, [...(spans.get(marker.line) ?? []), [column, last]]);
  }
  const codes = new Map<number, string>();
  const code = (line: number): string => {
    const known = codes.get(line);
    if (known !== undefined) return known;
    const found = codeOf(rows[line - 1] ?? '', spans.get(line) ?? []);
    codes.set(line, found);
    return found;
  };

  for (const { marker, reach } of scoped) {
    const own = code(marker.line);
    // A marker without a place sits in a block comment opened above (Ruling PF44): no code before.
    const onCode = ends.has(marker) && holdsCode(own);
    const opensBlock = own.endsWith(':') || own.startsWith('@');
    if (
      reach === 'own' ||
      (onCode && (reach === 'code' || reach === 'either')) ||
      (onCode && reach === 'statement' && !opensBlock)
    ) {
      covered.set(marker, { line: marker.line, code: own });
    } else if (reach === 'next' || reach === 'either') {
      const line = nextCodeLine(rows, commentEnd(rows, marker, ends.get(marker)));
      covered.set(marker, { line, code: line === 0 ? '' : code(line) });
    }
  }
  return covered;
}

/**
 * Whether a base and a head marker sit in the same place: the base line unchanged and landing on
 * the head line, or both lines in one block of changed lines (a hunk).
 */
function samePlace(base: Marker, head: Marker, hunks: readonly Hunk[]): boolean {
  const hunk = hunks.find((h) => base.line >= h.oldStart && base.line < h.oldStart + h.oldCount);
  if (hunk !== undefined) {
    return head.line >= hunk.newStart && head.line < hunk.newStart + hunk.newCount;
  }
  return !addedAtHead(hunks, head.line) && mapBaseLine(hunks, base.line) === head.line;
}

/**
 * Ruling PF47: what a change does to a file's markers. Of the markers that hide one line:
 * 1. One over the same code at the head is shifted, wherever it sits: nothing happened to it.
 * 2. Of the rest, a base and a head marker with the same text in the same place are edited, paired
 *    in line order.
 * 3. A head marker left that the base accounts for by its text (Ruling PF20) is moved.
 * Every other marker compares by its text. One the base does not account for is added, unless a
 * removed marker covers it in place (Rulings PF29 to PF38). A covered marker that hides one line is
 * edited when the code of its line changed. Without hunks no place is known, so nothing is edited.
 */
export function markerChanges(
  base: MarkerSide,
  head: MarkerSide,
  hunks?: readonly Hunk[],
): MarkerChanges {
  const was = lineScopes(base);
  const now = lineScopes(head);
  const byLine = (a: Marker, b: Marker) => a.line - b.line;
  const removed = (m: Marker) => hunks !== undefined && removedAtBase(hunks, m.line);
  const gained = (m: Marker) => hunks !== undefined && addedAtHead(hunks, m.line);
  // Markers on unchanged lines pair first, so the ones left sit on lines the change wrote.
  const bases = [...base.markers]
    .sort(byLine)
    .sort((a, b) => Number(removed(a)) - Number(removed(b)));
  const heads = [...head.markers]
    .sort(byLine)
    .sort((a, b) => Number(gained(a)) - Number(gained(b)));
  const done = new Set<Marker>();

  // 1. Shifted: the same text over the same code.
  const queues = new Map<string, { markers: Marker[]; next: number }>();
  for (const marker of bases) {
    const covered = was.get(marker);
    if (covered === undefined) continue;
    // Neither a text nor a code holds a line break.
    const key = `${marker.text}\n${covered.code}`;
    const queue = queues.get(key);
    if (queue === undefined) queues.set(key, { markers: [marker], next: 0 });
    else queue.markers.push(marker);
  }
  for (const marker of heads) {
    const covered = now.get(marker);
    if (covered === undefined) continue;
    const queue = queues.get(`${marker.text}\n${covered.code}`);
    const match = queue?.markers[queue.next];
    if (queue === undefined || match === undefined) continue;
    queue.next++;
    done.add(match).add(marker);
  }

  // 2. Edited: kept in place over other code.
  const edited: Marker[] = [];
  if (hunks !== undefined) {
    const used = new Set<Marker>();
    const kept = bases.filter((m) => was.has(m) && !done.has(m)).sort(byLine);
    for (const marker of heads.filter((m) => now.has(m) && !done.has(m)).sort(byLine)) {
      const match = kept.find(
        (m) => !used.has(m) && m.text === marker.text && samePlace(m, marker, hunks),
      );
      if (match === undefined) continue;
      used.add(match);
      done.add(match).add(marker);
      edited.push(marker);
    }
  }

  // 3. Moved, and every other marker by its text.
  const restBase = bases.filter((m) => !done.has(m));
  const restHead = heads.filter((m) => !done.has(m));
  const unpaired = addedMarkers(restBase, restHead, hunks && ((l) => addedAtHead(hunks, l)));
  const lost = addedMarkers(restHead, restBase, hunks && ((l) => removedAtBase(hunks, l)));
  const fresh = new Set(unpaired);
  const moved = restHead.filter((m) => now.has(m) && !fresh.has(m)).sort(byLine);
  const covers =
    hunks === undefined ? new Map<Marker, Marker>() : narrowings(unpaired, lost, hunks);
  for (const [marker, old] of covers) {
    const after = now.get(marker);
    const before = was.get(old);
    if ((after !== undefined || before !== undefined) && after?.code !== before?.code) {
      edited.push(marker);
    }
  }
  return {
    added: unpaired.filter((m) => !covers.has(m)),
    edited: edited.sort(byLine),
    moved,
    lost,
  };
}

/**
 * Whether the hunks of a file can change what `markerChanges` finds without them: it moves a
 * marker that hides one line (Ruling PF47), or it adds a marker whose text the base holds (Ruling
 * PF20) or beside a marker the base loses, which may be one marker edited (Ruling PF29).
 */
export function diffMatters(found: MarkerChanges, base: readonly Marker[]): boolean {
  if (found.moved.length > 0) return true;
  if (found.added.length === 0) return false;
  const texts = new Set(base.map((m) => m.text));
  return found.lost.length > 0 || found.added.some((m) => texts.has(m.text));
}
