import { addedMarkers, ALLOW, narrowings, normalized, type Marker } from './suppressions';
import type { Hunk } from './types';

/** One side of a changed file: its text and its markers. */
export interface MarkerSide {
  text: string;
  markers: readonly Marker[];
}

/**
 * The line a marker hides, 0 when no line below holds code, and that line's code: with its blanks
 * collapsed, and as it is compared, which is as written but for the blanks at its end (Ruling V48).
 */
export interface Covered {
  line: number;
  code: string;
  compared: string;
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
  let at = { row: start.line - 1, column: start.column };
  // By UTF-16 code unit, as the rows are indexed.
  for (const char of text.split('')) {
    if (char === ' ') {
      const moved = skipBlanks(rows, at);
      if (moved.row === at.row && moved.column === at.column) return undefined;
      at = moved;
    } else if (rows[at.row]?.charAt(at.column) === char)
      at = { row: at.row, column: at.column + 1 };
    else return undefined;
  }
  return { line: at.row + 1, column: at.column };
}

/** The place after the run of blanks at `from`, line breaks included. */
function skipBlanks(
  rows: readonly string[],
  from: { row: number; column: number },
): { row: number; column: number } {
  let { row, column } = from;
  for (;;) {
    const current = rows[row] ?? '';
    if (column < current.length && /\s/.test(current.charAt(column))) column++;
    else if (column >= current.length && row + 1 < rows.length) {
      row++;
      column = 0;
    } else return { row, column };
  }
}

/**
 * A row's code: the row without its markers, the comment opener right before each and the closer
 * right after each. `spans` are the columns each marker starting there covers.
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
  return pieces.join(' ');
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

/** A line's code: blanks collapsed, and as it is compared. */
type LineCode = Omit<Covered, 'line'>;
const NO_CODE: LineCode = { code: '', compared: '' };

/**
 * The columns each marker of a known place covers on its first line (by line), and where its text
 * ends.
 */
function markerPlaces(
  rows: readonly string[],
  markers: readonly Marker[],
): { spans: Map<number, [number, number][]>; ends: Map<Marker, Point> } {
  const spans = new Map<number, [number, number][]>();
  const ends = new Map<Marker, Point>();
  for (const marker of markers) {
    const column = columnOf(marker);
    if (column === undefined) continue;
    const end = textEnd(rows, { line: marker.line, column }, marker.text);
    if (end === undefined) continue;
    ends.set(marker, end);
    const last = end.line === marker.line ? end.column : (rows[marker.line - 1] ?? '').length;
    spans.set(marker.line, [...(spans.get(marker.line) ?? []), [column, last]]);
  }
  return { spans, ends };
}

/** Whether a marker of this reach hides the line it stands on, given what that line holds. */
function hidesOwnLine(reach: LineReach, onCode: boolean, opensBlock: boolean): boolean {
  if (reach === 'own') return true;
  if (!onCode) return false;
  return reach === 'code' || reach === 'either' || (reach === 'statement' && !opensBlock);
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
  const { spans, ends } = markerPlaces(rows, side.markers);
  const codes = new Map<number, LineCode>();
  const code = (line: number): LineCode => {
    const known = codes.get(line);
    if (known !== undefined) return known;
    const raw = codeOf(rows[line - 1] ?? '', spans.get(line) ?? []);
    // Ruling V48: code compares as written, but for the blanks at its end. A rule that drops other
    // blanks lets an edit of blanks alone change what the code does.
    const found = { code: normalized(raw), compared: raw.trimEnd() };
    codes.set(line, found);
    return found;
  };

  for (const { marker, reach } of scoped) {
    const own = code(marker.line);
    // A marker without a place sits in a block comment opened above (Ruling PF44): no code before.
    const onCode = ends.has(marker) && holdsCode(own.code);
    const opensBlock = own.code.endsWith(':') || own.code.startsWith('@');
    if (hidesOwnLine(reach, onCode, opensBlock)) {
      covered.set(marker, { line: marker.line, ...own });
    } else if (reach === 'next' || reach === 'either') {
      const line = nextCodeLine(rows, commentEnd(rows, marker, ends.get(marker)));
      covered.set(marker, { line, ...(line === 0 ? NO_CODE : code(line)) });
    }
  }
  return covered;
}

/** Where the lines of a file sit in its diff. A base and a head line in the same place share a key. */
export interface Places {
  /** Whether the change removed a base line: one of the old lines of a hunk. */
  removed: (line: number) => boolean;
  /** Whether the change added a head line: one of the new lines of a hunk. */
  added: (line: number) => boolean;
  /** The key of a base line's place. */
  base: (line: number) => string;
  /** The key of a head line's place. */
  head: (line: number) => string;
}

/** How many of the numbers, in ascending order, are at most `value`. */
function countAtMost(sorted: readonly number[], value: number): number {
  let low = 0;
  let high = sorted.length;
  while (low < high) {
    const middle = Math.floor((low + high) / 2);
    if ((sorted[middle] ?? Infinity) <= value) low = middle + 1;
    else high = middle;
  }
  return low;
}

/**
 * Ruling V44: the places of a file's lines, from its `-U0` hunks in git's order. A base and a head
 * line are in the same place when one hunk holds both, among its old and its new lines, or when
 * neither line changed and the base line lands on the head line, as `mapBaseLine` maps it. Each
 * look-up is a binary search, so pairing many markers over many hunks stays near linear.
 */
export function places(hunks: readonly Hunk[]): Places {
  // A hunk with no old lines inserts after `oldStart`: it shifts the base lines from the next one.
  const firsts = hunks.map((h) => (h.oldCount === 0 ? h.oldStart + 1 : h.oldStart));
  const shifts = [0];
  let shift = 0;
  for (const h of hunks) {
    shift += h.newCount - h.oldCount;
    shifts.push(shift);
  }
  const writing = hunks.flatMap((h, index) => (h.newCount === 0 ? [] : [{ h, index }]));
  const starts = writing.map(({ h }) => h.newStart);
  // The index of the hunk whose old lines, or new lines, hold a line; -1 when none does.
  const oldHunk = (line: number): number => {
    const before = countAtMost(firsts, line);
    const h = hunks[before - 1];
    return h !== undefined && line < h.oldStart + h.oldCount ? before - 1 : -1;
  };
  const newHunk = (line: number): number => {
    const found = writing[countAtMost(starts, line) - 1];
    return found !== undefined && line < found.h.newStart + found.h.newCount ? found.index : -1;
  };
  return {
    removed: (line) => oldHunk(line) !== -1,
    added: (line) => newHunk(line) !== -1,
    base: (line) => {
      const index = oldHunk(line);
      if (index !== -1) return `hunk ${index}`;
      return `line ${line + (shifts[countAtMost(firsts, line)] ?? 0)}`;
    },
    head: (line) => {
      const index = newHunk(line);
      return index === -1 ? `line ${line}` : `hunk ${index}`;
    },
  };
}

const byLine = (a: Marker, b: Marker): number => a.line - b.line;

/** The markers in line order, those on lines the change did not write first. */
function unchangedFirst(markers: readonly Marker[], written: (line: number) => boolean): Marker[] {
  const sorted = [...markers].sort(byLine);
  return [...sorted.filter((m) => !written(m.line)), ...sorted.filter((m) => written(m.line))];
}

/**
 * Pairs head markers with base markers under the same key: each head marker, in the order given,
 * takes the first base marker left under its key. A marker without a key pairs with none.
 */
function pairsByKey(
  bases: readonly Marker[],
  heads: readonly Marker[],
  baseKey: (marker: Marker) => string | undefined,
  headKey: (marker: Marker) => string | undefined,
): [head: Marker, base: Marker][] {
  const queues = new Map<string, { markers: Marker[]; next: number }>();
  for (const marker of bases) {
    const key = baseKey(marker);
    if (key === undefined) continue;
    const queue = queues.get(key);
    if (queue === undefined) queues.set(key, { markers: [marker], next: 0 });
    else queue.markers.push(marker);
  }
  return heads.flatMap((head): [Marker, Marker][] => {
    const key = headKey(head);
    const queue = key === undefined ? undefined : queues.get(key);
    const base = queue?.markers[queue.next];
    if (queue === undefined || base === undefined) return [];
    queue.next++;
    return [[head, base]];
  });
}

/**
 * Ruling PF47: what a change does to a file's markers. Of the markers that hide one line:
 * 1. One over the same code at the head is shifted, wherever it sits: nothing happened to it. Code
 *    compares as written, but for the blanks at the end of its line (Ruling V48).
 * 2. Of the rest, a base and a head marker with the same text in the same place (`places`) are
 *    edited, paired in line order.
 * 3. So is a head marker left with a base marker of its text left in its place, which may hide more:
 *    its reach changed on a line the change edited (Ruling V44). Any other head marker left that the
 *    base accounts for by its text (Ruling PF20) is moved.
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
  const where = hunks === undefined ? undefined : places(hunks);
  // Markers on unchanged lines pair first, so the ones left sit on lines the change wrote.
  const bases = unchangedFirst(base.markers, (line) => where?.removed(line) ?? false);
  const heads = unchangedFirst(head.markers, (line) => where?.added(line) ?? false);
  const done = new Set<Marker>();
  const left = (markers: readonly Marker[], scopes?: ReadonlyMap<Marker, Covered>): Marker[] =>
    markers.filter((m) => !done.has(m) && (scopes === undefined || scopes.has(m)));
  const pairOff = (pairs: readonly [Marker, Marker][]): Marker[] =>
    pairs.map(([kept, old]) => {
      done.add(kept).add(old);
      return kept;
    });

  // 1. Shifted: the same text over the same code. Neither a text nor a code holds a line break.
  const overCode = (scopes: ReadonlyMap<Marker, Covered>) => (m: Marker) => {
    const code = scopes.get(m)?.compared;
    return code === undefined ? undefined : `${m.text}\n${code}`;
  };
  pairOff(pairsByKey(bases, heads, overCode(was), overCode(now)));

  const edited: Marker[] = [];
  if (where !== undefined) {
    const inPlace = (side: 'base' | 'head') => (m: Marker) => `${m.text}\n${where[side](m.line)}`;
    const inPlacePairs = (from: readonly Marker[]) =>
      pairsByKey(
        from.toSorted(byLine),
        left(heads, now).toSorted(byLine),
        inPlace('base'),
        inPlace('head'),
      );
    // 2. Edited: kept in place over other code.
    edited.push(...pairOff(inPlacePairs(left(bases, was))));
    // 3. Edited: kept in place, from a base marker that may hide more (Ruling V44).
    edited.push(...pairOff(inPlacePairs(left(bases))));
  }

  // 3, continued: moved, and every other marker by its text.
  const restBase = left(bases);
  const restHead = left(heads);
  const unpaired = addedMarkers(restBase, restHead, where?.added);
  const lost = addedMarkers(restHead, restBase, where?.removed);
  const fresh = new Set(unpaired);
  const moved = restHead.filter((m) => now.has(m) && !fresh.has(m)).toSorted(byLine);
  const covers =
    hunks === undefined ? new Map<Marker, Marker>() : narrowings(unpaired, lost, hunks);
  for (const [marker, old] of covers) {
    if (now.get(marker)?.compared !== was.get(old)?.compared) edited.push(marker);
  }
  return {
    added: unpaired.filter((m) => !covers.has(m)),
    edited: edited.toSorted(byLine),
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
