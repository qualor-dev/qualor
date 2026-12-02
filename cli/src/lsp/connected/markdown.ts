import {
  CONTROL_CHARS,
  INVISIBLE_CHARS,
  LONE_SURROGATE_SOURCE,
  cutAtGrapheme,
  safeCodeSpan,
} from '@qualor/shared';
import { MAX_MARKDOWN_CHARS } from './limits';

/*
 * Server text (rule descriptions, AI answers) is never handed to a markdown parser here. A small
 * line parser of our own recognises a few constructs and writes each one in a canonical form that
 * the webview's parser (marked) reads the same way whatever the input was:
 *
 * - fenced code blocks, written as a backtick fence longer than any backtick run in the content, with
 *   an info string reduced to a language word; the content is copied as it is and is inert;
 * - ATX headings, written with their marker and the text after it;
 * - list items, nested under an item when indented to where its text starts (as in CommonMark), at
 *   most three levels below the first, written `- ` or `1. ` where their parent's text starts;
 * - block quotes (up to three levels), written with `> ` per level; a line that continues a quote's
 *   paragraph lazily (a plain line, or a quote line with fewer `>`) gets that quote's marker; an
 *   empty quote line followed by a line two or more levels shallower gets an empty line at that
 *   line's depth in between; past 256 lines with a quote marker, the document's quotes are text;
 * - code spans on one line (a backtick run closed by the next run of the same length; a backslash
 *   escapes an opening backtick, never a closing one), written with the shared helper;
 * - links `[text](https://...)` whose target is an absolute http(s) URL, written `[text](<url>)`.
 *
 * Everything else is text in which every ASCII punctuation character is backslash-escaped. So no
 * emphasis, table, raw HTML, image, autolink, bare-URL autolink, reference definition or character
 * reference can form outside code, and no text is lexed by marked in this process.
 */

const LONE_SURROGATE = new RegExp(LONE_SURROGATE_SOURCE, 'g');
const INVISIBLE = new RegExp(`[${INVISIBLE_CHARS}]`, 'gu');
/** Control and bidi characters, but not the line break and the tab the text may keep. */
const CONTROL = new RegExp(`(?![\\t\\n])[${CONTROL_CHARS}]`, 'gu');

const OPEN_FENCE = /^ {0,3}(`{3,}|~{3,})(.*)$/;
const CLOSE_FENCE = /^ {0,3}(`{3,}|~{3,})[ \t]*$/;
const HEADING = /^ {0,3}(#{1,6})[ \t]+(.*)$/;
const LIST_ITEM = /^([ \t]*)([-*+]|\d{1,9}[.)])([ \t]+)(.*)$/;
const QUOTE = /^[ \t]*((?:>[ \t]?)+)(.*)$/;
const LANGUAGE = /^[A-Za-z0-9_+.#-]{1,32}$/;
const LINK_TARGET = /^https?:\/\/[^\s<>()\\]+$/i;
/** A character reference in a target is not written as a link: the target would show it decoded. */
const CHARACTER_REFERENCE = /&(?:#[xX]?[0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]*);/;

/** The raw input read at all, in UTF-16 units (dropped characters then cost nothing). */
const RAW_FACTOR = 4;
/** The longest link target written (UTF-16 units). */
const MAX_TARGET_CHARS = 2048;
const MAX_LIST_DEPTH = 3;
const MAX_QUOTE_DEPTH = 3;
/**
 * The most lines a document writes with a quote marker. marked's blockquote tokenizer lexes the
 * rest of a quote again for some line pairs in it; this bounds what any such pair can cost.
 */
const MAX_QUOTE_LINES = 256;

function isPunctuation(c: string): boolean {
  return /[!-/:-@[-`{-~]/.test(c);
}

/**
 * Every ASCII punctuation character gets a backslash, except one that already follows a backslash
 * which itself escapes it (a `\` + punctuation pair is copied), so escaping twice changes nothing.
 */
function escapeText(text: string): string {
  let out = '';
  let i = 0;
  while (i < text.length) {
    const c = text.charAt(i);
    if (c === '\\' && isPunctuation(text.charAt(i + 1))) {
      out += c + text.charAt(i + 1);
      i += 2;
    } else {
      out += isPunctuation(c) ? `\\${c}` : c;
      i += 1;
    }
  }
  return out;
}

/** A target that is an absolute http(s) URL, or null; `\&` (how a target is written) reads as `&`. */
function linkTarget(raw: string): string | null {
  const url = raw.replaceAll('\\&', '&');
  if (!LINK_TARGET.test(url) || CHARACTER_REFERENCE.test(url)) return null;
  try {
    const { protocol } = new URL(url);
    return protocol === 'https:' || protocol === 'http:' ? url : null;
  } catch {
    return null;
  }
}

/** Index of the first `]` at or after `from` that no backslash escapes, or -1 (`[` before it: -2). */
function closingBracket(text: string, from: number): number {
  let i = from;
  while (i < text.length) {
    const c = text.charAt(i);
    if (c === '[') return -2;
    if (c === ']') return i;
    // a backslash skips the character it escapes
    i += c === '\\' ? 2 : 1;
  }
  return -1;
}

/**
 * Where the backtick runs of `text` start, by run length, in order. A backslash escapes nothing
 * inside code (CommonMark), so a run that closes a code span may follow one.
 */
function backtickRuns(text: string): Map<number, number[]> {
  const runs = new Map<number, number[]>();
  for (const m of text.matchAll(/`+/g)) {
    const starts = runs.get(m[0].length);
    if (starts === undefined) runs.set(m[0].length, [m.index]);
    else starts.push(m.index);
  }
  return runs;
}

/** A link `[text](target)` or `[text](<target>)` at `i`: its end and canonical form, or null. */
function linkAt(text: string, i: number): { end: number; out: string } | null {
  const close = closingBracket(text, i + 1);
  if (close < 0 || text.charAt(close + 1) !== '(') return null;
  const angle = text.charAt(close + 2) === '<';
  const start = close + (angle ? 3 : 2);
  // the target is looked for in a bounded window, so unterminated links cost a bounded scan each
  const window = text.slice(start, start + MAX_TARGET_CHARS + 2);
  const length = window.indexOf(angle ? '>)' : ')');
  if (length < 0) return null;
  const stop = start + length;
  const url = linkTarget(text.slice(start, stop));
  if (url === null) return null;
  return {
    end: stop + (angle ? 2 : 1),
    out: `[${escapeText(text.slice(i + 1, close))}](<${url.replaceAll('&', '\\&')}>)`,
  };
}

/** What `inline` writes for the text from `i` to `end` (exclusive). */
interface Piece {
  end: number;
  out: string;
}

/**
 * The code span (or the escaped backticks of an unclosed run) that starts at the backtick run at
 * `i`. An escaped backtick never gets here: the plain text takes it with its backslash. The span
 * closes at the next run of the same length; `passed` counts, per run length, the runs that start
 * before the scan (the scan only moves forward).
 */
function codeSpanAt(
  text: string,
  i: number,
  runs: Map<number, number[]>,
  passed: Map<number, number>,
): Piece {
  let end = i;
  while (text.charAt(end) === '`') end++;
  const length = end - i;
  const starts = runs.get(length) ?? [];
  let k = passed.get(length) ?? 0;
  while (k < starts.length && (starts[k] ?? 0) < end) k++;
  passed.set(length, k);
  const close = starts[k];
  if (close === undefined) return { out: '\\`'.repeat(length), end };
  let content = text.slice(end, close);
  if (/^ .* $/.test(content) && content.trim() !== '') content = content.slice(1, -1);
  return { out: safeCodeSpan(content, MAX_MARKDOWN_CHARS), end: close + length };
}

/** The end of the run of plain text from `i`: up to the next backtick or `[` that is not escaped. */
function plainEnd(text: string, i: number): number {
  const width = (at: number): number =>
    text.charAt(at) === '\\' && isPunctuation(text.charAt(at + 1)) ? 2 : 1;
  let j = i + width(i);
  while (j < text.length && text.charAt(j) !== '`' && text.charAt(j) !== '[') j += width(j);
  return j;
}

/** One line of text: code spans and http(s) links are kept in canonical form, the rest is escaped. */
function inline(text: string): string {
  const runs = backtickRuns(text);
  /** Per run length, how many of its runs start before the scan (the scan only moves forward). */
  const passed = new Map<number, number>();
  let out = '';
  let i = 0;
  while (i < text.length) {
    const c = text.charAt(i);
    let piece: Piece | null = null;
    if (c === '`') piece = codeSpanAt(text, i, runs, passed);
    else if (c === '[') piece = linkAt(text, i);
    if (piece === null) {
      const end = plainEnd(text, i);
      piece = { out: escapeText(text.slice(i, end)), end };
    }
    out += piece.out;
    i = piece.end;
  }
  return out;
}

/** The column after `space` written from column `from`; a tab goes on to a multiple of four. */
function columnAfter(space: string, from: number): number {
  let column = from;
  for (const c of space) column = c === '\t' ? column + 4 - (column % 4) : column + 1;
  return column;
}

/** An open list item: the input column its text starts at, and the marker it is written with. */
interface OpenItem {
  text: number;
  marker: '- ' | '1. ';
}

/**
 * A list item line. Its parents are the open items whose text it is indented to (CommonMark), at
 * most {@link MAX_LIST_DEPTH} of them; `items` is cut to them and gets this item. It is written
 * indented by its parents' marker widths, which is where its parent's text starts in the output.
 */
function listItem(item: RegExpExecArray, items: OpenItem[]): string {
  const [, space = '', bullet = '', gap = '', text = ''] = item;
  const indent = columnAfter(space, 0);
  const afterBullet = indent + bullet.length;
  const afterGap = columnAfter(gap, afterBullet);
  // text after five columns of space is indented code in the item: its column is the one after the
  // marker's space, as it is for an item without text
  const textColumn = text === '' || afterGap - afterBullet > 4 ? afterBullet + 1 : afterGap;
  let depth = 0;
  while (depth < items.length && indent >= (items[depth]?.text ?? Infinity)) depth++;
  depth = Math.min(depth, MAX_LIST_DEPTH);
  items.splice(depth, Infinity, { text: textColumn, marker: /\d/.test(bullet) ? '1. ' : '- ' });
  const under = items.slice(0, depth).map((o) => ' '.repeat(o.marker.length));
  return `${under.join('')}${items[depth]?.marker ?? '- '}${inline(text.trim())}`;
}

/**
 * Cleans server text for a webview that renders markdown without HTML.
 *
 * The raw input is read up to four times `maxChars` UTF-16 units; CR and CRLF become LF; the shared
 * character lists are applied (lone surrogates become U+FFFD, invisible characters go, controls other
 * than the line break and the tab become spaces); the text is cut to `maxChars` code points (never
 * inside a surrogate pair, `\u2026` when cut). Then it is written line by line as described at the top
 * of this file.
 *
 * The output is at most 4.5 times `maxChars` UTF-16 units long:
 * - a line and its line break, with a heading, list or quote marker of its own, at most double (a
 *   backslash per punctuation character; an astral character is two units; a nested item's three
 *   spaces per level stand for at least one tab);
 * - a fenced block or a code span with one long backtick run in it gets two fences longer than that
 *   run, so it comes near three times its length;
 * - a lazy line in a quote gets the quote's marker, up to six units on a line that can hold one
 *   character: `.` under a three-level quote is written `> > > \.`, nine units for two (the line and
 *   its break); a shallower quote line there gets it too (`>.` becomes `> > > \.`, nine for three);
 * - an empty quote line followed by a line two or more levels shallower gets an empty line after
 *   it: `>>>` and its break (four units) become `> > > `, `> ` and their breaks (ten);
 * - at most 256 lines carry a quote marker; a document that would have more is written with its
 *   quotes as text, each `>` escaped (at most double).
 *
 * Sanitising the output again returns it unchanged (the tests check 4000 random strings), except
 * when the output is longer than `maxChars`: then the second pass cuts it again.
 *
 * `maxQuoteLines` is the most lines written with a quote marker before the quotes are written as
 * text; the tests lift it to time the quotes themselves.
 */
export function sanitizeMarkdown(
  md: string,
  maxChars: number = MAX_MARKDOWN_CHARS,
  maxQuoteLines: number = MAX_QUOTE_LINES,
): string {
  const cleaned = md
    .slice(0, maxChars * RAW_FACTOR)
    .replace(/\r\n?/g, '\n')
    .replace(LONE_SURROGATE, '\ufffd')
    .replace(INVISIBLE, '')
    .replace(CONTROL, ' ');
  const lines = cutAtGrapheme(cleaned, maxChars).split('\n');
  return emit(lines, maxQuoteLines) ?? emit(lines, 0) ?? '';
}

/**
 * Writes `lines` as described at the top of this file. Null when more than `maxQuoteLines` lines
 * would carry a quote marker; with 0, no line is read as a quote, so every `>` is text and the
 * answer is never null.
 */
function emit(lines: readonly string[], maxQuoteLines: number): string | null {
  const s: EmitState = {
    out: [],
    items: [],
    quote: 0,
    empty: 0,
    quoteLines: 0,
    maxQuoteLines,
    quotes: maxQuoteLines > 0,
  };
  let n = 0;
  while (n < lines.length) {
    const afterFence = fencedBlock(lines, n, s);
    if (afterFence !== null) {
      n = afterFence;
      continue;
    }
    if (!writeLine(lines[n] ?? '', s)) return null;
    n += 1;
  }
  return s.out.join('\n');
}

/** What the line writer carries from line to line. */
interface EmitState {
  out: string[];
  items: OpenItem[];
  /**
   * The depth of the quote whose paragraph the next line may continue, or 0. A plain line there is a
   * lazy line, and a quote line with text but fewer `>` is one too (CommonMark): marked reads a quote
   * with lazy lines in quadratic time, so such a line is written with this depth's marker, which
   * keeps it in the same paragraph.
   */
  quote: number;
  /** The depth of the empty quote line just written, or 0. */
  empty: number;
  /** The lines written with a quote marker (fenced lines are code, not quotes). */
  quoteLines: number;
  maxQuoteLines: number;
  /** False: no line is read as a quote. */
  quotes: boolean;
}

/**
 * Before a line written at quote depth `depth`: after an empty quote line two or more levels
 * deeper, an empty line at `depth` (a blank line at 0). marked strips one `>` per level and then
 * reads the empty `> > ` as paragraph text, so without it the next line is lazy text of a quote
 * that holds none, and marked lexes the rest of the document again for each such pair. In
 * markdown the empty quote ends there anyway: it holds no paragraph for the line to continue.
 */
function separate(s: EmitState, depth: number): void {
  if (s.empty - depth >= 2) {
    s.out.push('> '.repeat(depth));
    if (depth > 0) s.quoteLines += 1;
  }
  s.empty = 0;
}

/** Whether `line` closes a fence opened with `fence`. */
function closesFence(line: string, fence: string): boolean {
  const close = CLOSE_FENCE.exec(line)?.[1];
  return close !== undefined && close.startsWith(fence.charAt(0)) && close.length >= fence.length;
}

/**
 * The fenced block that starts at `lines[start]`, written; the index of the line after it (the
 * block runs to the end without a closing fence). Null when that line opens no block.
 */
function fencedBlock(lines: readonly string[], start: number, s: EmitState): number | null {
  const open = OPEN_FENCE.exec(lines[start] ?? '');
  const fence = open?.[1];
  if (open === null || fence === undefined) return null;
  const info = open[2] ?? '';
  // a backtick fence has no backtick in its info string
  if (fence.startsWith('`') && info.includes('`')) return null;
  const content: string[] = [];
  let n = start + 1;
  while (n < lines.length && !closesFence(lines[n] ?? '', fence)) {
    content.push(lines[n] ?? '');
    n += 1;
  }
  const longest = Math.max(
    0,
    ...content.flatMap((l) => (l.match(/`+/g) ?? []).map((r) => r.length)),
  );
  const ticks = '`'.repeat(Math.max(3, longest + 1));
  const word = info.trim().split(/\s/)[0] ?? '';
  separate(s, 0);
  s.out.push([`${ticks}${LANGUAGE.test(word) ? word : ''}`, ...content, ticks].join('\n'));
  s.items.length = 0;
  s.quote = 0;
  return n + 1;
}

/** Writes one line that is not part of a fenced block; false when the quote lines exceed the cap. */
function writeLine(line: string, s: EmitState): boolean {
  if (line.trim() === '') {
    s.out.push('');
    s.quote = 0;
    s.empty = 0;
    return true;
  }
  const heading = HEADING.exec(line);
  if (heading !== null) {
    separate(s, 0);
    s.out.push(`${heading[1] ?? '#'} ${inline((heading[2] ?? '').trim())}`);
    s.items.length = 0;
    s.quote = 0;
    return true;
  }
  const item = LIST_ITEM.exec(line);
  if (item !== null) {
    separate(s, 0);
    s.out.push(listItem(item, s.items));
    s.quote = 0;
    return true;
  }
  const quoted = s.quotes ? QUOTE.exec(line) : null;
  return quoted === null ? writePlain(line, s) : writeQuote(quoted, s);
}

/** A line with a quote marker; false when the quote lines exceed the cap. */
function writeQuote(quoted: RegExpExecArray, s: EmitState): boolean {
  const own = Math.min((quoted[1] ?? '').split('>').length - 1, MAX_QUOTE_DEPTH);
  const text = inline((quoted[2] ?? '').trim());
  const depth = text === '' ? own : Math.max(own, s.quote);
  // an empty quote line is itself the line that ends the deeper quotes
  if (text !== '') separate(s, depth);
  s.out.push(`${'> '.repeat(depth)}${text}`);
  s.quoteLines += 1;
  if (s.quoteLines > s.maxQuoteLines) return false;
  s.items.length = 0;
  // an empty quote line holds no paragraph, so the next line does not continue one
  s.quote = text === '' ? 0 : depth;
  s.empty = text === '' ? depth : 0;
  return true;
}

/** A line of text: a lazy line of the open quote, if there is one; false past the quote-line cap. */
function writePlain(line: string, s: EmitState): boolean {
  separate(s, s.quote);
  s.out.push(`${'> '.repeat(s.quote)}${inline(line.trim())}`);
  if (s.quote > 0) s.quoteLines += 1;
  if (s.quoteLines > s.maxQuoteLines) return false;
  s.items.length = 0;
  return true;
}
