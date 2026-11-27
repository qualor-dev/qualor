import {
  CONTROL_CHARS,
  INVISIBLE_CHARS,
  LONE_SURROGATE_SOURCE,
  cutAtGrapheme,
} from '@qualor/shared';
import { Lexer, type Token } from 'marked';
import { MAX_MARKDOWN_CHARS } from './limits';

/*
 * Server text (rule descriptions, AI answers) is kept almost as it came: nothing is re-serialised.
 * The text is cleaned, a few linear caps keep marked's lexer near-linear, and the result is then
 * lexed with marked (default options, as the webview does) and walked. When it holds raw HTML, an
 * image or a link that is not an absolute http(s) or mailto URL, the whole text is shown with every
 * ASCII punctuation character escaped instead, which cannot form any construct.
 */

const LONE_SURROGATE = new RegExp(LONE_SURROGATE_SOURCE, 'g');
const INVISIBLE = new RegExp(`[${INVISIBLE_CHARS}]`, 'gu');
/** Control and bidi characters, but not the line break and the tab the text may keep. */
const CONTROL = new RegExp(`(?![\\t\\n])[${CONTROL_CHARS}]`, 'gu');
const PUNCTUATION = /[!-/:-@[-`{-~]/g;
const CHARACTER_REFERENCE = /&(?:#[xX]?[0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]*);/g;
const OPEN_FENCE = /^ {0,3}(`{3,}|~{3,})(.*)$/;
const CLOSE_FENCE = /^ {0,3}(`{3,}|~{3,})[ \t]*$/;
const CONTAINER_MARKER = /^( {0,3})(>|[-+*]|\d{1,9}[.)])([ \t]+|(?<=>))/;

/** More emphasis delimiters than this, outside fences, and they are all escaped. */
const MAX_EMPHASIS_DELIMITERS = 1000;
/** More `[` than this, outside fences, and every bracket is escaped. */
const MAX_OPEN_BRACKETS = 500;
/** Block quotes and list markers nested deeper than this at a line start: the rest are escaped. */
const MAX_NESTING = 8;
/** The raw input read at all, in UTF-16 units (dropped characters then cost nothing). */
const RAW_FACTOR = 4;

/** True when the character at `index` is preceded by an odd number of backslashes. */
function isEscaped(text: string, index: number): boolean {
  let n = 0;
  while (index - n > 0 && text[index - n - 1] === '\\') n++;
  return n % 2 === 1;
}

/** How many matches of `chars` in `line` are not backslash-escaped (an escaped one forms nothing). */
function unescapedCount(line: string, chars: RegExp): number {
  let n = 0;
  for (const m of line.matchAll(chars)) if (!isEscaped(line, m.index)) n++;
  return n;
}

/** Every line, with whether it lies in a fenced code block (fence lines included). */
function splitFences(text: string): { line: string; fenced: boolean }[] {
  const out: { line: string; fenced: boolean }[] = [];
  let fence: string | null = null;
  for (const line of text.split('\n')) {
    if (fence === null) {
      const open = OPEN_FENCE.exec(line);
      if (open?.[1] !== undefined && !(open[1].startsWith('`') && (open[2] ?? '').includes('`'))) {
        fence = open[1];
        out.push({ line, fenced: true });
      } else {
        out.push({ line, fenced: false });
      }
    } else {
      const close = CLOSE_FENCE.exec(line);
      if (close?.[1] !== undefined && close[1][0] === fence[0] && close[1].length >= fence.length) {
        fence = null;
      }
      out.push({ line, fenced: true });
    }
  }
  return out;
}

/** Quotes and list markers beyond MAX_NESTING at the start of a line: the first one beyond is escaped. */
function capNesting(line: string): string {
  let at = 0;
  for (let depth = 1; ; depth++) {
    const m = CONTAINER_MARKER.exec(line.slice(at));
    if (m === null) return line;
    if (depth > MAX_NESTING) {
      const marker = m[2] ?? '';
      const escaped = /^\d/.test(marker)
        ? `${marker.slice(0, -1)}\\${marker.slice(-1)}`
        : `\\${marker}`;
      return `${line.slice(0, at)}${m[1] ?? ''}${escaped}${line.slice(at + (m[1] ?? '').length + marker.length)}`;
    }
    at += m[0].length;
  }
}

/** The text with its references and over-deep nesting escaped; null when a delimiter cap is passed. */
function capped(text: string): string | null {
  const lines = splitFences(
    text.replace(CHARACTER_REFERENCE, (m, offset: number, whole: string) =>
      isEscaped(whole, offset) ? m : `\\${m}`,
    ),
  );
  let emphasis = 0;
  let brackets = 0;
  for (const { line, fenced } of lines) {
    if (fenced) continue;
    emphasis += unescapedCount(line, /[*_~]/g);
    brackets += unescapedCount(line, /\[/g);
  }
  // Escaping that many delimiters would hand the lexer one escape token each (about 7 microseconds
  // apiece), so such a text goes straight to the full escape, which is not lexed here.
  if (emphasis > MAX_EMPHASIS_DELIMITERS || brackets > MAX_OPEN_BRACKETS) return null;
  return lines.map(({ line, fenced }) => (fenced ? line : capNesting(line))).join('\n');
}

function safeTarget(href: string): boolean {
  try {
    const { protocol } = new URL(href);
    return protocol === 'https:' || protocol === 'http:' || protocol === 'mailto:';
  } catch {
    return false;
  }
}

/** False when a token is raw HTML, an image, or a link that is not an absolute http(s) or mailto URL. */
function verified(tokens: readonly Token[] | undefined): boolean {
  for (const t of tokens ?? []) {
    if (t.type === 'html' || t.type === 'image') return false;
    if (t.type === 'link' && !safeTarget((t as Token & { href: string }).href)) return false;
    const any = t as Token & {
      tokens?: Token[];
      items?: Token[];
      header?: { tokens: Token[] }[];
      rows?: { tokens: Token[] }[][];
    };
    if (!verified(any.tokens) || !verified(any.items)) return false;
    if ((any.header ?? []).some((c) => !verified(c.tokens))) return false;
    if ((any.rows ?? []).some((r) => r.some((c) => !verified(c.tokens)))) return false;
  }
  return true;
}

/**
 * Cleans server text for a webview that renders markdown without HTML.
 *
 * The raw input is read up to four times `maxChars` UTF-16 units; CR and CRLF become LF; the shared
 * character lists are applied (lone surrogates become U+FFFD, invisible characters go, controls other
 * than the line break and the tab become spaces); the text is cut to `maxChars` code points (never
 * inside a surrogate pair, `\u2026` when cut). A character reference gets a backslash before its `&`, so no
 * reference can decode to a character the lists removed. Quotes and list markers nested deeper than
 * eight at a line start are escaped, and a text with more than 1000 emphasis delimiters or 500 `[`
 * outside fenced code (shapes that make the lexer slow) is shown fully escaped without being lexed.
 *
 * The result is the text with a few added backslashes, so it is at most twice as long as `maxChars`.
 * It is lexed with marked, as the webview does, and returned only when it holds no raw HTML, no image
 * and no link other than an absolute http(s) or mailto one; otherwise every ASCII punctuation
 * character of the text is escaped (also when the lexer cannot take the text).
 */
export function sanitizeMarkdown(md: string, maxChars: number = MAX_MARKDOWN_CHARS): string {
  const cleaned = md
    .slice(0, maxChars * RAW_FACTOR)
    .replace(/\r\n?/g, '\n')
    .replace(LONE_SURROGATE, '\ufffd')
    .replace(INVISIBLE, '')
    .replace(CONTROL, ' ');
  const text = cutAtGrapheme(cleaned, maxChars);
  try {
    const result = capped(text);
    if (result !== null && verified(Lexer.lex(result))) return result;
  } catch {
    // the lexer ran out of stack: fall through
  }
  return text.replace(PUNCTUATION, (c) => `\\${c}`);
}
