import {
  CONTROL_CHARS,
  INVISIBLE_CHARS,
  LONE_SURROGATE_SOURCE,
  cutAtGrapheme,
  safeCodeSpan,
} from '@qualor/shared';
import { Lexer, type Token, type Tokens } from 'marked';
import { httpHref } from '../diagnostics';
import { MAX_MARKDOWN_CHARS } from './limits';

/*
 * Server text (rule descriptions, AI answers) is lexed with marked, the engine the extension's
 * webview renders with, so the two cannot disagree about what is a link, an image, HTML or code. The
 * output is not the input: it is a canonical re-serialisation of an allowed subset, written from the
 * tokens. Text is escaped so it cannot form a construct, raw HTML and images become their escaped
 * text, only an absolute http(s) link keeps its target, and no `<` is ever written outside a code
 * span or block.
 */

const LONE_SURROGATE = new RegExp(LONE_SURROGATE_SOURCE, 'g');
const INVISIBLE = new RegExp(`[${INVISIBLE_CHARS}]`, 'gu');
/** Control and bidi characters, but not the line break and the tab the text may keep. */
const CONTROL = new RegExp(`(?![\\t\\n])[${CONTROL_CHARS}]`, 'gu');
const PUNCTUATION = /[!-/:-@[-`{-~]/g;

function escapeText(text: string): string {
  return text.replace(/[ \t]*\n[ \t]*/g, '\n').replace(PUNCTUATION, (c) => `\\${c}`);
}

/** A line of flowing text never starts with spaces (four would make it an indented code block). */
function flow(text: string): string {
  return text.replace(/\n[ \t]+/g, '\n').replace(/^[ \t]+/, '');
}

function inline(tokens: readonly Token[] | undefined): string {
  return (tokens ?? []).map(inlineToken).join('');
}

function inlineToken(token: Token): string {
  switch (token.type) {
    case 'text':
    case 'escape': {
      const t = token as Tokens.Text;
      return t.tokens === undefined ? escapeText(t.text) : inline(t.tokens);
    }
    case 'codespan':
      return safeCodeSpan((token as Tokens.Codespan).text, MAX_MARKDOWN_CHARS);
    case 'strong':
      return `**${inline((token as Tokens.Strong).tokens)}**`;
    case 'em':
      return `*${inline((token as Tokens.Em).tokens)}*`;
    case 'del':
      return `~~${inline((token as Tokens.Del).tokens)}~~`;
    case 'br':
      return '\\\n';
    case 'image':
      return escapeText((token as Tokens.Image).text);
    case 'link': {
      const link = token as Tokens.Link;
      const text = inline(link.tokens);
      if (httpHref(link.href) === null) return text;
      return `[${text}](<${new URL(link.href).href}>)`;
    }
    case 'checkbox':
      return (token as Tokens.Checkbox).checked ? '[x] ' : '[ ] ';
    default:
      // html tokens and anything unknown: shown as text, never as markup
      return escapeText(token.raw);
  }
}

/** Every line of `text` gets `first` on its first line and `rest` on the others. */
function prefixed(text: string, first: string, rest: string): string {
  return text
    .split('\n')
    .map((line, i) => `${i === 0 ? first : rest}${line}`.trimEnd())
    .join('\n');
}

function codeBlock(token: Tokens.Code): string {
  const longest = Math.max(0, ...(token.text.match(/`+/g) ?? []).map((run) => run.length));
  const fence = '`'.repeat(Math.max(3, longest + 1));
  const word = /^[A-Za-z0-9_+#.-]{1,32}$/.test(token.lang?.split(/\s/)[0] ?? '')
    ? (token.lang?.split(/\s/)[0] ?? '')
    : '';
  return `${fence}${word}\n${token.text}\n${fence}`;
}

function list(token: Tokens.List): string {
  const first =
    typeof token.start === 'number' ? Math.min(Math.max(token.start, 0), 999_999_999) : 1;
  return token.items
    .map((item, i) => {
      const marker = token.ordered ? `${String(first + i)}. ` : '- ';
      const body = blocks(item.tokens, token.loose ? '\n\n' : '\n');
      return prefixed(body, marker, ' '.repeat(marker.length));
    })
    .join(token.loose ? '\n\n' : '\n');
}

function table(token: Tokens.Table): string {
  const row = (cells: Tokens.TableCell[]): string =>
    `| ${cells.map((c) => flow(inline(c.tokens)).replaceAll('\n', ' ')).join(' | ')} |`;
  const rule = token.align.map((a) => {
    if (a === 'left') return ':---';
    if (a === 'right') return '---:';
    return a === 'center' ? ':-:' : '---';
  });
  return [row(token.header), `| ${rule.join(' | ')} |`, ...token.rows.map(row)].join('\n');
}

function blockToken(token: Token): string {
  switch (token.type) {
    case 'space':
    case 'def':
      return '';
    case 'heading': {
      const h = token as Tokens.Heading;
      return `${'#'.repeat(Math.min(6, Math.max(1, Math.trunc(h.depth))))} ${flow(inline(h.tokens))}`;
    }
    case 'paragraph':
      return flow(inline((token as Tokens.Paragraph).tokens));
    case 'text': {
      const t = token as Tokens.Text;
      return flow(t.tokens === undefined ? escapeText(t.text) : inline(t.tokens));
    }
    case 'blockquote':
      return prefixed(blocks((token as Tokens.Blockquote).tokens, '\n\n'), '> ', '> ');
    case 'list':
      return list(token as Tokens.List);
    case 'code':
      return codeBlock(token as Tokens.Code);
    case 'hr':
      return '---';
    case 'table':
      return table(token as Tokens.Table);
    default:
      // block html and anything unknown: shown as text, never as markup
      return flow(escapeText(token.raw.trim()));
  }
}

function blocks(tokens: readonly Token[], separator: string): string {
  return tokens
    .map(blockToken)
    .filter((b) => b !== '')
    .join(separator);
}

/**
 * Cleans server text for a webview that renders markdown without HTML.
 *
 * The characters the shared lists name are dropped or turned into spaces and the text is cut to
 * `maxChars` code points (with a final `\u2026`) before it is lexed, so the cut cannot break a construct.
 * The output is not cut again, so it can be longer than `maxChars`: a punctuation character gains a
 * backslash (twice the size), a list or quote line gains its prefix, and a link target is written
 * normalised (a non-ASCII character in it can take up to nine characters). Whatever the markdown
 * parser cannot take (nesting deep enough to overflow its stack) is shown as escaped text.
 */
export function sanitizeMarkdown(md: string, maxChars: number = MAX_MARKDOWN_CHARS): string {
  const cleaned = md
    .replace(/\r\n?/g, '\n')
    .replace(LONE_SURROGATE, '\ufffd')
    .replace(INVISIBLE, '')
    .replace(CONTROL, ' ');
  const text = cutAtGrapheme(cleaned, maxChars);
  try {
    return blocks(Lexer.lex(text), '\n\n');
  } catch {
    return text
      .split('\n')
      .map((line) => escapeText(line))
      .join('\n\n');
  }
}
