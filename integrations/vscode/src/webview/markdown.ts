import { Lexer, type Token, type Tokens } from 'marked';

/**
 * Markdown from the server (rule descriptions, AI answers) becomes HTML here, from marked's tokens
 * and an allow-list. marked's own HTML renderer is never used: every text and attribute value is
 * escaped by this file (text keeps its character references), and nothing in the output carries an
 * event handler or a style attribute.
 */

const ESCAPES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
};

/** For double-quoted attribute values (every attribute here is double-quoted) and code. */
export function escapeHtml(text: string): string {
  return text.replace(/[&<>"]/g, (c) => ESCAPES[c] ?? c);
}

/** An `&` that does not start a named, decimal or hex character reference. */
const BARE_AMPERSAND = /&(?![A-Za-z][A-Za-z0-9]{1,31};|#\d{1,7};|#x[0-9A-Fa-f]{1,6};)/g;

/**
 * For Markdown text, where marked keeps a named reference as written (`x &lt; y`): like
 * escapeHtml, but an `&` that starts a character reference is left for the browser, which shows
 * the character. A reference in text content decodes to text, never to markup.
 */
export function escapeText(text: string): string {
  return text.replace(BARE_AMPERSAND, '&amp;').replace(/[<>"]/g, (c) => ESCAPES[c] ?? c);
}

/** The href to keep: only an absolute https: or http: URL, normalised; else null. */
export function safeHref(href: string): string | null {
  try {
    const url = new URL(href);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : null;
  } catch {
    return null;
  }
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
      return `<code>${escapeHtml((token as Tokens.Codespan).text)}</code>`;
    case 'strong':
      return `<strong>${inline((token as Tokens.Strong).tokens)}</strong>`;
    case 'em':
      return `<em>${inline((token as Tokens.Em).tokens)}</em>`;
    case 'del':
      return `<del>${inline((token as Tokens.Del).tokens)}</del>`;
    case 'br':
      return '<br>';
    case 'image':
      return escapeHtml((token as Tokens.Image).text);
    case 'link': {
      const link = token as Tokens.Link;
      const inner = inline(link.tokens);
      const href = safeHref(link.href);
      return href === null ? inner : `<a href="${escapeHtml(href)}" rel="noreferrer">${inner}</a>`;
    }
    case 'checkbox':
      return (token as Tokens.Checkbox).checked ? '[x] ' : '[ ] ';
    default:
      // html tokens and anything unknown: shown as text, never as markup
      return escapeHtml(token.raw);
  }
}

function list(token: Tokens.List): string {
  const tag = token.ordered ? 'ol' : 'ul';
  const start =
    token.ordered && typeof token.start === 'number' && token.start !== 1
      ? ` start="${String(token.start)}"`
      : '';
  const items = token.items.map((item) => `<li>${blocks(item.tokens)}</li>`).join('');
  return `<${tag}${start}>${items}</${tag}>`;
}

function table(token: Tokens.Table): string {
  const cell = (c: Tokens.TableCell, tag: 'th' | 'td'): string =>
    `<${tag}>${inline(c.tokens)}</${tag}>`;
  const head = `<tr>${token.header.map((c) => cell(c, 'th')).join('')}</tr>`;
  const rows = token.rows.map((r) => `<tr>${r.map((c) => cell(c, 'td')).join('')}</tr>`).join('');
  return `<table><thead>${head}</thead><tbody>${rows}</tbody></table>`;
}

function blockToken(token: Token): string {
  switch (token.type) {
    case 'space':
    case 'def':
      return '';
    case 'heading': {
      const h = token as Tokens.Heading;
      const level = Math.min(6, Math.max(1, Math.trunc(h.depth)));
      return `<h${String(level)}>${inline(h.tokens)}</h${String(level)}>`;
    }
    case 'paragraph':
      return `<p>${inline((token as Tokens.Paragraph).tokens)}</p>`;
    case 'text': {
      // a tight list item's text; at the top level it reads as a paragraph
      const t = token as Tokens.Text;
      return t.tokens === undefined ? escapeText(t.text) : inline(t.tokens);
    }
    case 'blockquote':
      return `<blockquote>${blocks((token as Tokens.Blockquote).tokens)}</blockquote>`;
    case 'list':
      return list(token as Tokens.List);
    case 'code':
      return `<pre><code>${escapeHtml((token as Tokens.Code).text)}</code></pre>`;
    case 'hr':
      return '<hr>';
    case 'table':
      return table(token as Tokens.Table);
    case 'html':
      return `<p>${escapeHtml(token.raw.trim())}</p>`;
    default:
      return inlineToken(token);
  }
}

function blocks(tokens: readonly Token[]): string {
  return tokens.map(blockToken).join('');
}

/**
 * The most backslashes a text may hold and still be lexed. marked reads each escape as a token, and
 * a text that is all escapes costs it about 5 us each, a little more than linearly. The LSP writes
 * every punctuation mark of its prose as an escape, so this bounds the lexing work in one pass.
 * Measured on the 72 rule pages of the pack after sanitising: at most 1417 (the README page), so
 * real text keeps its markdown with a margin of 5.6; 8000 escapes of the worst kind lex in 36 ms.
 */
export const MAX_ESCAPES = 8000;

/** True when the text holds more backslashes than the limit; stops counting at the limit. */
function overEscaped(text: string, limit: number): boolean {
  let n = 0;
  for (let i = text.indexOf('\\'); i !== -1; i = text.indexOf('\\', i + 1)) {
    if (++n > limit) return true;
  }
  return false;
}

/** A text too costly to lex, shown as it reads in one block: no markdown, no markup, no link. */
function plainText(text: string): string {
  const unescaped = text.replace(/\\([!-/:-@[-`{-~])/g, '$1');
  return `<pre><code>${escapeHtml(unescaped)}</code></pre>`;
}

/** Headings, paragraphs, lists, quotes, code, emphasis, tables and https/http links; nothing else. */
export function renderMarkdown(markdown: string): string {
  if (overEscaped(markdown, MAX_ESCAPES)) return plainText(markdown);
  return blocks(Lexer.lex(markdown));
}

export function contentSecurityPolicy(cspSource: string): string {
  return `default-src 'none'; style-src ${cspSource}; img-src ${cspSource}; font-src ${cspSource};`;
}

export interface PageParts {
  title: string;
  bodyHtml: string;
  cspSource: string;
  styleUri: string;
  link: { href: string; label: string } | null;
}

/** A page with no script; the policy meta comes first in the head. */
export function pageHtml(p: PageParts): string {
  const link =
    p.link === null
      ? ''
      : `<p class="more"><a href="${escapeHtml(p.link.href)}" rel="noreferrer">${escapeHtml(p.link.label)}</a></p>`;
  return [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head>',
    `<meta http-equiv="Content-Security-Policy" content="${escapeHtml(contentSecurityPolicy(p.cspSource))}">`,
    '<meta charset="utf-8">',
    `<title>${escapeHtml(p.title)}</title>`,
    `<link rel="stylesheet" href="${escapeHtml(p.styleUri)}">`,
    '</head>',
    '<body>',
    `<main>${p.bodyHtml}${link}</main>`,
    '</body>',
    '</html>',
  ].join('\n');
}
