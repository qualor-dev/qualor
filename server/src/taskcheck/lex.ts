/** A string literal: where its content is in the text, and the content as written. */
export interface Literal {
  start: number;
  end: number;
  content: string;
}

export interface LexedFile {
  /** String literals in file order. Char literals are not listed. */
  literals: Literal[];
  /**
   * The text with every literal (quotes included) and every comment replaced by spaces, line
   * breaks kept, so offsets and lines stay the same.
   */
  code: string;
}

type QuoteMode = 'line' | 'multi' | 'char';

interface Syntax {
  /** `//` and block comments. */
  slash: boolean;
  /** `#` comments: all, or all but `#[` (PHP attributes). */
  hash: 'none' | 'all' | 'attribute-safe';
  single: QuoteMode;
  double: Exclude<QuoteMode, 'char'>;
  /** Backtick strings: with escapes, or raw (no escapes). */
  backtick: 'none' | 'multi' | 'raw';
  triple: readonly string[];
  /** C# `@"…"`. */
  verbatim: boolean;
}

const JS: Syntax = {
  slash: true,
  hash: 'none',
  single: 'line',
  double: 'line',
  backtick: 'multi',
  triple: [],
  verbatim: false,
};
const C_LIKE: Syntax = { ...JS, single: 'char', backtick: 'none' };
const BY_EXTENSION = new Map<string, Syntax>();
function register(extensions: string, syntax: Syntax): void {
  for (const extension of extensions.split(' ')) BY_EXTENSION.set(extension, syntax);
}
register('js jsx mjs cjs ts tsx mts cts', JS);
register('php', {
  ...JS,
  hash: 'attribute-safe',
  single: 'multi',
  double: 'multi',
  backtick: 'none',
});
register('java scala swift', { ...C_LIKE, triple: ['"""'] });
register('kt kts', { ...C_LIKE, triple: ['"""'], backtick: 'raw' });
register('groovy dart', { ...C_LIKE, single: 'line', triple: ['"""', "'''"] });
register('cs', { ...C_LIKE, triple: ['"""'], verbatim: true });
register('go', { ...C_LIKE, backtick: 'raw' });
register('rs c h cc cpp cxx hpp hh', C_LIKE);
register('py', {
  slash: false,
  hash: 'all',
  single: 'line',
  double: 'line',
  backtick: 'none',
  triple: ['"""', "'''"],
  verbatim: false,
});
register('rb pl pm sh bash bats r ex exs', {
  slash: false,
  hash: 'all',
  single: 'multi',
  double: 'multi',
  backtick: 'none',
  triple: [],
  verbatim: false,
});

/** The longest escape a char literal holds: `'\u{10FFFF}'`. */
const CHAR_ESCAPE_MAX = 10;

function syntaxOf(path: string): Syntax {
  const dot = path.lastIndexOf('.');
  const slash = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
  if (dot <= slash) return JS;
  return BY_EXTENSION.get(path.slice(dot + 1).toLowerCase()) ?? JS;
}

const isBreak = (ch: string): boolean => ch === '\n' || ch === '\r';

/** The end (exclusive) of a char literal opening at `i`, or -1 where the `'` is code. */
function charEnd(text: string, i: number): number {
  const first = text.charAt(i + 1);
  if (first === '' || isBreak(first)) return -1;
  if (first !== '\\') {
    const next = i + 1 + String.fromCodePoint(text.codePointAt(i + 1) ?? 0).length;
    return text.charAt(next) === "'" ? next + 1 : -1;
  }
  // A backslash escape: the escaped character, then up to the closing quote.
  for (let j = i + 3; j < text.length && j <= i + 2 + CHAR_ESCAPE_MAX; j++) {
    const ch = text.charAt(j);
    if (ch === "'") return j + 1;
    if (isBreak(ch)) return -1;
  }
  return -1;
}

interface StringOptions {
  lineEnd: boolean;
  escapes: boolean;
  doubled: boolean;
}

/** The end of the line that starts at `from`: the first line break, or the end of the text. */
function lineEnd(text: string, from: number): number {
  let end = from;
  while (end < text.length && !isBreak(text.charAt(end))) end++;
  return end;
}

/** The length of the backslash escape at `at`: the backslash and the character it escapes, or a CRLF. */
function escapeLength(text: string, at: number): number {
  return text.startsWith('\r\n', at + 1) ? 3 : 2;
}

/** Reads one file left to right, collecting the string literals and blanking literals and comments. */
class Lexer {
  readonly literals: Literal[] = [];
  private readonly chars: string[];

  constructor(
    private readonly syntax: Syntax,
    private readonly text: string,
  ) {
    this.chars = text.split('');
  }

  run(): LexedFile {
    const { text } = this;
    let i = 0;
    while (i < text.length) {
      const end = this.tokenEnd(i);
      if (end === -1) {
        i += 1;
        continue;
      }
      const stop = Math.min(end, text.length);
      this.blank(i, stop);
      i = stop;
    }
    return { literals: this.literals, code: this.chars.join('') };
  }

  private blank(from: number, to: number): void {
    for (let k = from; k < to; k++) if (!isBreak(this.chars[k] ?? '')) this.chars[k] = ' ';
  }

  /** The end of the comment or literal that opens at `i`, or -1 where nothing opens. */
  private tokenEnd(i: number): number {
    const { text, syntax } = this;
    const ch = text.charAt(i);
    const two = text.slice(i, i + 2);
    if (syntax.slash && two === '//') return lineEnd(text, i);
    if (syntax.slash && two === '/*') {
      const close = text.indexOf('*/', i + 2);
      return close === -1 ? text.length : close + 2;
    }
    if (this.opensHashComment(ch, i)) return lineEnd(text, i);
    if (ch === '"' || ch === "'") return this.quotedEnd(i, ch);
    if (ch === '`' && syntax.backtick !== 'none') {
      return this.readString(i + 1, '`', {
        lineEnd: false,
        escapes: syntax.backtick === 'multi',
        doubled: false,
      });
    }
    return -1;
  }

  private opensHashComment(ch: string, i: number): boolean {
    const { hash } = this.syntax;
    if (hash === 'none' || ch !== '#') return false;
    return !(hash === 'attribute-safe' && this.text.charAt(i + 1) === '[');
  }

  /** The end of the string or char literal whose quote `ch` is at `i`, or -1 for a lone quote. */
  private quotedEnd(i: number, ch: string): number {
    const { text, syntax } = this;
    const triple = syntax.triple.find((t) => text.startsWith(t, i));
    const mode = ch === '"' ? syntax.double : syntax.single;
    if (
      ch === '"' &&
      syntax.verbatim &&
      (text.charAt(i - 1) === '@' || text.slice(i - 2, i) === '@$')
    ) {
      return this.readString(i + 1, '"', { lineEnd: false, escapes: false, doubled: true });
    }
    if (triple !== undefined) {
      return this.readString(i + 3, triple, { lineEnd: false, escapes: true, doubled: false });
    }
    if (mode === 'char') return charEnd(text, i);
    return this.readString(i + 1, ch, { lineEnd: mode === 'line', escapes: true, doubled: false });
  }

  /** Reads a literal whose content starts at `from`; returns the end of the whole literal. */
  private readString(from: number, close: string, opts: StringOptions): number {
    const { text } = this;
    let j = from;
    while (j < text.length) {
      const ch = text.charAt(j);
      if (opts.escapes && ch === '\\') {
        j += escapeLength(text, j);
        continue;
      }
      if (opts.lineEnd && isBreak(ch)) break;
      if (opts.doubled && text.startsWith(close, j) && text.startsWith(close, j + close.length)) {
        j += 2 * close.length;
        continue;
      }
      if (text.startsWith(close, j)) {
        this.literals.push({ start: from, end: j, content: text.slice(from, j) });
        return j + close.length;
      }
      j += 1;
    }
    const end = Math.min(j, text.length);
    this.literals.push({ start: from, end, content: text.slice(from, end) });
    return end;
  }
}

/**
 * Reads a test file for its string literals and its code, by the path's extension. It scans left
 * to right, so the first opener wins: a `//` inside a literal is text, and a quote inside a
 * comment is comment.
 */
export function lexTestFile(path: string, text: string): LexedFile {
  return new Lexer(syntaxOf(path), text).run();
}
