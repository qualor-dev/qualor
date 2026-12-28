/** Just past the JSON string that opens at `start` (its closing quote), or the text's end. */
function stringEnd(src: string, start: number): number {
  let i = start + 1;
  while (i < src.length) {
    const c = src.charAt(i);
    if (c === '"') return i + 1;
    // An escape takes the next character with it, a quote included.
    i += c === '\\' ? 2 : 1;
  }
  return src.length;
}

/**
 * The comment that starts at `i`, or null: where it ends and what replaces it (nothing for a line
 * comment, which stops before its line break; spaces with the line breaks kept for a block one).
 */
function commentAt(src: string, i: number): { end: number; text: string } | null {
  if (src[i] !== '/') return null;
  if (src[i + 1] === '/') {
    const lineBreak = src.indexOf('\n', i);
    return { end: lineBreak < 0 ? src.length : lineBreak, text: '' };
  }
  if (src[i + 1] !== '*') return null;
  const end = src.indexOf('*/', i + 2);
  if (end < 0) throw new SyntaxError('unterminated comment');
  return { end: end + 2, text: src.slice(i, end + 2).replace(/[^\n]/g, ' ') };
}

/**
 * JSON with `//` and `/* *\/` comments, as HTMLHint reads .htmlhintrc (strip-json-comments).
 * `trailingCommas` also takes a comma before a closing bracket, as TypeScript reads tsconfig.json.
 */
export function parseJsonc(text: string, options: { trailingCommas?: boolean } = {}): unknown {
  const src = text.replace(/^\uFEFF/, '');
  const out: string[] = [];
  /** Where the comma is that nothing but space and comments follows so far; -1 = none. */
  let comma = -1;
  for (let i = 0; i < src.length;) {
    const comment = commentAt(src, i);
    if (comment !== null) {
      out.push(comment.text);
      i = comment.end;
      continue;
    }
    const end = src[i] === '"' ? stringEnd(src, i) : i + 1;
    const part = src.slice(i, end);
    if ((part === '}' || part === ']') && comma >= 0 && options.trailingCommas === true) {
      out[comma] = ' ';
    }
    if (part === ',') comma = out.length;
    else if (part.trim() !== '') comma = -1;
    out.push(part);
    i = end;
  }
  return JSON.parse(out.join(''));
}
