/** A task title is cut at this many characters. */
export const TASK_TITLE_CHARS = 255;
/** A key named among the tasks not read is cut at this many characters. */
export const TASK_KEY_CHARS = 255;
/** A task body is cut at this many characters. */
export const TASK_BODY_CHARS = 12_000;
/** The converter reads at most this many characters of HTML. */
export const HTML_INPUT_MAX_CHARS = 262_144;

const REPLACEMENT = '�';
/** The longest entity body (between `&` and `;`) that is looked at: `#99999999999` fits. */
const ENTITY_BODY_MAX = 12;

const NAMED_ENTITIES: Readonly<Record<string, string>> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
};

/** Block elements whose end is a line break. */
const BLOCK_END_TAGS: ReadonlySet<string> = new Set([
  'p',
  'div',
  'li',
  'tr',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'blockquote',
  'pre',
]);

function escapeRegExp(text: string): string {
  return text.replaceAll(/[.*+?^${}()|[\]\\]/g, String.raw`\$&`);
}

/** Keys of the ticked Jira projects in `text`, in order of appearance, upper-cased, once each. */
export function jiraKeysFor(text: string, projectKeys: readonly string[]): string[] {
  const found: { index: number; key: string }[] = [];
  for (const projectKey of projectKeys) {
    if (projectKey === '') continue;
    const pattern = new RegExp(
      String.raw`(?<![A-Za-z0-9])${escapeRegExp(projectKey)}-(\d{1,10})(?!\d)`,
      'gi',
    );
    for (const match of text.matchAll(pattern)) {
      found.push({ index: match.index, key: match[0].toUpperCase() });
    }
  }
  found.sort((a, b) => a.index - b.index);
  return [...new Set(found.map((entry) => entry.key))];
}

export function normalizeNewlines(text: string): string {
  return text.replaceAll('\r\n', '\n').replaceAll('\r', '\n');
}

/** Cuts to at most `max` UTF-16 units without ending inside a surrogate pair. */
export function cutTo(text: string, max: number): { text: string; cut: boolean } {
  if (text.length <= max) return { text, cut: false };
  let end = Math.max(0, max);
  const before = end > 0 ? text.charCodeAt(end - 1) : 0;
  const at = text.charCodeAt(end);
  if (before >= 0xd800 && before <= 0xdbff && at >= 0xdc00 && at <= 0xdfff) end -= 1;
  return { text: text.slice(0, end), cut: true };
}

/** The decoded text of an entity body such as `amp` or `#x42`, or `null` when it is not one. */
function decodeEntity(body: string): string | null {
  const named = NAMED_ENTITIES[body];
  if (named !== undefined) return named;
  let codePoint: number;
  if (/^#\d+$/.test(body)) codePoint = Number.parseInt(body.slice(1), 10);
  else if (/^#[xX][0-9a-fA-F]+$/.test(body)) codePoint = Number.parseInt(body.slice(2), 16);
  else return null;
  const invalid =
    codePoint === 0 || codePoint > 0x10ffff || (codePoint >= 0xd800 && codePoint <= 0xdfff);
  return invalid ? REPLACEMENT : String.fromCodePoint(codePoint);
}

/** Line breaks and tabs stay; other control characters go; a no-break space is a plain space. */
function cleanCharacter(char: string): string {
  const code = char.charCodeAt(0);
  if (code === 0xa0) return ' ';
  if (code === 9 || code === 10 || code === 13) return char;
  return code < 0x20 || (code >= 0x7f && code <= 0x9f) ? '' : char;
}

/**
 * HTML to plain text in one left-to-right pass: no nested or backtracking pattern, so the cost is
 * linear in the (capped) input whatever the nesting. The input is cut at
 * {@link HTML_INPUT_MAX_CHARS} first, never inside a surrogate pair; `cut` says it was (S27).
 */
export function htmlToText(html: string): { text: string; cut: boolean } {
  const { text: source, cut } = cutTo(html, HTML_INPUT_MAX_CHARS);
  const parts: string[] = [];
  let last = '';
  const emit = (piece: string): void => {
    if (piece === '') return;
    parts.push(piece);
    last = piece.at(-1) ?? last;
  };
  const lineBreak = (): void => emit('\n');

  let i = 0;
  while (i < source.length) {
    const char = source.charAt(i);
    if (char === '<') {
      const next = tagAt(source, i, emit, lineBreak, () => last);
      if (next === -1) break;
      if (next > i) {
        i = next;
        continue;
      }
    } else if (char === '&') {
      const decoded = entityAt(source, i);
      if (decoded) {
        emit(cleanCharacter(decoded.text));
        i = decoded.end;
        continue;
      }
    }
    emit(cleanCharacter(char));
    i += 1;
  }

  const lines = normalizeNewlines(parts.join(''))
    .replaceAll(/[ \t]+/g, ' ')
    .split('\n')
    .map((line) => line.trim());
  const text = lines
    .join('\n')
    .replaceAll(/\n{3,}/g, '\n\n')
    .trim();
  return { text, cut };
}

function entityAt(source: string, start: number): { text: string; end: number } | null {
  const limit = Math.min(source.length, start + 1 + ENTITY_BODY_MAX + 1);
  for (let j = start + 1; j < limit; j += 1) {
    if (source[j] !== ';') continue;
    const decoded = decodeEntity(source.slice(start + 1, j));
    return decoded === null ? null : { text: decoded, end: j + 1 };
  }
  return null;
}

const SCRIPT_END = /<\/script/gi;
const STYLE_END = /<\/style/gi;

/**
 * The end of a comment, doctype or processing instruction at `start`; undefined for any other `<`.
 */
function specialEnd(source: string, start: number): number | undefined {
  if (source.startsWith('<!--', start)) {
    const close = source.indexOf('-->', start + 4);
    return close === -1 ? -1 : close + 3;
  }
  const second = source[start + 1] ?? '';
  if (second === '!' || second === '?') {
    const close = source.indexOf('>', start + 2);
    return close === -1 ? -1 : close + 1;
  }
  return undefined;
}

const isAsciiLetter = (code: number): boolean =>
  (code >= 65 && code <= 90) || (code >= 97 && code <= 122);

/** The end of a script or style element, whose body is not markup; -1 when it is never closed. */
function rawTextEnd(source: string, name: string, openEnd: number): number {
  const pattern = name === 'script' ? SCRIPT_END : STYLE_END;
  pattern.lastIndex = openEnd + 1;
  const end = pattern.exec(source);
  if (end === null) return -1;
  const endClose = source.indexOf('>', end.index);
  return endClose === -1 ? -1 : endClose + 1;
}

/** What an opening tag adds to the text: a line break, or a list bullet. */
function emitOpeningText(
  name: string,
  emit: (piece: string) => void,
  lineBreak: () => void,
  lastChar: () => string,
): void {
  if (name === 'br') lineBreak();
  else if (name === 'li') {
    if (lastChar() !== '' && lastChar() !== '\n') lineBreak();
    emit('- ');
  }
}

/** What a closing tag adds to the text: a line break, or a space between cells. */
function emitClosingText(name: string, emit: (piece: string) => void, lineBreak: () => void): void {
  if (BLOCK_END_TAGS.has(name)) lineBreak();
  else if (name === 'td' || name === 'th') emit(' ');
}

/**
 * Handles the `<` at `start`. Returns the index after what it consumed, `start` when the `<` is
 * plain text, or -1 when the rest of the input is dropped (no closing `>`, or an unclosed script,
 * style or comment).
 */
function tagAt(
  source: string,
  start: number,
  emit: (piece: string) => void,
  lineBreak: () => void,
  lastChar: () => string,
): number {
  const special = specialEnd(source, start);
  if (special !== undefined) return special;
  const closing = source[start + 1] === '/';
  const nameStart = start + (closing ? 2 : 1);
  if (!isAsciiLetter(source.charCodeAt(nameStart))) return start;
  let nameEnd = nameStart + 1;
  while (nameEnd < source.length && /[A-Za-z0-9]/.test(source.charAt(nameEnd))) nameEnd += 1;
  const name = source.slice(nameStart, nameEnd).toLowerCase();
  const close = source.indexOf('>', nameEnd);
  if (close === -1) return -1;
  const selfClosed = source[close - 1] === '/';
  if (!closing && !selfClosed && (name === 'script' || name === 'style')) {
    return rawTextEnd(source, name, close);
  }
  if (closing) emitClosingText(name, emit, lineBreak);
  else emitOpeningText(name, emit, lineBreak, lastChar);
  return close + 1;
}
