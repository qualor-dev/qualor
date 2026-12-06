import type { Node } from 'web-tree-sitter';
import type { ReportFinding } from '@qualor/shared';
import { FAMILY_RULES, familyOf } from '../metrics/rules';
import type { GrammarId } from '../parse/grammars';
import { guardFinding, listed } from './findings';
import { codeTokens, counts, dice, sourceOf, STRING_LITERAL, walkTree } from './tests/helpers';
import type { Hunk } from './types';

export interface Marker {
  /** The marker as written, blanks collapsed: base and head markers match by all of it. */
  text: string;
  line: number;
  /** The last line of the comment, annotation or attribute that holds it, when that is later. */
  lastLine?: number;
  kind: 'comment' | 'annotation' | 'attribute' | 'pragma';
  hides: 'findings' | 'coverage';
}

/** How much of a marker's text a message shows. */
const MAX_TEXT = 80;
/** How far an annotation's argument list is followed when the grammar leaves it outside the node. */
const MAX_ARGUMENTS = 400;

const PROSE = /\.(?:md|mdx|markdown|rst|adoc|asciidoc|txt)$/i;

/**
 * Whether a file is prose, where only `gitleaks:allow` is read (Rulings PF17, PF25): Markdown,
 * reStructuredText, AsciiDoc and plain text. Another marker there documents a tool, in a sentence
 * or a table, and hides nothing.
 */
export const isProse = (filePath: string): boolean => PROSE.test(filePath);

/** The one marker of prose: Gitleaks scans every file and honours it on any line (Ruling PF25). */
const PROSE_MARKER = /^gitleaks: ?allow/;

/** Comment keywords from the tools' own documentation, as written there: case matters, blanks do not. */
const COMMENT_KEYWORDS: ReadonlyArray<readonly [string, Marker['hides']]> = [
  ...[
    'eslint-disable',
    '@ts-ignore',
    '@ts-expect-error',
    '@ts-nocheck',
    'NOSONAR',
    'type: ignore',
    'nosec',
    'NOPMD',
    'nolint',
    'lint:ignore',
    'lint:file-ignore',
    'rubocop:disable',
    'rubocop:todo',
    '@phpstan-ignore',
    'nosemgrep',
    'cppcheck-suppress',
    'NOLINT',
    'NOLINTNEXTLINE',
    'NOLINTBEGIN',
    'swiftlint:disable',
    'stylelint-disable',
    'gitleaks:allow',
    'ast-grep-ignore',
    'trivy:ignore',
  ].map((keyword) => [keyword, 'findings'] as const),
  ...[
    'istanbul ignore',
    'c8 ignore',
    'v8 ignore',
    '@codeCoverageIgnore',
    'node:coverage ignore',
    'node:coverage disable',
  ].map((keyword) => [keyword, 'coverage'] as const),
];

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** A keyword with flexible blanks: any run where it has a space, none needed after a colon. */
function keywordPattern(keyword: string): string {
  return escapeRegExp(keyword)
    .replace(/: ?/g, String.raw`:\s*`)
    .replace(/ /g, String.raw`\s+`);
}

/** Each letter in either case: `noqa` is also `NOQA`. */
function anyCase(word: string): string {
  return [...word].map((c) => `[${c.toLowerCase()}${c.toUpperCase()}]`).join('');
}

/** A comment marker: its pattern, what it hides, and how it ends. */
interface CommentMarker {
  pattern: string;
  hides: Marker['hides'];
  /** False when the tool searches for the marker as a prefix (coverage.py's `no coverage`). */
  wholeWord: boolean;
  /**
   * A directive only where its `/*` opens the comment (ESLint's). Checked in a comment node of a
   * grammar, which holds one comment; a line read without a grammar counts it anywhere.
   */
  opensComment?: boolean;
}

/** Markers whose spelling varies, from the tools' own documentation. */
const COMMENT_PATTERNS: readonly CommentMarker[] = [
  // Ruff and flake8 read `noqa` in any case.
  { pattern: anyCase('noqa'), hides: 'findings', wholeWord: true },
  // coverage.py searches each line for `#\s*(pragma|PRAGMA)[:\s]?\s*(no|NO)\s*(cover|COVER)`.
  {
    pattern: String.raw`${anyCase('pragma')}[:\s]?\s*${anyCase('no')}\s*${anyCase('cover')}`,
    hides: 'coverage',
    wholeWord: false,
  },
  // Ruling P52: every ESLint rule configuration comment, whatever it sets: options can weaken a
  // rule as surely as "off". ESLint reads it from block comments only, as `/* eslint curly: 2 */`
  // or `/* eslint { "curly": 2 } */`: any text after the keyword but a `--` description counts.
  // The look-behind runs only where the keyword matched.
  {
    pattern: String.raw`eslint(?<=\/\*\s*eslint)(?=\s+(?!--|\*\/)\S)`,
    hides: 'findings',
    wholeWord: true,
    opensComment: true,
  },
  // HTMLHint inline rule configuration that turns a rule off: `<!-- htmlhint attr-lowercase:false -->`.
  {
    pattern: String.raw`htmlhint(?<=<!--\s*htmlhint)\s(?:(?!-->|<!--)[\s\S])*?(?<![\w-])[\w-]+\s*:\s*false`,
    hides: 'findings',
    wholeWord: true,
  },
];

/** Every marker, one capturing group each: longest keywords first, then the patterns. */
const COMMENT_MARKERS: readonly CommentMarker[] = [
  ...[...COMMENT_KEYWORDS]
    .sort((a, b) => b[0].length - a[0].length)
    .map(([keyword, hides]) => ({ pattern: keywordPattern(keyword), hides, wholeWord: true })),
  ...COMMENT_PATTERNS,
];

// Whole tokens, where the tool reads whole words: NOLINTNEXTLINE is not NOLINT.
const WORD_END = '(?![A-Za-z0-9_])';
const ALTERNATIVES = COMMENT_MARKERS.map((m) => `(${m.pattern})${m.wholeWord ? WORD_END : ''}`);
const COMMENT_PATTERN = new RegExp(`(?<![A-Za-z0-9_])(?:${ALTERNATIVES.join('|')})`, 'g');
const CLOSERS = /\*\/|-->/g;

/** The text with every blank run collapsed to one space, trimmed. */
function normalized(value: string): string {
  return value.replace(/\s+/g, ' ').trim();
}

/** A marker's text as a message shows it. */
function shown(text: string): string {
  return text.slice(0, MAX_TEXT);
}

const positions = (text: string, pattern: RegExp): number[] =>
  Array.from(text.matchAll(pattern), (m) => m.index);

/** The line a source ends on, from the line it starts on: trailing blanks do not count. */
function lastLineOf(source: string, firstLine: number): number {
  return firstLine + source.trimEnd().split('\n').length - 1;
}

/** The marker with the last line of what holds it, when that is a later line (Ruling PF32). */
function withLastLine(marker: Marker, lastLine: number): Marker {
  return lastLine > marker.line ? { ...marker, lastLine } : marker;
}

/**
 * The markers inside one comment node (`node`) or one line read without a grammar. A marker's text
 * runs from its keyword to the next marker, the closing delimiter or the end, so the texts never
 * overlap and many markers on one line stay linear.
 */
function commentMarkers(comment: string, firstLine: number, node: boolean): Marker[] {
  const starts: { start: number; hides: Marker['hides'] }[] = [];
  for (const match of comment.matchAll(COMMENT_PATTERN)) {
    const marker = COMMENT_MARKERS[match.slice(1).findIndex((g) => g !== undefined)];
    if (marker === undefined) continue;
    // A comment node holds one comment: a `/* eslint` after its start is comment text.
    if (node && marker.opensComment === true && comment.lastIndexOf('/*', match.index) !== 0) {
      continue;
    }
    starts.push({ start: match.index, hides: marker.hides });
  }
  if (starts.length === 0) return [];
  const closers = positions(comment, CLOSERS);
  const breaks = positions(comment, /\n/g);
  // A comment node's markers end where the comment ends; a line read alone ends with the line.
  const last = node ? lastLineOf(comment, firstLine) : firstLine;
  let closer = 0;
  let lines = 0;
  return starts.map(({ start, hides }, i) => {
    while ((closers[closer] ?? Infinity) < start) closer++;
    while ((breaks[lines] ?? Infinity) < start) lines++;
    const next = starts[i + 1]?.start ?? comment.length;
    const end = Math.min(next, closers[closer] ?? comment.length);
    const marker: Marker = {
      text: normalized(comment.slice(start, end)),
      line: firstLine + lines,
      kind: 'comment',
      hides,
    };
    return withLastLine(marker, last);
  });
}

function simpleName(qualified: string): string {
  return qualified.split('.').at(-1) ?? qualified;
}

/** The annotation as written, with its argument list when the grammar left it outside the node. */
function annotationText(text: string, node: Node): string {
  let end = node.endIndex;
  if (text[end] === '(') {
    let depth = 0;
    for (let i = end; i < Math.min(text.length, end + MAX_ARGUMENTS); i++) {
      if (text[i] === '(') depth++;
      else if (text[i] === ')' && --depth === 0) {
        end = i + 1;
        break;
      }
    }
  }
  return text.slice(node.startIndex, end);
}

/** Annotations that hide findings: SpotBugs reads `@SuppressFBWarnings`, detekt both Kotlin names. */
const JAVA_SUPPRESS = new Set(['SuppressWarnings', 'SuppressFBWarnings']);
const KOTLIN_SUPPRESS = new Set(['Suppress', 'SuppressWarnings']);

function nodeMarker(grammar: GrammarId, node: Node, text: string): Marker | null {
  const line = node.startPosition.row + 1;
  const written = sourceOf(text, node);
  if (grammar === 'java' && (node.type === 'annotation' || node.type === 'marker_annotation')) {
    const name = /^@\s*([\w.]+)/.exec(written)?.[1];
    if (name === undefined || !JAVA_SUPPRESS.has(simpleName(name))) return null;
    const marker: Marker = {
      text: normalized(written),
      line,
      kind: 'annotation',
      hides: 'findings',
    };
    return withLastLine(marker, lastLineOf(written, line));
  }
  if (grammar === 'kotlin' && node.type === 'annotation') {
    const name = /^@\s*(?:\w+:\s*)?([\w.]+)/.exec(written)?.[1];
    if (name === undefined || !KOTLIN_SUPPRESS.has(simpleName(name))) return null;
    const annotation = annotationText(text, node);
    const marker: Marker = {
      text: normalized(annotation),
      line,
      kind: 'annotation',
      hides: 'findings',
    };
    return withLastLine(marker, lastLineOf(annotation, line));
  }
  if (grammar === 'csharp' && node.type === 'attribute') {
    const name = /^([\w.]+)/.exec(written)?.[1];
    const simple = name === undefined ? '' : simpleName(name).replace(/Attribute$/, '');
    if (simple !== 'SuppressMessage' && simple !== 'ExcludeFromCodeCoverage') return null;
    const marker: Marker = {
      text: normalized(`[${written}]`),
      line,
      kind: 'attribute',
      hides: simple === 'SuppressMessage' ? 'findings' : 'coverage',
    };
    // The attribute ends with its list's `]`.
    const list = node.parent?.type === 'attribute_list' ? node.parent : node;
    return withLastLine(marker, lastLineOf(text.slice(node.startIndex, list.endIndex), line));
  }
  if (grammar === 'csharp' && node.type === 'preproc_pragma') {
    if (!/^#pragma\s+warning\s+disable\b/.test(written)) return null;
    return { text: normalized(written), line, kind: 'pragma', hides: 'findings' };
  }
  return null;
}

/**
 * The suppression markers of one file side. A file with a grammar yields its comment nodes (not
 * strings, not docstrings), annotations, attributes and pragmas. Without a grammar the text is
 * scanned line by line.
 */
export function markersIn(grammar: GrammarId | null, root: Node | null, text: string): Marker[] {
  if (grammar === null || root === null) {
    return text.split(/\r?\n/).flatMap((row, index) => commentMarkers(row, index + 1, false));
  }
  const comments = FAMILY_RULES[familyOf(grammar)].comments;
  const found: Marker[] = [];
  walkTree(root, null, (node) => {
    if (comments.has(node.type)) {
      found.push(...commentMarkers(sourceOf(text, node), node.startPosition.row + 1, true));
      return [];
    }
    const marker = nodeMarker(grammar, node, text);
    if (marker !== null) {
      found.push(marker);
      return [];
    }
    return undefined;
  });
  return found;
}

/** The markers of a prose file, read line by line: only `gitleaks:allow` (Rulings PF17, PF25). */
export function proseMarkers(text: string): Marker[] {
  if (!text.includes('gitleaks:')) return [];
  return markersIn(null, null, text).filter((marker) => PROSE_MARKER.test(marker.text));
}

const NOUNS: Record<Marker['kind'], string> = {
  comment: 'a comment',
  annotation: 'an annotation',
  attribute: 'an attribute',
  pragma: 'a pragma',
};

function object(hides: ReadonlySet<Marker['hides']>): string {
  if (hides.size === 2) return 'findings or coverage';
  return hides.has('coverage') ? 'lines from coverage' : 'findings';
}

function textCounts(markers: readonly Marker[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const marker of markers) counts.set(marker.text, (counts.get(marker.text) ?? 0) + 1);
  return counts;
}

/**
 * The markers of the head that the base does not have (a multiset difference), in head order.
 * Each base marker takes a head marker of its text, the earliest first. With `addedLine`, which
 * tells the head lines the change added, it takes one on an unchanged line first (Ruling PF20), so
 * the markers left sit on lines the change added.
 */
export function addedMarkers(
  base: readonly Marker[],
  head: readonly Marker[],
  addedLine?: (line: number) => boolean,
): Marker[] {
  const remaining = textCounts(base);
  const byLine = [...head].sort((a, b) => a.line - b.line);
  const order =
    addedLine === undefined
      ? byLine
      : [...byLine.filter((m) => !addedLine(m.line)), ...byLine.filter((m) => addedLine(m.line))];
  const kept = new Set<Marker>();
  for (const marker of order) {
    const left = remaining.get(marker.text) ?? 0;
    if (left > 0) remaining.set(marker.text, left - 1);
    else kept.add(marker);
  }
  return byLine.filter((marker) => kept.has(marker));
}

/** Ruling PF33: how much of its code must move with a marker into a file the change keeps. */
export const MOVE_SIMILARITY = 0.8;

/** How a file writes comments and annotations, for reading the code under a marker. */
interface CodeSyntax {
  /** Matches a string literal, captured and kept, or a comment, which is blanked. */
  comments: RegExp | null;
  /** Matches, where it is set to, the start of an annotation or an attribute. */
  opener: RegExp | null;
}

const LINE_COMMENT = String.raw`//[^\n]*`;
const BLOCK_COMMENT = String.raw`/\*[\s\S]*?(?:\*/|$)`;
const HASH_COMMENT = String.raw`#[^\n]*`;
const MARKUP_COMMENT = String.raw`<!--[\s\S]*?(?:-->|$)`;
/** `@Name`, with a Kotlin use-site target; an argument list after it is read as a group. */
const AT_ANNOTATION = String.raw`@\s*(?:\w+\s*:\s*)?[\w.]+`;

const commentsOf = (patterns: readonly string[]): RegExp =>
  new RegExp(`(${STRING_LITERAL})|${patterns.join('|')}`, 'g');
const openerOf = (patterns: readonly string[]): RegExp => new RegExp(patterns.join('|'), 'y');

const SLASH_SYNTAX: CodeSyntax = {
  comments: commentsOf([LINE_COMMENT, BLOCK_COMMENT]),
  opener: openerOf([AT_ANNOTATION]),
};
const SYNTAX: Readonly<Record<'prose' | 'none' | GrammarId, CodeSyntax>> = {
  prose: { comments: null, opener: null },
  // A file without a grammar: `//`, `/*` and `#` open a comment only at the start of a line or
  // after a blank, so a URL keeps its `//`. `#[` opens an attribute, as in Rust.
  none: {
    comments: commentsOf([
      String.raw`(?<!\S)//[^\n]*`,
      String.raw`(?<!\S)/\*[\s\S]*?(?:\*/|$)`,
      String.raw`(?<!\S)#(?!!?\[)[^\n]*`,
      MARKUP_COMMENT,
    ]),
    opener: openerOf([AT_ANNOTATION, String.raw`#!?\[`]),
  },
  typescript: SLASH_SYNTAX,
  tsx: SLASH_SYNTAX,
  javascript: SLASH_SYNTAX,
  java: SLASH_SYNTAX,
  kotlin: SLASH_SYNTAX,
  swift: SLASH_SYNTAX,
  csharp: { comments: SLASH_SYNTAX.comments, opener: openerOf([String.raw`\[`]) },
  go: { comments: SLASH_SYNTAX.comments, opener: null },
  c: { comments: SLASH_SYNTAX.comments, opener: null },
  cpp: { comments: SLASH_SYNTAX.comments, opener: null },
  php: {
    comments: commentsOf([LINE_COMMENT, BLOCK_COMMENT, String.raw`#(?!\[)[^\n]*`]),
    opener: openerOf([String.raw`#\[`]),
  },
  python: { comments: commentsOf([HASH_COMMENT]), opener: openerOf([AT_ANNOTATION]) },
  ruby: { comments: commentsOf([HASH_COMMENT]), opener: null },
  html: { comments: commentsOf([MARKUP_COMMENT]), opener: null },
  css: { comments: commentsOf([BLOCK_COMMENT]), opener: null },
};

/** The text with its comments blanked, line breaks kept, so every line and column stays put. */
function blankComments(text: string, comments: RegExp): string {
  return text.replace(comments, (all: string, literal: string | undefined) =>
    literal === undefined ? all.replace(/[^\r\n]/g, ' ') : all,
  );
}

/** The blanked text with the marker blanked too where it is still written, as code markers are. */
function withoutMarker(written: string, blanked: string, text: string): string {
  const m = new RegExp(escapeRegExp(text).replace(/ /g, String.raw`\s+`)).exec(written);
  if (m === null) return blanked;
  const end = m.index + m[0].length;
  return `${blanked.slice(0, m.index)}${m[0].replace(/[^\r\n]/g, ' ')}${blanked.slice(end)}`;
}

const QUOTED = /"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`/y;
const ARGUMENTS = /\s*\(/y;

/**
 * Where a bracket group open `depth` deep closes in a line, read from `from`: the index after its
 * closer, or, with `depth` above 0, the line's length and the depth still open. Strings are skipped.
 */
function groupEnd(line: string, from: number, depth: number): { end: number; depth: number } {
  let open = depth;
  for (let i = from; i < line.length; i++) {
    QUOTED.lastIndex = i;
    const quoted = QUOTED.exec(line);
    if (quoted !== null) {
      i += quoted[0].length - 1;
      continue;
    }
    const c = line.charAt(i);
    if ('([{'.includes(c)) open++;
    else if (')]}'.includes(c) && --open === 0) return { end: i + 1, depth: 0 };
  }
  return { end: line.length, depth: open };
}

/**
 * A line without the annotations and attributes at its start, and the depth of an argument list
 * left open at its end, which the next line goes on with (`depth`).
 */
function afterAnnotations(
  line: string,
  opener: RegExp | null,
  depth: number,
): { code: string; depth: number } {
  let at = 0;
  let open = depth;
  for (;;) {
    if (open > 0) {
      const group = groupEnd(line, at, open);
      if (group.depth > 0) return { code: '', depth: group.depth };
      at = group.end;
      open = 0;
    }
    const rest = line.slice(at);
    if (opener === null) return { code: rest, depth: 0 };
    opener.lastIndex = at + rest.length - rest.trimStart().length;
    const start = opener.exec(line);
    if (start === null) return { code: rest, depth: 0 };
    at = opener.lastIndex;
    if (start[0].endsWith('[')) {
      open = 1;
      continue;
    }
    ARGUMENTS.lastIndex = at;
    if (ARGUMENTS.exec(line) !== null) {
      at = ARGUMENTS.lastIndex;
      open = 1;
    }
  }
}

/** The code of each line of a file, and where the next code is (Ruling PF33). */
interface CodeLines {
  tokens: readonly (readonly string[])[];
  /** For each line, the index of the first line from it on that holds code; -1 when none does. */
  next: readonly number[];
}

/**
 * The code of every line once comments, annotations and attributes are gone, in one pass down the
 * file, and the next code from every line, in one pass up. So reading the code under many markers
 * stays linear.
 */
function codeLines(blanked: readonly string[], opener: RegExp | null): CodeLines {
  const tokens: string[][] = [];
  let depth = 0;
  for (const row of blanked) {
    const line = afterAnnotations(row, opener, depth);
    depth = line.depth;
    tokens.push(codeTokens(line.code));
  }
  const next = new Array<number>(tokens.length + 1).fill(-1);
  for (let i = tokens.length - 1; i >= 0; i--) {
    next[i] = (tokens[i]?.length ?? 0) > 0 ? i : (next[i + 1] ?? -1);
  }
  return { tokens, next };
}

/**
 * Ruling PF33: the code of a marker, as tokens. The code on the marker's own lines, when they hold
 * any; otherwise the first line after them that holds code. Blank lines, punctuation, comments,
 * annotations and attributes are no code, so a stack of attributes is read through to the
 * declaration under it. Nothing after the marker gives no tokens.
 */
function codeOf(
  written: readonly string[],
  blanked: readonly string[],
  lines: CodeLines,
  marker: Marker,
  opener: RegExp | null,
): readonly string[] {
  const first = marker.line - 1;
  const last = Math.max(first, (marker.lastLine ?? marker.line) - 1);
  const own = withoutMarker(
    written.slice(first, last + 1).join('\n'),
    blanked.slice(first, last + 1).join('\n'),
    marker.text,
  ).split('\n');
  let depth = 0;
  for (const row of own) {
    const line = afterAnnotations(row, opener, depth);
    depth = line.depth;
    const tokens = codeTokens(line.code);
    if (tokens.length > 0) return tokens;
  }
  return lines.tokens[lines.next[last + 1] ?? -1] ?? [];
}

/** A marker and the code under it (Ruling PF33). */
export interface Coded {
  marker: Marker;
  code: readonly string[];
}

/**
 * Each marker of a text with the code under it, read with the grammar's comments and annotations.
 * Prose has none. A file without a grammar is read with the common forms.
 */
export function withCode(
  text: string,
  grammar: GrammarId | 'prose' | null,
  markers: readonly Marker[],
): Coded[] {
  if (markers.length === 0) return [];
  const syntax = SYNTAX[grammar ?? 'none'];
  const written = text.split('\n');
  const blanked =
    syntax.comments === null ? written : blankComments(text, syntax.comments).split('\n');
  const lines = codeLines(blanked, syntax.opener);
  return markers.map((marker) => ({
    marker,
    code: codeOf(written, blanked, lines, marker, syntax.opener),
  }));
}

/** Ruling PF33: the comment directives that reach one line, or the declaration under them. */
const LINE_DIRECTIVES: ReadonlySet<string> = new Set([
  'eslint-disable-line',
  'eslint-disable-next-line',
  'stylelint-disable-line',
  'stylelint-disable-next-line',
  'nolint',
  'NOLINT',
  'NOLINTNEXTLINE',
  '@ts-ignore',
  '@ts-expect-error',
  'NOSONAR',
  'NOPMD',
  'nosec',
  'nosemgrep',
  'lint:ignore',
  'gitleaks:allow',
  'cppcheck-suppress',
  '@phpstan-ignore',
  '@phpstan-ignore-line',
  '@phpstan-ignore-next-line',
  'swiftlint:disable:next',
  'swiftlint:disable:this',
  'swiftlint:disable:previous',
  'ast-grep-ignore',
  'trivy:ignore',
]);

/**
 * Ruling PF33: whether a marker reaches one line or one declaration, so it may move with its code
 * into a file the change keeps. The comments of LINE_DIRECTIVES do. So do annotations and
 * attributes, except a Kotlin `@file:` annotation and a C# `[SuppressMessage]` with a `Scope` or a
 * `Target`. Every other marker reaches a range or the whole file, or cannot be read.
 */
export function isLineMarker(marker: Marker): boolean {
  const reach = reachOf(marker);
  if (reach === null) return false;
  if (marker.kind === 'comment') return LINE_DIRECTIVES.has(reach.directive);
  if (marker.kind === 'annotation') return !reach.directive.startsWith('file:');
  if (marker.kind === 'attribute') return !/\b(?:Scope|Target)=/.test(reach.directive);
  return false;
}

/** The new markers of one file of the change, each with its code at the head. */
export interface GainedMarkers {
  path: string;
  /** Whether the change adds the file: a marker moves into it by its text alone. */
  added: boolean;
  markers: readonly Coded[];
}

/**
 * Rulings PF20, PF31, PF32, PF33: markers that move from a file the change deletes into another
 * file of the change are not new. Each deleted marker offsets one new marker of its text, as one
 * multiset across the change: the files in the order given, each in line order. A file the change
 * adds takes a deleted marker by its text alone. A file the change keeps takes only a line marker
 * (`isLineMarker`), and only from a copy whose code is like its own: the Dice score of their tokens
 * reaches MOVE_SIMILARITY. Moves with their code go first, to the added files, then to the kept
 * files, each from the copy whose code is the most like its own. The added files then take what is
 * left.
 */
export function withoutMoved(
  files: readonly GainedMarkers[],
  deleted: readonly Coded[],
): Map<string, Marker[]> {
  // The deleted markers left, by text, in the order given.
  const left = new Map<string, Coded[]>();
  for (const entry of deleted) {
    const copies = left.get(entry.marker.text);
    if (copies === undefined) left.set(entry.marker.text, [entry]);
    else copies.push(entry);
  }
  const bags = new Map<Coded, Map<string, number>>();
  const bag = (entry: Coded): Map<string, number> => {
    let found = bags.get(entry);
    if (found === undefined) {
      found = counts(entry.code);
      bags.set(entry, found);
    }
    return found;
  };
  // The Dice score of two codes' tokens; no code is like only no code.
  const likeness = (a: Coded, b: Coded): number =>
    a.code.length === 0 || b.code.length === 0
      ? Number(a.code.length === b.code.length)
      : dice(bag(a), a.code.length, bag(b), b.code.length);
  /** Takes the copy of the entry's text whose code is the most like its own; any with `anyCode`. */
  const take = (entry: Coded, anyCode: boolean): boolean => {
    const copies = left.get(entry.marker.text) ?? [];
    let best = -1;
    let score = 0;
    for (const [i, copy] of copies.entries()) {
      const s = anyCode ? 1 : likeness(entry, copy);
      if (s >= MOVE_SIMILARITY && s > score) {
        best = i;
        score = s;
      }
    }
    if (best < 0) return false;
    copies.splice(best, 1);
    return true;
  };
  const moved = new Set<Coded>();
  const offset = (
    group: readonly GainedMarkers[],
    may: (entry: Coded) => boolean,
    anyCode: boolean,
  ): void => {
    for (const entry of group.flatMap((file) => file.markers)) {
      if (!moved.has(entry) && may(entry) && take(entry, anyCode)) moved.add(entry);
    }
  };
  const added = files.filter((file) => file.added);
  const kept = files.filter((file) => !file.added);
  offset(added, () => true, false);
  offset(kept, (entry) => isLineMarker(entry.marker), false);
  offset(added, () => true, true);
  return new Map(
    files.map((file) => [
      file.path,
      file.markers.filter((entry) => !moved.has(entry)).map((entry) => entry.marker),
    ]),
  );
}

/** What a marker hides, as its tool reads it: the directive, and the rules it names or `all`. */
export interface Reach {
  directive: string;
  rules: ReadonlySet<string> | 'all';
}

// Rule names as the tools write them.
const RULE = /^[@\w./-]+$/; // ESLint, stylelint, Semgrep, ast-grep
const LINTER = /^[\w-]+$/; // golangci-lint, mypy
const CHECK = /^[\w.*-]+$/; // clang-tidy and staticcheck, with globs
const CODE = /^[A-Z]+\d+$/; // flake8 and Ruff, Bandit, gosec
const COP = /^[A-Za-z][\w/]*$/; // RuboCop
const IDENTIFIER = /^[\w.]+$/; // PHPStan
const WORD = /^\w+$/; // SwiftLint, cppcheck, C# warning codes
/** ESLint and stylelint read a description after `--` with blanks on both sides. */
const DESCRIPTION = /\s-{2,}\s/;
/** Bandit and gosec read a justification after `--`. */
const JUSTIFICATION = /(?:^|\s)-{2,}(?:\s|$)/;

/**
 * The rules a list names, each matching `name`: null when one does not or the list is empty. With
 * `allWord`, `all` names every rule, as RuboCop, SwiftLint and golangci-lint read it.
 */
function namesOf(
  list: string,
  separator: RegExp,
  name: RegExp,
  allWord = false,
): Reach['rules'] | null {
  const items = list
    .trim()
    .split(separator)
    .map((item) => item.trim());
  if (!items.every((item) => name.test(item))) return null;
  return allWord && items.includes('all') ? 'all' : new Set(items);
}

/** A directive that names no rule hides everything its tool hides with it. */
const bareOr = (
  list: string | undefined,
  read: (list: string) => Reach['rules'] | null,
): Reach['rules'] | null => (list === undefined ? 'all' : read(list));

const reach = (directive: string, rules: Reach['rules'] | null): Reach | null =>
  rules === null ? null : { directive, rules };

function eslintReach(directive: string, rest: string | undefined): Reach | null {
  const list = ` ${rest ?? ''}`.split(DESCRIPTION)[0]?.trim() ?? '';
  return reach(directive, list === '' ? 'all' : namesOf(list, /,/, RULE));
}

function nosecReach(rest: string): Reach | null {
  const ids = (rest.replace(/^\s*:/, '').split(JUSTIFICATION)[0] ?? '').trim();
  return reach('nosec', ids === '' ? 'all' : namesOf(ids, /[\s,]+/, CODE));
}

function phpstanReach(variant: string | undefined, rest: string | undefined): Reach | null {
  if (variant !== undefined) return { directive: `@phpstan-ignore${variant}`, rules: 'all' };
  // PHPStan wants identifiers, each with an optional comment: `@phpstan-ignore a.b (why), c.d`.
  const list = rest?.replace(/\([^()]*\)/g, '');
  if (list === undefined || /[()]/.test(list)) return null;
  return reach('@phpstan-ignore', namesOf(list, /,/, IDENTIFIER));
}

function cppcheckReach(m: RegExpExecArray): Reach | null {
  const directive = `cppcheck-suppress${m[1] ?? ''}`;
  if (m[2] !== undefined) return reach(directive, namesOf(m[2], /,/, WORD));
  return m[3] === undefined ? null : { directive, rules: new Set([m[3]]) };
}

/**
 * Ruling PF31: the comment directives whose rules are read, from the tools' own syntax. A
 * directive keeps the variant that changes its reach (`eslint-disable-next-line`). Any other
 * comment cannot be read, and neither can one that does not fit its syntax. Where a tool wants a
 * rule or a reason, a directive without one hides nothing there, so it is never `all`.
 */
const COMMENT_READERS: ReadonlyArray<readonly [RegExp, (m: RegExpExecArray) => Reach | null]> = [
  [
    /^((?:eslint|stylelint)-disable(?:-next-line|-line)?)(?:\s+(.*))?$/,
    (m) => eslintReach(m[1] ?? '', m[2]),
  ],
  [
    /^nolint(?::([^\s/]+))?(?:\s*\/\/.*)?$/,
    (m) =>
      reach(
        'nolint',
        bareOr(m[1], (list) => namesOf(list, /,/, LINTER, true)),
      ),
  ],
  [
    /^(NOLINTNEXTLINE|NOLINTBEGIN|NOLINT)(?:\(([^()]*)\))?(?!\()/,
    (m) =>
      reach(
        m[1] ?? '',
        bareOr(m[2], (list) => namesOf(list, /,/, CHECK)),
      ),
  ],
  [
    /^type: ?ignore(?:\[([^\]]*)\])?(?:\s*#.*)?$/,
    (m) =>
      reach(
        'type: ignore',
        bareOr(m[1], (list) => namesOf(list, /,/, LINTER)),
      ),
  ],
  [
    /^noqa(?::\s*(.*))?$/i,
    (m) =>
      reach(
        'noqa',
        bareOr(m[1], (list) => namesOf(list, /[\s,]+/, CODE)),
      ),
  ],
  [/^nosec(?=$|[\s:])(.*)$/, (m) => nosecReach(m[1] ?? '')],
  [
    /^(@ts-ignore|@ts-expect-error|@ts-nocheck|NOSONAR|NOPMD|gitleaks: ?allow)/,
    (m) => ({ directive: (m[1] ?? '').replace(': ', ':'), rules: 'all' }),
  ],
  [
    /^lint: ?(file-ignore|ignore)\s+(\S+)\s+\S.*$/,
    (m) => reach(`lint:${m[1]}`, namesOf(m[2] ?? '', /,/, CHECK)),
  ],
  [
    /^rubocop: ?(disable|todo)\s+(.*)$/,
    (m) => reach(`rubocop:${m[1]}`, namesOf(m[2] ?? '', /,/, COP, true)),
  ],
  [
    /^swiftlint: ?disable(:next|:this|:previous)?\s+(.*)$/,
    (m) => reach(`swiftlint:disable${m[1] ?? ''}`, namesOf(m[2] ?? '', /\s+/, WORD, true)),
  ],
  [/^@phpstan-ignore(-next-line|-line)?(?:\s+(.*))?$/, (m) => phpstanReach(m[1], m[2])],
  [
    /^(nosemgrep|ast-grep-ignore)(?::\s*(.*))?$/,
    (m) =>
      reach(
        m[1] ?? '',
        bareOr(m[2], (list) => namesOf(list, /,/, RULE)),
      ),
  ],
  [/^cppcheck-suppress(-[a-z]+)?(?:\[([^\]]*)\]|\s+(\w+))?$/, cppcheckReach],
  [
    /^trivy: ?ignore:([\w-]+)$/,
    (m) => ({ directive: 'trivy:ignore', rules: new Set([m[1] ?? '']) }),
  ],
];

const ANNOTATION = /^@\s*(?:(\w+)\s*:\s*)?([\w.]+)\s*(?:\(([\s\S]*)\))?$/;
/** An annotation's arguments: string literals, braces, `value =`; `justification` is no rule. */
const ANNOTATION_TOKEN =
  /\s+|,|[{}[\]]|(?:value|names)\s*=|justification\s*=\s*"(?:[^"\\]|\\.)*"|"((?:[^"\\]|\\.)*)"/y;

/**
 * Java and Kotlin: the string literals; a Kotlin use-site target is part of the directive. Without
 * a name the annotation cannot be read: Kotlin's `@Suppress` then hides nothing. Neither can an
 * empty name or a Kotlin template, whose text is not its value.
 */
function annotationReach(text: string): Reach | null {
  const m = ANNOTATION.exec(text);
  if (m === null) return null;
  const directive = `${m[1] === undefined ? '' : `${m[1]}:`}${simpleName(m[2] ?? '')}`;
  const args = m[3] ?? '';
  const rules = new Set<string>();
  ANNOTATION_TOKEN.lastIndex = 0;
  while (ANNOTATION_TOKEN.lastIndex < args.length) {
    const token = ANNOTATION_TOKEN.exec(args);
    if (token === null) return null;
    const name = token[1];
    if (name === undefined) continue;
    if (name === '' || name.includes('$')) return null;
    rules.add(name);
  }
  return rules.size === 0 ? null : { directive, rules };
}

const ATTRIBUTE = /^\[\s*([\w.]+)\s*(?:\(([\s\S]*)\))?\s*\]$/;
const CS_STRING = String.raw`"(?:[^"\\]|\\.)*"|@"(?:[^"]|"")*"`;
const ATTRIBUTE_TOKEN = new RegExp(
  String.raw`\s+|,|(\w+)\s*=\s*(${CS_STRING})|(${CS_STRING})`,
  'y',
);
/** The named arguments that narrow where `[SuppressMessage]` applies: part of its directive. */
const ATTRIBUTE_PLACE = new Set(['Scope', 'Target', 'MessageId']);

const unquote = (literal: string): string =>
  literal.startsWith('@') ? literal.slice(2, -1) : literal.slice(1, -1);

/**
 * C#: `[SuppressMessage]` hides one check, its category and check id as one rule (`Design:CA1062`);
 * `[ExcludeFromCodeCoverage]` hides all.
 */
function attributeReach(text: string): Reach | null {
  const m = ATTRIBUTE.exec(text);
  if (m === null) return null;
  const name = simpleName(m[1] ?? '').replace(/Attribute$/, '');
  if (name === 'ExcludeFromCodeCoverage') return { directive: name, rules: 'all' };
  if (name !== 'SuppressMessage') return null;
  const args = m[2] ?? '';
  const positional: string[] = [];
  const place: string[] = [];
  ATTRIBUTE_TOKEN.lastIndex = 0;
  while (ATTRIBUTE_TOKEN.lastIndex < args.length) {
    const token = ATTRIBUTE_TOKEN.exec(args);
    if (token === null) return null;
    const [, key, value, literal] = token;
    if (literal !== undefined) positional.push(unquote(literal));
    else if (key !== undefined && value !== undefined && ATTRIBUTE_PLACE.has(key)) {
      place.push(`${key}=${unquote(value)}`);
    } else if (key !== undefined && key !== 'Justification') return null;
  }
  const [category, check] = positional;
  if (positional.length !== 2 || category === undefined || check === undefined) return null;
  const directive = place.length === 0 ? name : `${name}(${place.sort().join(', ')})`;
  return { directive, rules: new Set([`${category}:${check.split(':')[0] ?? check}`]) };
}

function pragmaReach(text: string): Reach | null {
  const m = /^#pragma\s+warning\s+disable\b(.*)$/.exec(text);
  if (m === null) return null;
  const codes = ((m[1] ?? '').split('//')[0] ?? '').trim();
  return reach('#pragma warning disable', codes === '' ? 'all' : namesOf(codes, /,/, WORD));
}

/** What a marker hides (Ruling PF31); null when its rules cannot be read with confidence. */
export function reachOf(marker: Marker): Reach | null {
  if (marker.kind === 'annotation') return annotationReach(marker.text);
  if (marker.kind === 'attribute') return attributeReach(marker.text);
  if (marker.kind === 'pragma') return pragmaReach(marker.text);
  for (const [pattern, read] of COMMENT_READERS) {
    const m = pattern.exec(marker.text);
    if (m !== null) return read(m);
  }
  return null;
}

/**
 * Ruling PF29: whether the old marker hides everything the edited one hides. The directive is the
 * same, and the edited marker names no rule the old one did not: `all` holds every rule, and a new
 * `all` is held only by an old `all`.
 */
export function covers(old: Reach, edited: Reach): boolean {
  if (old.directive !== edited.directive) return false;
  if (old.rules === 'all') return true;
  if (edited.rules === 'all') return false;
  const held = old.rules;
  return [...edited.rules].every((rule) => held.has(rule));
}

/**
 * Rulings PF31, PF32: the gained markers left once each removed marker covers, one for one in line
 * order, the gained marker of its kind at its place that hides nothing new. The place is the same
 * hunk and the same offset from its start: the removed marker in the old lines, the gained one in
 * the new lines. Without hunks, nothing is covered.
 */
export function withoutNarrowed(
  added: readonly Marker[],
  lost: readonly Marker[],
  hunks: readonly Hunk[],
): Marker[] {
  const removed = [...lost].sort((a, b) => a.line - b.line);
  const used = new Set<Marker>();
  const inNew = (line: number, h: Hunk) => line >= h.newStart && line < h.newStart + h.newCount;
  return [...added]
    .sort((a, b) => a.line - b.line)
    .filter((marker) => {
      const edited = reachOf(marker);
      const hunk = hunks.find((h) => inNew(marker.line, h));
      if (edited === null || hunk === undefined) return true;
      // The old line at the gained marker's offset, when the hunk's old lines reach that far.
      const line = hunk.oldStart + (marker.line - hunk.newStart);
      if (line >= hunk.oldStart + hunk.oldCount) return true;
      const old = removed.find((m) => {
        if (used.has(m) || m.kind !== marker.kind || m.line !== line) return false;
        const was = reachOf(m);
        return was !== null && covers(was, edited);
      });
      if (old === undefined) return true;
      used.add(old);
      return false;
    });
}

/** The finding of the markers a file gains, in head order; null when it gains none. */
export function suppressionFinding(
  path: string,
  added: readonly Marker[],
  knownPaths: ReadonlySet<string>,
): ReportFinding | null {
  const first = added[0];
  if (first === undefined) return null;

  // The message shows each text cut to MAX_TEXT; the identity uses all of it.
  const counts = new Map<string, number>();
  for (const marker of added) {
    const text = shown(marker.text);
    counts.set(text, (counts.get(text) ?? 0) + 1);
  }
  const where = object(new Set(added.map((marker) => marker.hides)));
  const message =
    added.length === 1
      ? `This change adds ${NOUNS[first.kind]} that hides ${where}: \`${shown(first.text)}\`.`
      : `This change adds ${added.length} markers that hide ${where}: ${listed(
          [...counts.keys()],
          (text) =>
            `\`${text}\`${(counts.get(text) as number) > 1 ? ` (${counts.get(text)})` : ''}`,
        )}.`;
  return guardFinding({
    ruleId: 'suppression-added',
    path,
    line: first.line,
    message,
    names: added.map((marker) => marker.text),
    knownPaths,
  });
}
