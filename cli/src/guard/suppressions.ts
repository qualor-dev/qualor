import type { Node } from 'web-tree-sitter';
import type { ReportFinding } from '@qualor/shared';
import { FAMILY_RULES, familyOf } from '../metrics/rules';
import type { GrammarId } from '../parse/grammars';
import { guardFinding, listed } from './findings';
import { sourceOf, walkTree } from './tests/helpers';

export interface Marker {
  text: string;
  line: number;
  kind: 'comment' | 'annotation' | 'attribute' | 'pragma';
  hides: 'findings' | 'coverage';
}

const MAX_TEXT = 80;
const BLANK = /\s/;
/** How far an annotation's argument list is followed when the grammar leaves it outside the node. */
const MAX_ARGUMENTS = 400;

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
  // rule as surely as "off". ESLint reads it from block comments only: `/* eslint curly: 2 */`.
  // The look-behind runs only where the keyword matched.
  {
    pattern: String.raw`eslint(?<=\/\*\s*eslint)(?=\s+["']?[\w@/.-]+["']?\s*:)`,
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

/**
 * The text with every blank run collapsed to one space, trimmed and cut to MAX_TEXT, reading no
 * further than the cut needs.
 */
function cut(value: string): string {
  let out = '';
  let blank = false;
  for (let i = 0; i < value.length && out.length < MAX_TEXT; i++) {
    const c = value.charAt(i);
    if (BLANK.test(c)) {
      blank = out.length > 0;
    } else {
      out += blank ? ` ${c}` : c;
      blank = false;
    }
  }
  return out.slice(0, MAX_TEXT);
}

const positions = (text: string, pattern: RegExp): number[] =>
  Array.from(text.matchAll(pattern), (m) => m.index);

/**
 * The markers inside one comment node (`node`) or one line read without a grammar: keyword to the
 * end, closing delimiter dropped. Closers and line breaks are found once per comment, so many
 * markers on one line stay linear.
 */
function commentMarkers(comment: string, firstLine: number, node: boolean): Marker[] {
  const found: Marker[] = [];
  let closers: number[] | null = null;
  let breaks: number[] | null = null;
  let closer = 0;
  let lines = 0;
  for (const match of comment.matchAll(COMMENT_PATTERN)) {
    const start = match.index;
    const marker = COMMENT_MARKERS[match.slice(1).findIndex((g) => g !== undefined)];
    if (marker === undefined) continue;
    // A comment node holds one comment: a `/* eslint` after its start is comment text.
    if (node && marker.opensComment === true && comment.lastIndexOf('/*', start) !== 0) continue;
    closers ??= positions(comment, CLOSERS);
    breaks ??= positions(comment, /\n/g);
    while ((closers[closer] ?? Infinity) < start) closer++;
    while ((breaks[lines] ?? Infinity) < start) lines++;
    found.push({
      text: cut(comment.slice(start, closers[closer] ?? comment.length)),
      line: firstLine + lines,
      kind: 'comment',
      hides: marker.hides,
    });
  }
  return found;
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
    return { text: cut(written), line, kind: 'annotation', hides: 'findings' };
  }
  if (grammar === 'kotlin' && node.type === 'annotation') {
    const name = /^@\s*(?:\w+:\s*)?([\w.]+)/.exec(written)?.[1];
    if (name === undefined || !KOTLIN_SUPPRESS.has(simpleName(name))) return null;
    return { text: cut(annotationText(text, node)), line, kind: 'annotation', hides: 'findings' };
  }
  if (grammar === 'csharp' && node.type === 'attribute') {
    const name = /^([\w.]+)/.exec(written)?.[1];
    const simple = name === undefined ? '' : simpleName(name).replace(/Attribute$/, '');
    if (simple !== 'SuppressMessage' && simple !== 'ExcludeFromCodeCoverage') return null;
    return {
      text: cut(`[${written}]`),
      line,
      kind: 'attribute',
      hides: simple === 'SuppressMessage' ? 'findings' : 'coverage',
    };
  }
  if (grammar === 'csharp' && node.type === 'preproc_pragma') {
    if (!/^#pragma\s+warning\s+disable\b/.test(written)) return null;
    return { text: cut(written), line, kind: 'pragma', hides: 'findings' };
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

/** The markers of the head that the base does not have (a multiset difference), in head order. */
export function suppressionFinding(
  path: string,
  base: Marker[],
  head: Marker[],
  knownPaths: ReadonlySet<string>,
): ReportFinding | null {
  const remaining = new Map<string, number>();
  for (const marker of base) remaining.set(marker.text, (remaining.get(marker.text) ?? 0) + 1);
  const added: Marker[] = [];
  for (const marker of [...head].sort((a, b) => a.line - b.line)) {
    const left = remaining.get(marker.text) ?? 0;
    if (left > 0) remaining.set(marker.text, left - 1);
    else added.push(marker);
  }
  const first = added[0];
  if (first === undefined) return null;

  const counts = new Map<string, number>();
  for (const marker of added) counts.set(marker.text, (counts.get(marker.text) ?? 0) + 1);
  const where = object(new Set(added.map((marker) => marker.hides)));
  const message =
    added.length === 1
      ? `This change adds ${NOUNS[first.kind]} that hides ${where}: \`${first.text}\`.`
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
