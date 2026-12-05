import type { Node } from 'web-tree-sitter';
import type { ReportFinding } from '@qualor/shared';
import { FAMILY_RULES, familyOf } from '../metrics/rules';
import type { GrammarId } from '../parse/grammars';
import { guardFinding, listed } from './findings';
import { collapse, sourceOf, walkTree } from './tests/helpers';

export interface Marker {
  text: string;
  line: number;
  kind: 'comment' | 'annotation' | 'attribute' | 'pragma';
  hides: 'findings' | 'coverage';
}

const MAX_TEXT = 80;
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

/** A rule severity that turns the rule off, alone or first in an options array. */
const ESLINT_OFF = String.raw`(?:\[\s*)?(?:"off"|'off'|off|0)(?=\s*(?:[,\]]|\*\/|--|$))`;

/** Patterns of markers whose spelling varies, from the tools' own documentation. */
const COMMENT_PATTERNS: ReadonlyArray<readonly [string, Marker['hides']]> = [
  // Ruff and flake8 read `noqa` in any case.
  [anyCase('noqa'), 'findings'],
  // coverage.py's default exclusion, `#\s*(pragma|PRAGMA)[:\s]?\s*(no|NO)\s*(cover|COVER)`, in any case.
  [String.raw`${anyCase('pragma')}[:\s]?\s*${anyCase('no')}\s*${anyCase('cover')}`, 'coverage'],
  // ESLint rule configuration that turns a rule off, read from block comments only:
  // `/* eslint eqeqeq: "off" */`. The look-behind runs only where the keyword matched.
  [
    String.raw`eslint(?<=\/\*\s*eslint)\s(?:(?!\*\/|\/\*|--)[\s\S])*?(?<![\w@/.-])[\w@/.-]+\s*:\s*${ESLINT_OFF}`,
    'findings',
  ],
  // HTMLHint inline rule configuration that turns a rule off: `<!-- htmlhint attr-lowercase:false -->`.
  [
    String.raw`htmlhint(?<=<!--\s*htmlhint)\s(?:(?!-->|<!--)[\s\S])*?(?<![\w-])[\w-]+\s*:\s*false`,
    'findings',
  ],
];

/** Every marker, one capturing group each: longest keywords first, then the patterns. */
const COMMENT_MARKERS: ReadonlyArray<readonly [string, Marker['hides']]> = [
  ...[...COMMENT_KEYWORDS]
    .sort((a, b) => b[0].length - a[0].length)
    .map(([keyword, hides]) => [keywordPattern(keyword), hides] as const),
  ...COMMENT_PATTERNS,
];

const ALTERNATIVES = COMMENT_MARKERS.map(([pattern]) => `(${pattern})`).join('|');
// Whole tokens only: NOLINTNEXTLINE is not NOLINT.
const COMMENT_PATTERN = new RegExp(`(?<![A-Za-z0-9_])(?:${ALTERNATIVES})(?![A-Za-z0-9_])`, 'g');
const CLOSERS = /\*\/|-->/;

function cut(value: string): string {
  return collapse(value).slice(0, MAX_TEXT);
}

/** The markers inside one comment (or one line): keyword to the end, closing delimiter dropped. */
function commentMarkers(comment: string, firstLine: number): Marker[] {
  const found: Marker[] = [];
  for (const match of comment.matchAll(COMMENT_PATTERN)) {
    const start = match.index;
    const tail = comment.slice(start);
    const end = tail.search(CLOSERS);
    const line = firstLine + (comment.slice(0, start).match(/\n/g)?.length ?? 0);
    const group = match.slice(1).findIndex((g) => g !== undefined);
    found.push({
      text: cut(end < 0 ? tail : tail.slice(0, end)),
      line,
      kind: 'comment',
      hides: COMMENT_MARKERS[group]?.[1] ?? 'findings',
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
    return text.split(/\r?\n/).flatMap((row, index) => commentMarkers(row, index + 1));
  }
  const comments = FAMILY_RULES[familyOf(grammar)].comments;
  const found: Marker[] = [];
  walkTree(root, null, (node) => {
    if (comments.has(node.type)) {
      found.push(...commentMarkers(sourceOf(text, node), node.startPosition.row + 1));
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
