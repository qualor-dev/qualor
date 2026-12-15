import type { Node } from 'web-tree-sitter';
import { compareCodeUnits, type ReportFinding } from '@qualor/shared';
import { FAMILY_RULES, familyOf } from '../metrics/rules';
import type { GrammarId } from '../parse/grammars';
import { guardFinding, listed } from './findings';
import { sourceOf, walkTree } from './tests/helpers';
import type { Hunk } from './types';

export interface Marker {
  /**
   * The marker as written, blanks collapsed: base and head markers match by all of it. A
   * `gitleaks:allow` marker is those words alone (Ruling PF41). A `noqa` marker starts at a `ruff:`
   * or `flake8:` prefix, and a C# attribute is written with its list's target, as
   * `[assembly: SuppressMessage(…)]` (Ruling PF45).
   */
  text: string;
  line: number;
  /**
   * `line`: read on a line without a grammar, so it may sit in code or a string (Rulings PF48,
   * PF49). Every `gitleaks:allow` is one, as Gitleaks reads it anywhere on a line (Ruling PF41).
   */
  kind: 'comment' | 'annotation' | 'attribute' | 'pragma' | 'line';
  hides: 'findings' | 'coverage';
  /**
   * Rulings PF37, PF38: the text before the marker, as written, from the start of the line where
   * the construct that holds it begins. In a comment that is the code before the comment, the
   * opener and the comment's text up to the keyword, its earlier lines included. For a C# attribute
   * it is the text before its list, then the list up to the attribute: the `[`, a target such as
   * `assembly:`, the attributes before it. For an annotation or a pragma it is the text before the
   * node on its line, and for a line read without a grammar the line up to the keyword. Undefined
   * when the place is not known.
   */
  before?: string;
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

/**
 * Rulings PF25, PF41: Gitleaks scans every file and skips a finding on any line that holds these
 * words, also inside a longer word or a string. It ignores `gitleaks: allow`, with a blank.
 */
export const ALLOW = 'gitleaks:allow';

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

/**
 * Ruling PF45: a `ruff:` or `flake8:` right before `noqa` makes it file-wide, so it is part of the
 * marker. Read in any case, as the keyword; the blank after its colon may be missing.
 */
const NOQA_PREFIX = String.raw`(?:${anyCase('ruff')}|${anyCase('flake8')}):\s*`;

/** Markers whose spelling varies, from the tools' own documentation. */
const COMMENT_PATTERNS: readonly CommentMarker[] = [
  // Ruff and flake8 read `noqa` in any case.
  { pattern: `(?:${NOQA_PREFIX})?${anyCase('noqa')}`, hides: 'findings', wholeWord: true },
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
// The last group is `gitleaks:allow`, read on its own lines (`allowMarkers`): in a comment it only
// ends the text of the marker before it.
const COMMENT_PATTERN = new RegExp(
  `(?<![A-Za-z0-9_])(?:${ALTERNATIVES.join('|')})|(${escapeRegExp(ALLOW)})`,
  'g',
);
const CLOSERS = /\*\/|-->/g;

/** The text with every blank run collapsed to one space, trimmed. */
export function normalized(value: string): string {
  return value.replace(/\s+/g, ' ').trim();
}

/** A marker's text as a message shows it. */
function shown(text: string): string {
  return text.slice(0, MAX_TEXT);
}

const positions = (text: string, pattern: RegExp): number[] =>
  Array.from(text.matchAll(pattern), (m) => m.index);

/**
 * Ruling PF37: the text on a node's first line before the node, found from the node's column.
 * Undefined when that column does not lead back to the start of a line.
 */
export function lineBefore(
  text: string,
  node: Pick<Node, 'startIndex' | 'startPosition'>,
): string | undefined {
  const start = node.startIndex - node.startPosition.column;
  if (start < 0 || (start > 0 && text[start - 1] !== '\n')) return undefined;
  return text.slice(start, node.startIndex);
}

/** The C# nodes that hold attributes: a list, and a list with an `assembly:` or `module:` target. */
const ATTRIBUTE_LISTS = new Set(['attribute_list', 'global_attribute']);

/**
 * Ruling PF49: C#'s `global::` before an attribute's name, as generated code writes it. It is
 * dropped when the name is read; the marker's text keeps it.
 */
const GLOBAL_ALIAS = String.raw`(?:global\s*::\s*)?`;
/** The name at the start of a C# attribute, qualified or not. */
const ATTRIBUTE_NAME = new RegExp(String.raw`^${GLOBAL_ALIAS}([\w.]+)`);

/**
 * Ruling PF38: a C# attribute's `before`. It runs from the start of the line where the attribute's
 * list begins, across lines, to the attribute: the text before the list, the `[`, a target and the
 * attributes before it. Undefined when the attribute is in no list, or the list's place is not
 * known.
 */
export function listBefore(
  text: string,
  attribute: Pick<Node, 'startIndex'> & {
    parent: Pick<Node, 'type' | 'startIndex' | 'startPosition'> | null;
  },
): string | undefined {
  const list = attribute.parent;
  if (list === null || !ATTRIBUTE_LISTS.has(list.type)) return undefined;
  const lead = lineBefore(text, list);
  return lead === undefined ? undefined : lead + text.slice(list.startIndex, attribute.startIndex);
}

function stripTrailingColon(value: string): string {
  return value.endsWith(':') ? value.slice(0, -1).trimEnd() : value;
}

/**
 * Ruling PF45: the target of a C# attribute's list, as `assembly` in `[assembly: …]` or `return` in
 * `[return: …]`. Undefined when the list has none.
 */
function listTarget(text: string, attribute: Node): string | undefined {
  const list = attribute.parent;
  if (list?.type === 'global_attribute') {
    const target = list.children.find((c) => c.type === 'assembly' || c.type === 'module');
    return target === undefined ? undefined : sourceOf(text, target);
  }
  if (list?.type !== 'attribute_list') return undefined;
  const specifier = list.namedChildren.find((c) => c.type === 'attribute_target_specifier');
  return specifier === undefined ? undefined : stripTrailingColon(sourceOf(text, specifier));
}

/**
 * The markers inside one comment node (`node`, kind `comment`) or one line read without a grammar
 * (kind `line`). A marker's text runs from its keyword to the next marker, the closing delimiter or
 * the end, so the texts never overlap and many markers on one line stay linear. `lead` is the text
 * before the comment on its first line. With the comment's text up to a marker, its earlier lines
 * included, it is the marker's `before` (Ruling PF38). Undefined when the place is not known: then
 * no marker has one.
 */
function commentMarkers(
  comment: string,
  firstLine: number,
  node: boolean,
  lead: string | undefined,
): Marker[] {
  // `hides` is null for a `gitleaks:allow`, which only ends the text of the marker before it.
  const starts: { start: number; hides: Marker['hides'] | null }[] = [];
  for (const match of comment.matchAll(COMMENT_PATTERN)) {
    // A group that did not take part in the match is undefined, whatever the type says.
    const group = (match.slice(1) as (string | undefined)[]).findIndex((g) => g !== undefined);
    if (group === COMMENT_MARKERS.length) {
      starts.push({ start: match.index, hides: null });
      continue;
    }
    const marker = COMMENT_MARKERS[group];
    if (marker === undefined) continue;
    // A comment node holds one comment: a `/* eslint` after its start is comment text.
    if (node && marker.opensComment === true && comment.lastIndexOf('/*', match.index) !== 0) {
      continue;
    }
    starts.push({ start: match.index, hides: marker.hides });
  }
  if (starts.every((s) => s.hides === null)) return [];
  const closers = positions(comment, CLOSERS);
  const breaks = positions(comment, /\n/g);
  let closer = 0;
  let lines = 0;
  return starts.flatMap(({ start, hides }, i): Marker[] => {
    if (hides === null) return [];
    while ((closers[closer] ?? Infinity) < start) closer++;
    while ((breaks[lines] ?? Infinity) < start) lines++;
    const next = starts[i + 1]?.start ?? comment.length;
    const end = Math.min(next, closers[closer] ?? comment.length);
    return [
      {
        text: normalized(comment.slice(start, end)),
        line: firstLine + lines,
        kind: node ? 'comment' : 'line',
        hides,
        before: lead === undefined ? undefined : lead + comment.slice(0, start),
      },
    ];
  });
}

/**
 * Ruling PF41: each `gitleaks:allow` of a text, on any line, as Gitleaks reads it: in comments,
 * code, strings and prose, inside a longer word too. Its text is those words alone, as Gitleaks
 * reads no arguments; `before` is its line up to it.
 */
function allowMarkers(text: string): Marker[] {
  if (!text.includes(ALLOW)) return [];
  const found: Marker[] = [];
  text.split(/\r?\n/).forEach((row, index) => {
    for (let at = row.indexOf(ALLOW); at !== -1; at = row.indexOf(ALLOW, at + ALLOW.length)) {
      found.push({
        text: ALLOW,
        line: index + 1,
        kind: 'line',
        hides: 'findings',
        before: row.slice(0, at),
      });
    }
  });
  return found;
}

function simpleName(qualified: string): string {
  return qualified.split('.').at(-1) ?? qualified;
}

/**
 * The argument list the grammar left outside a Kotlin annotation: at the top level, `@Suppress("X")`
 * parses as `@Suppress` and a parenthesized `("X")` right after it. Only a single annotation with
 * no brackets and no arguments of its own takes one. What follows any other, as `(y)` in
 * `@Suppress("X")(y)` or `@[A B](y)`, is an expression. Empty when there is none.
 */
function outsideArguments(text: string, node: Node): string {
  if (node.lastChild?.type !== 'user_type' || text[node.endIndex] !== '(') return '';
  const end = Math.min(text.length, node.endIndex + MAX_ARGUMENTS);
  let depth = 0;
  for (let i = node.endIndex; i < end; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return text.slice(node.endIndex, i + 1);
  }
  return '';
}

/** A Kotlin annotation as written, with its own arguments only (Ruling PF48). */
function annotationText(text: string, node: Node): string {
  return sourceOf(text, node) + outsideArguments(text, node);
}

/** Annotations that hide findings: SpotBugs reads `@SuppressFBWarnings`, detekt both Kotlin names. */
const JAVA_SUPPRESS = new Set(['SuppressWarnings', 'SuppressFBWarnings']);
const KOTLIN_SUPPRESS = new Set(['Suppress', 'SuppressWarnings']);
/** The Kotlin nodes that hold annotations: one on a declaration, and one on the file (`@file:`). */
const KOTLIN_ANNOTATIONS = new Set(['annotation', 'file_annotation']);

/**
 * Ruling PF42: the annotations in a Kotlin annotation node, by simple name, each with whether it
 * passes an argument. A plain one holds one annotation; `@[A B]`, `@get:[A B]` and `@file:[A B]`
 * hold several, each a type with or without arguments.
 */
function kotlinAnnotations(text: string, node: Node): { name: string; argued: boolean }[] {
  return node.namedChildren.flatMap((child) => {
    const invoked = child.type === 'constructor_invocation';
    const type = invoked ? child.namedChildren.find((c) => c.type === 'user_type') : child;
    if (type?.type !== 'user_type') return [];
    const argued = invoked
      ? child.namedChildren.some(
          (c) =>
            c.type === 'value_arguments' &&
            c.namedChildren.some((a) => a.type === 'value_argument'),
        )
      : /\S/.test(outsideArguments(text, node).slice(1, -1));
    return [{ name: simpleName(sourceOf(text, type).replace(/\s+/g, '')), argued }];
  });
}

function javaMarker(node: Node, text: string): Marker | null {
  const written = sourceOf(text, node);
  const name = /^@\s*([\w.]+)/.exec(written)?.[1];
  if (name === undefined || !JAVA_SUPPRESS.has(simpleName(name))) return null;
  return {
    text: normalized(written),
    line: node.startPosition.row + 1,
    kind: 'annotation',
    hides: 'findings',
    before: lineBefore(text, node),
  };
}

function kotlinMarker(node: Node, text: string): Marker | null {
  // The whole node is the marker, its use-site target and other annotations in brackets too.
  // Ruling PF48: a suppression with no argument names nothing, so it hides nothing.
  const annotations = kotlinAnnotations(text, node);
  if (!annotations.some((a) => a.argued && KOTLIN_SUPPRESS.has(a.name))) return null;
  return {
    text: normalized(annotationText(text, node)),
    line: node.startPosition.row + 1,
    kind: 'annotation',
    hides: 'findings',
    before: lineBefore(text, node),
  };
}

function csharpAttributeMarker(node: Node, text: string): Marker | null {
  const written = sourceOf(text, node);
  const name = ATTRIBUTE_NAME.exec(written)?.[1];
  const simple = name === undefined ? '' : simpleName(name).replace(/Attribute$/, '');
  if (simple !== 'SuppressMessage' && simple !== 'ExcludeFromCodeCoverage') return null;
  // Ruling PF45: the text is the attribute with its list's target, `[assembly: …]`, which widens
  // what it hides. Another attribute before it in its list is in `before`, with the target, on
  // the attribute's line or above it.
  const target = listTarget(text, node);
  return {
    text: normalized(target === undefined ? `[${written}]` : `[${target}: ${written}]`),
    line: node.startPosition.row + 1,
    kind: 'attribute',
    hides: simple === 'SuppressMessage' ? 'findings' : 'coverage',
    before: listBefore(text, node),
  };
}

function csharpPragmaMarker(node: Node, text: string): Marker | null {
  const written = sourceOf(text, node);
  if (!/^#pragma\s+warning\s+disable\b/.test(written)) return null;
  return {
    text: normalized(written),
    line: node.startPosition.row + 1,
    kind: 'pragma',
    hides: 'findings',
    before: lineBefore(text, node),
  };
}

function nodeMarker(grammar: GrammarId, node: Node, text: string): Marker | null {
  if (grammar === 'java' && (node.type === 'annotation' || node.type === 'marker_annotation')) {
    return javaMarker(node, text);
  }
  if (grammar === 'kotlin' && KOTLIN_ANNOTATIONS.has(node.type)) return kotlinMarker(node, text);
  if (grammar === 'csharp' && node.type === 'attribute') return csharpAttributeMarker(node, text);
  if (grammar === 'csharp' && node.type === 'preproc_pragma') {
    return csharpPragmaMarker(node, text);
  }
  return null;
}

/** The markers with each `gitleaks:allow` of the text, which is read on every line (Ruling PF41). */
function withAllowed(found: Marker[], text: string): Marker[] {
  const allowed = allowMarkers(text);
  return allowed.length === 0 ? found : [...found, ...allowed].sort((a, b) => a.line - b.line);
}

/**
 * The suppression markers of a parsed file side, in line order: its comment nodes (not strings, not
 * docstrings), annotations, attributes and pragmas, and every `gitleaks:allow`.
 */
export function markersIn(grammar: GrammarId, root: Node, text: string): Marker[] {
  return withAllowed(nodeMarkers(grammar, root, text), text);
}

/**
 * The suppression markers of a file side read line by line, in line order: a file without a
 * grammar, or one whose parse took too long. Its path tells whether it can open block comments.
 */
export function markersByLine(filePath: string, text: string): Marker[] {
  return withAllowed(lineMarkers(text, hasBlockComments(filePath)), text);
}

/**
 * Rulings PF48, V35: the file kinds in which neither `/*` nor `<!--` opens a comment, so a glob
 * such as `docs/**` or `src/*` there is no comment. Every other kind keeps the block comments, an
 * unknown one too: it fails closed.
 */
const NO_BLOCK_COMMENTS: readonly RegExp[] = [
  // YAML, TOML, INI and the other configuration files, properties and env files.
  /\.(?:ya?ml|toml|ini|cfg|conf|properties|env)$/i,
  /(?:^|\/)(?:\.env(?:\.[^/]*)?|\.editorconfig)$/i,
  // Shell scripts, Python, Ruby, Perl, R, PowerShell and makefiles.
  /\.(?:sh|bash|zsh|ksh|fish|py|pyi|pyw|rb|rake|gemspec|ru|pl|pm|r|ps1|psm1|psd1|mk|mak)$/i,
  /(?:^|\/)(?:Gemfile|Rakefile|GNUmakefile|makefile)$/i,
  // Dockerfiles.
  /(?:^|\/)(?:Dockerfile|Containerfile)(?:\.[^/]*)?$/i,
  /\.dockerfile$/i,
  // Ignore files: `.gitignore`, `.dockerignore`, `.prettierignore` and the like.
  /(?:^|\/)\.[\w-]*ignore$/i,
];

/** Whether `/*` or `<!--` may open a comment in a file read line by line. */
const hasBlockComments = (filePath: string): boolean =>
  !NO_BLOCK_COMMENTS.some((kind) => kind.test(filePath));

const BLOCK_OPENER = /\/\*|<!--/g;

/**
 * The closer a block comment open at the end of `row` waits for (`*\/` or `-->`), null when none is
 * open, given the one open at its start. A closer ends the comment at its first match, as in CSS
 * and HTML. An opener inside a string or a line comment is taken as one: its lines then have no
 * place, which reports more, never less.
 */
function openAfter(row: string, open: string | null): string | null {
  let closer = open;
  let at = 0;
  for (;;) {
    if (closer === null) {
      BLOCK_OPENER.lastIndex = at;
      const opener = BLOCK_OPENER.exec(row);
      if (opener === null) return null;
      closer = opener[0] === '/*' ? '*/' : '-->';
      at = opener.index + opener[0].length;
    } else {
      const end = row.indexOf(closer, at);
      if (end === -1) return closer;
      at = end + closer.length;
      closer = null;
    }
  }
}

/**
 * The markers of a text read line by line. Ruling PF44: where the file's kind can open block
 * comments (`blocks`), the reader follows them across lines, and a marker on a line that starts
 * inside one has no place, so it is never covered.
 */
function lineMarkers(text: string, blocks: boolean): Marker[] {
  let open: string | null = null;
  return text.split(/\r?\n/).flatMap((row, index) => {
    const lead = open === null ? '' : undefined;
    if (blocks) open = openAfter(row, open);
    return commentMarkers(row, index + 1, false, lead);
  });
}

/** The markers of the comment nodes, annotations, attributes and pragmas of a parsed file. */
function nodeMarkers(grammar: GrammarId, root: Node, text: string): Marker[] {
  const comments = FAMILY_RULES[familyOf(grammar)].comments;
  const found: Marker[] = [];
  walkTree(root, null, (node) => {
    if (comments.has(node.type)) {
      const row = node.startPosition.row + 1;
      found.push(...commentMarkers(sourceOf(text, node), row, true, lineBefore(text, node)));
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
  return allowMarkers(text);
}

const NOUNS: Record<Marker['kind'], string> = {
  comment: 'a comment',
  annotation: 'an annotation',
  attribute: 'an attribute',
  pragma: 'a pragma',
  // A marker read line by line may sit in code, a string or prose, which is no comment (Rulings
  // PF41, PF49).
  line: 'a marker',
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

/** What a marker hides, as its tool reads it: the directive, and the rules it names or `all`. */
export interface Reach {
  directive: string;
  rules: ReadonlySet<string> | 'all';
}

// Rule names as the tools write them.
const RULE = /^[@\w./-]+$/; // ESLint, stylelint, Semgrep, ast-grep
const LINTER = /^[\w-]+$/; // golangci-lint, mypy
const CHECK = /^[\w.*-]+$/; // clang-tidy and staticcheck, with globs
const CODE = /^[A-Z]+\d+$/; // flake8 and Ruff
/** gosec reads only these ids. Bandit's are read nowhere: only its own table tells them (I1). */
const GOSEC = /^G\d{3}$/;
const COP = /^[A-Za-z][\w/]*$/; // RuboCop
const IDENTIFIER = /^[\w.]+$/; // PHPStan
const WORD = /^\w+$/; // SwiftLint, cppcheck, C# warning codes
/** ESLint and stylelint read a description after `--` with blanks on both sides. */
const DESCRIPTION = /\s-{2,}\s/;
/** Bandit and gosec read a justification after `--`. */
const JUSTIFICATION = /(?:^|\s)-{2,}(?:\s|$)/;

/**
 * The rules a list names, each matching `name`: null when one does not or the list is empty. With
 * `all`, the word `all` names every rule: `anywhere` in the list, as golangci-lint and SwiftLint
 * read it, or only `alone`, as the whole list, as RuboCop reads it (I2).
 */
function namesOf(
  list: string,
  separator: RegExp,
  name: RegExp,
  all?: 'anywhere' | 'alone',
): Named | null {
  const items = list
    .trim()
    .split(separator)
    .map((item) => item.trim());
  if (!items.every((item) => name.test(item))) return null;
  const everyRule = all === 'alone' ? items.length === 1 : all === 'anywhere';
  return { every: everyRule && items.includes('all'), names: new Set(items) };
}

/** The rules a list names: `every` when it names them all, else `names`. */
interface Named {
  every: boolean;
  names: ReadonlySet<string>;
}

const EVERY_RULE: Named = { every: true, names: new Set() };

/** A directive that names no rule hides everything its tool hides with it. */
const bareOr = (list: string | undefined, read: (list: string) => Named | null): Named | null =>
  list === undefined ? EVERY_RULE : read(list);

const reach = (directive: string, named: Named | null): Reach | null =>
  named === null ? null : { directive, rules: named.every ? 'all' : named.names };

function eslintReach(directive: string, rest: string | undefined): Reach | null {
  const list = ` ${rest ?? ''}`.split(DESCRIPTION)[0]?.trim() ?? '';
  return reach(directive, list === '' ? EVERY_RULE : namesOf(list, /,/, RULE));
}

/**
 * I1: a nosec list is read only when it holds gosec ids alone. gosec hides every rule when no id
 * is valid, and Bandit drops the ids it does not know, so any other list cannot be read.
 */
function nosecReach(rest: string): Reach | null {
  const ids = (rest.replace(/^\s*:/, '').split(JUSTIFICATION)[0] ?? '').trim();
  return reach('nosec', ids === '' ? EVERY_RULE : namesOf(ids, /[\s,]+/, GOSEC));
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
 * rule or a reason, a directive without one hides nothing there, so it is never `all`. The
 * directive is the keyword as written, with its case and any blank after a colon (Ruling PF37). A
 * `gitleaks:allow` marker is read here too (Ruling PF41).
 */
const COMMENT_READERS: ReadonlyArray<readonly [RegExp, (m: RegExpExecArray) => Reach | null]> = [
  [
    /^((?:eslint|stylelint)-disable(?:-next-line|-line)?)(?:\s+(\S.*)?)?$/,
    (m) => eslintReach(m[1] ?? '', m[2]),
  ],
  [
    /^nolint(?::([^\s/]+))?(?:\s*\/\/.*)?$/,
    (m) =>
      reach(
        'nolint',
        bareOr(m[1], (list) => namesOf(list, /,/, LINTER, 'anywhere')),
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
    /^(type: ?ignore)(?:\[([^\]]*)\])?(?:\s*#.*)?$/,
    (m) =>
      reach(
        m[1] ?? '',
        bareOr(m[2], (list) => namesOf(list, /,/, LINTER)),
      ),
  ],
  [
    // A `ruff:` or `flake8:` prefix is part of the directive (Ruling PF45).
    /^((?:(?:ruff|flake8):\s*)?noqa)(?:(:)\s*(\S.*)?)?$/i,
    (m) => reach(m[1] ?? '', m[2] === undefined ? EVERY_RULE : namesOf(m[3] ?? '', /[\s,]+/, CODE)),
  ],
  [/^nosec(?=$|[\s:])(.*)$/, (m) => nosecReach(m[1] ?? '')],
  [
    /^(@ts-ignore|@ts-expect-error|@ts-nocheck|NOSONAR|NOPMD)/,
    (m) => ({ directive: m[1] ?? '', rules: 'all' }),
  ],
  [new RegExp(`^${escapeRegExp(ALLOW)}$`), () => ({ directive: ALLOW, rules: 'all' })],
  [
    /^(lint: ?(?:file-ignore|ignore))\s+(\S+)\s+\S.*$/,
    (m) => reach(m[1] ?? '', namesOf(m[2] ?? '', /,/, CHECK)),
  ],
  [
    /^(rubocop: ?(?:disable|todo))\s+(\S.*)$/,
    (m) => reach(m[1] ?? '', namesOf(m[2] ?? '', /,/, COP, 'alone')),
  ],
  [
    /^(swiftlint: ?disable(?::next|:this|:previous)?)\s+(\S.*)$/,
    (m) => reach(m[1] ?? '', namesOf(m[2] ?? '', /\s+/, WORD, 'anywhere')),
  ],
  [/^@phpstan-ignore(-next-line|-line)?(?:\s+(\S.*)?)?$/, (m) => phpstanReach(m[1], m[2])],
  [
    /^(nosemgrep|ast-grep-ignore)(?:(:)\s*(\S.*)?)?$/,
    (m) => reach(m[1] ?? '', m[2] === undefined ? EVERY_RULE : namesOf(m[3] ?? '', /,/, RULE)),
  ],
  [/^cppcheck-suppress(-[a-z]+)?(?:\[([^\]]*)\]|\s+(\w+))?$/, cppcheckReach],
  [/^(trivy: ?ignore):([\w-]+)$/, (m) => ({ directive: m[1] ?? '', rules: new Set([m[2] ?? '']) })],
];

const ANNOTATION = /^@\s*(?:(\w+)\s*:\s*)?([\w.]+)\s*(?:\(([\s\S]*)\))?$/;
/** An annotation's arguments: string literals, braces, `value =`; `justification` is no rule. */
const JAVA_STRING_BODY = String.raw`(?:[^"\\]|\\.)*`;
const ANNOTATION_TOKEN = new RegExp(
  [
    String.raw`\s+`,
    ',',
    String.raw`[{}[\]]`,
    String.raw`(?:value|names)\s*=`,
    String.raw`justification\s*=\s*"${JAVA_STRING_BODY}"`,
    `"(${JAVA_STRING_BODY})"`,
  ].join('|'),
  'y',
);

/**
 * Java and Kotlin: the string literals; a Kotlin use-site target is part of the directive. Without
 * a name the annotation cannot be read: Kotlin's `@Suppress` then hides nothing. Neither can an
 * empty name or a Kotlin template, whose text is not its value.
 */
function annotationReach(text: string): Reach | null {
  const m = ANNOTATION.exec(text);
  if (m === null) return null;
  const target = m[1] === undefined ? '' : `${m[1]}:`;
  const directive = `${target}${simpleName(m[2] ?? '')}`;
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

const ATTRIBUTE = new RegExp(
  String.raw`^\[\s*(?:(\w+)\s*:\s*)?${GLOBAL_ALIAS}([\w.]+)\s*(?:\(([\s\S]*)\))?\s*\]$`,
);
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
 * `[ExcludeFromCodeCoverage]` hides all. A list's target, as `assembly:`, is part of the directive
 * (Ruling PF45).
 */
function attributeReach(text: string): Reach | null {
  const m = ATTRIBUTE.exec(text);
  if (m === null) return null;
  const target = m[1] === undefined ? '' : `${m[1]}:`;
  const name = simpleName(m[2] ?? '').replace(/Attribute$/, '');
  if (name === 'ExcludeFromCodeCoverage') return { directive: `${target}${name}`, rules: 'all' };
  if (name !== 'SuppressMessage') return null;
  const args = m[3] ?? '';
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
  const narrowed =
    place.length === 0 ? name : `${name}(${place.toSorted(compareCodeUnits).join(', ')})`;
  const directive = `${target}${narrowed}`;
  return { directive, rules: new Set([`${category}:${check.split(':')[0] ?? check}`]) };
}

function pragmaReach(text: string): Reach | null {
  const m = /^#pragma\s+warning\s+disable\b(.*)$/.exec(text);
  if (m === null) return null;
  const codes = ((m[1] ?? '').split('//')[0] ?? '').trim();
  return reach('#pragma warning disable', codes === '' ? EVERY_RULE : namesOf(codes, /,/, WORD));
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
 * The kind a marker is compared by: a comment read line by line, when one side's parse took too
 * long, is compared with the same comment read through a grammar.
 */
const comparedKind = (kind: Marker['kind']): Marker['kind'] => (kind === 'line' ? 'comment' : kind);

/**
 * Rulings PF31, PF32, PF37, PF38: each gained marker that a removed marker covers, with that
 * removed marker. One for one in line order, a removed marker covers the gained marker of its kind
 * at its place that hides nothing new. The place is the same hunk and the same offset from its
 * start (the removed marker in the old lines, the gained one in the new lines), with the same text
 * before each (`Marker.before`). Without hunks, nothing is covered.
 */
export function narrowings(
  added: readonly Marker[],
  lost: readonly Marker[],
  hunks: readonly Hunk[],
): Map<Marker, Marker> {
  const removed = [...lost].sort((a, b) => a.line - b.line);
  const pairs = new Map<Marker, Marker>();
  const used = new Set<Marker>();
  const inNew = (line: number, h: Hunk) => line >= h.newStart && line < h.newStart + h.newCount;
  for (const marker of [...added].sort((a, b) => a.line - b.line)) {
    const edited = reachOf(marker);
    const hunk = hunks.find((h) => inNew(marker.line, h));
    if (edited === null || hunk === undefined) continue;
    // The old line at the gained marker's offset, when the hunk's old lines reach that far.
    const line = hunk.oldStart + (marker.line - hunk.newStart);
    if (line >= hunk.oldStart + hunk.oldCount) continue;
    const old = removed.find((m) => {
      if (used.has(m) || m.line !== line) return false;
      if (comparedKind(m.kind) !== comparedKind(marker.kind)) return false;
      // Rulings PF37, PF38: what a marker reaches can also depend on what precedes it: code, the
      // comment opener, words before it in its comment, an `assembly:` target, also on an
      // earlier line of its comment or attribute list. Character for character; a marker whose
      // place is not known is not covered.
      if (m.before === undefined || m.before !== marker.before) return false;
      const was = reachOf(m);
      return was !== null && covers(was, edited);
    });
    if (old === undefined) continue;
    used.add(old);
    pairs.set(marker, old);
  }
  return pairs;
}

/**
 * Ruling PF47: the markers a change keeps that hide one line each. `edited` stay in place over code
 * the change edits; `moved` hide other code on another line of the file.
 */
export interface KeptMarkers {
  edited?: readonly Marker[];
  moved?: readonly Marker[];
}

type Change = 'adds' | 'edits' | 'moves';

/** One statement of a finding: what the change does to these markers, in head order. */
function statement(change: Change, markers: readonly [Marker, ...Marker[]]): string {
  const [first] = markers;
  const where = object(new Set(markers.map((marker) => marker.hides)));
  if (markers.length === 1) {
    const noun = NOUNS[first.kind];
    const text = `\`${shown(first.text)}\``;
    return {
      adds: `This change adds ${noun} that hides ${where}: ${text}.`,
      edits: `This change edits a line where ${noun} hides ${where}: ${text}.`,
      moves: `This change moves ${noun} that hides ${where} onto another line: ${text}.`,
    }[change];
  }
  // The message shows each text cut to MAX_TEXT; the identity uses all of it.
  const counts = new Map<string, number>();
  for (const marker of markers) {
    const text = shown(marker.text);
    counts.set(text, (counts.get(text) ?? 0) + 1);
  }
  const list = listed([...counts.keys()], (text) => {
    const times = counts.get(text) as number;
    const suffix = times > 1 ? ` (${times})` : '';
    return `\`${text}\`${suffix}`;
  });
  const n = markers.length;
  return {
    adds: `This change adds ${n} markers that hide ${where}: ${list}.`,
    edits: `This change edits lines where ${n} markers hide ${where}: ${list}.`,
    moves: `This change moves ${n} markers that hide ${where} onto other lines: ${list}.`,
  }[change];
}

/**
 * Ruling PF47: a name per marker for the identity. A kept marker's name says what the change did
 * to it, so an accepted added marker does not cover one kept on an edited line, nor one moved.
 */
const NAMED: Record<Change, (text: string) => string> = {
  adds: (text) => text,
  edits: (text) => `edited: ${text}`,
  moves: (text) => `moved: ${text}`,
};

/**
 * The finding of the markers a file gains, keeps on a line the change edits, or moves onto another
 * line (Ruling PF47), each list in head order; null when there are none. It holds one statement per
 * list and points at the first marker of the first statement.
 */
export function suppressionFinding(
  path: string,
  added: readonly Marker[],
  knownPaths: ReadonlySet<string>,
  kept: KeptMarkers = {},
): ReportFinding | null {
  const lists: [Change, readonly Marker[]][] = [
    ['adds', added],
    ['edits', kept.edited ?? []],
    ['moves', kept.moved ?? []],
  ];
  const parts = lists.flatMap(([change, markers]) => {
    const [first, ...rest] = markers;
    return first === undefined ? [] : [{ change, markers: [first, ...rest] as const }];
  });
  const lead = parts[0];
  if (lead === undefined) return null;
  return guardFinding({
    ruleId: 'suppression-added',
    path,
    line: lead.markers[0].line,
    message: parts.map((p) => statement(p.change, p.markers)).join(' '),
    names: parts.flatMap((p) => p.markers.map((marker) => NAMED[p.change](marker.text))),
    knownPaths,
  });
}
