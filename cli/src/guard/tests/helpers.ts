import type { Node } from 'web-tree-sitter';
import { familyOf } from '../../metrics/rules';
import type { GrammarId } from '../../parse/grammars';

/** A child to visit, with the context it is visited in. */
export interface Visit<C> {
  node: Node;
  ctx: C;
}

/**
 * Walks a tree depth-first in document order without recursion and without reading
 * `node.parent`. `visit` gets a node with its context and returns the children to walk with their
 * contexts; undefined walks all children with the same context.
 */
export function walkTree<C>(
  root: Node,
  ctx: C,
  visit: (node: Node, ctx: C) => readonly Visit<C>[] | undefined,
): void {
  const stack: Visit<C>[] = [{ node: root, ctx }];
  for (let frame = stack.pop(); frame !== undefined; frame = stack.pop()) {
    const next = visit(frame.node, frame.ctx);
    if (next !== undefined) {
      for (let i = next.length - 1; i >= 0; i--) stack.push(next[i] as Visit<C>);
      continue;
    }
    for (let i = frame.node.childCount - 1; i >= 0; i--) {
      const child = frame.node.child(i);
      if (child !== null) stack.push({ node: child, ctx: frame.ctx });
    }
  }
}

/** The source text of a node. */
export function sourceOf(text: string, node: Node): string {
  return text.slice(node.startIndex, node.endIndex);
}

/** Source text with every whitespace run collapsed to one space. */
export function collapse(value: string): string {
  return value.replace(/\s+/g, ' ').trim();
}

/**
 * The lines of a body, trimmed, blank lines dropped (what the similarity pairing compares). With
 * `braced` the body is a block: its opening `{` and closing `}` are not part of the lines, as
 * they are equal in every test and would inflate the similarity of unrelated bodies.
 */
export function bodyLines(value: string, braced = false): string[] {
  let inner = value.trim();
  if (braced && inner.startsWith('{') && inner.endsWith('}')) inner = inner.slice(1, -1);
  return inner
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '');
}

/** A string literal: triple-quoted, quoted or in backticks. */
export const STRING_LITERAL = String.raw`"""[\s\S]*?"""|'''[\s\S]*?'''|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\x60(?:[^\x60\\]|\\[\s\S])*\x60`;
/** One body token: a string literal, a number, or a name, which is an identifier or a keyword. */
const TOKEN = String.raw`${STRING_LITERAL}|\d(?:\w|\.(?=\d))*|[\p{L}_$][\p{L}\p{N}_$]*`;
/** A comment matches without the capture, so it is dropped; whatever matches nothing is skipped. */
const SLASH_COMMENTS = new RegExp(String.raw`//[^\n]*|/\*[\s\S]*?(?:\*/|$)|(${TOKEN})`, 'gu');
const HASH_COMMENTS = new RegExp(String.raw`#[^\n]*|(${TOKEN})`, 'gu');
const TOKENS = new RegExp(TOKEN, 'gu');

/**
 * The tokens of a body's lines (what the similarity pairing compares): names, keywords, numbers and
 * string literals, as written. Blanks, punctuation and comments are dropped. Python's comments
 * start at `#`, the other languages' at `//` and `/*`.
 */
export function bodyTokens(lines: readonly string[], grammar: GrammarId | null): string[] {
  const pattern =
    grammar !== null && familyOf(grammar) === 'python' ? HASH_COMMENTS : SLASH_COMMENTS;
  return Array.from(lines.join('\n').matchAll(pattern), (m) => m[1]).filter(
    (token): token is string => token !== undefined,
  );
}

/** The tokens of code whose comments are gone already, as `bodyTokens` reads them. */
export function codeTokens(code: string): string[] {
  return code.match(TOKENS) ?? [];
}

/** How often each item occurs. */
export function counts(items: readonly string[]): Map<string, number> {
  const m = new Map<string, number>();
  for (const item of items) m.set(item, (m.get(item) ?? 0) + 1);
  return m;
}

/** The Dice score of two multisets, given with their sizes: 0 when one is empty. */
export function dice(
  a: Map<string, number>,
  aSize: number,
  b: Map<string, number>,
  bSize: number,
): number {
  if (aSize === 0 || bSize === 0) return 0;
  let common = 0;
  for (const [line, n] of a) common += Math.min(n, b.get(line) ?? 0);
  return (2 * common) / (aSize + bSize);
}
