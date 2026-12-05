import type { Node } from 'web-tree-sitter';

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
