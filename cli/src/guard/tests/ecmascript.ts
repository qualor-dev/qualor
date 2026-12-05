import type { Node } from 'web-tree-sitter';
import type { TestUnit } from './index';
import { bodyLines, collapse, sourceOf, walkTree, type Visit } from './helpers';

const SEPARATOR = ' › ';
const SUITES = new Set(['describe', 'context', 'suite', 'fdescribe', 'xdescribe']);
const TESTS = new Set(['it', 'test', 'specify', 'fit', 'xit', 'xtest']);
const MODIFIERS = new Set([
  'skip',
  'only',
  'each',
  'todo',
  'concurrent',
  'sequential',
  'skipIf',
  'runIf',
  'fails',
  'failing',
]);
const CALLBACKS = new Set([
  'arrow_function',
  'function_expression',
  'function',
  'generator_function',
]);
/** The `expect.<member>(…)` calls that assert; the others build matchers or configure (`any`, `extend`). */
const ASSERTING_EXPECT = new Set(['soft', 'poll', 'element', 'unreachable']);

interface Context {
  names: readonly string[];
  skip: string | null;
  only: boolean;
  /** The test whose callback is being walked; null outside tests and in hooks. */
  test: TestUnit | null;
}

interface Callee {
  base: string;
  mods: string[];
}

/** `it`, `it.skip`, `it.each(table)`, `describe.only.each\`…\``: the base name and its modifiers. */
function calleeOf(fn: Node): Callee | null {
  const mods: string[] = [];
  let node: Node | null = fn;
  while (node !== null) {
    if (node.type === 'identifier') return { base: node.text, mods };
    if (node.type === 'member_expression') {
      const property = node.childForFieldName('property');
      if (property === null || !MODIFIERS.has(property.text)) return null;
      mods.unshift(property.text);
      node = node.childForFieldName('object');
    } else if (node.type === 'call_expression') {
      node = node.childForFieldName('function');
    } else {
      return null;
    }
  }
  return null;
}

/** A string literal or an unsubstituted template: its text; anything else: its source, collapsed. */
function titleOf(text: string, node: Node): string {
  const literal =
    node.type === 'string' ||
    (node.type === 'template_string' &&
      node.namedChildren.every((c) => c.type !== 'template_substitution'));
  return literal ? sourceOf(text, node).slice(1, -1) : collapse(sourceOf(text, node));
}

/** The callee chain of a call, when it consists of names only (`assert.equal`, `sinon.assert.ok`). */
function nameChain(fn: Node): string[] | null {
  const names: string[] = [];
  let node: Node | null = fn;
  while (node !== null) {
    if (node.type === 'identifier') return [node.text, ...names];
    if (node.type !== 'member_expression') return null;
    const property = node.childForFieldName('property');
    if (property === null) return null;
    names.unshift(property.text);
    node = node.childForFieldName('object');
  }
  return null;
}

function isAssertion(call: Node): boolean {
  const fn = call.childForFieldName('function');
  const chain = fn === null ? null : nameChain(fn);
  if (chain === null) return false;
  const [head, second] = chain;
  if (chain.length === 1) return head === 'expect' || head === 'assert';
  if (head === 'sinon') return second === 'assert';
  return head === 'expect'
    ? chain.length === 2 && ASSERTING_EXPECT.has(second ?? '')
    : head === 'assert';
}

/**
 * A skip call that is a direct statement of the callback body: `this.skip()` in a `function`
 * (Mocha) or `<p>.skip()` with `<p>` the first parameter (Vitest's context, node:test's `t`).
 * Calls nested in an `if` or another block do not count.
 */
function skipCallOf(callback: Node, body: Node): string | null {
  if (body.type !== 'statement_block') return null;
  const param =
    callback.childForFieldName('parameter') ??
    callback.childForFieldName('parameters')?.namedChildren[0];
  const first = param?.type === 'required_parameter' ? param.childForFieldName('pattern') : param;
  const context = first?.type === 'identifier' ? first.text : null;
  const allowThis = callback.type !== 'arrow_function';
  for (const statement of body.namedChildren) {
    const call = statement.type === 'expression_statement' ? statement.namedChildren[0] : undefined;
    const fn = call?.type === 'call_expression' ? call.childForFieldName('function') : null;
    if (call === undefined || fn === null || fn.type !== 'member_expression') continue;
    if (call.childForFieldName('arguments')?.namedChildCount !== 0) continue;
    if (fn.childForFieldName('property')?.text !== 'skip') continue;
    const object = fn.childForFieldName('object');
    if (object === null) continue;
    if (
      (object.type === 'this' && allowThis) ||
      (object.type === 'identifier' && object.text === context)
    ) {
      return `${object.text}.skip()`;
    }
  }
  return null;
}

function markerOf(callee: Callee): { skip: string | null; only: boolean } {
  const { base, mods } = callee;
  let skip: string | null = null;
  if (mods.includes('skip')) skip = `${base}.skip`;
  else if (mods.includes('skipIf')) skip = `${base}.skipIf`;
  else if (mods.includes('runIf')) skip = `${base}.runIf`;
  else if (base === 'xit' || base === 'xtest' || base === 'xdescribe') skip = base;
  const only = mods.includes('only') || base === 'fit' || base === 'fdescribe';
  return { skip, only };
}

export function extractEcmascript(root: Node, text: string): TestUnit[] {
  const units: TestUnit[] = [];
  const underOnly: boolean[] = [];
  let hasOnly = false;

  const readCall = (call: Node, ctx: Context): Visit<Context>[] | undefined => {
    const fn = call.childForFieldName('function');
    const args = call.childForFieldName('arguments');
    const callee = fn === null ? null : calleeOf(fn);
    if (callee === null || args === null || callee.mods.includes('todo')) return undefined;
    const kind = SUITES.has(callee.base) ? 'suite' : TESTS.has(callee.base) ? 'test' : null;
    const [title, ...rest] = args.namedChildren;
    if (kind === null || title === undefined || args.type !== 'arguments') return undefined;
    const callback = rest.find((a) => CALLBACKS.has(a.type));
    if (kind === 'suite' && callback === undefined) return undefined;
    if (kind === 'test' && rest.length === 0) return undefined;

    const marker = markerOf(callee);
    const own = titleOf(text, title);
    const skip = marker.skip ?? ctx.skip;
    const only = ctx.only || marker.only;
    hasOnly ||= marker.only;
    let inner: Context;
    if (kind === 'suite') {
      inner = { names: [...ctx.names, own], skip, only, test: null };
    } else {
      const body = callback?.childForFieldName('body') ?? null;
      const called = callback === undefined || body === null ? null : skipCallOf(callback, body);
      const unit: TestUnit = {
        name: [...ctx.names, own].join(SEPARATOR),
        leaf: own,
        line: call.startPosition.row + 1,
        endLine: call.endPosition.row + 1,
        skip: marker.skip ?? called ?? ctx.skip,
        assertions: 0,
        body: body === null ? [] : bodyLines(sourceOf(text, body), body.type === 'statement_block'),
      };
      units.push(unit);
      underOnly.push(only);
      inner = { ...ctx, skip: unit.skip, only, test: unit };
    }
    const children: Visit<Context>[] = [];
    if (fn !== null) children.push({ node: fn, ctx });
    for (const arg of args.namedChildren)
      children.push({ node: arg, ctx: arg.id === callback?.id ? inner : ctx });
    return children;
  };

  walkTree<Context>(root, { names: [], skip: null, only: false, test: null }, (node, ctx) => {
    if (node.type !== 'call_expression') return undefined;
    if (ctx.test !== null) {
      if (isAssertion(node)) ctx.test.assertions++;
      return undefined;
    }
    return readCall(node, ctx);
  });

  if (hasOnly) {
    units.forEach((unit, i) => {
      if (unit.skip === null && underOnly[i] !== true) unit.skip = '.only';
    });
  }
  return units;
}
