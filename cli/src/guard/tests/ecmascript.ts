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

/** The object a statement `<object>.skip()` calls skip on; null for any other statement. */
function skippedObject(statement: Node): Node | null {
  const call = statement.type === 'expression_statement' ? statement.namedChildren[0] : undefined;
  const fn = call?.type === 'call_expression' ? call.childForFieldName('function') : null;
  if (fn?.type !== 'member_expression') return null;
  if (fn.childForFieldName('property')?.text !== 'skip') return null;
  return fn.childForFieldName('object');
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
    const object = skippedObject(statement);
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

/**
 * Modifiers that switch a test off, in the order a marker is named. The to-do modifier with a
 * callback keeps the test from running (Ruling V30). `fails` is Vitest's and `failing` Jest's: a
 * test expected to fail, like Python's `xfail`.
 */
const SKIP_MODIFIERS = ['skip', 'todo', 'skipIf', 'runIf', 'fails', 'failing'];

function calleeSkip({ base, mods }: Callee): string | null {
  const mod = SKIP_MODIFIERS.find((m) => mods.includes(m));
  if (mod !== undefined) return `${base}.${mod}`;
  return base === 'xit' || base === 'xtest' || base === 'xdescribe' ? base : null;
}

/** A value that leaves an option off as written: `false`, `0`, `''`, `undefined` or `null`. */
function isOff(value: Node | null): boolean {
  if (value === null) return false;
  switch (value.type) {
    case 'false':
    case 'null':
    case 'undefined':
      return true;
    case 'identifier':
      return value.text === 'undefined';
    case 'number':
      return Number(value.text) === 0;
    case 'string':
    case 'template_string':
      return value.text.length === 2;
    default:
      return false;
  }
}

/** The key of a property written as a name or a string: `skip`, `'skip'`. */
function keyOf(property: Node): string | null {
  if (property.type === 'shorthand_property_identifier') return property.text;
  if (property.type !== 'pair') return null;
  const key = property.childForFieldName('key');
  if (key?.type === 'property_identifier') return key.text;
  return key?.type === 'string' ? key.text.slice(1, -1) : null;
}

/**
 * The options objects before the callback (node:test, Vitest): `skip` or the to-do option switches
 * the test off unless its value is off as written; `only: true` counts as `.only`.
 */
function optionsMarker(
  options: readonly Node[],
  text: string,
): { skip: string | null; only: boolean } {
  let skip: string | null = null;
  let only = false;
  for (const property of options
    .filter((o) => o.type === 'object')
    .flatMap((o) => o.namedChildren)) {
    const key = keyOf(property);
    const value = property.type === 'pair' ? property.childForFieldName('value') : null;
    if ((key === 'skip' || key === 'todo') && skip === null && !isOff(value)) {
      skip = `{ ${collapse(sourceOf(text, property))} }`;
    } else if (key === 'only' && value?.type === 'true') {
      only = true;
    }
  }
  return { skip, only };
}

function markerOf(
  callee: Callee,
  options: readonly Node[],
  text: string,
): { skip: string | null; only: boolean } {
  const { base, mods } = callee;
  const set = optionsMarker(options, text);
  return {
    skip: calleeSkip(callee) ?? set.skip,
    only: mods.includes('only') || base === 'fit' || base === 'fdescribe' || set.only,
  };
}

/** A call that opens a suite or a test: what it calls and with which arguments. */
interface CallHead {
  fn: Node | null;
  args: Node;
  callee: Callee;
  kind: 'suite' | 'test';
  title: Node;
  /** The options objects between the title and the callback. */
  options: Node[];
  callback: Node | undefined;
}

const kindOfBase = (base: string): 'suite' | 'test' | null => {
  if (SUITES.has(base)) return 'suite';
  return TESTS.has(base) ? 'test' : null;
};

/** The parts of a suite or test call; null for any other call, and for a placeholder. */
function callHead(call: Node): CallHead | null {
  const fn = call.childForFieldName('function');
  const args = call.childForFieldName('arguments');
  const callee = fn === null ? null : calleeOf(fn);
  if (callee === null || args === null) return null;
  const kind = kindOfBase(callee.base);
  const [title, ...rest] = args.namedChildren;
  if (kind === null || title === undefined || args.type !== 'arguments') return null;
  const at = rest.findIndex((a) => CALLBACKS.has(a.type));
  const callback = at < 0 ? undefined : rest[at];
  if (kind === 'suite' && callback === undefined) return null;
  // A test with its title alone is a placeholder (the to-do modifier of Vitest and Jest),
  // not a test.
  if (kind === 'test' && rest.length === 0) return null;
  return { fn, args, callee, kind, title, options: at < 0 ? rest : rest.slice(0, at), callback };
}

export function extractEcmascript(root: Node, text: string): TestUnit[] {
  const units: TestUnit[] = [];
  const underOnly: boolean[] = [];
  let hasOnly = false;

  /** Starts the unit of a test call and returns the context of its callback. */
  const startTest = (
    head: CallHead,
    call: Node,
    own: string,
    marker: { skip: string | null },
    ctx: Context,
    only: boolean,
  ): Context => {
    const { callback } = head;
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
    return { ...ctx, skip: unit.skip, only, test: unit };
  };

  const readCall = (call: Node, ctx: Context): Visit<Context>[] | undefined => {
    const head = callHead(call);
    if (head === null) return undefined;
    const { fn, args, callee, kind, title, callback } = head;
    const marker = markerOf(callee, head.options, text);
    const own = titleOf(text, title);
    const skip = marker.skip ?? ctx.skip;
    const only = ctx.only || marker.only;
    hasOnly ||= marker.only;
    const inner: Context =
      kind === 'suite'
        ? { names: [...ctx.names, own], skip, only, test: null }
        : startTest(head, call, own, marker, ctx, only);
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
