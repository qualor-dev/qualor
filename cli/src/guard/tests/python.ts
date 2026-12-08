import type { Node } from 'web-tree-sitter';
import type { TestUnit } from './index';
import { bodyLines, sourceOf, walkTree, type Visit } from './helpers';

const SEPARATOR = '::';
/** pytest's marks and unittest's decorators that switch a test off, also as imported names. */
const SKIP_DECORATOR =
  /^(?:(?:pytest\.mark\.|mark\.)?(?:skip|skipif|xfail)|(?:unittest\.)?(?:skip|skipIf|skipUnless|expectedFailure))$/;

interface Context {
  /** The names of the enclosing classes. */
  classes: readonly string[];
  /** null at module level. */
  inClass: boolean;
  classQualifies: boolean;
  /** The marker of the enclosing class (decorator) or the module (`pytestmark`). */
  skip: string | null;
  /** The markers of the decorators of the definition about to be visited. */
  decorated: string | null;
}

/** `a.b.c` of a name or attribute chain; null for anything else. */
function dottedName(node: Node): string | null {
  if (node.type === 'identifier') return node.text;
  if (node.type !== 'attribute') return null;
  const object = node.childForFieldName('object');
  const attribute = node.childForFieldName('attribute');
  const head = object === null ? null : dottedName(object);
  return head === null || attribute === null ? null : `${head}.${attribute.text}`;
}

/** The skip marker an expression names: `pytest.mark.skip`, `pytest.mark.skipif(…)`, `skip("x")`. */
function markerOfExpression(node: Node): string | null {
  const callee = node.type === 'call' ? node.childForFieldName('function') : node;
  const name = callee === null ? null : dottedName(callee);
  return name !== null && SKIP_DECORATOR.test(name) ? name : null;
}

function markerOfDecorators(decorated: Node): string | null {
  for (const child of decorated.namedChildren) {
    if (child.type !== 'decorator') continue;
    const expression = child.namedChildren[0];
    const marker = expression === undefined ? null : markerOfExpression(expression);
    if (marker !== null) return marker;
  }
  return null;
}

/** A module-level `pytestmark = pytest.mark.skip` (also in a list or tuple): its marker. */
function pytestmarkOf(root: Node): string | null {
  for (const statement of root.namedChildren) {
    for (const item of pytestmarkItems(statement)) {
      const marker = markerOfExpression(item);
      if (marker !== null) return marker;
    }
  }
  return null;
}

/** The marks a statement assigns to `pytestmark`: the items of a list or tuple, else the value. */
function pytestmarkItems(statement: Node): Node[] {
  const assignment = statement.type === 'expression_statement' ? statement.namedChildren[0] : null;
  if (assignment?.type !== 'assignment') return [];
  if (assignment.childForFieldName('left')?.text !== 'pytestmark') return [];
  const right = assignment.childForFieldName('right');
  if (right === null) return [];
  return right.type === 'list' || right.type === 'tuple' ? right.namedChildren : [right];
}

function qualifiesAsClass(cls: Node): boolean {
  const name = cls.childForFieldName('name')?.text ?? '';
  if (name.startsWith('Test')) return true;
  const bases = cls.childForFieldName('superclasses');
  return (bases?.namedChildren ?? []).some((base) => {
    const dotted = dottedName(base);
    return dotted?.endsWith('TestCase') === true;
  });
}

/** `pytest.raises` and `pytest.warns` count as assertions, as does any `assert*` callee. */
function isAssertingCall(call: Node): boolean {
  const fn = call.childForFieldName('function');
  const name = fn === null ? null : dottedName(fn);
  if (name === null) return false;
  if (name === 'pytest.raises' || name === 'pytest.warns') return true;
  const last = name.slice(name.lastIndexOf('.') + 1);
  return last.startsWith('assert');
}

function countAssertions(body: Node): number {
  let count = 0;
  walkTree<null>(body, null, (node) => {
    if (node.type === 'assert_statement' || (node.type === 'call' && isAssertingCall(node)))
      count++;
    return undefined;
  });
  return count;
}

/** A skip call that is a direct statement of the body: `pytest.skip(…)` or `self.skipTest(…)`. */
function skipCallOf(body: Node): string | null {
  for (const statement of body.namedChildren) {
    const call = statement.type === 'expression_statement' ? statement.namedChildren[0] : undefined;
    if (call?.type !== 'call') continue;
    const fn = call.childForFieldName('function');
    const name = fn === null ? null : dottedName(fn);
    if (name === 'pytest.skip' || name === 'self.skipTest') return `${name}()`;
  }
  return null;
}

export function extractPython(root: Node, text: string): TestUnit[] {
  const units: TestUnit[] = [];

  const readFunction = (fn: Node, ctx: Context): void => {
    const name = fn.childForFieldName('name')?.text ?? '';
    const body = fn.childForFieldName('body');
    const eligible = ctx.inClass ? ctx.classQualifies : true;
    if (!name.startsWith('test') || !eligible || body === null) return;
    units.push({
      name: [...ctx.classes, name].join(SEPARATOR),
      leaf: name,
      line: fn.startPosition.row + 1,
      endLine: body.endPosition.row + 1,
      skip: ctx.decorated ?? skipCallOf(body) ?? ctx.skip,
      assertions: countAssertions(body),
      body: bodyLines(sourceOf(text, body)),
    });
  };

  const initial: Context = {
    classes: [],
    inClass: false,
    classQualifies: false,
    skip: pytestmarkOf(root),
    decorated: null,
  };
  walkTree<Context>(root, initial, (node, ctx): readonly Visit<Context>[] | undefined => {
    if (node.type === 'decorated_definition') {
      const definition = node.childForFieldName('definition');
      if (definition === null) return [];
      return [{ node: definition, ctx: { ...ctx, decorated: markerOfDecorators(node) } }];
    }
    if (node.type === 'function_definition') {
      readFunction(node, ctx);
      return [];
    }
    if (node.type !== 'class_definition') return undefined;
    const body = node.childForFieldName('body');
    if (body === null) return [];
    const inner: Context = {
      classes: [...ctx.classes, node.childForFieldName('name')?.text ?? ''],
      inClass: true,
      classQualifies: qualifiesAsClass(node),
      skip: ctx.decorated ?? ctx.skip,
      decorated: null,
    };
    return [{ node: body, ctx: inner }];
  });
  return units;
}
