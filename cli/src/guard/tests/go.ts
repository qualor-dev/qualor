import type { Node } from 'web-tree-sitter';
import type { TestUnit } from './index';
import { bodyLines, sourceOf, walkTree } from './helpers';

const FAILING = new Set(['Error', 'Errorf', 'Fatal', 'Fatalf', 'Fail', 'FailNow']);
const SKIPPING = new Set(['Skip', 'Skipf', 'SkipNow']);
const ASSERTION_PACKAGES = new Set(['assert', 'require']);

/** Go's own rule: `TestXxx` where `Xxx` is empty or does not start with a lowercase letter. */
function isTestName(name: string): boolean {
  return name.startsWith('Test') && !/^\p{Ll}/u.test(name.slice(4));
}

/** The names a `*testing.T` parameter list declares; empty when it has none. */
function testingParams(parameters: Node | null): string[] {
  const names: string[] = [];
  for (const declaration of parameters?.namedChildren ?? []) {
    if (declaration.type !== 'parameter_declaration') continue;
    if (declaration.childForFieldName('type')?.text.replace(/\s+/g, '') !== '*testing.T') continue;
    for (const child of declaration.namedChildren) {
      if (child.type === 'identifier' && child.text !== '_') names.push(child.text);
    }
  }
  return names;
}

function isTestingTest(parameters: Node | null): boolean {
  const list = parameters?.namedChildren.filter((c) => c.type === 'parameter_declaration') ?? [];
  return list.length === 1 && list[0]?.childForFieldName('type')?.text === '*testing.T';
}

/** The statements of a block, whether the grammar wraps them in a statement list or not. */
function statementsOf(body: Node): Node[] {
  return body.namedChildren.flatMap((child) =>
    child.type === 'statement_list' ? child.namedChildren : [child],
  );
}

/** `t.Skip()`, `t.Skipf()` or `t.SkipNow()` as a direct statement of the body. */
function skipCallOf(body: Node, param: string): string | null {
  for (const statement of statementsOf(body)) {
    const call = statement.type === 'expression_statement' ? statement.namedChildren[0] : undefined;
    const fn = call?.type === 'call_expression' ? call.childForFieldName('function') : null;
    if (fn?.type !== 'selector_expression') continue;
    const operand = fn.childForFieldName('operand');
    const field = fn.childForFieldName('field')?.text ?? '';
    if (operand?.type === 'identifier' && operand.text === param && SKIPPING.has(field)) {
      return `${param}.${field}()`;
    }
  }
  return null;
}

/**
 * Calls on `assert` or `require` and the failing calls of the test's own parameter. A subtest's
 * closure may name its parameter differently, so the names of nested `*testing.T` parameters join.
 */
function countAssertions(body: Node, param: string): number {
  const receivers = new Set([param]);
  let count = 0;
  walkTree<null>(body, null, (node) => {
    if (node.type === 'func_literal') {
      for (const name of testingParams(node.childForFieldName('parameters'))) receivers.add(name);
      return undefined;
    }
    if (node.type !== 'call_expression') return undefined;
    const fn = node.childForFieldName('function');
    if (fn?.type !== 'selector_expression') return undefined;
    const operand = fn.childForFieldName('operand');
    const field = fn.childForFieldName('field')?.text ?? '';
    if (operand?.type !== 'identifier') return undefined;
    if (
      ASSERTION_PACKAGES.has(operand.text) ||
      (receivers.has(operand.text) && FAILING.has(field))
    ) {
      count++;
    }
    return undefined;
  });
  return count;
}

export function extractGo(root: Node, text: string): TestUnit[] {
  const units: TestUnit[] = [];
  for (const declaration of root.namedChildren) {
    if (declaration.type !== 'function_declaration') continue;
    const name = declaration.childForFieldName('name')?.text ?? '';
    const parameters = declaration.childForFieldName('parameters');
    const body = declaration.childForFieldName('body');
    if (!isTestName(name) || body === null || !isTestingTest(parameters)) continue;
    const [param = ''] = testingParams(parameters);
    units.push({
      name,
      leaf: name,
      line: declaration.startPosition.row + 1,
      endLine: body.endPosition.row + 1,
      skip: param === '' ? null : skipCallOf(body, param),
      assertions: countAssertions(body, param),
      body: bodyLines(sourceOf(text, body), true),
    });
  }
  return units;
}
