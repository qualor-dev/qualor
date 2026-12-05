import type { Node } from 'web-tree-sitter';
import type { TestUnit } from './index';
import { bodyLines, collapse, sourceOf, walkTree, type Visit } from './helpers';

const TEST_ATTRIBUTES = new Set([
  'Fact',
  'Theory',
  'Test',
  'TestCase',
  'TestCaseSource',
  'TestMethod',
  'DataTestMethod',
]);
const SWITCHED_OFF = new Set(['Ignore', 'Explicit']);
const ASSERTION_CLASSES = new Set(['Assert', 'CollectionAssert', 'StringAssert', 'Assume']);

interface Attribute {
  /** The name as written, without arguments and without a trailing `Attribute`. */
  written: string;
  /** The last segment of the name. */
  name: string;
  /** True for `Skip = …` among the arguments. */
  skips: boolean;
}

function attributesOf(declaration: Node): Attribute[] {
  const found: Attribute[] = [];
  for (const list of declaration.namedChildren) {
    if (list.type !== 'attribute_list') continue;
    for (const attribute of list.namedChildren) {
      if (attribute.type !== 'attribute') continue;
      const nameNode = attribute.childForFieldName('name') ?? attribute.namedChildren[0];
      if (nameNode === undefined) continue;
      const written = collapse(nameNode.text).replace(/\s+/g, '');
      const name = written.slice(written.lastIndexOf('.') + 1).replace(/Attribute$/, '');
      const args = attribute.namedChildren.find(
        (child) => child.type === 'attribute_argument_list',
      );
      const skips = (args?.namedChildren ?? []).some(
        (argument) => argument.namedChildren[0]?.text === 'Skip' && argument.child(1)?.type === '=',
      );
      found.push({ written, name, skips });
    }
  }
  return found;
}

/** `[Ignore]`, `[Explicit]` or the xUnit `[Fact(Skip = …)]`; null when the attributes switch nothing off. */
function markerOf(attributes: Attribute[]): string | null {
  for (const attribute of attributes) {
    if (SWITCHED_OFF.has(attribute.name)) return `[${attribute.written}]`;
    if (attribute.skips && (attribute.name === 'Fact' || attribute.name === 'Theory')) {
      return `[${attribute.written}(Skip = …)]`;
    }
  }
  return null;
}

/** The last name of a member access: `Assert`, `Xunit.Assert` give `Assert`; `Throws<E>` gives `Throws`. */
function lastName(node: Node | null | undefined): string {
  if (node === null || node === undefined) return '';
  if (node.type === 'identifier') return node.text;
  if (node.type === 'generic_name') return node.namedChildren[0]?.text ?? '';
  if (node.type === 'member_access_expression') return lastName(node.childForFieldName('name'));
  if (node.type === 'qualified_name') return lastName(node.namedChildren.at(-1));
  return '';
}

function countAssertions(body: Node): number {
  let count = 0;
  walkTree<null>(body, null, (node) => {
    if (node.type !== 'invocation_expression') return undefined;
    const fn = node.childForFieldName('function');
    if (fn?.type !== 'member_access_expression') return undefined;
    const member = lastName(fn.childForFieldName('name'));
    const owner = lastName(fn.childForFieldName('expression'));
    if (ASSERTION_CLASSES.has(owner) || member === 'Should' || member === 'Verify') count++;
    return undefined;
  });
  return count;
}

interface Context {
  names: string[];
  skip: string | null;
}

const TYPES = new Set([
  'class_declaration',
  'struct_declaration',
  'record_declaration',
  'record_struct_declaration',
  'interface_declaration',
]);

export function extractCsharp(root: Node, text: string): TestUnit[] {
  const units: TestUnit[] = [];
  walkTree<Context>(
    root,
    { names: [], skip: null },
    (node, ctx): readonly Visit<Context>[] | undefined => {
      if (TYPES.has(node.type)) {
        const inner: Context = {
          names: [...ctx.names, node.childForFieldName('name')?.text ?? ''],
          skip: markerOf(attributesOf(node)) ?? ctx.skip,
        };
        return node.namedChildren.map((child) => ({ node: child, ctx: inner }));
      }
      if (node.type !== 'method_declaration') return undefined;
      const attributes = attributesOf(node);
      const name = node.childForFieldName('name');
      const field = node.childForFieldName('body');
      const block = field?.type === 'block' ? field : null;
      const body = block ?? field?.namedChildren[0] ?? null;
      if (name !== null && body !== null && attributes.some((a) => TEST_ATTRIBUTES.has(a.name))) {
        units.push({
          name: [...ctx.names, name.text].join('.'),
          leaf: name.text,
          line: name.startPosition.row + 1,
          endLine: body.endPosition.row + 1,
          skip: markerOf(attributes) ?? ctx.skip,
          assertions: countAssertions(body),
          body: bodyLines(sourceOf(text, body), block !== null),
        });
      }
      return [];
    },
  );
  return units;
}
