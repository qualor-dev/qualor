import type { Node } from 'web-tree-sitter';
import type { TestUnit } from './index';
import { bodyLines, collapse, sourceOf, walkTree, type Visit } from './helpers';

const TEST_ANNOTATIONS = new Set([
  'Test',
  'ParameterizedTest',
  'RepeatedTest',
  'TestFactory',
  'TestTemplate',
]);

/** An annotation as read from a declaration. */
interface Annotation {
  /** The name as written, qualified when written so, without `@` and arguments. */
  written: string;
  /** The last segment of the name. */
  name: string;
  /** The annotation as written with whitespace collapsed (arguments kept). */
  full: string;
}

const isSwitchedOff = (name: string): boolean => name === 'Ignore' || name.startsWith('Disabled');

/** The marker an annotation gives a test or a class, or null when it switches nothing off. */
function markerOf(annotation: Annotation): string | null {
  if (isSwitchedOff(annotation.name)) return `@${annotation.written}`;
  // TestNG: `@Test(enabled = false)`; the written annotation is the marker.
  if (annotation.name === 'Test' && /\benabled\s*=\s*false\b/.test(annotation.full)) {
    return annotation.full;
  }
  return null;
}

function markerAmong(annotations: Annotation[]): string | null {
  for (const annotation of annotations) {
    const marker = markerOf(annotation);
    if (marker !== null) return marker;
  }
  return null;
}

/** The dotted name an identifier-like node spells (identifier, scoped_identifier, user_type). */
function dotted(node: Node | undefined): string {
  return node === undefined ? '' : collapse(node.text).replace(/\s+/g, '');
}

function lastSegment(name: string): string {
  return name.slice(name.lastIndexOf('.') + 1);
}

function javaAnnotations(declaration: Node, text: string): Annotation[] {
  const modifiers = declaration.namedChildren.find((child) => child.type === 'modifiers');
  const found: Annotation[] = [];
  for (const child of modifiers?.namedChildren ?? []) {
    if (child.type !== 'annotation' && child.type !== 'marker_annotation') continue;
    const written = dotted(child.childForFieldName('name') ?? undefined);
    if (written === '') continue;
    found.push({
      written,
      name: lastSegment(written),
      full: collapse(sourceOf(text, child)),
    });
  }
  return found;
}

function kotlinAnnotations(declaration: Node, text: string): Annotation[] {
  const modifiers = declaration.namedChildren.find((child) => child.type === 'modifiers');
  const found: Annotation[] = [];
  for (const child of modifiers?.namedChildren ?? []) {
    if (child.type !== 'annotation') continue;
    const reference = child.namedChildren.find(
      (inner) => inner.type === 'user_type' || inner.type === 'constructor_invocation',
    );
    const type =
      reference?.type === 'constructor_invocation'
        ? reference.namedChildren.find((inner) => inner.type === 'user_type')
        : reference;
    const written = dotted(type);
    if (written === '') continue;
    found.push({ written, name: lastSegment(written), full: collapse(sourceOf(text, child)) });
  }
  return found;
}

/** Calls whose name counts as an assertion on the JVM. */
function isAssertionName(name: string): boolean {
  return name.startsWith('assert') || name === 'fail' || name === 'verify';
}

function countJava(body: Node): number {
  let count = 0;
  walkTree<null>(body, null, (node) => {
    if (
      node.type === 'method_invocation' &&
      isAssertionName(node.childForFieldName('name')?.text ?? '')
    ) {
      count++;
    }
    return undefined;
  });
  return count;
}

/** The called name of a Kotlin call: `f(…)` and `a.b.f(…)` both give `f`. */
function kotlinCallee(call: Node): string {
  const callee = call.namedChildren[0];
  if (callee?.type === 'identifier') return callee.text;
  if (callee?.type === 'navigation_expression') return callee.namedChildren.at(-1)?.text ?? '';
  return '';
}

function countKotlin(body: Node): number {
  let count = 0;
  walkTree<null>(body, null, (node) => {
    if (node.type === 'call_expression') {
      const name = kotlinCallee(node);
      if (isAssertionName(name) || name.startsWith('should')) count++;
    } else if (node.type === 'infix_expression') {
      const operator = node.namedChildren[1];
      if (operator?.type === 'identifier' && operator.text.startsWith('should')) count++;
    }
    return undefined;
  });
  return count;
}

interface Context {
  names: string[];
  /** The marker of the nearest enclosing class that has one. */
  skip: string | null;
}

/** The parts of a method or function the two languages share. */
interface Parts {
  name: Node;
  /** The statements or the expression the test runs, with whether it is a `{…}` block. */
  body: Node;
  braced: boolean;
  annotations: Annotation[];
}

function unitOf(parts: Parts, ctx: Context, text: string, count: (body: Node) => number): TestUnit {
  const leaf = parts.name.text.replace(/^`(.*)`$/s, '$1');
  return {
    name: [...ctx.names, leaf].join('.'),
    leaf,
    line: parts.name.startPosition.row + 1,
    endLine: parts.body.endPosition.row + 1,
    skip: markerAmong(parts.annotations) ?? ctx.skip,
    assertions: count(parts.body),
    body: bodyLines(sourceOf(text, parts.body), parts.braced),
  };
}

const isTest = (annotations: Annotation[]): boolean =>
  annotations.some((annotation) => TEST_ANNOTATIONS.has(annotation.name));

const JAVA_TYPES = new Set([
  'class_declaration',
  'interface_declaration',
  'enum_declaration',
  'record_declaration',
]);

export function extractJava(root: Node, text: string): TestUnit[] {
  const units: TestUnit[] = [];
  walkTree<Context>(
    root,
    { names: [], skip: null },
    (node, ctx): readonly Visit<Context>[] | undefined => {
      if (JAVA_TYPES.has(node.type)) {
        const name = node.childForFieldName('name')?.text ?? '';
        const inner: Context = {
          names: [...ctx.names, name],
          skip: markerAmong(javaAnnotations(node, text)) ?? ctx.skip,
        };
        return node.namedChildren.map((child) => ({ node: child, ctx: inner }));
      }
      if (node.type !== 'method_declaration') return undefined;
      const annotations = javaAnnotations(node, text);
      const name = node.childForFieldName('name');
      const body = node.childForFieldName('body');
      if (name !== null && body !== null && isTest(annotations)) {
        units.push(unitOf({ name, body, braced: true, annotations }, ctx, text, countJava));
      }
      return [];
    },
  );
  return units;
}

export function extractKotlin(root: Node, text: string): TestUnit[] {
  const units: TestUnit[] = [];
  walkTree<Context>(
    root,
    { names: [], skip: null },
    (node, ctx): readonly Visit<Context>[] | undefined => {
      if (node.type === 'class_declaration' || node.type === 'object_declaration') {
        const name = node.namedChildren.find((child) => child.type === 'identifier')?.text;
        const inner: Context = {
          names: name === undefined ? ctx.names : [...ctx.names, name],
          skip: markerAmong(kotlinAnnotations(node, text)) ?? ctx.skip,
        };
        return node.namedChildren.map((child) => ({ node: child, ctx: inner }));
      }
      if (node.type !== 'function_declaration') return undefined;
      const annotations = kotlinAnnotations(node, text);
      const name = node.namedChildren.find((child) => child.type === 'identifier');
      const functionBody = node.namedChildren.find((child) => child.type === 'function_body');
      const first = functionBody?.namedChildren[0];
      if (name !== undefined && first !== undefined && isTest(annotations)) {
        const braced = first.type === 'block' && functionBody?.child(0)?.type === 'block';
        units.push(unitOf({ name, body: first, braced, annotations }, ctx, text, countKotlin));
      }
      return [];
    },
  );
  return units;
}
