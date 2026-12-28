import type { Node } from 'web-tree-sitter';
import type { GrammarId } from '../parse/grammars';
import { joinNames, MAX_NAME_LENGTH } from './limits';

/** One import of a file, as written. Lines and columns are 1-based, the end column exclusive. */
export interface ImportRef {
  /** What is imported: a module path, a dotted name, a namespace, a Go package path. */
  readonly specifier: string;
  /** Python's `from module import name`: the name, which can be a module of its own. */
  readonly name?: string;
  /** The C# namespace a `using` is written in, which its name can start from. */
  readonly scope?: string;
  /** C#'s `using static` and an alias can name a type, a plain `using` only a namespace. */
  readonly mayBeType?: boolean;
  /** The import statement this belongs to, counted from 0: Python imports several names in one. */
  readonly statement: number;
  readonly line: number;
  readonly column: number;
  readonly endLine: number;
  readonly endColumn: number;
}

/** An import before it has a place and a statement number. */
interface Found {
  readonly specifier: string;
  readonly name?: string;
  readonly scope?: string;
  readonly mayBeType?: boolean;
  /** The node an issue points at. */
  readonly at: Node;
}

const present = (node: Node | null): node is Node => node !== null;

function descendants(root: Node, types: string | string[]): Node[] {
  return root.descendantsOfType(types).filter(present);
}

/** The text of a string literal without substitutions and escapes, or undefined. */
function plainString(node: Node | null): string | undefined {
  if (node === null || (node.type !== 'string' && node.type !== 'template_string'))
    return undefined;
  const [part, ...rest] = node.namedChildren.filter(present);
  return part?.type === 'string_fragment' && rest.length === 0 ? part.text : undefined;
}

/** `import … from`, `export … from` and `import x = require('…')`. */
function jsStatement(node: Node): Found[] {
  const clause = node.namedChildren.find((child) => child?.type === 'import_require_clause');
  const at = (clause ?? node).childForFieldName('source');
  const specifier = plainString(at);
  return at === null || specifier === undefined ? [] : [{ specifier, at }];
}

/** `require('…')` and `import('…')`, also the type `import('…').T`. */
function jsCall(node: Node): Found[] {
  const callee = node.childForFieldName('function');
  const loads =
    callee?.type === 'import' || (callee?.type === 'identifier' && callee.text === 'require');
  const args = loads ? node.childForFieldName('arguments') : null;
  // Bundlers read settings from a comment before the path: `import(/* webpackChunkName: "a" */ './a')`.
  const at = args?.namedChildren.filter(present).find((arg) => arg.type !== 'comment') ?? null;
  const specifier = plainString(at);
  return at === null || specifier === undefined ? [] : [{ specifier, at }];
}

function jsImports(root: Node): Found[][] {
  const types = ['import_statement', 'export_statement'];
  // Calls are most of a file: they are read only where one of them can load a module.
  if (/\b(?:require|import)\s*(?:\/\*|\()/.test(root.text)) types.push('call_expression');
  return descendants(root, types).map((node) =>
    node.type === 'call_expression' ? jsCall(node) : jsStatement(node),
  );
}

const withoutSpace = (text: string) => text.replace(/\s+/g, '');

/** The module of `a.b` and of `a.b as c`. */
const pythonName = (node: Node) =>
  node.type === 'aliased_import' ? (node.childForFieldName('name') ?? node) : node;

function pythonStatement(node: Node): Found[] {
  const names = node.childrenForFieldName('name').filter(present).map(pythonName);
  if (node.type === 'import_statement') {
    return names.map((at) => ({ specifier: withoutSpace(at.text), at }));
  }
  const module = node.childForFieldName('module_name');
  if (module === null) return [];
  const specifier = withoutSpace(module.text);
  if (names.length === 0) return [{ specifier, at: module }];
  return names.map((at) => ({ specifier, name: at.text, at }));
}

const javaName = (type: string) => type === 'scoped_identifier' || type === 'identifier';

function javaImport(node: Node): Found[] {
  const children = node.namedChildren.filter(present);
  const at = children.find((child) => javaName(child.type));
  if (at === undefined) return [];
  const all = children.some((child) => child.type === 'asterisk');
  return [{ specifier: withoutSpace(at.text) + (all ? '.*' : ''), at }];
}

/** A namespace or a type, without `global::` and type arguments; undefined for `(int, int)`. */
function csharpName(text: string): string | undefined {
  const name = withoutSpace(text)
    .replace(/^global::/, '')
    .replace(/<.*$/s, '');
  return /^@?[\p{L}_][\p{L}\p{N}_]*(?:\.@?[\p{L}_][\p{L}\p{N}_]*)*$/u.test(name) ? name : undefined;
}

const USING = 'using_directive';
const FILE_NAMESPACE = 'file_scoped_namespace_declaration';

function usingDirective(node: Node, scope: string | undefined): Found[] {
  const at = node.namedChildren.filter(present).at(-1);
  const specifier = at === undefined ? undefined : csharpName(at.text);
  if (at === undefined || specifier === undefined || scope === undefined) return [];
  // `using static A.B;` and `using C = A.B;`
  const mayBeType = node.children.some((child) => child?.type === 'static' || child?.type === '=');
  return [{ specifier, ...(scope !== '' && { scope }), ...(mayBeType && { mayBeType }), at }];
}

/**
 * One walk in file order, with the namespaces around the current place in a stack:
 * `namespace A { namespace B.C { … } }` → A.B.C.
 */
function csharpImports(root: Node): Found[][] {
  const open: { readonly name: string | undefined; readonly end: number }[] = [];
  const found: Found[][] = [];
  for (const node of descendants(root, [USING, 'namespace_declaration', FILE_NAMESPACE])) {
    while ((open.at(-1)?.end ?? Infinity) <= node.startIndex) open.pop();
    const outer = open.at(-1);
    const scope = outer === undefined ? '' : outer.name;
    if (node.type === USING) {
      found.push(usingDirective(node, scope));
      continue;
    }
    // `namespace A.B;` holds for what follows it, in no node of its own.
    const end = node.type === FILE_NAMESPACE ? Infinity : node.endIndex;
    const own = withoutSpace(node.childForFieldName('name')?.text ?? '');
    open.push({ name: joinNames(scope, own), end });
  }
  return found;
}

function goImport(node: Node): Found[] {
  const at = node.childForFieldName('path');
  return at === null ? [] : [{ specifier: at.text.slice(1, -1), at }];
}

/** The languages whose imports are read. */
export const IMPORT_GRAMMARS: ReadonlySet<GrammarId> = new Set<GrammarId>([
  'typescript',
  'tsx',
  'javascript',
  'python',
  'java',
  'csharp',
  'go',
]);

/** The imports of a file, one list for each statement. */
function statements(root: Node, grammar: GrammarId): Found[][] {
  switch (grammar) {
    case 'typescript':
    case 'tsx':
    case 'javascript':
      return jsImports(root);
    case 'python':
      return descendants(root, ['import_statement', 'import_from_statement']).map(pythonStatement);
    case 'java':
      return descendants(root, 'import_declaration').map(javaImport);
    case 'csharp':
      return csharpImports(root);
    case 'go':
      return descendants(root, 'import_spec').map(goImport);
    default:
      return [];
  }
}

/**
 * The import statements of a parsed file, in file order. Only what the text names: an import with
 * a computed target, reflection and a fully qualified name in the code are not seen.
 */
export function collectImports(root: Node, grammar: GrammarId): ImportRef[] {
  return statements(root, grammar)
    .map((found) => found.filter(({ specifier }) => specifier.length <= MAX_NAME_LENGTH))
    .filter((found) => found.length > 0)
    .flatMap((found, statement) =>
      found.map(({ specifier, name, scope, mayBeType, at }) => ({
        specifier,
        ...(name !== undefined && { name }),
        ...(scope !== undefined && { scope }),
        ...(mayBeType !== undefined && { mayBeType }),
        statement,
        line: at.startPosition.row + 1,
        column: at.startPosition.column + 1,
        endLine: at.endPosition.row + 1,
        endColumn: at.endPosition.column + 1,
      })),
    );
}
