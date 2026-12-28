import { dirOf, joinPath, type SourceTree } from './tree';

// Spaces and tabs only: `\s` would run through blank lines again from each of them.
const MODULE = /^[ \t]*module[ \t]+"?([^\s"]+)/m;
/** `require a.b/c v1.2.3`, also a line inside `require ( … )`. */
const REQUIRED = /^[ \t]*(?:require[ \t]+)?"?([^\s"()]+)"?[ \t]+v\d/gm;

const within = (path: string, module: string) => path === module || path.startsWith(`${module}/`);

interface GoModule {
  readonly name: string;
  readonly dir: string;
  /** The modules it requires whose path starts with its own. */
  readonly libraries: readonly string[];
}

function readModule(tree: SourceTree, path: string): GoModule {
  const text = tree.read(path) ?? '';
  const name = MODULE.exec(text)?.[1] ?? '';
  const required = Array.from(text.matchAll(REQUIRED), ([, module = '']) => module);
  const libraries = required.filter((module) => module !== name && within(module, name));
  return { name, dir: dirOf(path), libraries };
}

export function createGoResolver(tree: SourceTree) {
  /** The repository's modules, the longest path first: a module can lie inside another. */
  let modules: GoModule[] | undefined;

  return (specifier: string): readonly string[] => {
    modules ??= tree
      .named('go.mod')
      .map((path) => readModule(tree, path))
      .filter((module) => module.name !== '')
      .sort((a, b) => b.name.length - a.name.length);
    const module = modules.find(({ name }) => within(specifier, name));
    if (module === undefined) return [];
    if (module.libraries.some((library) => within(specifier, library))) return [];
    const dir = joinPath(module.dir, specifier.slice(module.name.length));
    if (dir === undefined) return [];
    const files = tree
      .filesIn(dir)
      .filter((path) => path.endsWith('.go') && !path.endsWith('_test.go'));
    // A package of the module without files is generated code: its folder still names the layer.
    return files.length > 0 ? files : [dir === '' ? 'generated.go' : `${dir}/generated.go`];
  };
}
