import { dirOf, joinPath, type SourceTree } from './tree';

// Spaces and tabs only: `\s` would run through blank lines again from each of them.
const MODULE = /^[ \t]*module[ \t]+"?([^\s"]+)/m;

export function createGoResolver(tree: SourceTree) {
  /** The repository's modules, the longest path first: a module can lie inside another. */
  let modules: { name: string; dir: string }[] | undefined;

  return (specifier: string): readonly string[] => {
    modules ??= tree
      .named('go.mod')
      .map((path) => ({ name: MODULE.exec(tree.read(path) ?? '')?.[1] ?? '', dir: dirOf(path) }))
      .filter((module) => module.name !== '')
      .sort((a, b) => b.name.length - a.name.length);
    const module = modules.find(
      ({ name }) => specifier === name || specifier.startsWith(`${name}/`),
    );
    if (module === undefined) return [];
    const dir = joinPath(module.dir, specifier.slice(module.name.length));
    if (dir === undefined) return [];
    const files = tree
      .filesIn(dir)
      .filter((path) => path.endsWith('.go') && !path.endsWith('_test.go'));
    // A package of the module without files is generated code: its folder still names the layer.
    return files.length > 0 ? files : [dir === '' ? 'generated.go' : `${dir}/generated.go`];
  };
}
