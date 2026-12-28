import type { ImportRef } from './imports';
import { dirOf, foldersUp, joinPath, type SourceTree } from './tree';

const EXTENSIONS = ['.py', '.pyi'];
const PROJECT_FILES = ['pyproject.toml', 'setup.py', 'setup.cfg'];

const inside = (dir: string, name: string) => (dir === '' ? name : `${dir}/${name}`);

const isPackage = (tree: SourceTree, dir: string) => tree.has(inside(dir, '__init__.py'));

/** A module: `a/b.py`, the package `a/b/__init__.py`, or the files of a folder without one. */
function moduleFiles(tree: SourceTree, path: string): readonly string[] {
  if (path !== '') {
    const file = EXTENSIONS.map((e) => path + e).find((p) => tree.has(p));
    if (file !== undefined) return [file];
  }
  const init = EXTENSIONS.map((e) => inside(path, `__init__${e}`)).find((p) => tree.has(p));
  if (init !== undefined) return [init];
  return tree.filesIn(path).filter((p) => EXTENSIONS.some((e) => p.endsWith(e)));
}

/** `from module import name`: the module `name` inside it, or the module that defines `name`. */
function imported(tree: SourceTree, module: string, name: string | undefined): readonly string[] {
  const member = name === undefined ? [] : moduleFiles(tree, inside(module, name));
  return member.length > 0 ? member : moduleFiles(tree, module);
}

export function createPythonResolver(tree: SourceTree) {
  /** The folders of the repository's Python projects, each with its `src`. */
  let projects: string[] | undefined;
  const withSrc = (dir: string) => [dir, inside(dir, 'src')];

  /**
   * Where an absolute import is looked up: the folders above the file, the nearest first, then
   * the other projects of the repository. A package's own folder is no such place: `import db`
   * in a package means a top-level module, not the file beside it.
   */
  const roots = (from: string): string[] => {
    projects ??= PROJECT_FILES.flatMap((name) => tree.named(name)).map(dirOf);
    return [...foldersUp(dirOf(from)), ...projects]
      .flatMap(withSrc)
      .filter((dir) => !isPackage(tree, dir));
  };

  return (from: string, ref: ImportRef): readonly string[] => {
    const dots = /^\.*/.exec(ref.specifier)?.[0].length ?? 0;
    const module = ref.specifier.slice(dots).replaceAll('.', '/');
    if (dots > 0) {
      const base = joinPath(dirOf(from), '../'.repeat(dots - 1));
      return base === undefined ? [] : imported(tree, joinPath(base, module) ?? '', ref.name);
    }
    for (const root of roots(from)) {
      const files = imported(tree, inside(root, module), ref.name);
      if (files.length > 0) return files;
    }
    return [];
  };
}
