import type { ImportRef } from './imports';
import { PYTHON_MODULES } from './platforms';
import { dirOf, foldersUp, joinPath, type SourceTree } from './tree';

const EXTENSIONS = ['.py', '.pyi'];
const PROJECT_FILES = ['pyproject.toml', 'setup.py', 'setup.cfg'];
/** An application starts in a folder with one of these, also when the folder is a package. */
const START_FILES = [...PROJECT_FILES, 'manage.py', 'requirements.txt', 'Pipfile'];
/** Packages that every project has for itself. */
const OWN_ONLY = new Set(['test', 'tests']);

/** A folder where an absolute import is looked up. */
interface Root {
  readonly dir: string;
  /** Only its packages count: a loose module there may be meant for its own project alone. */
  readonly packagesOnly: boolean;
}

const inside = (dir: string, name: string) => (dir === '' ? name : `${dir}/${name}`);

const isPackage = (tree: SourceTree, dir: string) =>
  EXTENSIONS.some((e) => tree.has(inside(dir, `__init__${e}`)));

/**
 * A module: `a/b.py` or the package `a/b/__init__.py`. A folder without that file is none: an
 * installed library of the same name goes before it, so `kafka/` with scripts is not `kafka`.
 */
function moduleFiles(tree: SourceTree, path: string): readonly string[] {
  const files = path === '' ? [] : EXTENSIONS.map((e) => path + e);
  const inits = EXTENSIONS.map((e) => inside(path, `__init__${e}`));
  const found = [...files, ...inits].find((file) => tree.has(file));
  return found === undefined ? [] : [found];
}

/** `from module import name`: the module `name` inside it, or the module that defines `name`. */
function imported(tree: SourceTree, module: string, name: string | undefined): readonly string[] {
  const member = name === undefined ? [] : moduleFiles(tree, inside(module, name));
  return member.length > 0 ? member : moduleFiles(tree, module);
}

export function createPythonResolver(tree: SourceTree) {
  /** The roots of every Python project of the repository, for the files of the others. */
  let projects: Root[] | undefined;

  /** The folder, unless it is a package inside a larger one, and its `src`. */
  const rootsAt = (dir: string): Root[] => {
    const starts = !isPackage(tree, dir) || START_FILES.some((name) => tree.has(inside(dir, name)));
    const src = inside(dir, 'src');
    return [
      ...(starts ? [{ dir, packagesOnly: false }] : []),
      { dir: src, packagesOnly: isPackage(tree, src) },
    ];
  };

  /**
   * The folders above the file, the nearest first, then the other projects of the repository. A
   * package's own folder is no root: `import db` in a package is not the file beside it.
   */
  const roots = (from: string): Root[] => {
    projects ??= PROJECT_FILES.flatMap((name) => tree.named(name))
      .flatMap((file) => rootsAt(dirOf(file)))
      .map(({ dir }) => ({ dir, packagesOnly: true }));
    return [...foldersUp(dirOf(from)).flatMap(rootsAt), ...projects];
  };

  return (from: string, ref: ImportRef): readonly string[] => {
    const dots = /^\.*/.exec(ref.specifier)?.[0].length ?? 0;
    const module = ref.specifier.slice(dots).replaceAll('.', '/');
    if (dots > 0) {
      const base = joinPath(dirOf(from), '../'.repeat(dots - 1));
      return base === undefined ? [] : imported(tree, joinPath(base, module) ?? '', ref.name);
    }
    const top = module.split('/', 1)[0] ?? '';
    if (PYTHON_MODULES.has(top)) return [];
    for (const { dir, packagesOnly } of roots(from)) {
      if (packagesOnly && (OWN_ONLY.has(top) || !isPackage(tree, inside(dir, top)))) continue;
      const files = imported(tree, inside(dir, module), ref.name);
      if (files.length > 0) return files;
    }
    return [];
  };
}
