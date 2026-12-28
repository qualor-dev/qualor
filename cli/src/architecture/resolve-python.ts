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

/** Whether a folder has a package the module is in: `acme/b` for `acme/b/db`, or `acme`. */
function hasPackageOf(tree: SourceTree, dir: string, module: string): boolean {
  for (let end = module.indexOf('/'); end > 0; end = module.indexOf('/', end + 1)) {
    if (isPackage(tree, inside(dir, module.slice(0, end)))) return true;
  }
  return isPackage(tree, inside(dir, module));
}

/** `from module import name`: the module `name` inside it, or the module that defines `name`. */
function imported(tree: SourceTree, module: string, name: string | undefined): readonly string[] {
  const member = name === undefined ? [] : moduleFiles(tree, inside(module, name));
  return member.length > 0 ? member : moduleFiles(tree, module);
}

export function createPythonResolver(tree: SourceTree) {
  /** The folders every Python project of the repository starts from. */
  let projects: string[] | undefined;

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
   * A module of the other projects. Only their packages count, and every project that has it: the
   * import does not say which one is installed.
   */
  const ofOthers = (module: string, name: string | undefined): readonly string[] => {
    projects ??= [
      ...new Set(
        PROJECT_FILES.flatMap((file) => tree.named(file))
          .flatMap((file) => rootsAt(dirOf(file)))
          .map(({ dir }) => dir),
      ),
    ];
    return projects
      .filter((dir) => hasPackageOf(tree, dir, module))
      .flatMap((dir) => imported(tree, inside(dir, module), name));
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
    // The folders above the file, the nearest first. A package's own folder is none of them:
    // `import db` in a package is not the file beside it.
    for (const { dir, packagesOnly } of foldersUp(dirOf(from)).flatMap(rootsAt)) {
      if (packagesOnly && (OWN_ONLY.has(top) || !hasPackageOf(tree, dir, module))) continue;
      const files = imported(tree, inside(dir, module), ref.name);
      if (files.length > 0) return files;
      // The project's own package without this module: it is generated, or not in git.
      if (tree.filesIn(inside(dir, top)).some((file) => /\.pyi?$/.test(file))) return [];
    }
    return OWN_ONLY.has(top) ? [] : ofOthers(module, ref.name);
  };
}
