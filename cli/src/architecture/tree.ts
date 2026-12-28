/** The files of the repository, as the import resolvers look them up. Paths are `/`-separated. */
export interface SourceTree {
  has(path: string): boolean;
  paths(): Iterable<string>;
  /** The files directly in a folder (`''` = the root). */
  filesIn(dir: string): readonly string[];
  /** The folders that hold a file directly. */
  folders(): Iterable<string>;
  /** The files with this name, wherever they are. */
  named(name: string): readonly string[];
  /** The files whose name ends like this. */
  withExtension(extension: string): readonly string[];
  /** A file's text; undefined when it cannot be read. */
  read(path: string): string | undefined;
  /** Throws when the time of the check is up: for loops that ask for no file. */
  checkTime(): void;
}

export const dirOf = (path: string): string => {
  const slash = path.lastIndexOf('/');
  return slash < 0 ? '' : path.slice(0, slash);
};

export const nameOf = (path: string): string => path.slice(path.lastIndexOf('/') + 1);

/** A path relative to a folder of the repository; undefined when it leaves the repository. */
export function joinPath(dir: string, relative: string): string | undefined {
  const out = dir === '' ? [] : dir.split('/');
  for (const part of relative.split('/')) {
    if (part === '' || part === '.') continue;
    if (part !== '..') out.push(part);
    else if (out.pop() === undefined) return undefined;
  }
  return out.join('/');
}

/** The folder itself and every folder above it, the root (`''`) last. */
export function foldersUp(dir: string): string[] {
  const out = [dir];
  for (let at = dir; at !== '';) {
    at = dirOf(at);
    out.push(at);
  }
  return out;
}

function group(paths: readonly string[], key: (path: string) => string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const path of paths) {
    const k = key(path);
    const list = out.get(k);
    if (list === undefined) out.set(k, [path]);
    else list.push(path);
  }
  return out;
}

export function createSourceTree(
  paths: Iterable<string>,
  read: (path: string) => string | undefined,
  checkTime: () => void = () => undefined,
): SourceTree {
  const all = new Set(paths);
  const list = [...all];
  const byFolder = group(list, dirOf);
  const byName = group(list, nameOf);
  return {
    has: (path) => all.has(path),
    paths: () => list,
    filesIn: (dir) => byFolder.get(dir) ?? [],
    folders: () => byFolder.keys(),
    named: (name) => byName.get(name) ?? [],
    withExtension: (extension) => list.filter((path) => path.endsWith(extension)),
    read,
    checkTime,
  };
}
