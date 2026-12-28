import { declaredTypes } from './declared';
import { dirOf, nameOf, type SourceTree } from './tree';

/** Packages no project declares its own types in. */
const PLATFORM = /^(?:java|javax|jakarta|jdk|sun|kotlin|kotlinx)\./;
const SOURCE = /\.(?:java|kt)$/;

const endsWithPath = (path: string, end: string) => path === end || path.endsWith(`/${end}`);

/** The class Kotlin makes of the functions of a file: `store.kt` → `StoreKt`. */
function facadeOf(path: string): string | undefined {
  const name = nameOf(path);
  if (!name.endsWith('.kt')) return undefined;
  return `${name.charAt(0).toUpperCase()}${name.slice(1, -'.kt'.length)}Kt`;
}

export function createJavaResolver(tree: SourceTree) {
  /** Folders by their last name: `com.acme.infra` is looked up under `infra`. */
  let folders: Map<string, string[]> | undefined;
  const read = new Map<string, ReadonlyMap<string, ReadonlySet<string>> | null>();

  /** The packages and types of a file; null when it has no text to read. */
  const declaredIn = (path: string) => {
    const known = read.get(path);
    if (known !== undefined) return known;
    const text = tree.read(path);
    const declared = text === undefined ? null : declaredTypes(text, 'package');
    read.set(path, declared);
    return declared;
  };

  /**
   * Whether a file is of the package: its `package` line says so. Folders alone do not:
   * `src/main/java/util` is the package `util`, not `java.util`.
   */
  const isOf = (path: string, name: string): boolean => {
    const declared = declaredIn(path);
    if (declared === null) return endsWithPath(dirOf(path), name.replaceAll('.', '/'));
    return declared.has(name);
  };

  const packageFiles = (name: string): string[] => {
    if (folders === undefined) {
      folders = new Map();
      for (const dir of tree.folders()) {
        const list = folders.get(nameOf(dir));
        if (list === undefined) folders.set(nameOf(dir), [dir]);
        else list.push(dir);
      }
    }
    return (folders.get(name.slice(name.lastIndexOf('.') + 1)) ?? [])
      .flatMap((dir) => tree.filesIn(dir))
      .filter((path) => SOURCE.test(path) && isOf(path, name));
  };

  /** The files of a type: the one of its name, else those of the package that declare it. */
  const typeFiles = (space: string, type: string): string[] => {
    const named = tree.named(`${type}.java`).filter((path) => isOf(path, space));
    if (named.length > 0) return named;
    return packageFiles(space).filter(
      (path) => declaredIn(path)?.get(space)?.has(type) === true || facadeOf(path) === type,
    );
  };

  return (specifier: string): readonly string[] => {
    if (PLATFORM.test(specifier)) return [];
    const all = specifier.endsWith('.*');
    const name = all ? specifier.slice(0, -2) : specifier;
    if (all) {
      const files = packageFiles(name);
      if (files.length > 0) return files;
    }
    // The longest name that is a type: `a.B.Nested` and `a.B.method` are of the type a.B.
    const parts = name.split('.');
    for (let count = parts.length - 1; count > 0; count--) {
      const files = typeFiles(parts.slice(0, count).join('.'), parts[count] ?? '');
      if (files.length > 0) return files;
    }
    return [];
  };
}
