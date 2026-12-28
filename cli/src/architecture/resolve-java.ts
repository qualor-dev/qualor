import { declaresType } from './declared';
import { nameOf, type SourceTree } from './tree';

const inPackage = /\.(?:java|kt)$/;

const endsWithPath = (path: string, end: string) => path === end || path.endsWith(`/${end}`);

export function createJavaResolver(tree: SourceTree) {
  /** Folders by their last name: `com/acme/infra` is looked up under `infra`. */
  let folders: Map<string, string[]> | undefined;

  const packageFiles = (parts: readonly string[]): string[] => {
    if (parts.length === 0) return [];
    if (folders === undefined) {
      folders = new Map();
      for (const dir of tree.folders()) {
        const list = folders.get(nameOf(dir));
        if (list === undefined) folders.set(nameOf(dir), [dir]);
        else list.push(dir);
      }
    }
    return (folders.get(parts.at(-1) ?? '') ?? [])
      .filter((dir) => endsWithPath(dir, parts.join('/')))
      .flatMap((dir) => tree.filesIn(dir))
      .filter((path) => inPackage.test(path));
  };

  /** The files of a type, by the longest name that has one: `a.B.Nested` and `a.B.method` → a/B. */
  const typeFiles = (parts: readonly string[]): string[] => {
    for (let count = parts.length; count > 1; count--) {
      const file = `${parts.slice(0, count).join('/')}.java`;
      const files = tree.named(nameOf(file)).filter((path) => endsWithPath(path, file));
      if (files.length > 0) return files;
    }
    return [];
  };

  return (specifier: string): readonly string[] => {
    const all = specifier.endsWith('.*');
    const parts = (all ? specifier.slice(0, -2) : specifier).split('.');
    if (all) {
      const files = packageFiles(parts);
      if (files.length > 0) return files;
    }
    const files = typeFiles(parts);
    if (files.length > 0) return files;
    // A type without a file of its name (Kotlin, a second class in a file) is the first name with
    // a capital letter. Its package can also be a library's, so a file has to declare it.
    const at = parts.findIndex((part) => /^\p{Lu}/u.test(part));
    const type = parts[at];
    if (type === undefined) return [];
    return packageFiles(parts.slice(0, at)).filter((path) =>
      declaresType(tree.read(path) ?? '', type),
    );
  };
}
