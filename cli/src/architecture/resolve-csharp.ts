import { declaresType } from './declared';
import type { SourceTree } from './tree';

const NAMESPACE = /^\uFEFF?[ \t]*namespace\s+(@?[\p{L}_][\p{L}\p{N}_.@]*)\s*[;{]/gmu;

/**
 * The platform's namespaces. Projects declare extension methods in them, as .NET advises for
 * `Microsoft.Extensions.DependencyInjection`, and importing one still means the platform.
 */
const PLATFORM = /^(?:System|Microsoft)(?:\.|$)/;

export function createCsharpResolver(tree: SourceTree) {
  /** The files of each namespace. A folder says nothing about it, so every file is read once. */
  let namespaces: Map<string, string[]> | undefined;

  const index = (): Map<string, string[]> => {
    if (namespaces !== undefined) return namespaces;
    namespaces = new Map();
    for (const path of tree.withExtension('.cs')) {
      const declared = new Set(
        [...(tree.read(path) ?? '').matchAll(NAMESPACE)].map((match) => match[1] ?? ''),
      );
      for (const name of declared) {
        const files = namespaces.get(name);
        if (files === undefined) namespaces.set(name, [path]);
        else files.push(path);
      }
    }
    return namespaces;
  };

  return (specifier: string): readonly string[] => {
    const known = index();
    const files = known.get(specifier);
    if (files !== undefined) return PLATFORM.test(specifier) ? [] : files;
    // `using static A.B.Type` and `using X = A.B.Type`: the files of A.B that declare Type.
    const parts = specifier.split('.');
    for (let count = parts.length - 1; count > 0; count--) {
      const type = parts[count] ?? '';
      const found = (known.get(parts.slice(0, count).join('.')) ?? []).filter((path) =>
        declaresType(tree.read(path) ?? '', type),
      );
      if (found.length > 0) return found;
    }
    return [];
  };
}
