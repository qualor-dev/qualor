import { createCsharpProjects } from './csharp-projects';
import { declaredTypes } from './declared';
import type { ImportRef } from './imports';
import type { SourceTree } from './tree';

interface Namespace {
  readonly files: string[];
  readonly types: Map<string, string[]>;
}

/** `Acme.Domain` → `Acme.Domain.`, `Acme.` and ``: where C# looks a name up, in this order. */
function* prefixes(scope = ''): Generator<string> {
  for (let end = scope.length; end > 0; end = scope.lastIndexOf('.', end - 1)) {
    yield `${scope.slice(0, end)}.`;
  }
  yield '';
}

export function createCsharpResolver(tree: SourceTree) {
  /** The files of each namespace. A folder says nothing about it, so every file is read once. */
  let namespaces: Map<string, Namespace> | undefined;
  let ownFiles: ReturnType<typeof createCsharpProjects> | undefined;

  const index = (): Map<string, Namespace> => {
    if (namespaces !== undefined) return namespaces;
    const found = new Map<string, Namespace>();
    for (const path of tree.withExtension('.cs')) {
      for (const [name, types] of declaredTypes(tree.read(path) ?? '', 'namespace')) {
        const space = found.get(name) ?? { files: [], types: new Map<string, string[]>() };
        found.set(name, space);
        space.files.push(path);
        for (const type of types) {
          const files = space.types.get(type);
          if (files === undefined) space.types.set(type, [path]);
          else files.push(path);
        }
      }
    }
    namespaces = found;
    return found;
  };

  const filesOf = (name: string, mayBeType: boolean): readonly string[] | undefined => {
    const known = index();
    const space = known.get(name);
    if (space !== undefined) {
      ownFiles ??= createCsharpProjects(tree, known);
      return ownFiles(name, space.files);
    }
    if (!mayBeType) return undefined;
    // `using static A.B.Type` and `using X = A.B.Type`: the files of A.B that declare Type.
    for (let dot = name.lastIndexOf('.'), end = name.length; dot > 0;) {
      const files = known.get(name.slice(0, dot))?.types.get(name.slice(dot + 1, end));
      if (files !== undefined) return files;
      end = dot;
      dot = name.lastIndexOf('.', dot - 1);
    }
    return undefined;
  };

  return ({ specifier, scope, mayBeType = false }: ImportRef): readonly string[] => {
    for (const prefix of prefixes(scope)) {
      const name = (prefix + specifier).replaceAll('@', ''); // `@event` is `event`
      const files = filesOf(name, mayBeType);
      if (files !== undefined) return files;
    }
    return [];
  };
}
