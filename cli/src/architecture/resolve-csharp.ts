import { declaredTypes } from './declared';
import type { ImportRef } from './imports';
import { nameOf, type SourceTree } from './tree';

/**
 * The platform's namespaces. Projects declare extension methods in them, as .NET advises for
 * `Microsoft.Extensions.DependencyInjection`, and importing one still means the platform.
 */
const PLATFORM = /^(?:System|Microsoft)(?:\.|$)/;

/** The NuGet packages of a project file, of central versions and of packages.config. */
const PACKAGE =
  /<(?:PackageReference|PackageVersion|GlobalPackageReference|package)\s[^>]{0,500}?\b(?:Include|Update|id)\s{0,9}=\s{0,9}["']([^"']{1,200})["']/g;
const ROOT_NAMESPACE = /<RootNamespace>\s{0,9}([\p{L}\p{N}_.]{1,200})\s{0,9}<\/RootNamespace>/gu;
const PROJECT_FILES = ['Directory.Packages.props', 'Directory.Build.props', 'packages.config'];

interface Namespace {
  readonly files: string[];
  readonly types: Map<string, string[]>;
}

const within = (name: string, outer: string) => name === outer || name.startsWith(`${outer}.`);

const related = (a: string, b: string) => within(a, b) || within(b, a);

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
  let libraries: { packages: string[]; own: string[] } | undefined;

  const index = (): Map<string, Namespace> => {
    if (namespaces !== undefined) return namespaces;
    const found = new Map<string, Namespace>();
    for (const path of tree.withExtension('.cs')) {
      for (const [name, types] of declaredTypes(tree.read(path) ?? '')) {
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

  /**
   * Whether a namespace is a NuGet package's. Projects declare extension methods in those too, so
   * a file with `namespace Serilog;` does not make it theirs. The namespaces the projects are
   * named after are the repository's own, also when a package shares their first name.
   */
  const isLibrary = (name: string): boolean => {
    if (libraries === undefined) {
      const projects = tree.withExtension('.csproj');
      const packages = new Set<string>();
      const own = new Set(
        projects.map((path) => nameOf(path).slice(0, -'.csproj'.length).toLowerCase()),
      );
      for (const path of [...projects, ...PROJECT_FILES.flatMap((file) => tree.named(file))]) {
        const text = tree.read(path) ?? '';
        for (const [, name = ''] of text.matchAll(PACKAGE)) packages.add(name.toLowerCase());
        for (const [, name = ''] of text.matchAll(ROOT_NAMESPACE)) own.add(name.toLowerCase());
      }
      libraries = { packages: [...packages], own: [...own] };
    }
    const lower = name.toLowerCase();
    if (libraries.own.some((own) => related(lower, own))) return false;
    return libraries.packages.some((id) => related(lower, id));
  };

  const filesOf = (name: string): readonly string[] | undefined => {
    const known = index();
    const space = known.get(name);
    if (space !== undefined) return PLATFORM.test(name) || isLibrary(name) ? [] : space.files;
    // `using static A.B.Type` and `using X = A.B.Type`: the files of A.B that declare Type.
    for (let dot = name.lastIndexOf('.'), end = name.length; dot > 0;) {
      const files = known.get(name.slice(0, dot))?.types.get(name.slice(dot + 1, end));
      if (files !== undefined) return files;
      end = dot;
      dot = name.lastIndexOf('.', dot - 1);
    }
    return undefined;
  };

  return ({ specifier, scope }: ImportRef): readonly string[] => {
    for (const prefix of prefixes(scope)) {
      const files = filesOf((prefix + specifier).replaceAll('@', '')); // `@event` is `event`
      if (files !== undefined) return files;
    }
    return [];
  };
}
