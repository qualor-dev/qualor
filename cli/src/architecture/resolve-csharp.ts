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
function prefixes(scope: string | undefined): string[] {
  const parts = scope === undefined ? [] : scope.split('.');
  const out = parts.map((_, i) => `${parts.slice(0, parts.length - i).join('.')}.`);
  return [...out, ''];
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
        for (const type of types) space.types.set(type, [...(space.types.get(type) ?? []), path]);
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
      const texts = [...projects, ...PROJECT_FILES.flatMap((file) => tree.named(file))].map(
        (path) => tree.read(path) ?? '',
      );
      const all = (pattern: RegExp) =>
        texts.flatMap((text) => [...text.matchAll(pattern)].map((m) => m[1]?.toLowerCase() ?? ''));
      const names = projects.map((path) => nameOf(path).slice(0, -'.csproj'.length).toLowerCase());
      libraries = {
        packages: [...new Set(all(PACKAGE))],
        own: [...new Set([...names, ...all(ROOT_NAMESPACE)])],
      };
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
    const parts = name.split('.');
    for (let count = parts.length - 1; count > 0; count--) {
      const files = known.get(parts.slice(0, count).join('.'))?.types.get(parts[count] ?? '');
      if (files !== undefined) return files;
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
