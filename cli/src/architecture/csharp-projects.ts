import { dirOf, nameOf, type SourceTree } from './tree';

/**
 * The platform's namespaces. Projects declare extension methods in them, as .NET advises for
 * `Microsoft.Extensions.DependencyInjection`, and importing one still means the platform.
 */
const PLATFORM = /^(?:system|microsoft)(?:\.|$)/;

/** The NuGet packages of a project file, of central versions and of packages.config. */
const PACKAGE =
  /<(?:PackageReference|PackageVersion|GlobalPackageReference|package)\s[^>]{0,500}?\b(?:Include|Update|id)\s{0,9}=\s{0,9}["']([^"']{1,200})["']/g;
const ROOT_NAMESPACE = /<RootNamespace>\s{0,9}([\p{L}\p{N}_.]{1,200})\s{0,9}<\/RootNamespace>/u;
const SHARED_FILES = ['Directory.Packages.props', 'Directory.Build.props', 'packages.config'];
/** The namespace that a .proto file gives the C# code made from it. */
const GENERATED = /\bcsharp_namespace[ \t]{0,9}=[ \t]{0,9}["']([^"']{1,200})["']/g;

interface Project {
  /** Its file name and root namespace. */
  readonly names: string[];
  /** The first names of its own namespaces: `acme` of `Acme.Infra` in Infra.csproj. */
  readonly homes: Set<string>;
  /** How many of its files declare a namespace, by the first name of that. */
  readonly files: Map<string, number>;
}

const firstOf = (name: string) => name.split('.', 1)[0] ?? '';

/** Whether the name has these parts somewhere: `acme.infra.db` has `infra`. */
const has = (name: string, parts: string) => `.${name}.`.includes(`.${parts}.`);

/** `Acme.Domain` → itself, then `Acme`. */
function* andOuter(name: string): Generator<string> {
  for (let end = name.length; end > 0; end = name.lastIndexOf('.', end - 1)) {
    yield name.slice(0, end);
  }
}

/** The files of the repository that declare a namespace, by its name. */
export type Declared = ReadonlyMap<string, { readonly files: readonly string[] }>;

/**
 * Tells the repository's own namespaces from a library's. Projects declare extension methods in a
 * library's namespace too, so `namespace Serilog;` in a file does not make Serilog theirs. In
 * doubt it is the library's.
 */
export function createCsharpProjects(tree: SourceTree, declared: Declared) {
  const packages = new Set<string>();
  /** The packages and all their outer names: `serilog` for `Serilog.AspNetCore`. */
  const packageParts = new Set<string>();
  const generated = new Set<string>();
  const projects = new Map<string, Project>();
  const nearest = new Map<string, Project | undefined>();
  const homes = new Set<string>();

  const readPackages = (text: string) => {
    for (const [, id = ''] of text.matchAll(PACKAGE)) {
      packages.add(id.toLowerCase());
      for (const part of andOuter(id.toLowerCase())) packageParts.add(part);
    }
  };

  const projectOf = (dir: string): Project | undefined => {
    if (nearest.has(dir)) return nearest.get(dir);
    const project = projects.get(dir) ?? (dir === '' ? undefined : projectOf(dirOf(dir)));
    nearest.set(dir, project);
    return project;
  };

  const readProjects = () => {
    const everywhere: string[] = [];
    for (const path of SHARED_FILES.flatMap((file) => tree.named(file))) {
      const text = tree.read(path) ?? '';
      readPackages(text);
      const root = ROOT_NAMESPACE.exec(text)?.[1];
      if (root !== undefined) everywhere.push(root.toLowerCase());
    }
    for (const path of tree.withExtension('.csproj')) {
      const text = tree.read(path) ?? '';
      readPackages(text);
      const dir = dirOf(path);
      const project = projects.get(dir) ?? {
        names: [...everywhere],
        homes: new Set<string>(),
        files: new Map<string, number>(),
      };
      projects.set(dir, project);
      // `my app.csproj` has the root namespace my_app when it names none.
      const name = nameOf(path).slice(0, -'.csproj'.length);
      project.names.push(name.replace(/[^\p{L}\p{N}_.]/gu, '_').toLowerCase());
      const root = ROOT_NAMESPACE.exec(text)?.[1];
      if (root !== undefined) project.names.push(root.toLowerCase());
    }
    for (const path of tree.withExtension('.proto')) {
      for (const [, name = ''] of (tree.read(path) ?? '').matchAll(GENERATED)) generated.add(name);
    }
  };

  /** Counts a file for its project's namespaces; one with the project's name in it is a home. */
  const countFile = (name: string, first: string, file: string) => {
    const project = projectOf(dirOf(file));
    if (project === undefined || first === '') return;
    project.files.set(first, (project.files.get(first) ?? 0) + 1);
    if (project.homes.has(first) || !project.names.some((own) => has(name, own))) return;
    project.homes.add(first);
    homes.add(first);
  };

  /** The homes of each project: from its namespaces with its name in them, else its usual ones. */
  const findHomes = () => {
    for (const [space, { files }] of declared) {
      tree.checkTime();
      const name = space.toLowerCase();
      const first = firstOf(name);
      for (const file of files) countFile(name, first, file);
    }
    for (const project of projects.values()) {
      if (project.homes.size > 0) continue;
      const [usual] = [...project.files].sort(([, a], [, b]) => b - a);
      if (usual !== undefined && usual[1] > 1) project.homes.add(usual[0]);
      for (const home of homes) project.homes.add(home);
    }
  };

  readProjects();
  findHomes();

  const isOwn = (name: string, file: string): boolean => {
    const outer = [...andOuter(name)];
    const project = projectOf(dirOf(file));
    if (project === undefined) {
      return !packageParts.has(name) && !outer.some((part) => packages.has(part));
    }
    if (project.names.some((own) => has(name, own))) return true;
    if (project.homes.size > 0 && !project.homes.has(firstOf(name))) return false;
    return !outer.some((part) => packages.has(part));
  };

  /** The files that declare the namespace as the repository's own; none for a library's. */
  return (space: string, files: readonly string[]): readonly string[] => {
    const name = space.toLowerCase();
    // Any project can generate this code for itself, and the import does not say which it means.
    if (PLATFORM.test(name) || generated.has(space)) return [];
    const byFolder = new Map<string, boolean>();
    return files.filter((file) => {
      const dir = dirOf(file);
      const own = byFolder.get(dir) ?? isOwn(name, file);
      byFolder.set(dir, own);
      return own;
    });
  };
}
