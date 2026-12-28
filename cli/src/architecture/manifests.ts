import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { MAX_NAME_LENGTH } from './limits';
import { dirOf, foldersUp, joinPath, type SourceTree } from './tree';
import { createWorkspaces } from './workspaces';

/** A package.json of the repository; a value of another shape counts as not set. */
export interface Manifest {
  readonly file: string;
  readonly dir: string;
  readonly name: string | undefined;
  readonly version: string | undefined;
  readonly exports: unknown;
  /** What `types`, `source`, `module` and `main` name: the entry, or the file it is built to. */
  readonly entries: readonly string[];
  readonly workspaces: readonly string[];
  /** Every kind of dependency, with what is written for its version. */
  readonly dependencies: ReadonlyMap<string, string>;
}

const strings = z.array(z.string());
const text = z.string().optional().catch(undefined);
const dependencies = z.record(z.string(), z.unknown()).optional().catch(undefined);
const manifestSchema = z.object({
  name: z.string().min(1).optional().catch(undefined),
  version: text,
  types: text,
  source: text,
  module: text,
  main: text,
  exports: z.unknown().optional(),
  workspaces: z
    .union([strings, z.object({ packages: strings }).transform(({ packages }) => packages)])
    .optional()
    .catch(undefined),
  dependencies,
  devDependencies: dependencies,
  peerDependencies: dependencies,
  optionalDependencies: dependencies,
});
const pnpmSchema = z.object({ packages: strings });

/** A dependency on a folder of the repository: `file:../db`, `link:../db`. */
const LOCAL = /^(?:file|link|portal):(.+)$/s;
/** `workspace:*`, and `workspace:@acme/db@*` for a package under another name. */
const WORKSPACE = /^workspace:(?:(@?[^@]+)@)?/;
/** `^4.18.0`, `~4`, `4.x`: a version of this major. */
const MAJOR = /^[\^~=v]?(\d+)(?:\.|$)/;

/** Whether a package manager takes the workspace package for what is written: `^4` is not 1.0.0. */
function fits(written: string | undefined, { version }: Manifest): boolean {
  const major = MAJOR.exec(written ?? '')?.[1];
  return major === undefined || version?.startsWith(`${major}.`) === true;
}

/** The npm packages a file can import by name, as far as the repository says. */
export interface Packages {
  /** The package of the repository that this name means in this file. */
  own(from: string, name: string): Manifest | undefined;
  /** A workspace package, whoever asks. */
  workspace(name: string): Manifest | undefined;
  /** Whether a package.json above the file lists the name; undefined when there is none. */
  listed(from: string, name: string): boolean | undefined;
  /** Whether any package.json of the repository lists the name. */
  listedAnywhere(name: string): boolean;
}

export function createPackages(tree: SourceTree): Packages {
  const manifests = new Map<string, Manifest | undefined>();
  let workspaces: Map<string, Manifest> | undefined;
  let everyManifest: Manifest[] | undefined;
  /** undefined: several have the name. */
  let byName: Map<string, Manifest | undefined> | undefined;
  let everyDependency: Set<string> | undefined;

  const manifestOf = (file: string): Manifest | undefined => {
    if (manifests.has(file)) return manifests.get(file);
    const manifest = tree.has(file) ? readManifest(tree, file) : undefined;
    manifests.set(file, manifest);
    return manifest;
  };

  const above = (from: string): Manifest[] =>
    foldersUp(dirOf(from))
      .map((dir) => manifestOf(dir === '' ? 'package.json' : `${dir}/package.json`))
      .filter((manifest) => manifest !== undefined);

  const all = (): Manifest[] => {
    everyManifest ??= tree
      .named('package.json')
      .map(manifestOf)
      .filter((manifest) => manifest !== undefined);
    return everyManifest;
  };

  /**
   * The packages that `workspaces` and pnpm-workspace.yaml name. Any other package.json, such as
   * a fixture or a template, is nothing another file can import by name.
   */
  const workspacePackages = (): Map<string, Manifest> => {
    if (workspaces !== undefined) return workspaces;
    const patternsOf = [
      ...all().map(({ dir, workspaces: patterns }) => ({ dir, patterns })),
      ...tree
        .named('pnpm-workspace.yaml')
        .map((file) => ({ dir: dirOf(file), patterns: pnpmPackages(tree.read(file) ?? '') })),
    ];
    const foldersOf = createWorkspaces();
    // Patterns count from the folder of the file they are in.
    const members = patternsOf
      .filter(({ patterns }) => patterns.length > 0)
      .map(({ dir, patterns }) => {
        const start = dir === '' ? '' : `${dir}/`;
        const matches = foldersOf(patterns);
        return (path: string) => path.startsWith(start) && matches(path.slice(start.length));
      });
    const found = new Map<string, Manifest>();
    for (const manifest of all()) {
      tree.checkTime();
      const { name, dir } = manifest;
      if (name === undefined || found.has(name)) continue;
      if (members.some((isMember) => isMember(dir))) found.set(name, manifest);
    }
    workspaces = found;
    return found;
  };

  /** The package of a name in some other tool's list of folders: Rush, Lerna. */
  const onlyOne = (name: string): Manifest | undefined => {
    if (byName === undefined) {
      byName = new Map();
      for (const manifest of all()) {
        if (manifest.name === undefined) continue;
        byName.set(manifest.name, byName.has(manifest.name) ? undefined : manifest);
      }
    }
    return byName.get(name);
  };

  /** What a package.json above the file writes for the name: the nearest that lists it counts. */
  const linked = (from: string, name: string): Manifest | undefined => {
    for (const { dir, dependencies: listed } of above(from)) {
      const written = listed.get(name) ?? '';
      const workspace = WORKSPACE.exec(written);
      if (workspace !== null) {
        const real = workspace[1] ?? name;
        return workspacePackages().get(real) ?? onlyOne(real);
      }
      // `"db": "file:../db"`: the folder counts, whatever name its package.json gives.
      const target = LOCAL.exec(written)?.[1];
      const path = target === undefined ? undefined : joinPath(dir, target);
      if (path !== undefined)
        return manifestOf(path === '' ? 'package.json' : `${path}/package.json`);
    }
    return undefined;
  };

  return {
    own: (from, name) => {
      const found = linked(from, name);
      if (found !== undefined) return found;
      const member = workspacePackages().get(name);
      const written = above(from).find(({ dependencies: listed }) => listed.has(name));
      if (member === undefined || !fits(written?.dependencies.get(name), member)) return undefined;
      return member;
    },
    workspace: (name) => workspacePackages().get(name),
    listed: (from, name) => {
      const found = above(from);
      return found.length === 0
        ? undefined
        : found.some((manifest) => manifest.dependencies.has(name));
    },
    listedAnywhere: (name) => {
      everyDependency ??= new Set(all().flatMap((manifest) => [...manifest.dependencies.keys()]));
      return everyDependency.has(name);
    },
  };
}

function readManifest(tree: SourceTree, file: string): Manifest | undefined {
  let data: z.output<typeof manifestSchema> | undefined;
  try {
    data = manifestSchema.safeParse(JSON.parse(tree.read(file) ?? '')).data;
  } catch {
    return undefined; // not JSON: no package
  }
  if (data === undefined) return undefined;
  const listed = [
    data.optionalDependencies,
    data.peerDependencies,
    data.devDependencies,
    data.dependencies,
  ].flatMap((group) => Object.entries(group ?? {}));
  return {
    file,
    dir: dirOf(file),
    name: data.name,
    version: data.version,
    exports: data.exports,
    entries: [data.types, data.source, data.module, data.main].flatMap((entry) =>
      entry !== undefined && entry.length <= MAX_NAME_LENGTH ? [entry] : [],
    ),
    workspaces: data.workspaces ?? [],
    dependencies: new Map(listed.map(([name, value]) => [name, String(value)])),
  };
}

function pnpmPackages(text: string): readonly string[] {
  try {
    return pnpmSchema.safeParse(parseYaml(text)).data?.packages ?? [];
  } catch {
    return []; // pnpm reports it, not this check
  }
}
