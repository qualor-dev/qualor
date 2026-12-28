import picomatch from 'picomatch';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { dirOf, foldersUp, joinPath, type SourceTree } from './tree';

/** A package.json of the repository; a value of another shape counts as not set. */
export interface Manifest {
  readonly file: string;
  readonly dir: string;
  readonly name: string | undefined;
  readonly exports: unknown;
  readonly workspaces: readonly string[];
  /** Every kind of dependency, with what is written for its version. */
  readonly dependencies: ReadonlyMap<string, string>;
}

const strings = z.array(z.string());
const dependencies = z.record(z.string(), z.unknown()).optional().catch(undefined);
const manifestSchema = z.object({
  name: z.string().min(1).optional().catch(undefined),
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

/** The folders that `workspaces` patterns name, seen from the folder of the file they are in. */
function workspaceMatcher(dir: string, patterns: readonly string[]): (path: string) => boolean {
  const own = patterns.map((pattern) =>
    pattern.replace(/^(!?)(?:\.\/)+/, '$1').replace(/\/+$/, ''),
  );
  const positive = own.filter((pattern) => pattern !== '' && !pattern.startsWith('!'));
  if (positive.length === 0) return () => false;
  const matches = picomatch(positive, {
    ignore: own.filter((pattern) => pattern.startsWith('!')).map((pattern) => pattern.slice(1)),
  });
  const start = dir === '' ? '' : `${dir}/`;
  return (path) => path.startsWith(start) && matches(path.slice(start.length));
}

/** The npm packages a file can import by name, as far as the repository says. */
export interface Packages {
  /** The package of the repository that this name means in this file. */
  own(from: string, name: string): Manifest | undefined;
  /** A workspace package, whoever asks. */
  workspace(name: string): Manifest | undefined;
  /** Whether a package.json above the file lists the name; undefined when there is none. */
  listed(from: string, name: string): boolean | undefined;
}

export function createPackages(tree: SourceTree): Packages {
  const manifests = new Map<string, Manifest | undefined>();
  let workspaces: Map<string, Manifest> | undefined;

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

  /**
   * The packages that `workspaces` and pnpm-workspace.yaml name. Any other package.json, such as
   * a fixture or a template, is nothing another file can import by name.
   */
  const workspacePackages = (): Map<string, Manifest> => {
    if (workspaces !== undefined) return workspaces;
    const all = tree
      .named('package.json')
      .map(manifestOf)
      .filter((manifest) => manifest !== undefined);
    const members = [
      ...all.map(({ dir, workspaces: patterns }) => workspaceMatcher(dir, patterns)),
      ...tree
        .named('pnpm-workspace.yaml')
        .map((file) => workspaceMatcher(dirOf(file), pnpmPackages(tree.read(file) ?? ''))),
    ];
    const found = new Map<string, Manifest>();
    for (const manifest of all) {
      const { name, dir } = manifest;
      if (name === undefined || found.has(name)) continue;
      if (members.some((isMember) => isMember(dir))) found.set(name, manifest);
    }
    workspaces = found;
    return found;
  };

  /** `"db": "file:../db"`: the folder counts, whatever name its package.json gives. */
  const linked = (from: string, name: string): Manifest | undefined => {
    for (const { dir, dependencies: listed } of above(from)) {
      const target = LOCAL.exec(listed.get(name) ?? '')?.[1];
      const path = target === undefined ? undefined : joinPath(dir, target);
      if (path !== undefined)
        return manifestOf(path === '' ? 'package.json' : `${path}/package.json`);
    }
    return undefined;
  };

  return {
    own: (from, name) => linked(from, name) ?? workspacePackages().get(name),
    workspace: (name) => workspacePackages().get(name),
    listed: (from, name) => {
      const found = above(from);
      return found.length === 0
        ? undefined
        : found.some((manifest) => manifest.dependencies.has(name));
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
    exports: data.exports,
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
