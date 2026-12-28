import { z } from 'zod';
import { dirOf, foldersUp, joinPath, type SourceTree } from './tree';
import { aliasTargets, folderAliases, type PathAliases } from './tsconfig';

const EXTENSIONS = [
  '.ts',
  '.tsx',
  '.d.ts',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.json',
  '.vue',
  '.svelte',
];

/** ES modules name the built file: `./db.js` is written as db.ts. */
const SOURCES_OF: Readonly<Record<string, readonly string[]>> = {
  '.js': ['.ts', '.tsx', '.d.ts'],
  '.jsx': ['.tsx'],
  '.mjs': ['.mts'],
  '.cjs': ['.cts'],
};

const RELATIVE = /^\.\.?(?:\/|$)/;

/** The file an import path stands for: as written, with an extension, or a folder's index. */
function moduleFile(tree: SourceTree, path: string): string | undefined {
  if (tree.has(path)) return path;
  const extension = /\.[cm]?jsx?$/.exec(path)?.[0] ?? '';
  const stem = path.slice(0, path.length - extension.length);
  const index = path === '' ? 'index' : `${path}/index`;
  return [
    ...(SOURCES_OF[extension] ?? []).map((source) => stem + source),
    ...EXTENSIONS.map((e) => path + e),
    ...EXTENSIONS.map((e) => index + e),
  ].find((file) => tree.has(file));
}

const packageSchema = z.object({ name: z.string().min(1), exports: z.unknown().optional() });

interface WorkspacePackage {
  readonly dir: string;
  /** Its package.json: stands for the package when its entry is built output. */
  readonly file: string;
  readonly exports: unknown;
}

function workspacePackages(tree: SourceTree): Map<string, WorkspacePackage> {
  const out = new Map<string, WorkspacePackage>();
  for (const file of tree.named('package.json')) {
    try {
      const { data } = packageSchema.safeParse(JSON.parse(tree.read(file) ?? ''));
      if (data !== undefined && !out.has(data.name)) {
        out.set(data.name, { dir: dirOf(file), file, exports: data.exports });
      }
    } catch {
      // Not JSON: no package.
    }
  }
  return out;
}

/** Every path named below a value of `exports`: a string, conditions, or a list of them. */
function exportedPaths(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (typeof value !== 'object' || value === null) return [];
  return Object.values(value).flatMap(exportedPaths);
}

/** What `exports` gives for `.` or `./sub`; patterns are not read. */
function exportedAs(exports: unknown, subpath: string): string[] {
  const isMap =
    typeof exports === 'object' &&
    exports !== null &&
    Object.keys(exports).some((key) => key.startsWith('.'));
  if (!isMap) return subpath === '.' ? exportedPaths(exports) : [];
  return Object.hasOwn(exports, subpath)
    ? exportedPaths((exports as Record<string, unknown>)[subpath])
    : [];
}

function packageFile(tree: SourceTree, pkg: WorkspacePackage, subpath: string): string {
  const inside = subpath === '' ? [''] : [subpath];
  const candidates = [
    ...exportedAs(pkg.exports, subpath === '' ? '.' : `./${subpath}`),
    ...inside.flatMap((path) => [`src/${path}`, path]),
  ];
  for (const candidate of candidates) {
    const path = joinPath(pkg.dir, candidate);
    const file = path === undefined ? undefined : moduleFile(tree, path);
    if (file !== undefined) return file;
  }
  return pkg.file;
}

/** `@scope/name/sub` → `@scope/name` and `sub`. */
function splitPackage(specifier: string): { name: string; subpath: string } {
  const parts = specifier.split('/');
  const count = specifier.startsWith('@') ? 2 : 1;
  return { name: parts.slice(0, count).join('/'), subpath: parts.slice(count).join('/') };
}

/** An import through `paths` or `baseUrl` of one configuration. */
function aliased(tree: SourceTree, aliases: PathAliases, specifier: string): string | undefined {
  const targets = aliasTargets(aliases, specifier);
  for (const target of targets) {
    const file = moduleFile(tree, target);
    if (file !== undefined) return file;
  }
  if (aliases.baseUrl !== undefined) {
    const path = joinPath(aliases.baseUrl, specifier);
    const file = path === undefined ? undefined : moduleFile(tree, path);
    if (file !== undefined) return file;
  }
  // The alias is the project's own, the file is generated: its folder still names the layer.
  return aliases.paths.has('*') ? undefined : targets[0];
}

export function createJsResolver(tree: SourceTree) {
  const configs = new Map<string, PathAliases[]>();
  let packages: Map<string, WorkspacePackage> | undefined;

  const aliasesIn = (dir: string): PathAliases[] => {
    const known = configs.get(dir) ?? folderAliases(tree, dir);
    configs.set(dir, known);
    return known;
  };

  return (from: string, written: string): readonly string[] => {
    const specifier = written.replace(/\?.*$/s, ''); // Vite's `./logo.svg?raw`
    if (RELATIVE.test(specifier)) {
      const path = joinPath(dirOf(from), specifier);
      return path === undefined ? [] : [moduleFile(tree, path) ?? path];
    }
    // `#name` is package.json's `imports`, which this version does not read.
    if (specifier === '' || /^(?:[/#]|[a-z][a-z\d+.-]*:)/i.test(specifier)) return [];
    for (const dir of foldersUp(dirOf(from))) {
      for (const aliases of aliasesIn(dir)) {
        const file = aliased(tree, aliases, specifier);
        if (file !== undefined) return [file];
      }
    }
    packages ??= workspacePackages(tree);
    const { name, subpath } = splitPackage(specifier);
    const pkg = packages.get(name);
    return pkg === undefined ? [] : [packageFile(tree, pkg, subpath)];
  };
}
