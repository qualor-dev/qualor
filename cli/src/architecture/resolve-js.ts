import { createPackages, type Manifest, type Packages } from './manifests';
import { NODE_MODULES } from './platforms';
import { dirOf, joinPath, type SourceTree } from './tree';
import { createAliases, matchAlias, type PathAliases } from './tsconfig';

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
/** What can be the name of an npm package, with or without a path in it: not `@/a` or `~/a`. */
const PACKAGE_NAME = /^(?:@[a-z\d-][\w.-]*\/)?[a-z\d][\w.-]*(?:\/|$)/i;
/** Conditions of `exports` lie in one another a few levels deep at most. */
const MAX_EXPORT_DEPTH = 16;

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

const firstFile = (tree: SourceTree, paths: readonly string[]): string | undefined => {
  for (const path of paths) {
    const file = moduleFile(tree, path);
    if (file !== undefined) return file;
  }
  return undefined;
};

/** Every path named below a value of `exports`: a string, conditions, or a list of them. */
function exportedPaths(value: unknown, depth = 0): string[] {
  if (typeof value === 'string') return [value];
  if (typeof value !== 'object' || value === null || depth > MAX_EXPORT_DEPTH) return [];
  return Object.values(value).flatMap((inner) => exportedPaths(inner, depth + 1));
}

/** What `exports` gives for `.` or `./sub`: the entry of that name, else the closest pattern. */
function exportedAs(exports: unknown, subpath: string): string[] {
  const entries: [string, unknown][] =
    typeof exports === 'object' && exports !== null ? Object.entries(exports) : [];
  if (!entries.some(([key]) => key.startsWith('.'))) {
    return subpath === '.' ? exportedPaths(exports) : [];
  }
  const exact = entries.find(([key]) => key === subpath);
  if (exact !== undefined) return exportedPaths(exact[1]);
  let best: { prefix: string; matched: string; value: unknown } | undefined;
  for (const [key, value] of entries) {
    const [prefix = '', suffix, ...more] = key.split('*');
    if (suffix === undefined || more.length > 0 || !subpath.startsWith(prefix)) continue;
    if (!subpath.endsWith(suffix) || subpath.length < prefix.length + suffix.length) continue;
    if (best !== undefined && best.prefix.length >= prefix.length) continue;
    const matched = subpath.slice(prefix.length, subpath.length - suffix.length);
    best = { prefix, matched, value };
  }
  if (best === undefined) return [];
  const { matched } = best;
  return exportedPaths(best.value).map((path) => path.replaceAll('*', () => matched));
}

function packageFile(tree: SourceTree, pkg: Manifest, subpath: string): string {
  const candidates = [
    ...exportedAs(pkg.exports, subpath === '' ? '.' : `./${subpath}`),
    `src/${subpath}`,
    subpath,
  ];
  const paths = candidates.map((path) => joinPath(pkg.dir, path)).filter((p) => p !== undefined);
  // The package's own file stands for it when its entry is built output.
  return firstFile(tree, paths) ?? pkg.file;
}

/** `@scope/name/sub` → `@scope/name` and `sub`. */
function splitPackage(specifier: string): { name: string; subpath: string } {
  const parts = specifier.split('/');
  const count = specifier.startsWith('@') ? 2 : 1;
  return { name: parts.slice(0, count).join('/'), subpath: parts.slice(count).join('/') };
}

/**
 * An import through `paths` or `baseUrl` of one configuration. `listed`: package.json lists the
 * name, so only an alias of its own makes it the project's; undefined: nothing says.
 */
function aliased(
  tree: SourceTree,
  aliases: PathAliases,
  specifier: string,
  listed: boolean | undefined,
): string | undefined {
  const match = matchAlias(aliases, specifier);
  // `*` is every name, a library's too.
  const own = match !== undefined && match.pattern !== '*';
  if (match !== undefined && (own || listed !== true)) {
    const file = firstFile(tree, match.targets);
    if (file !== undefined) return file;
  }
  if (aliases.baseUrl !== undefined && listed !== true) {
    const path = joinPath(aliases.baseUrl, specifier);
    const file = path === undefined ? undefined : moduleFile(tree, path);
    if (file !== undefined) return file;
  }
  // The alias is the project's own and the file is generated: its folder still names the layer.
  const generated = own && (listed === false || !PACKAGE_NAME.test(specifier));
  return generated ? match.targets[0] : undefined;
}

export function createJsResolver(tree: SourceTree) {
  const packages: Packages = createPackages(tree);
  const aliasesFor = createAliases(tree, (name) => packages.workspace(name)?.dir);

  return (from: string, written: string): readonly string[] => {
    const specifier = written.replace(/\?.*$/s, ''); // Vite's `./logo.svg?raw`
    if (RELATIVE.test(specifier)) {
      const path = joinPath(dirOf(from), specifier);
      return path === undefined ? [] : [moduleFile(tree, path) ?? path];
    }
    // `#name` is package.json's `imports`, which this version does not read.
    if (specifier === '' || /^(?:[/#]|[a-z][a-z\d+.-]*:)/i.test(specifier)) return [];
    if (NODE_MODULES.has(specifier)) return [];
    const { name, subpath } = splitPackage(specifier);
    const pkg = packages.own(from, name);
    const listed = pkg === undefined ? packages.listed(from, name) : undefined;
    for (const aliases of aliasesFor(from)) {
      const file = aliased(tree, aliases, specifier, listed);
      if (file !== undefined) return [file];
    }
    return pkg === undefined ? [] : [packageFile(tree, pkg, subpath)];
  };
}
