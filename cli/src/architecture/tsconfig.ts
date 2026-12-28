import { z } from 'zod';
import { parseJsonc } from '../jsonc';
import { dirOf, joinPath, type SourceTree } from './tree';

/** `paths` and `baseUrl` of a TypeScript configuration, as folders of the repository. */
export interface PathAliases {
  /** The folder `paths` targets count from. */
  readonly pathsDir: string;
  readonly paths: ReadonlyMap<string, readonly string[]>;
  readonly baseUrl: string | undefined;
}

const CONFIG_NAMES = ['tsconfig.json', 'jsconfig.json'] as const;
/** Configurations that extend each other, or very long chains, end here. */
const MAX_CHAIN = 16;

/** Only what is read here; a value of another shape counts as not set. */
const tsconfigSchema = z.object({
  extends: z
    .union([z.string().transform((one) => [one]), z.array(z.string())])
    .optional()
    .catch(undefined),
  references: z
    .array(z.object({ path: z.string() }))
    .optional()
    .catch(undefined),
  compilerOptions: z
    .object({
      baseUrl: z.string().optional().catch(undefined),
      paths: z.record(z.string(), z.unknown()).optional().catch(undefined),
    })
    .optional()
    .catch(undefined),
});
type Tsconfig = z.output<typeof tsconfigSchema>;

const stringLists = z.array(z.string());

function readTsconfig(tree: SourceTree, path: string): Tsconfig | undefined {
  const text = tree.has(path) ? tree.read(path) : undefined;
  if (text === undefined) return undefined;
  try {
    return tsconfigSchema.safeParse(parseJsonc(text, { trailingCommas: true })).data;
  } catch {
    return undefined; // not JSON: the build reports it, not this check
  }
}

/** The file a relative `extends` or `references` names: as written, with .json, or in a folder. */
function configFile(tree: SourceTree, dir: string, name: string): string | undefined {
  if (!/^\.\.?(?:\/|$)/.test(name)) return undefined; // a package
  const base = joinPath(dir, name);
  if (base === undefined) return undefined;
  const inFolder = base === '' ? 'tsconfig.json' : `${base}/tsconfig.json`;
  return [base, `${base}.json`, inFolder].find((path) => tree.has(path));
}

const inDir = (dir: string, target: string) =>
  joinPath(dir, target.replace(/^\$\{configDir\}\/?/, './'));

/** The aliases a configuration has, its own before those of the files it extends. */
function aliasesOf(tree: SourceTree, path: string, depth = 0): PathAliases | undefined {
  const config = depth < MAX_CHAIN ? readTsconfig(tree, path) : undefined;
  if (config === undefined) return undefined;
  const dir = dirOf(path);
  // The last file of `extends` wins, as in TypeScript.
  const parent = (config.extends ?? [])
    .toReversed()
    .map((name) => configFile(tree, dir, name))
    .filter((file) => file !== undefined)
    .map((file) => aliasesOf(tree, file, depth + 1))
    .find((aliases) => aliases !== undefined);
  const { baseUrl: ownBase, paths: ownPaths } = config.compilerOptions ?? {};
  const baseUrl = ownBase === undefined ? parent?.baseUrl : inDir(dir, ownBase);
  if (ownPaths === undefined) {
    return { pathsDir: parent?.pathsDir ?? dir, paths: parent?.paths ?? new Map(), baseUrl };
  }
  const paths = new Map<string, readonly string[]>();
  for (const [pattern, targets] of Object.entries(ownPaths)) {
    const list = stringLists.safeParse(targets);
    if (list.success) paths.set(pattern, list.data);
  }
  return { pathsDir: baseUrl ?? dir, paths, baseUrl };
}

/** The aliases of a folder's own configuration and of the ones it references. */
export function folderAliases(tree: SourceTree, dir: string): PathAliases[] {
  const path = CONFIG_NAMES.map((name) => (dir === '' ? name : `${dir}/${name}`)).find((file) =>
    tree.has(file),
  );
  if (path === undefined) return [];
  const referenced = (readTsconfig(tree, path)?.references ?? [])
    .map((reference) => configFile(tree, dir, reference.path))
    .filter((file) => file !== undefined);
  return [path, ...referenced]
    .map((file) => aliasesOf(tree, file))
    .filter((aliases) => aliases !== undefined);
}

/** The targets of an import under the pattern that matches it best; [] = no pattern does. */
export function aliasTargets(aliases: PathAliases, specifier: string): string[] {
  let best: { prefix: string; matched: string; targets: readonly string[] } | undefined;
  for (const [pattern, targets] of aliases.paths) {
    const star = pattern.indexOf('*');
    if (star < 0) {
      if (pattern === specifier) return substituted(aliases, targets, '');
      continue;
    }
    const prefix = pattern.slice(0, star);
    const suffix = pattern.slice(star + 1);
    if (specifier.length < prefix.length + suffix.length) continue;
    if (!specifier.startsWith(prefix) || !specifier.endsWith(suffix)) continue;
    if (best !== undefined && best.prefix.length >= prefix.length) continue;
    const matched = specifier.slice(prefix.length, specifier.length - suffix.length);
    best = { prefix, matched, targets };
  }
  return best === undefined ? [] : substituted(aliases, best.targets, best.matched);
}

function substituted(aliases: PathAliases, targets: readonly string[], matched: string): string[] {
  return targets
    .map((target) =>
      inDir(
        aliases.pathsDir,
        target.replace('*', () => matched),
      ),
    )
    .filter((path) => path !== undefined);
}
