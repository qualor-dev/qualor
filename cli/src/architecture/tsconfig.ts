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
/** The most configurations one folder's own can lead to. */
const MAX_CONFIGS = 64;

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

/** What a configuration sets: its own values before those of the files it extends. */
interface Settings {
  baseUrl?: string;
  paths?: { dir: string; map: ReadonlyMap<string, readonly string[]> };
}

function ownPaths(raw: Readonly<Record<string, unknown>>): Map<string, readonly string[]> {
  const map = new Map<string, readonly string[]>();
  for (const [pattern, targets] of Object.entries(raw)) {
    const list = stringLists.safeParse(targets);
    if (list.success) map.set(pattern, list.data);
  }
  return map;
}

/**
 * Reads a configuration and the ones it extends. `read` keeps what each file gave, so a file
 * that several others extend is read once; a file that extends itself in the end gives nothing.
 */
function settingsOf(tree: SourceTree, path: string, read: Map<string, Settings>): Settings {
  const known = read.get(path);
  if (known !== undefined) return known;
  const settings: Settings = {};
  read.set(path, settings);
  const config = read.size > MAX_CONFIGS ? undefined : readTsconfig(tree, path);
  if (config === undefined) return settings;
  const dir = dirOf(path);
  // Each file of `extends` overrides the ones before it, as in TypeScript.
  for (const name of config.extends ?? []) {
    const file = configFile(tree, dir, name);
    if (file !== undefined) Object.assign(settings, settingsOf(tree, file, read));
  }
  const { baseUrl, paths } = config.compilerOptions ?? {};
  const base = baseUrl === undefined ? undefined : inDir(dir, baseUrl);
  if (base !== undefined) settings.baseUrl = base;
  if (paths !== undefined) settings.paths = { dir: settings.baseUrl ?? dir, map: ownPaths(paths) };
  return settings;
}

function aliasesOf(tree: SourceTree, path: string, read: Map<string, Settings>): PathAliases {
  const { baseUrl, paths } = settingsOf(tree, path, read);
  return { pathsDir: paths?.dir ?? '', paths: paths?.map ?? new Map(), baseUrl };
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
  const read = new Map<string, Settings>();
  return [path, ...referenced].map((file) => aliasesOf(tree, file, read));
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
