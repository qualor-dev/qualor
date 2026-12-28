import { z } from 'zod';
import { parseJsonc } from '../jsonc';
import { MAX_NAME_LENGTH, MAX_TARGETS } from './limits';
import { dirOf, foldersUp, joinPath, type SourceTree } from './tree';

/** `paths` and `baseUrl` of a TypeScript configuration, as folders of the repository. */
export interface PathAliases {
  /** The configuration's own folder: `${configDir}`. */
  readonly configDir: string;
  /** The folder `paths` targets count from. */
  readonly pathsDir: string;
  readonly paths: ReadonlyMap<string, readonly string[]>;
  readonly baseUrl: string | undefined;
}

/** A configuration that a folder's own leads to, with the files it is for. */
interface Project {
  readonly aliases: PathAliases;
  covers(path: string): boolean;
}

/** The folder of a workspace package, which `extends` can name. */
export type PackageDir = (name: string) => string | undefined;

const CONFIG_NAMES = ['tsconfig.json', 'jsconfig.json'] as const;
const CONFIG_DIR = /^\$\{configDir\}\/?/;
/** The most configurations one folder's own can lead to. */
const MAX_CONFIGS = 64;

const strings = z.array(z.string()).optional().catch(undefined);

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
  files: strings,
  include: strings,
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

/** The configuration a path names: as written, with .json, or in a folder. */
function configFile(tree: SourceTree, dir: string, name: string): string | undefined {
  const base = joinPath(dir, name);
  if (base === undefined) return undefined;
  const inFolder = base === '' ? 'tsconfig.json' : `${base}/tsconfig.json`;
  return [base, `${base}.json`, inFolder].find((path) => tree.has(path));
}

/** What `extends` names: a file, or one in a workspace package (`@repo/tsconfig/base.json`). */
function extendedFile(
  tree: SourceTree,
  dir: string,
  name: string,
  packageDir: PackageDir,
): string | undefined {
  if (/^\.\.?(?:\/|$)/.test(name)) return configFile(tree, dir, name);
  const parts = name.split('/');
  const count = name.startsWith('@') ? 2 : 1;
  const folder = packageDir(parts.slice(0, count).join('/'));
  return folder === undefined ? undefined : configFile(tree, folder, parts.slice(count).join('/'));
}

/** What a configuration sets: its own values before those of the files it extends. */
interface Settings {
  /** As written, with the folder of the file it is written in. */
  baseUrl?: { dir: string; value: string };
  paths?: { dir: string; map: ReadonlyMap<string, readonly string[]> };
}

function ownPaths(raw: Readonly<Record<string, unknown>>): Map<string, readonly string[]> {
  const map = new Map<string, readonly string[]>();
  for (const [pattern, value] of Object.entries(raw)) {
    const list = stringLists.safeParse(value);
    if (!list.success) continue;
    const targets = list.data.slice(0, MAX_TARGETS);
    map.set(
      pattern,
      targets.filter((target) => target.length <= MAX_NAME_LENGTH),
    );
  }
  return map;
}

/**
 * Reads a configuration and the ones it extends. `read` keeps what each file gave, so a file
 * that several others extend is read once; a file that extends itself in the end gives nothing.
 */
function settingsOf(
  tree: SourceTree,
  path: string,
  packageDir: PackageDir,
  read: Map<string, Settings>,
): Settings {
  const known = read.get(path);
  if (known !== undefined) return known;
  const settings: Settings = {};
  read.set(path, settings);
  const config = read.size > MAX_CONFIGS ? undefined : readTsconfig(tree, path);
  if (config === undefined) return settings;
  const dir = dirOf(path);
  // Each file of `extends` overrides the ones before it, as in TypeScript.
  for (const name of config.extends ?? []) {
    const file = extendedFile(tree, dir, name, packageDir);
    if (file !== undefined) Object.assign(settings, settingsOf(tree, file, packageDir, read));
  }
  const { baseUrl, paths } = config.compilerOptions ?? {};
  if (baseUrl !== undefined) settings.baseUrl = { dir, value: baseUrl };
  if (paths !== undefined) settings.paths = { dir, map: ownPaths(paths) };
  return settings;
}

/** A path of a configuration: `${configDir}` is the folder of the one that extends the others. */
const placed = (configDir: string, dir: string, value: string) =>
  CONFIG_DIR.test(value)
    ? joinPath(configDir, value.replace(CONFIG_DIR, ''))
    : joinPath(dir, value);

function aliasesOf(configDir: string, { baseUrl, paths }: Settings): PathAliases {
  const base = baseUrl === undefined ? undefined : placed(configDir, baseUrl.dir, baseUrl.value);
  return {
    configDir,
    // `paths` count from the baseUrl in force, whichever file sets it.
    pathsDir: base ?? paths?.dir ?? '',
    paths: paths?.map ?? new Map(),
    baseUrl: base,
  };
}

/** The folder that a pattern of `include` starts from: `src` for `src/**`; a plain path as it is. */
function startOf(pattern: string): string {
  const wildcard = pattern.search(/[*?]/);
  if (wildcard === -1) return pattern;
  return pattern.slice(0, Math.max(0, pattern.lastIndexOf('/', wildcard)));
}

/** Whether a configuration is for a file: by its folder, and by where `include` starts to look. */
function coverage(dir: string, config: Tsconfig | undefined): (path: string) => boolean {
  const files = (config?.files ?? []).map((file) => placed(dir, dir, file));
  const starts = config?.include
    ?.map((pattern) => placed(dir, dir, startOf(pattern)))
    .filter((start) => start !== undefined);
  const folders = starts ?? (config?.files === undefined ? [dir] : []);
  return (path) =>
    files.includes(path) ||
    folders.some((start) => start === '' || path === start || path.startsWith(`${start}/`));
}

/** The configuration of a folder and the ones it references; undefined when it has none. */
function projectsIn(tree: SourceTree, dir: string, packageDir: PackageDir): Project[] | undefined {
  const own = CONFIG_NAMES.map((name) => (dir === '' ? name : `${dir}/${name}`)).find((file) =>
    tree.has(file),
  );
  if (own === undefined) return undefined;
  const referenced = (readTsconfig(tree, own)?.references ?? [])
    .map((reference) => configFile(tree, dir, reference.path))
    .filter((file) => file !== undefined);
  const read = new Map<string, Settings>();
  return [own, ...referenced].slice(0, MAX_CONFIGS).map((file) => ({
    aliases: aliasesOf(dirOf(file), settingsOf(tree, file, packageDir, read)),
    covers: coverage(dirOf(file), readTsconfig(tree, file)),
  }));
}

const isAbove = (dir: string, path: string) => dir === '' || path.startsWith(`${dir}/`);

/**
 * The aliases in force in a file: those of the nearest configuration above it, and of the ones it
 * references. The ones that include the file count; when none does, those of the folders above it.
 */
export function createAliases(tree: SourceTree, packageDir: PackageDir) {
  const byFolder = new Map<string, Project[] | undefined>();
  const projectsOf = (dir: string): Project[] | undefined => {
    if (!byFolder.has(dir)) byFolder.set(dir, projectsIn(tree, dir, packageDir));
    return byFolder.get(dir);
  };
  return (from: string): PathAliases[] => {
    for (const dir of foldersUp(dirOf(from))) {
      const projects = projectsOf(dir);
      if (projects === undefined) continue;
      const covering = projects.filter((project) => project.covers(from));
      const near = projects.filter(({ aliases }) => isAbove(aliases.configDir, from));
      return (covering.length > 0 ? covering : near).map(({ aliases }) => aliases);
    }
    return [];
  };
}

/** Where `paths` sends an import. */
export interface AliasMatch {
  readonly pattern: string;
  readonly targets: readonly string[];
}

/** The pattern of `paths` that matches an import best, with its targets. */
export function matchAlias(aliases: PathAliases, specifier: string): AliasMatch | undefined {
  const exact = aliases.paths.get(specifier);
  if (exact !== undefined && !specifier.includes('*')) {
    return { pattern: specifier, targets: substituted(aliases, exact, '') };
  }
  let best: { pattern: string; prefix: string; matched: string } | undefined;
  for (const pattern of aliases.paths.keys()) {
    const star = pattern.indexOf('*');
    if (star < 0) continue;
    const prefix = pattern.slice(0, star);
    const suffix = pattern.slice(star + 1);
    if (specifier.length < prefix.length + suffix.length) continue;
    if (!specifier.startsWith(prefix) || !specifier.endsWith(suffix)) continue;
    if (best !== undefined && best.prefix.length >= prefix.length) continue;
    const matched = specifier.slice(prefix.length, specifier.length - suffix.length);
    best = { pattern, prefix, matched };
  }
  if (best === undefined) return undefined;
  const targets = substituted(aliases, aliases.paths.get(best.pattern) ?? [], best.matched);
  return { pattern: best.pattern, targets };
}

function substituted(aliases: PathAliases, targets: readonly string[], matched: string): string[] {
  return targets
    .map((target) =>
      placed(
        aliases.configDir,
        aliases.pathsDir,
        target.replace('*', () => matched),
      ),
    )
    .filter((path) => path !== undefined);
}
