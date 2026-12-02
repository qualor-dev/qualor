import { statSync } from 'node:fs';
import path from 'node:path';
import { isInside } from '../analyzers/binary';

export interface ToolchainFolder {
  root: string;
  /** The folder's URI as the language server knows it; the reasons quote it as given. */
  uri: string;
}
export type Found = { path: string } | { reason: string };
type Env = Readonly<Record<string, string | undefined>>;

export const JAVA_MIN_FEATURE = 17;

const JAVA_MISSING = 'PMD needs Java 17 or newer: set JAVA_HOME or put java on PATH';
const GO_MISSING = 'staticcheck and go vet need the Go toolchain: set GOROOT or put go on PATH';

function isFile(file: string): boolean {
  try {
    return statSync(file).isFile();
  } catch {
    return false;
  }
}

/** The workspace folder `file` lies in, as written or by realpath. */
function insideFolder(folders: readonly ToolchainFolder[], file: string): ToolchainFolder | null {
  return folders.find((f) => isInside(f.root, file)) ?? null;
}

/** `PATH` (`Path` on Windows, read case-insensitively) split into its absolute entries. */
function pathEntries(env: Env, platform: NodeJS.Platform): string[] {
  let value = env['PATH'] ?? env['Path'];
  if (value === undefined && platform === 'win32') {
    const key = Object.keys(env).find((k) => k.toLowerCase() === 'path');
    value = key === undefined ? undefined : env[key];
  }
  const sep = platform === 'win32' ? ';' : ':';
  return (value ?? '').split(sep).filter((d) => d !== '' && path.isAbsolute(d));
}

function find(
  tool: 'java' | 'go',
  homeVar: 'JAVA_HOME' | 'GOROOT',
  env: Env,
  folders: readonly ToolchainFolder[],
  platform: NodeJS.Platform,
  missing: string,
  kind: string,
): Found {
  const names = platform === 'win32' ? [`${tool}.exe`] : [tool];
  const home = env[homeVar];
  const refused = (folder: ToolchainFolder): Found => ({
    reason: `${homeVar} lies inside the workspace folder ${folder.uri}; the editor never runs a ${kind} from a repository`,
  });
  if (home !== undefined && path.isAbsolute(home)) {
    const underHome = findUnderHome(home, names, folders, refused);
    if (underHome !== null) return underHome;
  }
  return findOnPath(pathEntries(env, platform), names, folders) ?? { reason: missing };
}

/** The tool under `home`: the first one found, or a refusal; null when it is not there. */
function findUnderHome(
  home: string,
  names: readonly string[],
  folders: readonly ToolchainFolder[],
  refused: (folder: ToolchainFolder) => Found,
): Found | null {
  const folder = insideFolder(folders, home);
  if (folder !== null) return refused(folder);
  for (const name of names) {
    const candidate = path.join(home, 'bin', name);
    if (!isFile(candidate)) continue;
    // A home outside the folders whose bin/<tool> (or bin) links into one.
    const linked = insideFolder(folders, candidate);
    return linked === null ? { path: candidate } : refused(linked);
  }
  return null;
}

/** The first tool on the `PATH` entries that lies outside the workspace folders. */
function findOnPath(
  dirs: readonly string[],
  names: readonly string[],
  folders: readonly ToolchainFolder[],
): Found | null {
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      if (isFile(candidate) && insideFolder(folders, candidate) === null) {
        return { path: candidate };
      }
    }
  }
  return null;
}

/** `JAVA_HOME/bin/java`, else `java` on `PATH`; never one inside a workspace folder. */
export function findJava(
  env: Env,
  folders: readonly ToolchainFolder[],
  platform: NodeJS.Platform = process.platform,
): Found {
  return find('java', 'JAVA_HOME', env, folders, platform, JAVA_MISSING, 'Java');
}

/** `GOROOT/bin/go`, else `go` on `PATH`; never one inside a workspace folder. */
export function findGo(
  env: Env,
  folders: readonly ToolchainFolder[],
  platform: NodeJS.Platform = process.platform,
): Found {
  return find('go', 'GOROOT', env, folders, platform, GO_MISSING, 'Go toolchain');
}

function userCacheDir(env: Env, platform: NodeJS.Platform): string | null {
  if (platform === 'win32') {
    const key = Object.keys(env).find((k) => k.toLowerCase() === 'localappdata');
    const v = key === undefined ? undefined : env[key];
    return v === undefined || v === '' ? null : v;
  }
  const home = env['HOME'];
  const homeDir = home === undefined || home === '' ? null : home;
  if (platform === 'darwin') {
    return homeDir === null ? null : path.posix.join(homeDir, 'Library', 'Caches');
  }
  const xdg = env['XDG_CACHE_HOME'];
  if (xdg !== undefined && path.posix.isAbsolute(xdg)) return xdg;
  return homeDir === null ? null : path.posix.join(homeDir, '.cache');
}

/**
 * The Go build cache and the staticcheck cache: the developer's own when absolute and outside
 * every workspace folder, else under the user cache directory, else under the run's work directory.
 */
export function goCaches(
  env: Env,
  folders: readonly ToolchainFolder[],
  workDir: string,
  platform: NodeJS.Platform = process.platform,
): { GOCACHE: string; STATICCHECK_CACHE: string } {
  const p = platform === 'win32' ? path.win32 : path.posix;
  const base = userCacheDir(env, platform);
  const pick = (variable: string, name: string): string => {
    const own = env[variable];
    if (
      own !== undefined &&
      own !== 'off' &&
      p.isAbsolute(own) &&
      insideFolder(folders, own) === null
    ) {
      return own;
    }
    if (base !== null) {
      const fallback = p.join(base, name);
      if (insideFolder(folders, fallback) === null) return fallback;
    }
    return path.join(workDir, name);
  };
  return {
    GOCACHE: pick('GOCACHE', 'go-build'),
    STATICCHECK_CACHE: pick('STATICCHECK_CACHE', 'staticcheck'),
  };
}

/** `openjdk version "17.0.20"` is 17, `java version "1.8.0_391"` is 8, anything else null. */
export function parseJavaFeature(versionOutput: string): number | null {
  const m = /version "(\d+)(?:\.(\d+))?/.exec(versionOutput);
  if (m === null) return null;
  const major = Number(m[1]);
  return major === 1 && m[2] !== undefined ? Number(m[2]) : major;
}
