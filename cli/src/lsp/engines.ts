import { readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { executable, isInside } from '../analyzers/binary';

/**
 * win32: <dir>/<binary>.exe only; else <dir>/<binary> with an execute bit. Null when absent, when
 * the directory is not absolute, or when the file lies inside the workspace folder (as written or
 * after resolving links). Never consults PATH, the folder or the working directory.
 */
export function resolveEngine(
  enginesDir: string,
  binary: string,
  o: { root: string; platform?: NodeJS.Platform },
): string | null {
  const platform = o.platform ?? process.platform;
  if (!path.isAbsolute(enginesDir) || binary === '' || binary !== path.basename(binary)) {
    return null;
  }
  const candidate = path.join(enginesDir, platform === 'win32' ? `${binary}.exe` : binary);
  if (!executable(candidate, platform)) return null;
  return isInside(o.root, candidate) ? null : candidate;
}

/**
 * Why a --engines-dir / --rules-dir cannot be used for this folder, or null. An empty string (the
 * flag was not given) and an empty folder (nothing installed) both mean no local engines: they are
 * reported, never fatal, so connected mode still works.
 */
export function directoryProblem(
  dir: string,
  root: string,
  what: 'engines' | 'rules',
): string | null {
  const flag = `--${what}-dir`;
  if (dir.trim() === '') return `qualor lsp was started without ${flag}`;
  if (!path.isAbsolute(dir)) return `${flag} must be an absolute path`;
  if (isInside(root, dir)) {
    return `${flag} lies inside the workspace folder; ${what} are never taken from the repository`;
  }
  try {
    if (!statSync(dir).isDirectory()) return `${flag} is not a directory`;
    if (readdirSync(dir).length === 0) return `${flag} is empty, as if it was not given`;
  } catch {
    return `${flag} does not exist or cannot be read`;
  }
  return null;
}
