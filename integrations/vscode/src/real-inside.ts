import { realpathSync } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';

/** `file` is `root` or below it (both absolute). Same rule as the CLI's analyzer binary check. */
export function within(root: string, file: string): boolean {
  const rel = path.relative(root, file);
  if (rel === '') return true;
  if (path.isAbsolute(rel)) return false;
  return rel !== '..' && !rel.startsWith(`..${path.sep}`);
}

/** On Windows the native form resolves 8.3 short names and long-path prefixes. */
async function realOf(p: string): Promise<string> {
  if (process.platform !== 'win32') return fs.realpath(p);
  try {
    return realpathSync.native(p);
  } catch {
    return fs.realpath(p);
  }
}

/** The target stays inside the folder as written and after resolving symbolic links. */
export async function realInsidePath(folder: string, target: string): Promise<boolean> {
  try {
    if (!within(path.resolve(folder), path.resolve(target))) return false;
    return within(await realOf(folder), await realOf(target));
  } catch {
    return false;
  }
}
