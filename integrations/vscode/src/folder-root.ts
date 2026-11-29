import { access } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const CONFIG_NAME = 'qualor.yml';

/** The user's home directory; '' when the system cannot tell. */
function homeDir(): string {
  try {
    return os.homedir();
  } catch {
    return '';
  }
}

async function present(p: string): Promise<boolean> {
  try {
    await access(p);
    return true;
  } catch {
    return false;
  }
}

/**
 * The workspace folder, or its nearest ancestor (inclusive) holding qualor.yml or .git: the root
 * `qualor lsp` reads server paths from. The same rule as the CLI's `resolveFolderRoot`
 * (cli/src/lsp/folders.ts): the walk stops below the home directory and the filesystem root, which
 * are never the root; without a marker below them the folder itself is the root.
 */
export async function folderRoot(folderPath: string, home: string = homeDir()): Promise<string> {
  const isHome = (dir: string): boolean => home !== '' && path.relative(home, dir) === '';
  let dir = folderPath;
  for (;;) {
    const parent = path.dirname(dir);
    if (parent === dir || isHome(dir)) return folderPath;
    if ((await present(path.join(dir, CONFIG_NAME))) || (await present(path.join(dir, '.git')))) {
      return dir;
    }
    dir = parent;
  }
}
