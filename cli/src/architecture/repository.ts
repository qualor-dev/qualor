import { lstatSync } from 'node:fs';
import path from 'node:path';
import { normalizeRepoPath } from '@qualor/shared';
import { staysInside } from '../analyzers/binary';
import { MAX_ANALYZED_BYTES } from '../discovery/discover';
import { readSource } from '../discovery/source';
import type { Git } from '../git/git';
import { gitText } from '../git/git';
import type { Logger } from '../log';
import { createSourceTree, dirOf, type SourceTree } from './tree';

/**
 * The files of the repository: the ones the scan read and the ones git tracks, as an import can
 * lead to a file the scan leaves out. `untracked` adds the files git would offer to add. Without
 * git the scan's files are all there is.
 */
export async function repositoryFiles(o: {
  git: Git;
  scanned: Iterable<string>;
  untracked: boolean;
  log: Logger;
}): Promise<Set<string>> {
  const files = new Set(o.scanned);
  const others = o.untracked ? ['--cached', '--others', '--exclude-standard'] : [];
  try {
    const out = await gitText(o.git, ['ls-files', '-z', ...others]);
    for (const raw of out.split('\0')) {
      const file = reportPath(raw);
      if (file !== undefined) files.add(file);
    }
  } catch (error) {
    o.log.debug(`architecture: git could not list the files: ${String(error)}`);
  }
  return files;
}

function reportPath(raw: string): string | undefined {
  // normalizeRepoPath reads a backslash, a legal character on POSIX, as a separator.
  if (raw === '' || raw.includes('\\')) return undefined;
  try {
    return normalizeRepoPath(raw);
  } catch {
    return undefined;
  }
}

/**
 * These files, read when a resolver asks: regular files of at most 1 MiB that stay inside the
 * repository after symlinks. Any other file has no text.
 */
export function repositoryTree(root: string, files: Iterable<string>): SourceTree {
  const inside = new Map<string, boolean>();
  const folderInside = (dir: string): boolean => {
    const known = inside.get(dir) ?? staysInside(root, path.join(root, dir));
    inside.set(dir, known);
    return known;
  };
  return createSourceTree(files, (file) => {
    if (!folderInside(dirOf(file))) return undefined;
    try {
      const abs = path.join(root, file);
      const stat = lstatSync(abs);
      if (!stat.isFile() || stat.size > MAX_ANALYZED_BYTES) return undefined;
      return readSource(abs).text ?? undefined;
    } catch {
      return undefined;
    }
  });
}
