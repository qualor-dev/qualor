import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { folderRoot } from './folder-root';

const dirs: string[] = [];
function tmp(): string {
  const d = mkdtempSync(path.join(os.tmpdir(), 'qualor-vscode-root-'));
  dirs.push(d);
  return d;
}
afterAll(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

// The rule of qualor lsp (cli/src/lsp/folders.ts resolveFolderRoot), which reads server paths from it.
describe('folderRoot', () => {
  it('stops at the first ancestor with qualor.yml or .git, else keeps the folder', async () => {
    const repo = path.join(tmp(), 'repo');
    const deep = path.join(repo, 'pkg', 'src');
    mkdirSync(deep, { recursive: true });
    expect(await folderRoot(deep)).toBe(deep);
    mkdirSync(path.join(repo, '.git'));
    expect(await folderRoot(deep)).toBe(repo);
    expect(await folderRoot(repo)).toBe(repo);
    writeFileSync(path.join(repo, 'pkg', 'qualor.yml'), 'version: 1\n');
    expect(await folderRoot(deep)).toBe(path.join(repo, 'pkg'));
  });

  it('takes a .git file, as a git worktree has', async () => {
    const repo = path.join(tmp(), 'wt');
    mkdirSync(path.join(repo, 'a'), { recursive: true });
    writeFileSync(path.join(repo, '.git'), 'gitdir: /elsewhere\n');
    expect(await folderRoot(path.join(repo, 'a'))).toBe(repo);
  });

  it('never takes the home directory or above it for the root', async () => {
    const home = tmp();
    mkdirSync(path.join(home, '.git'));
    writeFileSync(path.join(home, 'qualor.yml'), 'version: 1\n');
    const folder = path.join(home, 'projects', 'app');
    mkdirSync(folder, { recursive: true });
    expect(await folderRoot(folder, home)).toBe(folder);
    mkdirSync(path.join(home, 'projects', '.git'));
    expect(await folderRoot(folder, home)).toBe(path.join(home, 'projects'));
    expect(await folderRoot(home, home)).toBe(home);
  });
});
