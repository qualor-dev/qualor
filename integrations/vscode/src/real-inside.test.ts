import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { realInsidePath, within } from './real-inside';

describe('within', () => {
  it('takes the root itself and what is below it', () => {
    expect(within('/ws', '/ws', path.posix)).toBe(true);
    expect(within('/ws', '/ws/a/b.ts', path.posix)).toBe(true);
    expect(within('/ws', '/ws/..a.ts', path.posix)).toBe(true);
  });

  it('refuses a sibling sharing the prefix, a way up and another drive', () => {
    expect(within('/ws', '/ws2', path.posix)).toBe(false);
    expect(within('/ws', '/ws2/a.ts', path.posix)).toBe(false);
    expect(within('/ws', '/ws/../etc/passwd', path.posix)).toBe(false);
    expect(within('/ws', '/', path.posix)).toBe(false);
    expect(within('C:\\ws', 'D:\\ws\\a.ts', path.win32)).toBe(false);
    expect(within('C:\\ws', 'C:\\ws2\\a.ts', path.win32)).toBe(false);
    expect(within('C:\\ws', 'c:\\WS\\a.ts', path.win32)).toBe(true);
  });
});

describe('realInsidePath', () => {
  const base = mkdtempSync(path.join(os.tmpdir(), 'qualor-real-inside-'));
  const folder = path.join(base, 'ws');
  const outside = path.join(base, 'out');
  mkdirSync(path.join(folder, 'src'), { recursive: true });
  mkdirSync(outside);
  writeFileSync(path.join(folder, 'src', 'a.ts'), 'a\n');
  writeFileSync(path.join(outside, 'secret.txt'), 's\n');
  // A junction needs no administrator on Windows; elsewhere a directory symlink.
  symlinkSync(
    outside,
    path.join(folder, 'link'),
    process.platform === 'win32' ? 'junction' : 'dir',
  );

  afterAll(() => {
    rmSync(base, { recursive: true, force: true });
  });

  it('takes a file inside the folder', async () => {
    expect(await realInsidePath(folder, path.join(folder, 'src', 'a.ts'))).toBe(true);
  });

  it('refuses a file reached through a link out of the folder', async () => {
    expect(await realInsidePath(folder, path.join(folder, 'link', 'secret.txt'))).toBe(false);
  });

  it('refuses a missing target and a path that leaves the folder as written', async () => {
    expect(await realInsidePath(folder, path.join(folder, 'src', 'missing.ts'))).toBe(false);
    expect(await realInsidePath(folder, path.join(folder, '..', 'out', 'secret.txt'))).toBe(false);
  });
});
