import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { directoryProblem, resolveEngine } from './engines';

const made: string[] = [];
function tmp(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'qualor-engines-test-'));
  made.push(dir);
  return dir;
}
afterEach(() => {
  vi.unstubAllEnvs();
  for (const d of made.splice(0)) rmSync(d, { recursive: true, force: true });
});

function touch(file: string, mode = 0o755): string {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, '');
  chmodSync(file, mode);
  return file;
}

describe('resolveEngine', () => {
  it('finds ruff.exe on win32 and ignores ruff, ruff.cmd and ruff.bat', () => {
    const dir = tmp();
    const root = tmp();
    touch(path.join(dir, 'ruff'));
    touch(path.join(dir, 'ruff.cmd'));
    touch(path.join(dir, 'ruff.bat'));
    expect(resolveEngine(dir, 'ruff', { root, platform: 'win32' })).toBeNull();
    const exe = touch(path.join(dir, 'ruff.exe'));
    expect(resolveEngine(dir, 'ruff', { root, platform: 'win32' })).toBe(exe);
  });

  it.runIf(process.platform !== 'win32')(
    'finds an executable ruff on POSIX and refuses one without an execute bit',
    () => {
      const dir = tmp();
      const root = tmp();
      touch(path.join(dir, 'ruff'), 0o644);
      expect(resolveEngine(dir, 'ruff', { root })).toBeNull();
      const bin = touch(path.join(dir, 'ruff'), 0o755);
      expect(resolveEngine(dir, 'ruff', { root })).toBe(bin);
    },
  );

  it('returns null for an engine inside the workspace folder, also through a link', () => {
    const root = tmp();
    const inside = path.join(root, 'tools');
    touch(path.join(inside, 'ruff'));
    touch(path.join(inside, 'ruff.exe'));
    expect(resolveEngine(inside, 'ruff', { root })).toBeNull();
    expect(resolveEngine(inside, 'ruff', { root, platform: 'win32' })).toBeNull();
    const outside = tmp();
    try {
      symlinkSync(inside, path.join(outside, 'linked'), 'junction');
    } catch {
      return; // no symlink right on this host
    }
    expect(resolveEngine(path.join(outside, 'linked'), 'ruff', { root })).toBeNull();
    expect(
      resolveEngine(path.join(outside, 'linked'), 'ruff', { root, platform: 'win32' }),
    ).toBeNull();
  });

  it('never finds an engine the engines directory lacks, whatever PATH holds', () => {
    const dir = tmp();
    const planted = tmp();
    const root = tmp();
    touch(path.join(planted, 'ruff'));
    touch(path.join(planted, 'ruff.exe'));
    vi.stubEnv('PATH', planted);
    vi.stubEnv('Path', planted);
    expect(resolveEngine(dir, 'ruff', { root })).toBeNull();
    expect(resolveEngine(dir, 'ruff', { root, platform: 'win32' })).toBeNull();
  });

  it('refuses a relative directory and a binary name that is a path', () => {
    const dir = tmp();
    const root = tmp();
    touch(path.join(dir, 'sub', 'ruff'));
    touch(path.join(dir, 'ruff'));
    expect(resolveEngine(path.relative(process.cwd(), dir), 'ruff', { root })).toBeNull();
    expect(resolveEngine(dir, 'sub/ruff', { root })).toBeNull();
    expect(resolveEngine(dir, '', { root })).toBeNull();
  });
});

describe('directoryProblem', () => {
  it('names a flag not given (""), a relative directory, one inside the folder and a missing one', () => {
    const root = tmp();
    expect(directoryProblem('', root, 'engines')).toBe(
      'qualor lsp was started without --engines-dir',
    );
    expect(directoryProblem('', root, 'rules')).toBe('qualor lsp was started without --rules-dir');
    expect(directoryProblem('bin', root, 'engines')).toMatch(/absolute/);
    const inside = path.join(root, 'tools');
    mkdirSync(inside);
    touch(path.join(inside, 'ruff'));
    expect(directoryProblem(inside, root, 'engines')).toMatch(/inside the workspace folder/);
    expect(directoryProblem(path.join(tmp(), 'nope'), root, 'rules')).toMatch(
      /--rules-dir does not exist/,
    );
  });

  it('counts an empty folder as not given, a file as no directory, and a filled one as fine', () => {
    const root = tmp();
    const empty = tmp();
    expect(directoryProblem(empty, root, 'engines')).toMatch(/--engines-dir is empty/);
    const filled = tmp();
    touch(path.join(filled, 'ruff'));
    expect(directoryProblem(filled, root, 'engines')).toBeNull();
    expect(directoryProblem(path.join(filled, 'ruff'), root, 'engines')).toMatch(/not a directory/);
  });
});
