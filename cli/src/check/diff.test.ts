import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
  type PathLike,
  type Stats,
} from 'node:fs';
import type * as NodeFs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { commitAll, GIT_TEST_ENV, gitSync, initRepo } from '../../test/git';
import { canCreateFileSymlinks } from '../../test/symlinks';
import { useTempDirs, writeTree } from '../../test/tmp';
import { CliError, EXIT } from '../errors';
import { discoverCheckDiff, MAX_CHECK_FILES } from './diff';

const tmp = useTempDirs();

function canCreateJunctions(): boolean {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'qualor-junction-check-'));
  try {
    const target = path.join(dir, 'target');
    mkdirSync(target);
    symlinkSync(target, path.join(dir, 'link'), 'junction');
    return true;
  } catch {
    return false;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function expectUsageError(err: unknown): CliError {
  expect(err).toBeInstanceOf(CliError);
  expect((err as CliError).exitCode).toBe(EXIT.USAGE);
  return err as CliError;
}

describe('discoverCheckDiff', () => {
  it('returns empty=true with no changes on a clean git working tree', async () => {
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, { 'src/a.ts': 'export const a = 1;\n' });
    const head = commitAll(repo, 'init');

    const diff = await discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV });

    expect(diff.root).toBe(repo);
    expect(diff.git).not.toBeNull();
    expect(diff.baseRevision).toBe(head);
    expect(diff.empty).toBe(true);
    expect(diff.changes).toEqual([]);
    expect(diff.untrackedPaths).toEqual([]);
    expect([...diff.changedLines.entries()]).toEqual([]);
    expect(diff.explicitFiles).toBe(false);
    expect(diff.truncatedCount).toBe(0);
  });

  it('captures modified, staged, renamed, deleted, and untracked non-ignored files against HEAD while excluding gitignored files', async () => {
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, {
      '.gitignore': 'ignored/\n*.log\n',
      'src/mod.ts': 'line 1\nline 2\nline 3\nline 4\nline 5\n',
      'src/old.ts': 'a1\na2\na3\na4\na5\na6\na7\na8\n',
      'src/gone.ts': 'deleted\n',
      'src/unchanged.ts': 'same\n',
    });
    const head = commitAll(repo, 'base');

    // Working tree edit + staged new file + rename + delete + untracked + gitignored
    writeTree(repo, {
      'src/mod.ts': 'line 1\nLINE 2\nline 3\nline 4\nline 5\nline 6\n',
      'src/staged.ts': 's1\ns2\ns3\n',
      'src/new name.ts': 'a1\na2\na3\nA4\na5\na6\na7\na8\n',
      'src/untracked.ts': 'u1\nu2\nu3\nu4\n',
      'src/empty.ts': '',
      'src/bin.dat': Buffer.from([1, 2, 0, 3]),
      'ignored/secret.ts': 'ignored\n',
      'debug.log': 'ignored log\n',
    });
    gitSync(repo, 'rm', '-q', 'src/old.ts', 'src/gone.ts');
    gitSync(repo, 'add', 'src/staged.ts', 'src/new name.ts');

    const diff = await discoverCheckDiff({ cwd: path.join(repo, 'src'), env: GIT_TEST_ENV });

    expect(diff.root).toBe(repo);
    expect(diff.baseRevision).toBe(head);
    expect(diff.empty).toBe(false);
    expect(diff.explicitFiles).toBe(false);
    expect(diff.truncatedCount).toBe(0);

    const byPath = [...diff.changes].sort((a, b) => a.path.localeCompare(b.path));
    expect(byPath).toEqual([
      { status: 'A', path: 'src/bin.dat', from: null },
      { status: 'A', path: 'src/empty.ts', from: null },
      { status: 'D', path: 'src/gone.ts', from: null },
      { status: 'M', path: 'src/mod.ts', from: null },
      { status: 'R', path: 'src/new name.ts', from: 'src/old.ts' },
      { status: 'A', path: 'src/staged.ts', from: null },
      { status: 'A', path: 'src/untracked.ts', from: null },
    ]);

    expect(diff.untrackedPaths).toEqual(['src/bin.dat', 'src/empty.ts', 'src/untracked.ts']);
    expect(diff.changedLines.get('src/mod.ts')).toEqual([
      [2, 2],
      [6, 6],
    ]);
    expect(diff.changedLines.get('src/staged.ts')).toEqual([[1, 3]]);
    expect(diff.changedLines.get('src/new name.ts')).toEqual([[4, 4]]);
    expect(diff.changedLines.get('src/untracked.ts')).toEqual([[1, 4]]);
    expect(diff.changedLines.get('src/empty.ts')).toEqual([]);
    expect(diff.changedLines.get('src/bin.dat')).toEqual([]);
    expect(diff.changedLines.has('src/gone.ts')).toBe(false);
    expect(diff.changedLines.has('ignored/secret.ts')).toBe(false);
    expect(diff.changedLines.has('debug.log')).toBe(false);
  });

  it('resolves merge-base(main, HEAD) for --base and captures committed, uncommitted, and untracked changes', async () => {
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, {
      'src/shared.ts': '1\n2\n3\n',
      'src/base-only.ts': 'base\n',
    });
    const mergeBase = commitAll(repo, 'base on main');

    gitSync(repo, 'checkout', '-q', '-b', 'feature');
    writeTree(repo, {
      'src/committed.ts': 'c1\nc2\n',
      'src/shared.ts': '1\nTWO\n3\n',
    });
    commitAll(repo, 'feature commit');

    // Advance main so HEAD != merge-base and main != merge-base
    gitSync(repo, 'checkout', '-q', 'main');
    writeTree(repo, { 'src/main-only.ts': 'main advance\n' });
    commitAll(repo, 'main advances');

    gitSync(repo, 'checkout', '-q', 'feature');
    writeTree(repo, {
      'src/uncommitted.ts': 'u1\n',
      'src/shared.ts': '1\nTWO\n3\n4\n',
    });
    gitSync(repo, 'add', 'src/uncommitted.ts');
    writeTree(repo, { 'src/untracked.ts': 't1\nt2\n' });

    const diff = await discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV, base: 'main' });

    expect(diff.baseRevision).toBe(mergeBase);
    expect(diff.empty).toBe(false);
    expect(diff.changes.map((c) => `${c.status}:${c.path}`).sort()).toEqual([
      'A:src/committed.ts',
      'A:src/uncommitted.ts',
      'A:src/untracked.ts',
      'M:src/shared.ts',
    ]);
    expect(diff.changedLines.get('src/committed.ts')).toEqual([[1, 2]]);
    expect(diff.changedLines.get('src/shared.ts')).toEqual([
      [2, 2],
      [4, 4],
    ]);
    expect(diff.changedLines.get('src/uncommitted.ts')).toEqual([[1, 1]]);
    expect(diff.changedLines.get('src/untracked.ts')).toEqual([[1, 2]]);
    expect(diff.untrackedPaths).toEqual(['src/untracked.ts']);
  });

  it('rejects unknown or flag-like --base values with CliError(EXIT.USAGE)', async () => {
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, { 'a.ts': 'x\n' });
    commitAll(repo, 'init');

    await expect(
      discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV, base: 'no-such-branch' }),
    ).rejects.toSatisfy((err) => {
      expectUsageError(err);
      return true;
    });

    await expect(
      discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV, base: '--upload-pack=evil' }),
    ).rejects.toSatisfy((err) => {
      expectUsageError(err);
      return true;
    });
  });

  it('falls back to the target commit when merge-base fails on an unrelated history', async () => {
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, { 'base.ts': 'export const base = 1;\n' });
    const baseSha = commitAll(repo, 'root A');

    gitSync(repo, 'checkout', '-q', '--orphan', 'orphan-branch');
    gitSync(repo, 'rm', '-rf', '-q', '.');
    writeTree(repo, { 'orphan.ts': 'export const orphan = 1;\n' });
    commitAll(repo, 'root B');

    const diff = await discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV, base: baseSha });
    expect(diff.baseRevision).toBe(baseSha);
    expect(diff.changes.map((c) => `${c.status}:${c.path}`).sort()).toEqual([
      'A:orphan.ts',
      'D:base.ts',
    ]);
  });

  it('handles unborn HEAD (0 commits) by returning staged + untracked files with baseRevision=null', async () => {
    const repo = tmp();
    initRepo(repo);

    const emptyDiff = await discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV });
    expect(emptyDiff.empty).toBe(true);
    expect(emptyDiff.baseRevision).toBeNull();
    expect(emptyDiff.changes).toEqual([]);
    expect(emptyDiff.untrackedPaths).toEqual([]);

    writeTree(repo, {
      '.gitignore': '*.tmp\n',
      'src/staged.ts': 'a\nb\n',
      'src/untracked.ts': 'c\nd\ne\n',
      'skip.tmp': 'ignored\n',
    });
    gitSync(repo, 'add', 'src/staged.ts');

    const diff = await discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV });

    expect(diff.root).toBe(repo);
    expect(diff.git).not.toBeNull();
    expect(diff.baseRevision).toBeNull();
    expect(diff.empty).toBe(false);
    expect(diff.explicitFiles).toBe(false);
    expect(diff.changes.map((c) => `${c.status}:${c.path}`).sort()).toEqual([
      'A:.gitignore',
      'A:src/staged.ts',
      'A:src/untracked.ts',
    ]);
    expect(diff.untrackedPaths).toEqual(['.gitignore', 'src/untracked.ts']);
    expect(diff.changedLines.get('src/staged.ts')).toEqual([[1, 2]]);
    expect(diff.changedLines.get('src/untracked.ts')).toEqual([[1, 3]]);
  });

  it('supports explicit files (skipping git diff), normalizes relative/Windows paths, and rejects outside-root or escaping paths', async () => {
    const outer = tmp();
    const repo = path.join(outer, 'repo');
    const outsideFile = path.join(outer, 'secret.ts');
    mkdirSync(repo, { recursive: true });
    writeFileSync(outsideFile, 'export const secret = 1;\n');

    initRepo(repo);
    writeTree(repo, {
      'src/target.ts': 'one\ntwo\nthree\n',
      'src/dirty.ts': 'base\n',
    });
    const head = commitAll(repo, 'init');
    // Modify another tracked file; explicit files must skip git diff and NOT include dirty.ts.
    writeTree(repo, { 'src/dirty.ts': 'modified\n' });

    const subCwd = path.join(repo, 'src');
    const explicitPath = process.platform === 'win32' ? '.\\target.ts' : 'target.ts';
    const diff = await discoverCheckDiff({
      cwd: subCwd,
      env: GIT_TEST_ENV,
      files: [explicitPath],
    });

    expect(diff.root).toBe(repo);
    expect(diff.explicitFiles).toBe(true);
    expect(diff.baseRevision).toBeNull();
    expect(diff.empty).toBe(false);
    expect(diff.changes).toEqual([{ status: 'M', path: 'src/target.ts', from: null }]);
    expect(diff.changedLines.get('src/target.ts')).toEqual([[1, 3]]);
    expect(diff.changedLines.has('src/dirty.ts')).toBe(false);
    expect(diff.untrackedPaths).toEqual([]);

    // Explicit files WITH --base inside a git repo resolves baseRevision so guard can run,
    // and classifies untracked explicit files as status 'A' in changes & untrackedPaths.
    writeTree(repo, { 'src/brand-new.ts': 'a\nb\n' });
    const withBase = await discoverCheckDiff({
      cwd: repo,
      env: GIT_TEST_ENV,
      base: 'HEAD',
      files: ['src/target.ts', 'src/brand-new.ts'],
    });
    expect(withBase.explicitFiles).toBe(true);
    expect(withBase.baseRevision).toBe(head);
    expect(withBase.untrackedPaths).toEqual(['src/brand-new.ts']);
    expect(withBase.changes).toEqual([
      { status: 'A', path: 'src/brand-new.ts', from: null },
      { status: 'M', path: 'src/target.ts', from: null },
    ]);
    expect(withBase.changedLines.get('src/brand-new.ts')).toEqual([[1, 2]]);

    // Reject path traversal and absolute path outside root
    await expect(
      discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV, files: ['../secret.ts'] }),
    ).rejects.toSatisfy((err) => {
      expectUsageError(err);
      return true;
    });
    await expect(
      discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV, files: [outsideFile] }),
    ).rejects.toSatisfy((err) => {
      expectUsageError(err);
      return true;
    });
    // Reject missing explicit file
    await expect(
      discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV, files: ['src/does-not-exist.ts'] }),
    ).rejects.toSatisfy((err) => {
      expectUsageError(err);
      return true;
    });
  });

  it.skipIf(!canCreateJunctions())(
    'rejects explicit files reached through a directory junction escaping root',
    async () => {
      const outer = tmp();
      const repo = path.join(outer, 'repo');
      const outsideDir = path.join(outer, 'outside-dir');
      mkdirSync(repo, { recursive: true });
      mkdirSync(outsideDir, { recursive: true });
      writeFileSync(path.join(outsideDir, 'leak.ts'), 'leak\n');
      initRepo(repo);
      writeTree(repo, { 'a.ts': 'a\n' });
      commitAll(repo, 'init');

      const junctionPath = path.join(repo, 'escape-dir');
      symlinkSync(outsideDir, junctionPath, 'junction');

      await expect(
        discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV, files: ['escape-dir/leak.ts'] }),
      ).rejects.toSatisfy((err) => {
        expectUsageError(err);
        return true;
      });
      rmSync(junctionPath, { recursive: true, force: true });
    },
  );

  it.skipIf(!canCreateFileSymlinks())(
    'rejects explicit file symlinks escaping root and excludes untracked symlinks',
    async () => {
      const outer = tmp();
      const repo = path.join(outer, 'repo');
      mkdirSync(repo, { recursive: true });
      const outside = path.join(outer, 'outside.ts');
      writeFileSync(outside, 'secret\n');

      initRepo(repo);
      writeTree(repo, { 'a.ts': 'a\n' });
      commitAll(repo, 'init');

      symlinkSync(outside, path.join(repo, 'bad-link.ts'), 'file');

      await expect(
        discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV, files: ['bad-link.ts'] }),
      ).rejects.toSatisfy((err) => {
        expectUsageError(err);
        return true;
      });

      const diff = await discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV });
      expect(diff.empty).toBe(true);
      expect(diff.untrackedPaths).toEqual([]);
    },
  );

  it('allows explicit files in a non-git directory and rejects non-git directory without explicit files', async () => {
    const dir = tmp();
    writeTree(dir, { 'hello.ts': 'console.log(1);\n' });

    await expect(discoverCheckDiff({ cwd: dir, env: GIT_TEST_ENV })).rejects.toSatisfy((err) => {
      expectUsageError(err);
      return true;
    });

    const explicit = await discoverCheckDiff({
      cwd: dir,
      env: GIT_TEST_ENV,
      files: ['hello.ts', './hello.ts'],
    });
    expect(explicit.root).toBe(dir);
    expect(explicit.git).toBeNull();
    expect(explicit.baseRevision).toBeNull();
    expect(explicit.explicitFiles).toBe(true);
    expect(explicit.empty).toBe(false);
    expect(explicit.changes).toEqual([{ status: 'M', path: 'hello.ts', from: null }]);
    expect(explicit.changedLines.get('hello.ts')).toEqual([[1, 1]]);

    await expect(
      discoverCheckDiff({ cwd: dir, env: GIT_TEST_ENV, base: 'main', files: ['hello.ts'] }),
    ).rejects.toSatisfy((err) => {
      expectUsageError(err);
      return true;
    });
  });

  it('caps analyzed files deterministically at MAX_CHECK_FILES (100) and reports truncatedCount', async () => {
    expect(MAX_CHECK_FILES).toBe(100);
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, { 'README.md': 'init\n' });
    commitAll(repo, 'init');

    const files: Record<string, string> = {
      'qualor.yml': 'version: 1\n',
    };
    for (let i = 0; i < 115; i++) {
      const name = `src/f-${String(i).padStart(3, '0')}.ts`;
      files[name] = `export const v${i} = ${i};\n`;
    }
    for (let i = 0; i < 10; i++) {
      files[`assets/doc-${i}.txt`] = `asset ${i}\n`;
    }
    writeTree(repo, files);

    const diff = await discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV });

    expect(diff.empty).toBe(false);
    expect(diff.changes).toHaveLength(100);
    expect(diff.changedLines.size).toBe(100);
    expect(diff.untrackedPaths).toHaveLength(100);
    expect(diff.truncatedCount).toBe(26);
    // Config files (qualor.yml) and source files are preferred over plain text assets and sorted deterministically.
    expect(diff.changes[0]?.path).toBe('qualor.yml');
    expect(diff.changes.slice(1).every((c) => c.path.endsWith('.ts'))).toBe(true);
    expect(diff.changes[1]?.path).toBe('src/f-000.ts');
    expect(diff.changes[99]?.path).toBe('src/f-098.ts');
  });
});

describe('discoverCheckDiff (lstat symlink guard)', () => {
  beforeEach(() => {
    vi.resetModules();
  });
  afterEach(() => {
    vi.doUnmock('node:fs');
    vi.resetModules();
  });

  it('rejects an explicit file whose segment reports isSymbolicLink even when OS symlink creation is unavailable', async () => {
    const dir = tmp();
    writeTree(dir, { 'sub/link.ts': 'export const x = 1;\n' });

    vi.doMock('node:fs', async (importOriginal) => {
      const actual = await importOriginal<typeof NodeFs>();
      return {
        ...actual,
        lstatSync: (p: PathLike) => {
          if (String(p).endsWith('link.ts')) {
            return {
              isSymbolicLink: () => true,
              isFile: () => false,
            } as unknown as Stats;
          }
          return actual.lstatSync(p);
        },
      };
    });

    const stubbedErrors = await import('../errors');
    const stubbed = await import('./diff');
    await expect(
      stubbed.discoverCheckDiff({ cwd: dir, env: GIT_TEST_ENV, files: ['sub/link.ts'] }),
    ).rejects.toSatisfy((err) => {
      expect(err).toBeInstanceOf(stubbedErrors.CliError);
      expect((err as { exitCode: number }).exitCode).toBe(EXIT.USAGE);
      return true;
    });
  });

  it('excludes untracked files whose lstat reports isSymbolicLink', async () => {
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, { 'a.ts': 'export const a = 1;\n' });
    commitAll(repo, 'init');
    writeTree(repo, { 'untracked-link.ts': 'export const x = 1;\n' });

    vi.doMock('node:fs', async (importOriginal) => {
      const actual = await importOriginal<typeof NodeFs>();
      return {
        ...actual,
        lstatSync: (p: PathLike) => {
          if (String(p).endsWith('untracked-link.ts')) {
            return {
              isSymbolicLink: () => true,
              isFile: () => false,
            } as unknown as Stats;
          }
          return actual.lstatSync(p);
        },
      };
    });

    const stubbed = await import('./diff');
    const diff = await stubbed.discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV });
    expect(diff.empty).toBe(true);
    expect(diff.untrackedPaths).toEqual([]);
  });
});
