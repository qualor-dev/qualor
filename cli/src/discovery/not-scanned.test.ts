import { mkdirSync, rmSync } from 'node:fs';
import path from 'node:path';
import type { NotScanned, QualorConfigInput } from '@qualor/shared';
import { describe, expect, it } from 'vitest';
import { commitAll, GIT_TEST_ENV, gitSync, initRepo, settingsFor } from '../../test/git';
import { useTempDirs, writeTree } from '../../test/tmp';
import { createGit, type Git } from '../git/git';
import { silentLogger, type Logger } from '../log';
import { Warnings } from '../warnings';
import { discoverFiles } from './discover';
import { findNotScanned, rollUp } from './not-scanned';

const tmp = useTempDirs();

function repoWith(files: Record<string, string | Uint8Array>): string {
  const root = tmp();
  initRepo(root);
  writeTree(root, files);
  commitAll(root, 'init');
  return root;
}

/** What a scan of `root` would report: the real walk decides the scope. */
async function find(
  root: string,
  config: Partial<QualorConfigInput> = {},
  o: { git?: Git; log?: Logger } = {},
): Promise<NotScanned | undefined> {
  const settings = settingsFor(root, config);
  const scope = discoverFiles({
    root,
    config: settings.config,
    warnings: new Warnings(),
    log: silentLogger,
  });
  return findNotScanned({
    git: o.git ?? createGit(root, GIT_TEST_ENV),
    root,
    config: settings.config,
    scanned: new Set(scope.map((f) => f.path)),
    log: o.log ?? silentLogger,
  });
}

const rows = (r: NotScanned | undefined) =>
  r?.entries.map((e) => [
    `${e.path}${e.directory ? '/' : ''}`,
    e.files,
    e.pattern === undefined ? e.reason : `${e.reason} ${e.pattern}`,
  ]);

describe('findNotScanned', () => {
  it('names the built-in exclude or the sources.exclude pattern that left a file out', async () => {
    const root = repoWith({
      'src/a.ts': 'x\n',
      'src/build/one.ts': 'x\n',
      'src/build/deep/two.ts': 'x\n',
      'src/Main.Designer.cs': 'class A {}\n',
      'legacy/old.ts': 'x\n',
    });
    const found = await find(root, { sources: { exclude: ['legacy/**'] } });
    expect(rows(found)).toEqual([
      ['src/build/', 2, 'built-in **/build/**'],
      ['legacy/old.ts', 1, 'config legacy/**'],
      ['src/Main.Designer.cs', 1, 'built-in **/*.Designer.cs'],
    ]);
    expect(found).toMatchObject({ files: 4, binaryFiles: 0 });
  });

  it('attributes the files of a directory named without /** to that pattern', async () => {
    const root = repoWith({ 'a.ts': 'x\n', 'legacy/x/old.ts': 'x\n' });
    expect(rows(await find(root, { sources: { exclude: ['legacy'] } }))).toEqual([
      ['legacy/x/old.ts', 1, 'config legacy'],
    ]);
  });

  it('tells hidden files, files outside sources.include and ignored files apart', async () => {
    const root = repoWith({
      '.github/workflows/ci.yml': 'on: push\n',
      '.npmrc': 'x\n',
      'src/a.ts': 'x\n',
      'src/gen/b.ts': 'x\n',
      'tools/t.ts': 'x\n',
    });
    writeTree(root, { '.gitignore': 'src/gen/\n' });
    expect(rows(await find(root))).toEqual([
      ['.github/workflows/ci.yml', 1, 'hidden'],
      ['.npmrc', 1, 'hidden'],
      ['src/gen/b.ts', 1, 'gitignore'],
    ]);
    expect(rows(await find(root, { sources: { useGitignore: false } }))).toEqual([
      ['.github/workflows/ci.yml', 1, 'hidden'],
      ['.npmrc', 1, 'hidden'],
    ]);
    expect(rows(await find(root, { sources: { include: ['src/**'] } }))).toContainEqual([
      'tools/t.ts',
      1,
      'not-included',
    ]);
  });

  it('lists symbolic links, submodules and files that are not in the checkout', async () => {
    const root = repoWith({ 'a.ts': 'x\n', 'gone/b.ts': 'x\n' });
    const blob = gitSync(root, 'rev-parse', 'HEAD:a.ts');
    const commit = gitSync(root, 'rev-parse', 'HEAD');
    gitSync(root, 'update-index', '--add', '--cacheinfo', `120000,${blob},link.ts`);
    gitSync(root, 'update-index', '--add', '--cacheinfo', `160000,${commit},libs/sub`);
    mkdirSync(path.join(root, 'libs', 'sub'), { recursive: true });
    rmSync(path.join(root, 'gone'), { recursive: true });
    expect(rows(await find(root))).toEqual([
      ['gone/b.ts', 1, 'missing'],
      ['libs/sub', 1, 'submodule'],
      ['link.ts', 1, 'symlink'],
    ]);
  });

  it('only counts binary files', async () => {
    const root = repoWith({ 'a.ts': 'x\n', 'logo.png': new Uint8Array([1, 0, 2]) });
    expect(await find(root)).toEqual({ files: 0, binaryFiles: 1, entries: [] });
  });

  it('leaves out files git does not track, such as node_modules', async () => {
    const root = repoWith({ 'a.ts': 'x\n' });
    writeTree(root, { 'node_modules/x/i.js': 'x\n', 'build/o.js': 'x\n' });
    expect(await find(root)).toEqual({ files: 0, binaryFiles: 0, entries: [] });
  });

  it('reports only the files below the folder the scan runs in, relative to it', async () => {
    const root = repoWith({
      'other/build/x.ts': 'x\n',
      'app/a.ts': 'x\n',
      'app/build/y.ts': 'x\n',
    });
    expect(rows(await find(path.join(root, 'app')))).toEqual([
      ['build/y.ts', 1, 'built-in **/build/**'],
    ]);
  });

  it('knows a scanned file by its NFC path, however git spells it', async () => {
    const root = repoWith({ 'a.ts': 'x\n' });
    const blob = gitSync(root, 'rev-parse', 'HEAD:a.ts');
    const nfd = 'cafe\u0301.ts';
    gitSync(
      root,
      '-c',
      'core.precomposeunicode=false',
      'update-index',
      '--add',
      '--cacheinfo',
      `100644,${blob},${nfd}`,
    );
    const settings = settingsFor(root);
    const found = await findNotScanned({
      git: createGit(root, GIT_TEST_ENV),
      root,
      config: settings.config,
      scanned: new Set(['a.ts', nfd.normalize('NFC')]),
      log: silentLogger,
    });
    expect(found).toEqual({ files: 0, binaryFiles: 0, entries: [] });
  });

  it('keeps the 500 largest rows and counts every file', async () => {
    const files: Record<string, string> = {
      'a.ts': 'x\n',
      'z/build/1.ts': 'x\n',
      'z/build/2.ts': 'x\n',
    };
    for (let i = 0; i < 600; i++) files[`src/f${i}.min.js`] = 'x\n';
    files['src/a.ts'] = 'x\n';
    const found = await find(repoWith(files));
    expect(found?.files).toBe(602);
    expect(found?.entries).toHaveLength(500);
    expect(rows(found)?.[0]).toEqual(['z/', 2, 'built-in **/build/**']);
  });

  it('gives nothing, and does not throw, when git fails', async () => {
    const root = repoWith({ 'a.ts': 'x\n' });
    const failing: Git = () => Promise.resolve({ code: 128, stdout: '', stderr: 'fatal: broken' });
    const spawnError: Git = () => Promise.reject(new Error('spawn git ENOENT'));
    expect(await find(root, {}, { git: failing })).toBeUndefined();
    expect(await find(root, {}, { git: spawnError })).toBeUndefined();
  });

  it('logs the count by reason, and nothing when every file was scanned', async () => {
    const lines: string[] = [];
    const log: Logger = { ...silentLogger, info: (m: string) => void lines.push(m) };
    await find(repoWith({ 'a.ts': 'x\n' }), {}, { log });
    expect(lines).toEqual([]);
    await find(
      repoWith({ 'a.ts': 'x\n', 'build/b.ts': 'x\n', '.npmrc': 'x\n', '.nvmrc': '24\n' }),
      {},
      { log },
    );
    expect(lines).toEqual(['3 committed files not scanned: hidden 2, built-in 1']);
  });
});

describe('rollUp', () => {
  const hidden = { reason: 'hidden' } as const;
  const build = { reason: 'built-in', pattern: '**/build/**' } as const;

  it('makes one row of the topmost directory left out as a whole for one reason', () => {
    const all = ['a.ts', 'x/y/1', 'x/y/2', 'x/z/3'];
    const left = new Map(all.slice(1).map((p) => [p, build]));
    expect(rollUp(all, left)).toEqual([{ path: 'x', directory: true, files: 3, ...build }]);
  });

  it('does not join a directory with a scanned file or with two reasons', () => {
    const all = ['x/1', 'x/2', 'y/1', 'y/2'];
    const left = new Map<
      string,
      Parameters<typeof rollUp>[1] extends ReadonlyMap<string, infer C> ? C : never
    >([
      ['x/1', build],
      ['y/1', build],
      ['y/2', hidden],
    ]);
    expect(rollUp(all, left).map((e) => e.path)).toEqual(['x/1', 'y/1', 'y/2']);
  });

  it('shows the file itself when a directory holds only one', () => {
    expect(rollUp(['a', 'x/y/1'], new Map([['x/y/1', build]]))).toEqual([
      { path: 'x/y/1', directory: false, files: 1, ...build },
    ]);
  });

  it('never makes the repository itself a row', () => {
    const left = new Map([
      ['1', hidden],
      ['2', hidden],
    ]);
    expect(rollUp(['1', '2'], left).map((e) => e.path)).toEqual(['1', '2']);
  });
});
