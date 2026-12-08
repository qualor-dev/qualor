import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { commitAll, gitSync, initRepo, GIT_TEST_ENV } from '../../test/git';
import { useTempDirs, writeTree } from '../../test/tmp';
import { createGit } from '../git/git';
import {
  addedAtHead,
  mapBaseLine,
  readGuardChanges,
  readTextsAt,
  readWorkingText,
  regularFilesAt,
  removalHunks,
  removedAtBase,
} from './git';
import { GUARD_MAX_FILE_BYTES, NO_TEXT } from './types';

const tmp = useTempDirs();

function repoWithRoot(sub: string, files: Record<string, string | Uint8Array>) {
  const repo = tmp();
  initRepo(repo);
  writeTree(repo, files);
  const base = commitAll(repo, 'base');
  const root = sub === '' ? repo : path.join(repo, sub);
  return { repo, root, base, git: createGit(root, GIT_TEST_ENV) };
}

const lines = (n: number, tag = 'x') =>
  Array.from({ length: n }, (_, i) => `line ${i + 1} ${tag}`).join('\n') + '\n';

describe('readGuardChanges', () => {
  it('lists added, modified, deleted and renamed files against the base, relative to the scan root', async () => {
    const { repo, base, git } = repoWithRoot('app', {
      'app/a.test.ts': lines(30),
      'app/mod.ts': 'one\n',
      'app/gone.ts': 'bye\n',
      'outside.ts': 'out\n',
    });
    writeTree(repo, {
      'app/b.test.ts': lines(30).replace('line 3 x', 'line 3 edited'),
      'app/mod.ts': 'two\n',
      'app/new.ts': 'new\n',
      'outside.ts': 'changed\n',
    });
    gitSync(repo, 'rm', '-q', 'app/a.test.ts', 'app/gone.ts');
    gitSync(repo, 'add', 'app/b.test.ts', 'app/mod.ts', 'app/new.ts', 'outside.ts');

    const expected = [
      { status: 'R', path: 'b.test.ts', from: 'a.test.ts' },
      { status: 'D', path: 'gone.ts', from: null },
      { status: 'M', path: 'mod.ts', from: null },
      { status: 'A', path: 'new.ts', from: null },
    ];
    const byPath = (a: { path: string }, b: { path: string }) => a.path.localeCompare(b.path);
    expect((await readGuardChanges(git, base, null)).sort(byPath)).toEqual(expected);

    const head = commitAll(repo, 'head');
    expect((await readGuardChanges(git, base, head)).sort(byPath)).toEqual(expected);
  });

  it('keeps a type change: a file replaced by a symbolic link or a submodule is T', async () => {
    const { repo, base, git } = repoWithRoot('', {
      'a.spec.ts': 'it("x", () => {});\n',
      'b.spec.ts': 'it("y", () => {});\n',
      'c.ts': 'c\n',
    });
    const blob = gitSync(repo, 'rev-parse', ':c.ts');
    gitSync(repo, 'update-index', '--cacheinfo', `120000,${blob},a.spec.ts`);
    gitSync(repo, 'update-index', '--cacheinfo', `160000,${'1'.repeat(40)},b.spec.ts`);
    gitSync(repo, 'commit', '-q', '-m', 'link and submodule');
    const head = gitSync(repo, 'rev-parse', 'HEAD');
    expect(await readGuardChanges(git, base, head)).toEqual([
      { status: 'T', path: 'a.spec.ts', from: null, headRegular: false },
      { status: 'T', path: 'b.spec.ts', from: null, headRegular: false },
    ]);
  });

  it("marks whether a type change's head is a regular file", async () => {
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, { 'c.ts': 'c\n', 'plain.ts': 'p\n', 'm.ts': 'm\n' });
    gitSync(repo, 'add', 'c.ts', 'plain.ts', 'm.ts');
    const cBlob = gitSync(repo, 'rev-parse', ':c.ts');
    gitSync(repo, 'update-index', '--add', '--cacheinfo', `120000,${cBlob},was-link.ts`);
    gitSync(repo, 'commit', '-q', '-m', 'base');
    const base = gitSync(repo, 'rev-parse', 'HEAD');
    // link -> regular file, regular file -> link, regular file -> submodule, plus a plain edit.
    gitSync(repo, 'rm', '-q', '--cached', 'was-link.ts');
    gitSync(repo, 'update-index', '--add', '--cacheinfo', `100644,${cBlob},was-link.ts`);
    gitSync(repo, 'update-index', '--cacheinfo', `120000,${cBlob},plain.ts`);
    gitSync(repo, 'update-index', '--cacheinfo', `160000,${'1'.repeat(40)},m.ts`);
    writeTree(repo, { 'c.ts': 'changed\n' });
    gitSync(repo, 'add', 'c.ts');
    gitSync(repo, 'commit', '-q', '-m', 'head');
    const head = gitSync(repo, 'rev-parse', 'HEAD');
    const git = createGit(repo, GIT_TEST_ENV);
    const byPath = (a: { path: string }, b: { path: string }) => a.path.localeCompare(b.path);
    expect((await readGuardChanges(git, base, head)).sort(byPath)).toEqual([
      { status: 'M', path: 'c.ts', from: null },
      { status: 'T', path: 'm.ts', from: null, headRegular: false },
      { status: 'T', path: 'plain.ts', from: null, headRegular: false },
      { status: 'T', path: 'was-link.ts', from: null, headRegular: true },
    ]);
  });
});

describe('readTextsAt', () => {
  it('reads blobs at a revision and marks binary, non-UTF-8 and missing paths', async () => {
    const { base, git } = repoWithRoot('', {
      'ok.ts': 'a\r\nb\rc\n',
      'bom.ts': '﻿hello\n',
      'bin.dat': Buffer.from([1, 2, 0, 3]),
      'latin.txt': Buffer.from([0x63, 0x61, 0x66, 0xe9]),
    });
    const got = await readTextsAt(git, base, [
      'ok.ts',
      'bom.ts',
      'bin.dat',
      'latin.txt',
      'nope.ts',
    ]);
    expect(Object.fromEntries(got)).toEqual({
      'ok.ts': { text: 'a\nb\nc\n' },
      'bom.ts': { text: 'hello\n' },
      'bin.dat': NO_TEXT.binary,
      'latin.txt': NO_TEXT.not_utf8,
      'nope.ts': NO_TEXT.missing,
    });
  });
});

describe('readWorkingText', () => {
  it('strips a BOM and turns CRLF into LF', () => {
    const root = tmp();
    writeTree(root, {
      'a.ts': Buffer.from('﻿x\r\ny\rz\n', 'utf8'),
      'bin.dat': Buffer.from([0, 1]),
      'latin.txt': Buffer.from([0xe9]),
    });
    expect(readWorkingText(root, 'a.ts')).toEqual({ text: 'x\ny\nz\n' });
    expect(readWorkingText(root, 'bin.dat')).toBe(NO_TEXT.binary);
    expect(readWorkingText(root, 'latin.txt')).toBe(NO_TEXT.not_utf8);
    expect(readWorkingText(root, 'nope.ts')).toBe(NO_TEXT.missing);
  });
});

describe('a file whose whole text is the name of a reason', () => {
  // The readers once returned the reason as a string, which such a file's text equalled.
  it('reads as that text from both readers', async () => {
    const words = {
      'a.txt': 'binary',
      'b.txt': 'missing',
      'c.txt': 'too_large',
      'd.txt': 'not_utf8',
    };
    const { repo, base, git } = repoWithRoot('', words);
    const paths = Object.keys(words);
    const read = Object.fromEntries(Object.entries(words).map(([p, word]) => [p, { text: word }]));
    expect(Object.fromEntries(await readTextsAt(git, base, paths))).toEqual(read);
    expect(Object.fromEntries(paths.map((p) => [p, readWorkingText(repo, p)]))).toEqual(read);
  });
});

describe('regularFilesAt', () => {
  it('lists regular files only, at a commit and in the working tree', async () => {
    const { repo, git } = repoWithRoot('app', {
      'app/a.ts': 'a\n',
      'app/run.sh': 'echo\n',
      'app/sub/b.ts': 'b\n',
      'other.ts': 'o\n',
    });
    gitSync(repo, 'update-index', '--chmod=+x', 'app/run.sh');
    const blob = gitSync(repo, 'rev-parse', ':app/a.ts');
    gitSync(repo, 'update-index', '--add', '--cacheinfo', `120000,${blob},app/link.ts`);
    gitSync(repo, 'update-index', '--add', '--cacheinfo', `160000,${'1'.repeat(40)},app/submodule`);
    // The index as staged: `git add -A` would drop the entries the work tree lacks and, where git
    // tracks file modes (Linux), undo the chmod.
    gitSync(repo, 'commit', '-q', '-m', 'more');
    const head = gitSync(repo, 'rev-parse', 'HEAD');
    const expected = ['a.ts', 'run.sh', 'sub/b.ts'];
    expect((await regularFilesAt(git, head)).sort()).toEqual(expected);
    expect((await regularFilesAt(git, null)).sort()).toEqual(expected);
  });
});

describe('a file over 2 MiB on either side reads as too_large', () => {
  it('returns too_large from both readers', async () => {
    const big = 'a'.repeat(GUARD_MAX_FILE_BYTES + 1);
    const { repo, base, git } = repoWithRoot('', { 'big.ts': big, 'small.ts': 'x\n' });
    const got = await readTextsAt(git, base, ['big.ts', 'small.ts']);
    expect(got.get('big.ts')).toBe(NO_TEXT.too_large);
    expect(got.get('small.ts')).toEqual({ text: 'x\n' });
    expect(readWorkingText(repo, 'big.ts')).toBe(NO_TEXT.too_large);
    expect(readWorkingText(repo, 'small.ts')).toEqual({ text: 'x\n' });
  });
});

describe('removalHunks', () => {
  it('keeps the hunk headers per file, in a subfolder scan root', async () => {
    const { repo, base, git } = repoWithRoot('app', {
      'app/a.ts': lines(20),
      'other/a.ts': lines(20),
    });
    writeTree(repo, {
      'app/a.ts': lines(20).replace('line 5 x\nline 6 x\n', ''),
      'other/a.ts': 'changed\n',
    });
    const hunks = await removalHunks(git, base, null, ['a.ts']);
    expect([...hunks.keys()]).toEqual(['a.ts']);
    expect(hunks.get('a.ts')).toEqual([{ oldStart: 5, oldCount: 2, newStart: 4, newCount: 0 }]);
  });

  it('keys a renamed and edited file by its head path', async () => {
    const { repo, base, git } = repoWithRoot('', { 'a.test.ts': lines(30) });
    gitSync(repo, 'mv', 'a.test.ts', 'b.test.ts');
    writeTree(repo, { 'b.test.ts': lines(30).replace('line 10 x\n', '') });
    gitSync(repo, 'add', 'b.test.ts');
    const hunks = await removalHunks(git, base, null, ['a.test.ts', 'b.test.ts']);
    expect([...hunks.keys()]).toEqual(['b.test.ts']);
    expect(hunks.get('b.test.ts')).toEqual([
      { oldStart: 10, oldCount: 1, newStart: 9, newCount: 0 },
    ]);
  });

  it('describes only the removal when the line endings flip from CRLF to LF', async () => {
    const { repo, base, git } = repoWithRoot('', {
      'a.ts': lines(20).replace(/\n/g, '\r\n'),
    });
    writeTree(repo, { 'a.ts': lines(20).replace('line 8 x\nline 9 x\n', '') });
    const head = commitAll(repo, 'head');
    const hunks = await removalHunks(git, base, head, ['a.ts']);
    expect(hunks.get('a.ts')).toEqual([{ oldStart: 8, oldCount: 2, newStart: 7, newCount: 0 }]);
    expect(mapBaseLine(hunks.get('a.ts') ?? [], 15)).toBe(13);
  });

  it('matches paths literally, not as pathspecs', async () => {
    const { repo, base, git } = repoWithRoot('', {
      'src/[id].test.ts': lines(10),
      'src/i.test.ts': lines(10),
    });
    writeTree(repo, {
      'src/[id].test.ts': lines(10).replace('line 2 x\n', ''),
      'src/i.test.ts': lines(10).replace('line 3 x\n', ''),
    });
    const head = commitAll(repo, 'head');
    const hunks = await removalHunks(git, base, head, ['src/[id].test.ts']);
    expect([...hunks.keys()]).toEqual(['src/[id].test.ts']);
    const texts = await readTextsAt(git, base, ['src/[id].test.ts']);
    expect([...texts.keys()]).toEqual(['src/[id].test.ts']);
    expect(texts.get('src/[id].test.ts')).toEqual({ text: lines(10) });
    const glob = await readTextsAt(git, base, ['src/[i]d.test.ts']);
    expect(glob.get('src/[i]d.test.ts')).toBe(NO_TEXT.missing);
  });

  it('works against a head commit', async () => {
    const { repo, base, git } = repoWithRoot('', { 'a.ts': lines(10) });
    writeTree(repo, { 'a.ts': lines(10).replace('line 2 x\n', 'two\n') });
    const head = commitAll(repo, 'head');
    const hunks = await removalHunks(git, base, head, ['a.ts']);
    expect(hunks.get('a.ts')).toEqual([{ oldStart: 2, oldCount: 1, newStart: 2, newCount: 1 }]);
  });
});

describe('mapBaseLine', () => {
  it('maps lines before, inside and after removal hunks', () => {
    const h = [{ oldStart: 10, oldCount: 5, newStart: 9, newCount: 0 }];
    expect(mapBaseLine(h, 3)).toBe(3);
    expect(mapBaseLine(h, 12)).toBe(9);
    expect(mapBaseLine(h, 20)).toBe(15);
  });

  it('adds up the shifts of earlier hunks and never returns less than 1', () => {
    const h = [
      { oldStart: 2, oldCount: 1, newStart: 2, newCount: 3 },
      { oldStart: 10, oldCount: 2, newStart: 11, newCount: 0 },
    ];
    expect(mapBaseLine(h, 5)).toBe(7);
    expect(mapBaseLine(h, 30)).toBe(30);
    expect(mapBaseLine([{ oldStart: 1, oldCount: 2, newStart: 0, newCount: 0 }], 1)).toBe(1);
  });
});

describe('addedAtHead', () => {
  it('tells the head lines inside the new lines of a hunk; a removal adds none', () => {
    const h = [
      { oldStart: 2, oldCount: 1, newStart: 2, newCount: 3 },
      { oldStart: 10, oldCount: 2, newStart: 11, newCount: 0 },
    ];
    expect([1, 2, 4, 5, 11, 12].map((line) => addedAtHead(h, line))).toEqual([
      false,
      true,
      true,
      false,
      false,
      false,
    ]);
  });
});

describe('removedAtBase', () => {
  it('tells the base lines inside the old lines of a hunk; an insertion removes none', () => {
    const h = [
      { oldStart: 2, oldCount: 2, newStart: 2, newCount: 1 },
      { oldStart: 10, oldCount: 0, newStart: 9, newCount: 2 },
    ];
    expect([1, 2, 3, 4, 10, 11].map((line) => removedAtBase(h, line))).toEqual([
      false,
      true,
      true,
      false,
      false,
      false,
    ]);
  });
});
