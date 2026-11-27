import { mkdirSync, readdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseConfig, type QualorConfig } from '@qualor/shared';
import { describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';
import { FIXTURES_DIR } from '../../test/fixtures';
import { canCreateFileSymlinks } from '../../test/symlinks';
import { useTempDirs, writeTree } from '../../test/tmp';
import { silentLogger } from '../log';
import { Warnings } from '../warnings';
import { discoverFiles, scopeOne, type ScopeOneResult } from './discover';

const tmp = useTempDirs();

function filesBelow(root: string, rel = ''): string[] {
  const out: string[] = [];
  for (const e of readdirSync(path.join(root, rel), { withFileTypes: true })) {
    const next = rel === '' ? e.name : `${rel}/${e.name}`;
    if (e.isDirectory()) out.push(...filesBelow(root, next));
    else if (e.isFile()) out.push(next);
  }
  return out;
}

/** Every file on disk through scopeOne against discoverFiles' answer for the same tree. */
function expectAgreement(root: string, config: QualorConfig): number {
  const discovered = new Map(
    discoverFiles({ root, config, warnings: new Warnings(), log: silentLogger }).map((f) => [
      f.path,
      f,
    ]),
  );
  const inScope = new Set<string>();
  for (const rel of filesBelow(root)) {
    const content = readFileSync(path.join(root, rel));
    const r = scopeOne({ root, relPath: rel, config, content, log: silentLogger });
    if (!r.inScope) continue;
    inScope.add(rel);
    const d = discovered.get(r.file.path);
    expect(d, rel).toBeDefined();
    expect(r.file.kind, rel).toBe(d?.kind);
    // resolveCHeaders needs the whole tree: a header keeps detectLanguage's language and grammar.
    if (!rel.endsWith('.h')) {
      expect(r.file.language, rel).toBe(d?.language);
      expect(r.file.grammar, rel).toBe(d?.grammar);
    }
  }
  expect([...inScope].sort()).toEqual([...discovered.keys()].sort());
  return inScope.size;
}

function one(root: string, relPath: string, config: QualorConfig, content = ''): ScopeOneResult {
  return scopeOne({ root, relPath, config, content: Buffer.from(content), log: silentLogger });
}

describe('scopeOne', () => {
  it('agrees with discoverFiles on every file of every fixture', () => {
    let checked = 0;
    for (const e of readdirSync(FIXTURES_DIR, { withFileTypes: true })) {
      const dir = path.join(FIXTURES_DIR, e.name);
      if (!e.isDirectory()) continue;
      let text: string;
      try {
        text = readFileSync(path.join(dir, 'qualor.yml'), 'utf8');
      } catch {
        continue;
      }
      checked += expectAgreement(dir, parseConfig(parseYaml(text)));
    }
    expect(checked).toBeGreaterThan(20);
  });

  it('agrees with discoverFiles on a tree with nested .gitignore files, a nested repository, built-in and configured excludes, test globs and a binary file', () => {
    const root = tmp();
    writeTree(root, {
      'src/a.ts': 'export const a = 1;\n',
      'src/a.test.ts': 'export {};\n',
      'src/Main.java': 'class Main {}\n',
      'src/test/java/MainTest.java': 'class MainTest {}\n',
      'src/legacy.spec.ts': 'export {};\n',
      'README.md': '# app\n',
      'node_modules/x/index.js': 'x\n',
      'dist/out.js': 'x\n',
      'app.min.js': 'x\n',
      '.hidden/h.ts': 'x\n',
      '.gitignore': 'ignored/\n',
      'ignored/i.ts': 'x\n',
      'src/.gitignore': '*.gen.ts\n!keep.gen.ts\n',
      'src/x.gen.ts': 'x\n',
      'src/keep.gen.ts': 'x\n',
      'generated/g.ts': 'x\n',
      'src/bin.dat': new Uint8Array([1, 2, 0, 3]),
      'sub/.git': 'gitdir: ../elsewhere\n',
      'sub/n.ts': 'x\n',
      'sub/deeper/m.ts': 'x\n',
    });
    const config = parseConfig({
      version: 1,
      sources: {
        include: ['src/**', 'sub/**', 'ignored/**', 'dist/**', 'generated/**'],
        exclude: ['generated/**'],
      },
      tests: { exclude: ['**/legacy.spec.ts'] },
    });
    expect(expectAgreement(root, config)).toBeGreaterThan(3);
    expect(one(root, 'sub/deeper/m.ts', config)).toEqual({
      inScope: false,
      reason: 'nested-repository',
    });
    expect(one(root, 'ignored/i.ts', config)).toEqual({ inScope: false, reason: 'ignored' });
    expect(one(root, 'src/x.gen.ts', config)).toEqual({ inScope: false, reason: 'ignored' });
    expect(one(root, 'dist/out.js', config)).toEqual({ inScope: false, reason: 'excluded' });
    expect(one(root, 'README.md', config)).toEqual({ inScope: false, reason: 'not-included' });
    expect(one(root, 'src/a.test.ts', config)).toMatchObject({
      inScope: true,
      file: { kind: 'test', language: 'typescript' },
    });
  });

  it('refuses a path through a directory junction or symbolic link', () => {
    const root = tmp();
    const outside = tmp();
    writeTree(root, { 'real/a.ts': 'x\n' });
    writeTree(outside, { 'o.ts': 'x\n' });
    symlinkSync(outside, path.join(root, 'linked'), 'junction');
    const config = parseConfig({ version: 1 });
    expect(one(root, 'linked/o.ts', config)).toEqual({ inScope: false, reason: 'symlink' });
    expect(one(root, 'real/a.ts', config).inScope).toBe(true);
  });

  it.skipIf(!canCreateFileSymlinks())('refuses a file that is a symbolic link', () => {
    const root = tmp();
    const outside = tmp();
    writeTree(outside, { 'o.ts': 'x\n' });
    symlinkSync(path.join(outside, 'o.ts'), path.join(root, 'link.ts'), 'file');
    expect(one(root, 'link.ts', parseConfig({ version: 1 }))).toEqual({
      inScope: false,
      reason: 'symlink',
    });
  });

  it('treats a NUL byte in the first 8 KiB as binary, and one after it as text', () => {
    const root = tmp();
    const config = parseConfig({ version: 1 });
    const early = Buffer.alloc(9000, 0x61);
    early[8191] = 0;
    const late = Buffer.alloc(9000, 0x61);
    late[8192] = 0;
    const at = (content: Buffer) =>
      scopeOne({ root, relPath: 'a.ts', config, content, log: silentLogger });
    expect(at(early)).toEqual({ inScope: false, reason: 'binary' });
    expect(at(late).inScope).toBe(true);
  });

  it('refuses ../, absolute and empty paths with reason path', () => {
    const root = tmp();
    const config = parseConfig({ version: 1 });
    for (const p of ['../a.ts', 'src/../../a.ts', '/etc/a.ts', 'C:/a.ts', '']) {
      expect(one(root, p, config), p).toEqual({ inScope: false, reason: 'path' });
    }
  });

  it('refuses backslash, dot, empty and trailing-slash paths, also through a junction or onto a directory', () => {
    const root = tmp();
    const outside = tmp();
    writeTree(root, { 'src/a.ts': 'x\n', 'rep/.git': 'gitdir: x\n', 'rep/n.ts': 'x\n' });
    writeTree(outside, { 'o.ts': 'x\n' });
    symlinkSync(outside, path.join(root, 'linked'), 'junction');
    const config = parseConfig({ version: 1 });
    const bad = [
      'src\\a.ts',
      'linked\\o.ts',
      'rep\\n.ts',
      'src/../src/a.ts',
      'src//a.ts',
      './src/a.ts',
      'src/./a.ts',
      'src/',
      'src/a.ts/',
      '/src/a.ts',
      'src',
    ];
    for (const p of bad) {
      const r = one(root, p, config);
      expect(r, p).toEqual({ inScope: false, reason: 'path' });
    }
    expect(one(root, 'linked/o.ts', config)).toEqual({ inScope: false, reason: 'symlink' });
  });

  it('accepts a file that is not on disk yet when its directories are in scope', () => {
    const root = tmp();
    mkdirSync(path.join(root, 'src'));
    writeFileSync(path.join(root, '.gitignore'), 'ignored/\n');
    const config = parseConfig({ version: 1 });
    expect(one(root, 'src/new/deep/n.ts', config, 'x')).toMatchObject({
      inScope: true,
      file: { path: 'src/new/deep/n.ts', language: 'typescript', kind: 'main' },
    });
    expect(one(root, 'ignored/new.ts', config, 'x')).toEqual({ inScope: false, reason: 'ignored' });
  });
});
