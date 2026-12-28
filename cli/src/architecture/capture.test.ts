import path from 'node:path';
import { parseConfig } from '@qualor/shared';
import type { Node } from 'web-tree-sitter';
import { describe, expect, it } from 'vitest';
import { useTempDirs, writeTree } from '../../test/tmp';
import type { ScopeFile } from '../discovery/discover';
import { createGit } from '../git/git';
import { silentLogger } from '../log';
import type { Parsers } from '../parse/grammars';
import { architectureCapture, checkArchitecture, importCollector } from './capture';

const tmp = useTempDirs();

const config = parseConfig({
  version: 1,
  architecture: { layers: { app: 'src/app/**', infra: 'src/infra/**' }, rules: { app: [] } },
});

function fileOf(root: string, file: string): ScopeFile {
  const absPath = path.join(root, file);
  return {
    path: file,
    absPath,
    language: 'typescript',
    grammar: 'typescript',
    kind: 'main',
    size: 1,
  };
}

describe('importCollector', () => {
  it('answers null when the imports of a file cannot be collected, and does not throw', () => {
    const collect = importCollector(config.architecture, silentLogger);
    const broken = {
      get text(): string {
        throw new Error('boom');
      },
    } as unknown as Node;
    expect(collect(fileOf('/', 'src/app/a.ts'), broken)).toBeNull();
    // A layer without a rule: its imports are not read at all.
    expect(collect(fileOf('/', 'src/infra/a.ts'), broken)).toBeUndefined();
  });

  it('answers null for a file that took too long to parse, if the rules check it', () => {
    const collect = importCollector(config.architecture, silentLogger);
    expect(collect(fileOf('/', 'src/app/a.ts'), null)).toBeNull();
    expect(collect(fileOf('/', 'src/infra/a.ts'), null)).toBeUndefined();
  });
});

describe('architectureCapture', () => {
  it('fails the engine alone when the imports of a file could not be collected', async () => {
    const root = path.join(tmp(), 'plain');
    writeTree(root, { 'src/app/a.ts': '' });
    const capture = await architectureCapture({
      config,
      root,
      git: createGit(root, process.env),
      files: [{ file: fileOf(root, 'src/app/a.ts'), imports: null }],
      untracked: false,
      timeLimitMs: 60_000,
      log: silentLogger,
    });
    expect(capture).toMatchObject({
      engineId: 'architecture',
      status: 'failed',
      reason: 'the imports of src/app/a.ts could not be read',
    });
  });
});

describe('checkArchitecture', () => {
  const check = (load: () => Promise<Parsers>, ...paths: string[]) => {
    const root = path.join(tmp(), 'check');
    writeTree(root, Object.fromEntries(paths.map((p) => [p, ''])));
    return checkArchitecture({
      config,
      root,
      git: createGit(root, process.env),
      files: paths.map((p) => fileOf(root, p)),
      untracked: false,
      timeLimitMs: 60_000,
      log: silentLogger,
      signal: new AbortController().signal,
      load,
    });
  };
  const parsers = (parse: Parsers['parse']): Promise<Parsers> =>
    Promise.resolve({ parse, abiVersion: () => 0, delete: () => undefined });

  it('fails when a file takes too long to parse, or the parser breaks', async () => {
    const reason = 'the imports of src/app/a.ts and 1 more file could not be read';
    const files = ['src/app/a.ts', 'src/app/b.ts', 'src/infra/c.ts'];
    expect(await check(() => parsers(() => null), ...files)).toMatchObject({
      status: 'failed',
      required: true,
      reason,
    });
    const broken = () =>
      parsers(() => {
        throw new Error('memory access out of bounds');
      });
    expect(await check(broken, ...files)).toMatchObject({ status: 'failed', reason });
    const missing = () => Promise.reject(new Error('no such file'));
    expect(await check(missing, ...files)).toMatchObject({ status: 'failed', reason });
  });

  it('shows a file name without its control characters', async () => {
    const name = `src/app/a${String.fromCharCode(10, 27)}[31m.ts`;
    const files = [{ file: fileOf('/', name), imports: null }];
    const root = tmp();
    const capture = await architectureCapture({
      config,
      root,
      git: createGit(root, process.env),
      files,
      untracked: false,
      timeLimitMs: 60_000,
      log: silentLogger,
    });
    const codes = [...(capture?.reason ?? '')].map((c) => c.charCodeAt(0));
    expect(codes.filter((code) => code < 32)).toEqual([]);
    expect(capture?.reason).toContain('src/app/a');
  });

  it('needs no parser when no changed file is in a layer with a rule', async () => {
    const never = () => Promise.reject(new Error('not needed'));
    expect(await check(never, 'src/infra/c.ts')).toBeUndefined();
  });
});
