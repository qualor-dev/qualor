import path from 'node:path';
import { parseConfig } from '@qualor/shared';
import type { Node } from 'web-tree-sitter';
import { describe, expect, it } from 'vitest';
import { useTempDirs, writeTree } from '../../test/tmp';
import type { ScopeFile } from '../discovery/discover';
import { createGit } from '../git/git';
import { silentLogger } from '../log';
import { architectureCapture, importCollector } from './capture';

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
      reason: 'the imports of 1 file could not be read',
    });
  });
});
