import type * as ChildProcess from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseConfig } from '@qualor/shared';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { useTempDirs } from '../../test/tmp';
import type { ScopeFile } from '../discovery/discover';
import { silentLogger } from '../log';
import { createGoAnalyzer } from './golang';
import { blockedReason } from './process';
import { ruffAnalyzer } from './ruff';
import { runAnalyzers } from './runner';
import type { Analyzer } from './types';

/**
 * While `blocked.code` is set, spawn throws at once with it: EUNKNOWN is what Windows gives for a
 * program Smart App Control refuses.
 */
const blocked = vi.hoisted(() => ({ code: null as string | null }));
vi.mock('node:child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof ChildProcess>();
  return {
    ...actual,
    spawn: ((...args: Parameters<typeof actual.spawn>) => {
      if (blocked.code !== null) {
        throw Object.assign(new Error(`${blocked.code}: uv_spawn`), { code: blocked.code });
      }
      return actual.spawn(...args);
    }) as typeof actual.spawn,
  };
});

const tmp = useTempDirs();
const PLATFORM = Object.getOwnPropertyDescriptor(process, 'platform');

/** Runs `fn` as on Windows: a program is only ever named as blocked there. */
async function onWindows<T>(fn: () => Promise<T>): Promise<T> {
  Object.defineProperty(process, 'platform', { ...PLATFORM, value: 'win32' });
  try {
    return await fn();
  } finally {
    if (PLATFORM !== undefined) Object.defineProperty(process, 'platform', PLATFORM);
  }
}

afterEach(() => {
  blocked.code = null;
});

/** A repository with one file, and empty stand-ins for the programs, outside it. */
function setup(file: string, language: ScopeFile['language'], programs: string[]) {
  const root = tmp('qualor-blocked-repo-');
  const abs = path.join(root, file);
  mkdirSync(path.dirname(abs), { recursive: true });
  writeFileSync(abs, '\n');
  const bin = tmp('qualor-blocked-bin-');
  const paths = new Map(programs.map((name) => [name, path.join(bin, `${name}.exe`)]));
  for (const p of paths.values()) writeFileSync(p, '');
  const scope: ScopeFile[] = [
    { path: file, absPath: abs, language, grammar: null, kind: 'main', size: 1 },
  ];
  return { root, scope, paths };
}

async function run(
  analyzer: Analyzer,
  s: ReturnType<typeof setup>,
  o: { env?: Record<string, string>; code?: string } = {},
) {
  blocked.code = o.code ?? 'EUNKNOWN';
  const [capture] = await onWindows(() =>
    runAnalyzers([analyzer], {
      root: s.root,
      config: parseConfig({ version: 1 }),
      files: s.scope,
      log: silentLogger,
      env: { ...process.env, ...o.env },
      resolveBinary: (name) => s.paths.get(name) ?? null,
    }),
  );
  return capture;
}

describe('a version probe that could not start', () => {
  it('names the program Windows blocked, for Ruff', async () => {
    const s = setup('app/a.py', 'python', ['ruff']);
    expect(await run(ruffAnalyzer, s)).toMatchObject({
      status: 'skipped',
      reason: blockedReason(s.paths.get('ruff') ?? ''),
    });
  });

  it('names go, for staticcheck', async () => {
    const s = setup('main.go', 'go', ['node', 'go', 'staticcheck']);
    const goDir = tmp('qualor-blocked-go-');
    writeFileSync(path.join(goDir, 'run.mjs'), '');
    const capture = await run(createGoAnalyzer('staticcheck'), s, {
      env: { QUALOR_GO_DIR: goDir },
    });
    expect(capture).toMatchObject({
      status: 'skipped',
      reason: blockedReason(s.paths.get('go') ?? ''),
    });
  });

  it('says it could not start for another spawn failure', async () => {
    const s = setup('app/a.py', 'python', ['ruff']);
    expect(await run(ruffAnalyzer, s, { code: 'EACCES' })).toMatchObject({
      status: 'skipped',
      reason: 'could not start',
    });
  });
});
