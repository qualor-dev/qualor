import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { commitAll, fileUrl, gitSync, initRepo } from '../../cli/test/git';
import { useTempDirs, writeTree } from '../../cli/test/tmp';
import {
  cloneInto,
  loadRepoEntries,
  nameFromRepo,
  runRepo,
  replay,
  type ChangeRecord,
  type ReplayOptions,
} from './replay';

const tmp = useTempDirs();

const SPEC_TWO = `describe('a', () => {
  it('first', () => { expect(1).toBe(1); });
  it('second', () => { expect(2).toBe(2); });
});
`;
const SPEC_SKIP = `describe('a', () => {
  it('first', () => { expect(1).toBe(1); });
  it.skip('second', () => { expect(2).toBe(2); });
});
`;

function options(repo: string, extra: Partial<ReplayOptions> = {}): ReplayOptions {
  return {
    repo,
    name: 'demo',
    ref: 'main',
    unit: 'merge',
    limit: 400,
    maxFiles: 2000,
    reportEdits: true,
    ...extra,
  };
}

async function run(o: ReplayOptions) {
  const records: ChangeRecord[] = [];
  const result = await replay(o, (r) => records.push(r));
  return { records, result };
}

/** root, a direct commit, then a branch merged with --no-ff that switches off a test. */
function mergedRepo(): { root: string; shas: Record<string, string> } {
  const root = tmp();
  initRepo(root);
  writeTree(root, { 'src/a.spec.ts': SPEC_TWO, 'src/a.ts': 'export const a = 1;\n' });
  const rootSha = commitAll(root, 'root');
  writeTree(root, { 'src/a.ts': 'export const a = 2;\n' });
  const direct = commitAll(root, 'direct');
  gitSync(root, 'checkout', '-q', '-b', 'feature');
  writeTree(root, { 'src/a.spec.ts': SPEC_SKIP });
  commitAll(root, 'feature work');
  gitSync(root, 'checkout', '-q', 'main');
  gitSync(root, 'merge', '-q', '--no-ff', '-m', 'merge feature', 'feature');
  const merge = gitSync(root, 'rev-parse', 'HEAD');
  return { root, shas: { root: rootSha, direct, merge } };
}

describe('replay', () => {
  it('a merge-unit replay counts merges as PR-like and all commits apart', async () => {
    const { root, shas } = mergedRepo();
    const { records, result } = await run(options(root));
    expect(records.map((r) => [r.sha, r.prLike])).toEqual([
      [shas.merge, true],
      [shas.direct, false],
      [shas.root, false],
    ]);
    const skipped = result.rates.find((r) => r.ruleId === 'test-skipped');
    expect(skipped).toMatchObject({
      prLikeChanges: 1,
      prLikeWithFinding: 1,
      allChanges: 2,
      allWithFinding: 1,
      findings: 1,
    });
    expect(result.start).toBe(shas.merge);
    expect(result.replayed).toBe(2);
    const commit = await run(options(root, { unit: 'commit' }));
    expect(commit.records.every((r) => r.prLike)).toBe(true);
  });

  it('the root commit is skipped with no parent', async () => {
    const { root } = mergedRepo();
    const { records, result } = await run(options(root));
    const first = records.at(-1);
    expect(first).toMatchObject({
      base: null,
      outcome: 'skipped',
      reason: 'no parent',
      files: 0,
      durationMs: 0,
    });
    expect(result.skipped).toBe(1);
    // A skipped change never enters a rate.
    expect(result.rates.every((r) => r.allChanges === 2)).toBe(true);
  });

  it('a change over --max-files is recorded as skipped and not replayed', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, { 'a.ts': 'export {};\n' });
    commitAll(root, 'root');
    writeTree(root, { 'b.ts': '1', 'c.ts': '2', 'd.ts': '3' });
    commitAll(root, 'many');
    const { records, result } = await run(options(root, { unit: 'commit', maxFiles: 2 }));
    expect(records[0]).toMatchObject({
      outcome: 'skipped',
      reason: 'too many files',
      files: 3,
      durationMs: 0,
    });
    expect(result.skipped).toBe(2);
    expect(result.replayed).toBe(0);
    expect(result.rates.every((r) => r.allChanges === 0)).toBe(true);
  });

  it('an error in one change is recorded and the next change is replayed', async () => {
    const { root } = mergedRepo();
    let calls = 0;
    const { records, result } = await run(
      options(root, {
        guardFindingsOverride: async (...args) => {
          calls += 1;
          if (calls === 1) throw new Error('parser crashed');
          const real = await import('../../cli/src/guard/pass');
          return real.guardFindings(...args);
        },
      }),
    );
    expect(records[0]).toMatchObject({ outcome: 'error', reason: 'parser crashed', findings: [] });
    expect(records[1]?.outcome).toBe('replayed');
    expect(result.errors).toBe(1);
    expect(result.replayed).toBe(1);
    expect(result.rates.every((r) => r.allChanges === 1)).toBe(true);
  });

  it('a record carries the path of its finding and the names of the tests switched off', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, { 'src/a.spec.ts': SPEC_TWO, 'src/a.ts': 'export {};\n' });
    commitAll(root, 'root');
    writeTree(root, { 'src/a.spec.ts': SPEC_SKIP });
    commitAll(root, 'switch off a test');
    const { records } = await run(options(root, { unit: 'commit' }));
    const finding = records[0]?.findings.find((f) => f.ruleId === 'test-skipped');
    expect(finding?.path).toBe('src/a.spec.ts');
    expect(finding?.names.length).toBeGreaterThan(0);
    expect(finding?.names.some((n) => n.includes('second'))).toBe(true);
  });

  it('--limit counts the newest PR-like commits and stops after the last of them', async () => {
    const { root, shas } = mergedRepo();
    const { records } = await run(options(root, { limit: 1 }));
    expect(records.map((r) => r.sha)).toEqual([shas.merge]);
    const wide = await run(options(root, { limit: Number.MAX_SAFE_INTEGER }));
    expect(wide.records).toHaveLength(3);
  });

  it('the replay never writes', async () => {
    const { root } = mergedRepo();
    const snapshot = () => ({
      head: gitSync(root, 'rev-parse', 'HEAD'),
      refs: gitSync(root, 'for-each-ref'),
      index: createHash('sha256')
        .update(readFileSync(path.join(root, '.git', 'index')))
        .digest('hex'),
    });
    const before = snapshot();
    await run(options(root, { unit: 'commit' }));
    expect(snapshot()).toEqual(before);
  });

  it('summary rates are counted per rule per change, not per finding', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, { 'src/a.spec.ts': SPEC_TWO, 'src/b.spec.ts': SPEC_TWO });
    commitAll(root, 'root');
    writeTree(root, { 'src/a.spec.ts': SPEC_SKIP, 'src/b.spec.ts': SPEC_SKIP });
    commitAll(root, 'switch off a test in both specs');
    const { records, result } = await run(options(root, { unit: 'commit' }));
    expect(records[0]?.findings.filter((f) => f.ruleId === 'test-skipped').length).toBeGreaterThan(
      1,
    );
    const skipped = result.rates.find((r) => r.ruleId === 'test-skipped');
    expect(skipped?.allWithFinding).toBe(1);
    expect(skipped?.prLikeWithFinding).toBe(1);
    expect(skipped?.findings).toBeGreaterThan(1);
  });
});

describe('runRepo', () => {
  it('writes the changes file and a summary that records where the run came from', async () => {
    const { root, shas } = mergedRepo();
    const out = path.join(tmp(), 'out');
    await runRepo(
      { name: 'demo', repo: root, sha: undefined, ref: 'main', unit: 'merge' },
      { limit: 400, maxFiles: 2000, reportEdits: true, cache: tmp(), out },
    );
    const lines = readFileSync(path.join(out, 'demo.changes.jsonl'), 'utf8')
      .trim()
      .split(String.fromCharCode(10));
    expect(lines).toHaveLength(3);
    expect((JSON.parse(lines[0] ?? '') as ChangeRecord).repo).toBe('demo');
    const summary = JSON.parse(readFileSync(path.join(out, 'demo.summary.json'), 'utf8'));
    expect(summary).toMatchObject({
      name: 'demo',
      url: null,
      path: root,
      start: shas.merge,
      unit: 'merge',
      limit: 400,
      maxFiles: 2000,
      reportEdits: true,
      replayed: 2,
      skipped: 1,
      errors: 0,
    });
    // One rate per rule that ships (Rulings PF21, PF30).
    expect(summary.rates).toHaveLength(3);
    expect(typeof summary.p50Ms).toBe('number');
    expect(typeof summary.p95Ms).toBe('number');
  });
});

describe('repositories', () => {
  it('--repos refuses an entry whose sha is not 40 hex and names it', () => {
    const dir = tmp();
    const entry = (name: string, sha: string) => ({
      name,
      url: `https://example.invalid/${name}`,
      sha,
      licence: 'MIT',
      language: 'typescript',
      unit: 'commit',
      why: 'test',
    });
    const file = path.join(dir, 'repos.json');
    writeFileSync(file, JSON.stringify([entry('good', 'a'.repeat(40)), entry('unpinned', '')]));
    const { entries, refused } = loadRepoEntries(file);
    expect(entries.map((e) => e.name)).toEqual(['good']);
    expect(refused).toHaveLength(1);
    expect(refused[0]).toContain('unpinned');
  });

  it('the committed repos.json pins the five public entries', () => {
    const { entries, refused } = loadRepoEntries(path.join(__dirname, 'repos.json'));
    expect(refused).toEqual([]);
    expect(entries.map((e) => e.name)).toEqual([
      'zod',
      'click',
      'gson',
      'cobra',
      'FluentValidation',
    ]);
    for (const e of entries) expect(e.sha).toMatch(/^[0-9a-f]{40}$/);
    expect(entries.map((e) => e.licence)).toEqual([
      'MIT',
      'BSD-3-Clause',
      'Apache-2.0',
      'Apache-2.0',
      'Apache-2.0',
    ]);
  });

  it('a clone is made once, reused, and a missing sha names the folder', async () => {
    const { root, shas } = mergedRepo();
    const cache = path.join(tmp(), 'cache');
    mkdirSync(cache, { recursive: true });
    const dest = await cloneInto(fileUrl(root), 'demo', shas.merge ?? '', cache);
    expect(dest).toBe(path.join(cache, 'demo'));
    writeFileSync(path.join(dest, 'marker'), 'kept');
    expect(await cloneInto(fileUrl(root), 'demo', shas.direct ?? '', cache)).toBe(dest);
    expect(readFileSync(path.join(dest, 'marker'), 'utf8')).toBe('kept');
    await expect(cloneInto(fileUrl(root), 'demo', 'f'.repeat(40), cache)).rejects.toThrow(dest);
  });

  it('labels come from the last segment without .git', () => {
    expect(nameFromRepo('https://github.com/colinhacks/zod.git')).toBe('zod');
    expect(nameFromRepo('E:\\Personal\\qualor\\qualor-rules\\')).toBe('qualor-rules');
  });
});
