import { describe, expect, it } from 'vitest';
import type { GuardRuleId } from '@qualor/shared';
import { commitAll, gitSync, initRepo } from '../../cli/test/git';
import { useTempDirs, writeTree } from '../../cli/test/tmp';
import type { ChangeRecord } from './replay';
import {
  SAMPLE_PER_RULE,
  SAMPLE_SEED,
  cutExcerpt,
  diffExcerpt,
  drawSample,
  sheetMarkdown,
  type SampledFinding,
} from './sample';
import { tallySheet } from './tally';

const tmp = useTempDirs();

function record(
  repo: string,
  n: number,
  ruleId: GuardRuleId,
  extra: Partial<ChangeRecord> = {},
): ChangeRecord {
  return {
    repo,
    sha: n.toString(16).padStart(40, '0'),
    base: 'b'.repeat(40),
    prLike: true,
    outcome: 'replayed',
    reason: null,
    files: 1,
    durationMs: 1,
    findings: [{ ruleId, path: `src/f${n}.spec.ts`, line: n, message: `m${n}`, names: [] }],
    warnings: [],
    ...extra,
  };
}

function records(repo: string, count: number, ruleId: GuardRuleId, from = 1): ChangeRecord[] {
  return Array.from({ length: count }, (_, i) => record(repo, from + i, ruleId));
}

const keyOf = (f: SampledFinding) => `${f.repo}@${f.sha}:${f.path}:${f.line}`;
const o = { seed: SAMPLE_SEED, perRule: SAMPLE_PER_RULE };

describe('drawSample', () => {
  it('the same seed and input give the same sample', () => {
    const input = [...records('a', 80, 'test-removed'), ...records('b', 40, 'test-removed', 1000)];
    const first = drawSample(input, o).get('test-removed')?.map(keyOf);
    const again = drawSample(input, o).get('test-removed')?.map(keyOf);
    const shuffled = drawSample([...input].reverse(), o)
      .get('test-removed')
      ?.map(keyOf);
    expect(first).toHaveLength(30);
    expect(again).toEqual(first);
    expect(shuffled).toEqual(first);
    const other = drawSample(input, { ...o, seed: 7 })
      .get('test-removed')
      ?.map(keyOf);
    expect(other).not.toEqual(first);
  });

  it("the sample is proportional to each repository's findings, with at least one from each repository that has any", () => {
    const input = [
      ...records('big', 90, 'test-skipped'),
      ...records('mid', 29, 'test-skipped', 1000),
      ...records('tiny', 1, 'test-skipped', 2000),
    ];
    const rows = drawSample(input, o).get('test-skipped') ?? [];
    const per = (repo: string) => rows.filter((r) => r.repo === repo).length;
    // quotas 22.5, 7.25, 0.25 -> floors 22, 7, max(1,0)=1 -> 30, no remainder left
    expect([per('big'), per('mid'), per('tiny')]).toEqual([22, 7, 1]);
    expect(rows).toHaveLength(30);
  });

  it('rounds by largest remainder and always sums to the target', () => {
    // 3 equal repositories: quota 10 each; 4 equal with target 30: 7.5 each
    const four = ['a', 'b', 'c', 'd'].flatMap((r, i) =>
      records(r, 40, 'assertions-removed', i * 100 + 1),
    );
    const rows = drawSample(four, o).get('assertions-removed') ?? [];
    const per = (repo: string) => rows.filter((r) => r.repo === repo).length;
    expect([per('a'), per('b'), per('c'), per('d')]).toEqual([8, 8, 7, 7]);
    // one repository holds everything
    const one = drawSample(records('solo', 100, 'assertions-removed'), o);
    expect(one.get('assertions-removed')).toHaveLength(30);
    // a rule exactly at the target is taken whole
    const exact = drawSample(records('solo', 30, 'suppression-added'), o);
    expect(exact.get('suppression-added')).toHaveLength(30);
    // the take-away branch: many tiny repositories each floor to 1 and the sum overshoots
    const many = ['a', 'b', 'c', 'd', 'e'].flatMap((r, i) =>
      records(r, 1, 'test-removed', i * 100 + 1),
    );
    const big = records('z', 100, 'test-removed', 5000);
    const got = drawSample([...many, ...big], { seed: 1, perRule: 10 }).get('test-removed') ?? [];
    expect(got).toHaveLength(10);
    expect(new Set(got.map((g) => g.repo)).size).toBe(6);
  });

  it('a rule with fewer findings than the target is sampled whole and flagged small', async () => {
    const input = records('a', 12, 'analysis-config-changed');
    const sample = drawSample(input, o);
    expect(sample.get('analysis-config-changed')).toHaveLength(12);
    expect(sample.get('test-removed')).toEqual([]);
    const md = await sheetMarkdown(sample, async () => 'diff', { perRule: 30, urls: new Map() });
    expect(md).toMatch(/## analysis-config-changed[\s\S]*Small sample/);
    const rule = tallySheet(fill(md, 'yes', 'yes'), []).find(
      (t) => t.ruleId === 'analysis-config-changed',
    );
    expect(rule?.smallSample).toBe(true);
    expect(rule?.read).toBe(12);
  });

  it('only replayed records are sampled, and --rules draws the same as a full draw', () => {
    const input = [
      ...records('a', 60, 'test-removed'),
      ...records('a', 60, 'test-skipped', 1000),
      record('a', 5000, 'test-removed', { outcome: 'error', reason: 'x' }),
    ];
    const full = drawSample(input, o);
    const some = drawSample(input, { ...o, rules: ['test-skipped'] });
    expect([...some.keys()]).toEqual(['test-skipped']);
    expect(some.get('test-skipped')?.map(keyOf)).toEqual(full.get('test-skipped')?.map(keyOf));
    expect(full.get('test-removed')?.some((f) => f.sha.endsWith('1388'))).toBe(false);
    expect([...full.keys()]).toHaveLength(5);
  });

  it('refuses an unknown rule id and names it', () => {
    expect(() => drawSample([], { ...o, rules: ['nope'] as unknown as GuardRuleId[] })).toThrow(
      /nope/,
    );
  });
});

/** Fills every answer line of a sheet. */
function fill(md: string, truth: string, wanted: string): string {
  return md
    .replace(/^- true:.*$/gm, `- true: ${truth}`)
    .replace(/^- wanted:.*$/gm, `- wanted: ${wanted}`);
}

describe('sheetMarkdown', () => {
  const finding: SampledFinding = {
    repo: 'demo',
    sha: 'abcdef0123456789abcdef0123456789abcdef01',
    base: 'b'.repeat(40),
    ruleId: 'test-removed',
    path: 'src/a.spec.ts',
    line: 3,
    message: 'Test "second" was removed.',
    names: ['second'],
  };

  it('writes a link for a public repository, plain text for ours, and a fence longer than the excerpt backticks', async () => {
    const sample = new Map<GuardRuleId, SampledFinding[]>([
      ['test-removed', [finding, { ...finding, repo: 'ours', line: null }]],
    ]);
    const urls = new Map([
      ['demo', 'https://github.com/o/demo.git'],
      ['ours', null],
    ]);
    const md = await sheetMarkdown(sample, async () => 'a ```` b\n-x', { perRule: 30, urls });
    expect(md).toContain(`[demo@abcdef0](https://github.com/o/demo/commit/${finding.sha})`);
    expect(md).toContain('commit: ours@abcdef0\n');
    expect(md).toContain('`src/a.spec.ts:3`');
    expect(md).toContain('src/a.spec.ts (no line)');
    expect(md).toContain('`````diff');
  });

  it('a sheet filled by hand, with extra spaces and capitals, tallies', async () => {
    const sample = new Map<GuardRuleId, SampledFinding[]>([
      ['test-removed', [finding, { ...finding, line: 9 }]],
    ]);
    const md = await sheetMarkdown(sample, async () => '- true: yes inside the excerpt', {
      perRule: 30,
      urls: new Map(),
    });
    // the excerpt holds a line that looks like an answer; only the empty answer lines count
    const filled = md
      .replace(/^- true:[ \t]*$/m, '-   true:   YES  ')
      .replace(/^- true:[ \t]*$/m, '- true: No')
      .replace(/^- wanted:[ \t]*$/m, '- wanted: no')
      .replace(/^- wanted:[ \t]*$/m, '- Wanted:  Yes ');
    const t = tallySheet(filled, [])[0];
    expect(t).toMatchObject({ ruleId: 'test-removed', read: 2, trueCount: 1, wanted: 1 });
  });
});

describe('excerpts', () => {
  it('cuts about 40 lines around the hunk holding the head line', () => {
    const hunk = (start: number) =>
      `@@ -${start},60 +${start},60 @@\n${Array.from({ length: 60 }, (_, i) => ` l${start + i}`).join('\n')}`;
    const diff = `diff --git a/x b/x\n--- a/x\n+++ b/x\n${hunk(1)}\n${hunk(500)}\n`;
    const cut = cutExcerpt(diff, 505).split('\n');
    expect(cut.length).toBeLessThanOrEqual(40);
    expect(cut.join('\n')).toContain('l505');
    expect(cutExcerpt(diff, null).split('\n')[0]).toBe('diff --git a/x b/x');
    expect(cutExcerpt('', 3)).toMatch(/no diff/);
  });

  it('reads the diff of a path between two commits, including a merge against its first parent', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, { 'a.ts': 'one\ntwo\n' });
    const first = commitAll(root, 'root');
    gitSync(root, 'checkout', '-q', '-b', 'f');
    writeTree(root, { 'a.ts': 'one\ntwo\nthree\n' });
    commitAll(root, 'work');
    gitSync(root, 'checkout', '-q', 'main');
    gitSync(root, 'merge', '-q', '--no-ff', '-m', 'merge', 'f');
    const merge = gitSync(root, 'rev-parse', 'HEAD');
    const text = await diffExcerpt(root, { base: first, sha: merge, path: 'a.ts', line: 3 });
    expect(text).toContain('+three');
  });
});

describe('excerpts of special file names', () => {
  it('reads the diff of a path with glob characters literally', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, { 'app/[x].ts': 'one\n', 'app/a*.ts': 'one\n', 'app/ab.ts': 'one\n' });
    const first = commitAll(root, 'root');
    writeTree(root, { 'app/[x].ts': 'one\ntwo\n', 'app/a*.ts': 'one\nstar\n' });
    const head = commitAll(root, 'edit');
    for (const [p, added] of [
      ['app/[x].ts', '+two'],
      ['app/a*.ts', '+star'],
    ] as const) {
      const text = await diffExcerpt(root, { base: first, sha: head, path: p, line: 2 });
      expect(text).toContain(added);
      expect(text).not.toMatch(/no diff/);
    }
  });
});
