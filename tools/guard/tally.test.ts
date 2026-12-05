import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import type { GuardRuleId } from '@qualor/shared';
import { useTempDirs } from '../../cli/test/tmp';
import type { RuleRate } from './replay';
import { sheetMarkdown, type SampledFinding } from './sample';
import { pooledRates, tallySheet } from './tally';

const tmp = useTempDirs();

function rate(ruleId: GuardRuleId, withFinding: number, changes: number): RuleRate {
  return {
    ruleId,
    prLikeChanges: changes,
    prLikeWithFinding: withFinding,
    allChanges: changes,
    allWithFinding: withFinding,
    findings: withFinding,
  };
}

async function sheet(rows: number): Promise<string> {
  const fs: SampledFinding[] = Array.from({ length: rows }, (_, i) => ({
    repo: 'demo',
    sha: (i + 1).toString(16).padStart(40, '0'),
    base: null,
    ruleId: 'test-removed' as const,
    path: 'a.spec.ts',
    line: i + 1,
    message: `m${i}`,
    names: [],
  }));
  return sheetMarkdown(new Map([['test-removed', fs]]), async () => 'diff', {
    perRule: 30,
    urls: new Map(),
  });
}

/** Marks the first `yes` rows true; the rest false. */
function answered(md: string, yes: number): string {
  let n = 0;
  return md
    .replace(/^- true:.*$/gm, () => `- true: ${n++ < yes ? 'yes' : 'no'}`)
    .replace(/^- wanted:.*$/gm, '- wanted: yes');
}

describe('tallySheet', () => {
  it('applies the bar: 29 of 30 true at 8% ships; 28 of 30 true does not; 30 of 30 at 12% does not', async () => {
    const md = await sheet(30);
    const at = (yes: number, withFinding: number) =>
      tallySheet(answered(md, yes), [rate('test-removed', withFinding, 100)])[0];
    expect(at(29, 8)).toMatchObject({
      read: 30,
      trueCount: 29,
      verdict: 'ships',
      prLikeRate: 0.08,
    });
    expect(at(28, 8)?.verdict).toBe('below the bar');
    expect(at(30, 12)?.verdict).toBe('below the bar');
    expect(at(30, 10)?.verdict).toBe('ships');
  });

  it('a row left unanswered fails the tally and names the row', async () => {
    const md = (await sheet(3)).replace(/^- true:.*$/m, '- true: ');
    expect(() => tallySheet(md.replace(/^- wanted:.*$/gm, '- wanted: yes'), [])).toThrow(
      /test-removed.*row 1/s,
    );
    const maybe = answered(await sheet(3), 3).replace(/^- wanted:.*$/m, '- wanted: maybe');
    expect(() => tallySheet(maybe, [])).toThrow(/test-removed.*row 1/s);
  });

  it('an empty section reads 0, is small, and is judged by its rate alone', () => {
    const md = '## test-skipped\n\nTarget: 30. Rows: 0.\n';
    const t = tallySheet(md, [rate('test-skipped', 1, 100)])[0];
    expect(t).toMatchObject({ read: 0, smallSample: true, verdict: 'ships' });
    expect(tallySheet(md, [rate('test-skipped', 20, 100)])[0]?.verdict).toBe('below the bar');
  });

  it('a rule with no rates tallies at zero rates', async () => {
    const t = tallySheet(answered(await sheet(2), 2), [])[0];
    expect(t).toMatchObject({ prLikeRate: 0, allRate: 0, verdict: 'ships' });
  });
});

describe('pooledRates', () => {
  it('sums every summary in the run folder', () => {
    const dir = tmp();
    mkdirSync(dir, { recursive: true });
    const write = (name: string, rates: RuleRate[]) =>
      writeFileSync(
        path.join(dir, `${name}.summary.json`),
        JSON.stringify({ name, url: null, path: dir, rates }),
      );
    write('a', [rate('test-removed', 1, 10)]);
    write('b', [rate('test-removed', 3, 30)]);
    const pooled = pooledRates(dir);
    expect(pooled.find((r) => r.ruleId === 'test-removed')).toMatchObject({
      prLikeChanges: 40,
      prLikeWithFinding: 4,
    });
    expect(pooled).toHaveLength(5);
  });
});
