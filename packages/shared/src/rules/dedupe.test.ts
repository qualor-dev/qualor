import { describe, expect, it } from 'vitest';
import { duplicatePrimaries, type DedupeItem } from './dedupe';
import { EQUIVALENCES } from './equivalences';

const item = (
  over: Partial<DedupeItem> & Pick<DedupeItem, 'id' | 'engineId' | 'ruleKey'>,
): DedupeItem => ({
  cwe: [],
  path: 'a.py',
  startLine: 3,
  ...over,
});

describe('duplicatePrimaries', () => {
  it('points the lower-priority engine at the higher one on the same line when the rules share a CWE', () => {
    const m = duplicatePrimaries([
      item({ id: 'r', engineId: 'ruff', ruleKey: 'ruff:S608', cwe: [89] }),
      item({ id: 'q', engineId: 'qualor', ruleKey: 'qualor:python/sqli', cwe: [89] }),
    ]);
    expect(m.get('r')).toBe('q');
    expect(m.get('q')).toBeNull();
  });

  it('pairs a curated cross-engine pair without a shared CWE', () => {
    const [a, b] = EQUIVALENCES.pairs[0]!.rules;
    const items = [a, b].map((key, i) =>
      item({ id: `i${i}`, engineId: key.split(':')[0]!, ruleKey: key }),
    );
    const m = duplicatePrimaries(items);
    expect([...m.values()].filter((v) => v !== null)).toHaveLength(1);
  });

  it('gives Gitleaks its curated CWE-798', () => {
    const m = duplicatePrimaries([
      item({ id: 'g', engineId: 'gitleaks', ruleKey: 'gitleaks:generic-api-key' }),
      item({ id: 'q', engineId: 'qualor', ruleKey: 'qualor:python/secret', cwe: [798] }),
    ]);
    expect(m.get('q')).toBe('g');
    expect(m.get('g')).toBeNull();
  });

  it('keeps findings on different lines or paths apart', () => {
    const m = duplicatePrimaries([
      item({ id: 'r', engineId: 'ruff', ruleKey: 'ruff:S608', cwe: [89] }),
      item({
        id: 'q1',
        engineId: 'qualor',
        ruleKey: 'qualor:python/sqli',
        cwe: [89],
        startLine: 4,
      }),
      item({
        id: 'q2',
        engineId: 'qualor',
        ruleKey: 'qualor:python/sqli',
        cwe: [89],
        path: 'b.py',
      }),
    ]);
    expect([...m.values()]).toEqual([null, null, null]);
  });

  it('never pairs two rules of one engine by CWE', () => {
    const m = duplicatePrimaries([
      item({ id: 'a', engineId: 'qualor', ruleKey: 'qualor:python/sqli', cwe: [89] }),
      item({ id: 'b', engineId: 'qualor', ruleKey: 'qualor:python/other', cwe: [89] }),
    ]);
    expect([...m.values()]).toEqual([null, null]);
  });

  it('leaves items without a path or line alone', () => {
    const m = duplicatePrimaries([
      item({ id: 'a', engineId: 'ruff', ruleKey: 'ruff:S608', cwe: [89], path: null }),
      item({ id: 'b', engineId: 'qualor', ruleKey: 'qualor:python/sqli', cwe: [89], path: null }),
      item({ id: 'c', engineId: 'ruff', ruleKey: 'ruff:S608', cwe: [89], startLine: null }),
      item({
        id: 'd',
        engineId: 'qualor',
        ruleKey: 'qualor:python/sqli',
        cwe: [89],
        startLine: null,
      }),
    ]);
    expect([...m.values()]).toEqual([null, null, null, null]);
  });
});
