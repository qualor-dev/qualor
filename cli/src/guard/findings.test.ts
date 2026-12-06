import { hex32 } from '@qualor/shared';
import { describe, expect, it } from 'vitest';
import {
  GUARD_LEFT_OUT,
  GUARD_RULES,
  guardFinding,
  guardIdentity,
  guardStatementOf,
  listed,
} from './findings';

const q = (s: string) => `“${s}”`;

describe('guard findings', () => {
  it('listed names up to three and counts the rest', () => {
    expect(listed(['A'], q)).toBe('“A”');
    expect(listed(['A', 'B'], q)).toBe('“A” and “B”');
    expect(listed(['A', 'B', 'C'], q)).toBe('“A”, “B” and “C”');
    expect(listed(['A', 'B', 'C', 'D', 'E'], q)).toBe('“A”, “B”, “C” and 2 more');
  });

  it('the identity sorts the names and keeps duplicates', () => {
    expect(guardIdentity('test-removed', 'a.ts', ['b', 'a'])).toBe(
      hex32(['guard:test-removed', 'a.ts', 'a', 'b'].join('\u0000')),
    );
    expect(guardIdentity('test-removed', 'a.ts', ['a', 'a'])).not.toBe(
      guardIdentity('test-removed', 'a.ts', ['a']),
    );
  });

  it('a finding has a location only for a known path and a line', () => {
    const base = { ruleId: 'test-removed', path: 'a.ts', message: 'm', names: ['x'] } as const;
    const known = new Set(['a.ts']);
    const at = guardFinding({ ...base, line: 4, knownPaths: known });
    expect(at.location).toEqual({ path: 'a.ts', startLine: 4 });
    expect(at.engineId).toBe('guard');
    expect(at.severity).toBe('medium');
    expect(at.lineHash).toBe(at.contextHash);
    expect(at.snippet).toBeUndefined();
    expect(guardFinding({ ...base, line: null, knownPaths: known }).location).toBeNull();
    expect(guardFinding({ ...base, line: 4, knownPaths: new Set() }).location).toBeNull();
  });

  it('guardStatementOf returns what guardFinding was given', () => {
    const f = guardFinding({
      ruleId: 'test-removed',
      path: 'gone/a.spec.ts',
      line: 7,
      message: 'This change removes the test “x”.',
      names: ['x', 'y'],
      knownPaths: new Set(),
    });
    // The path is not known, so the finding is unlocated; the statement still has path and names.
    expect(f.location).toBeNull();
    expect(guardStatementOf(f)).toEqual({
      ruleId: 'test-removed',
      path: 'gone/a.spec.ts',
      line: 7,
      message: 'This change removes the test “x”.',
      names: ['x', 'y'],
    });
    expect(guardStatementOf({ ...f })).toBeUndefined();
  });

  it('a message over the report bound is truncated', () => {
    const f = guardFinding({
      ruleId: 'test-removed',
      path: 'a.ts',
      line: null,
      message: `This change removes the test “${'x'.repeat(5000)}”.`,
      names: ['x'],
      knownPaths: new Set(),
    });
    expect(f.message.length).toBeLessThanOrEqual(4000);
  });

  it('the rules that ship carry the shared metadata; two are left out (Rulings PF21, PF30)', () => {
    expect(GUARD_RULES.map((r) => r.id)).toEqual([
      'test-skipped',
      'suppression-added',
      'analysis-config-changed',
    ]);
    expect([...GUARD_LEFT_OUT]).toEqual(['test-removed', 'assertions-removed']);
    for (const r of GUARD_RULES) {
      expect(r).toMatchObject({
        defaultSeverity: 'medium',
        quality: 'maintainability',
        kind: 'issue',
        helpUri: 'https://qualor.dev/docs/test-protection',
      });
      expect(r.scope).toBeUndefined();
      expect(r.name).toBeTruthy();
      expect(r.shortDescription).toBeTruthy();
    }
  });
});
