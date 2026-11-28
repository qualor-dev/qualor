import { describe, expect, it } from 'vitest';
import type { ProfileRow } from './api';
import { ruleSetting, type ProfileView } from './profile';

const view = (unknownRules: 'activate' | 'ignore', rows: ProfileRow[] = []): ProfileView => ({
  unknownRules,
  rows: new Map(rows.map((r) => [r.ruleKey, r])),
});

describe('ruleSetting', () => {
  it('takes a listed row: inactive, severity override, scope', () => {
    const v = view('activate', [
      { ruleKey: 'a:off', active: false, severityOverride: null, scope: 'all' },
      { ruleKey: 'a:sev', active: true, severityOverride: 'low', scope: 'main' },
    ]);
    expect(ruleSetting(v, 'a:off')).toEqual({
      active: false,
      severityOverride: null,
      scope: 'all',
    });
    expect(ruleSetting(v, 'a:sev')).toEqual({
      active: true,
      severityOverride: 'low',
      scope: 'main',
    });
  });

  it.each([
    ['activate', true],
    ['ignore', false],
  ] as const)('an unlisted rule follows unknown_rules=%s', (u, active) => {
    expect(ruleSetting(view(u), 'x:y')).toEqual({ active, severityOverride: null, scope: null });
  });
});
