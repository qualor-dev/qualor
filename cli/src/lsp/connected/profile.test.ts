import { describe, expect, it } from 'vitest';
import type { ProfileRow } from './api';
import { localProfileRows, profileEngines, ruleSetting, type ProfileView } from './profile';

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

describe('localProfileRows', () => {
  it('asks for the sonarjs rows of a JavaScript or TypeScript profile, one request per engine', async () => {
    const prefixes: string[] = [];
    const api = {
      profileRows: (_id: string, q: string) => {
        prefixes.push(q);
        return Promise.resolve([] as ProfileRow[]);
      },
    };
    await localProfileRows(api, 'p1', 'typescript', new AbortController().signal);
    expect(prefixes).toEqual(['qualor:', 'sonarjs:']);
  });
});

describe('profileEngines', () => {
  it('names the editor engines whose findings a profile governs, as the merge reads them', () => {
    expect(profileEngines('*')).toEqual(['gitleaks']);
    expect(profileEngines('python')).toEqual(['qualor', 'ruff']);
    expect(profileEngines('typescript')).toEqual(['qualor', 'sonarjs']);
    expect(profileEngines('javascript')).toEqual(['qualor', 'sonarjs']);
    expect(profileEngines('html')).toEqual([]);
    expect(profileEngines('cobol')).toEqual([]);
  });

  it('reads the quality rules with the qualor rows: the quality engine adds no request of its own', () => {
    // Every language Qualor's rules cover asks for `qualor:` once, as before the quality engine.
    for (const language of ['java', 'csharp', 'go']) {
      expect(profileEngines(language).filter((e) => e === 'qualor' || e === 'quality')).toEqual([
        'qualor',
      ]);
    }
    expect(profileEngines('csharp')).toEqual(['qualor']);
    expect(profileEngines('python')).not.toContain('quality');
  });

  it('reads the PMD rows for Java and the staticcheck and go vet rows for Go', () => {
    expect(profileEngines('java')).toEqual(['qualor', 'pmd']);
    expect(profileEngines('go')).toEqual(['qualor', 'staticcheck', 'govet']);
  });
});
