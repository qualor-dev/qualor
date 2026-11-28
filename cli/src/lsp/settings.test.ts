import { describe, expect, it } from 'vitest';
import {
  DEFAULT_SETTINGS,
  SECURITY_RULES_WHILE_TYPING_DEFAULT,
  enabledEngines,
  parseSettings,
} from './settings';

describe('parseSettings', () => {
  it("parses the client's qualor section", () => {
    expect(
      parseSettings({
        serverUrl: 'https://q.example',
        projectKey: 'acme/api',
        caFile: '',
        localAnalysis: {
          qualor: true,
          quality: true,
          sonarjs: true,
          gitleaks: false,
          ruff: true,
          pmd: true,
          staticcheck: false,
          govet: true,
        },
        securityRulesWhileTyping: true,
        extra: 1,
      }),
    ).toEqual({
      serverUrl: 'https://q.example',
      projectKey: 'acme/api',
      caFile: null,
      localAnalysis: {
        qualor: true,
        quality: true,
        sonarjs: true,
        gitleaks: false,
        ruff: true,
        pmd: true,
        staticcheck: false,
        govet: true,
      },
      securityRulesWhileTyping: true,
    });
  });

  it('falls back to the defaults for a missing, null or malformed section', () => {
    for (const raw of [undefined, null, 42, [], { localAnalysis: 'no' }]) {
      expect(parseSettings(raw)).toEqual(DEFAULT_SETTINGS);
    }
  });

  it('turns non-string text and non-boolean switches into null and the defaults', () => {
    const s = parseSettings({
      serverUrl: 5,
      projectKey: null,
      localAnalysis: { qualor: 'no', ruff: false },
      securityRulesWhileTyping: 'yes',
    });
    expect(s.serverUrl).toBeNull();
    expect(s.projectKey).toBeNull();
    expect(s.localAnalysis).toEqual({
      qualor: true,
      quality: true,
      sonarjs: true,
      gitleaks: true,
      ruff: false,
      pmd: true,
      staticcheck: true,
      govet: true,
    });
    expect(s.securityRulesWhileTyping).toBe(SECURITY_RULES_WHILE_TYPING_DEFAULT);
  });

  it('turns the quality rules on by default and reads their switch', () => {
    expect(DEFAULT_SETTINGS.localAnalysis.quality).toBe(true);
    expect(parseSettings({}).localAnalysis.quality).toBe(true);
    expect(parseSettings({ localAnalysis: { quality: false } }).localAnalysis.quality).toBe(false);
    expect(parseSettings({ localAnalysis: { quality: 'no' } }).localAnalysis.quality).toBe(true);
  });

  it('turns sonarjs on by default and reads its switch', () => {
    expect(DEFAULT_SETTINGS.localAnalysis.sonarjs).toBe(true);
    expect(parseSettings({}).localAnalysis.sonarjs).toBe(true);
    expect(parseSettings({ localAnalysis: { sonarjs: false } }).localAnalysis.sonarjs).toBe(false);
    expect(parseSettings({ localAnalysis: { sonarjs: 1 } }).localAnalysis.sonarjs).toBe(true);
  });

  it('turns PMD, staticcheck and go vet on by default and reads each switch', () => {
    for (const engine of ['pmd', 'staticcheck', 'govet'] as const) {
      expect(DEFAULT_SETTINGS.localAnalysis[engine], engine).toBe(true);
      expect(parseSettings({}).localAnalysis[engine], engine).toBe(true);
      const off = parseSettings({ localAnalysis: { [engine]: false } }).localAnalysis;
      expect(off[engine], engine).toBe(false);
      expect(
        Object.entries(off)
          .filter(([, on]) => !on)
          .map(([e]) => e),
        engine,
      ).toEqual([engine]);
      expect(parseSettings({ localAnalysis: { [engine]: 'no' } }).localAnalysis[engine]).toBe(true);
    }
  });

  it('defaults securityRulesWhileTyping to SECURITY_RULES_WHILE_TYPING_DEFAULT', () => {
    expect(DEFAULT_SETTINGS.securityRulesWhileTyping).toBe(SECURITY_RULES_WHILE_TYPING_DEFAULT);
    expect(parseSettings({}).securityRulesWhileTyping).toBe(SECURITY_RULES_WHILE_TYPING_DEFAULT);
    expect(SECURITY_RULES_WHILE_TYPING_DEFAULT).toBe(false);
  });

  it('enabledEngines lists the engines whose localAnalysis switch is on', () => {
    const s = parseSettings({ localAnalysis: { qualor: false, gitleaks: true, ruff: true } });
    expect([...enabledEngines(s)].sort()).toEqual([
      'gitleaks',
      'govet',
      'pmd',
      'quality',
      'ruff',
      'sonarjs',
      'staticcheck',
    ]);
  });
});
