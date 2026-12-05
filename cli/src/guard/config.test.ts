import { describe, expect, it, vi } from 'vitest';
import * as discover from '../discovery/discover';
import {
  configFromText,
  guardConfigs,
  inScopeUnder,
  lineOfKey,
  repoConfigPath,
  testFileUnder,
} from './config';

// Counts the matchers built, to check they are built per configuration, not per path.
vi.mock('../discovery/discover', async (importOriginal) => {
  const actual = await importOriginal<typeof discover>();
  return { ...actual, globMatcher: vi.fn(actual.globMatcher) };
});

const ENV = {};
const configs = (baseText: string | null, headText: string | null) =>
  guardConfigs({ baseText, headText, baseReadable: true, env: ENV });

describe('guard configs', () => {
  it('a file reclassified as main at the head is still a test file', () => {
    const { configs: c } = configs(null, "version: 1\ntests:\n  exclude: ['**/*.spec.ts']\n");
    expect(testFileUnder(c)('src/a.spec.ts')).toBe(true);
    const headOnly = { ...c, base: null };
    expect(testFileUnder(headOnly)('src/a.spec.ts')).toBe(false);
  });

  it('a test file under node_modules or an excluded folder is not a test file', () => {
    const yml = "version: 1\nsources:\n  exclude: ['legacy/**']\n";
    const { configs: c } = configs(yml, yml);
    const isTest = testFileUnder(c);
    expect(isTest('node_modules/x/a.test.ts')).toBe(false);
    expect(isTest('legacy/a.test.ts')).toBe(false);
    expect(isTest('src/a.test.ts')).toBe(true);
    expect(inScopeUnder(c.head.config, 'src/a.ts')).toBe(true);
  });

  it('testFileUnder builds its matchers once per configuration, not once per path', () => {
    const yml = "version: 1\ntests:\n  exclude: ['legacy/**']\n";
    const { configs: c } = configs(yml, yml);
    const built = vi.mocked(discover.globMatcher);
    built.mockClear();
    const isTest = testFileUnder(c);
    const perConfiguration = built.mock.calls.length;
    for (let i = 0; i < 1000; i++) isTest(`src/f${i}.test.ts`);
    expect(perConfiguration).toBeGreaterThan(0);
    expect(built.mock.calls.length).toBe(perConfiguration);
  });

  it('a base qualor.yml with an unknown key gives base null and GUARD_BASE_CONFIG_UNREADABLE', () => {
    const { configs: c, warnings } = configs('version: 1\nbogus: 1\n', null);
    expect(c.base).toBeNull();
    expect(warnings.map((w) => w.code)).toEqual(['GUARD_BASE_CONFIG_UNREADABLE']);
    expect(warnings[0]?.message).toContain('bogus');
    const out = guardConfigs({ baseText: null, headText: null, baseReadable: false, env: ENV });
    expect(out.configs.base).toBeNull();
    expect(out.warnings[0]?.code).toBe('GUARD_BASE_CONFIG_UNREADABLE');
  });

  it('a head qualor.yml that does not parse gives the default configuration and a warning', () => {
    const { configs: c, warnings } = configs(null, 'version: 1\nbogus: 1\n');
    expect(c.head.config).toEqual(configFromText(null, ENV));
    expect(warnings.map((w) => w.code)).toEqual(['GUARD_HEAD_CONFIG_UNREADABLE']);
  });

  it('an absent qualor.yml at the base gives the default configuration', () => {
    const { configs: c, warnings } = configs(null, null);
    expect(warnings).toEqual([]);
    expect(c.base).toEqual({ config: configFromText(null, ENV), text: null });
    expect(configFromText('version: 1\nbogus: 1\n', ENV)).toBeNull();
  });

  it('repoConfigPath is relative to the scan root, null outside it', () => {
    expect(repoConfigPath('/r', null)).toBe('qualor.yml');
    expect(repoConfigPath('/r', '/r/ci/q.yml')).toBe('ci/q.yml');
    expect(repoConfigPath('/r', '/elsewhere/q.yml')).toBeNull();
  });

  it('lineOfKey finds analyzers.eslint.enabled, and the parent line when the key is gone', () => {
    const text = 'version: 1\nanalyzers:\n  eslint:\n    enabled: false\n';
    expect(lineOfKey(text, ['analyzers', 'eslint', 'enabled'])).toBe(4);
    expect(lineOfKey(text, ['analyzers', 'eslint', 'args'])).toBe(3);
    expect(lineOfKey(text, ['nope'])).toBe(1);
    expect(lineOfKey('', ['a'])).toBe(1);
  });
});
