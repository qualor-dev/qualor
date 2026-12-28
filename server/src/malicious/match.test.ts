import { describe, expect, it } from 'vitest';
import { malwareTypeOf, normalizedName, type MalwareType } from './ecosystems';
import { isAffected, type AffectedVersions } from './match';

describe('malwareTypeOf', () => {
  it('reads the ecosystems that the inventory stores', () => {
    expect(['npm', 'pnpm', 'poetry', 'gomod', 'bundler', 'jar'].map(malwareTypeOf)).toEqual([
      'npm',
      'npm',
      'pypi',
      'golang',
      'gem',
      'maven',
    ]);
  });

  it('knows no malware list for the others', () => {
    for (const ecosystem of ['deb', 'hex', 'swift', 'constructor', '']) {
      expect(malwareTypeOf(ecosystem), ecosystem).toBeNull();
    }
  });
});

describe('normalizedName', () => {
  it.each<[MalwareType, string, string]>([
    ['pypi', 'Foo_Bar.baz', 'foo-bar-baz'],
    ['pypi', 'a--b__c', 'a-b-c'],
    ['nuget', 'Newtonsoft.Json', 'newtonsoft.json'],
    ['composer', 'Acme/Lib', 'acme/lib'],
    ['cargo', 'Serde_Json', 'serde_json'],
    ['npm', '@Acme/X', '@Acme/X'],
    ['golang', 'github.com/Acme/x', 'github.com/Acme/x'],
    ['maven', 'com.Acme:db', 'com.Acme:db'],
    ['gem', 'Rails', 'Rails'],
  ])('compares a %s name %s as %s', (type, name, expected) => {
    expect(normalizedName(type, name)).toBe(expected);
  });
});

const range = (introduced: string, end: Partial<AffectedVersions['ranges'][number]> = {}) => ({
  versions: [],
  ranges: [{ introduced, fixed: null, lastAffected: null, ...end }],
});
const listed = (...versions: string[]): AffectedVersions => ({ versions, ranges: [] });

describe('isAffected', () => {
  it.each<[string, MalwareType, string, AffectedVersions, boolean]>([
    ['a listed version', 'npm', '1.2.3', listed('1.2.2', '1.2.3'), true],
    ['another version', 'npm', '1.2.4', listed('1.2.2', '1.2.3'), false],
    ['no version at all', 'npm', '', listed('1.2.3'), false],
    ['the whole package', 'npm', '7.0.0', range('0'), true],
    ['the whole package, no version', 'npm', '', range('0'), true],
    ['the whole package, no SemVer', 'npm', 'latest', range('0'), true],
    ['the first of an open range', 'npm', '1.2.0', range('1.2.0'), true],
    ['a later one', 'npm', '2.0.0', range('1.2.0'), true],
    ['one before it', 'npm', '1.1.9', range('1.2.0'), false],
    ['one that has no order', 'npm', 'latest', range('1.2.0'), false],
    ['one before the fix', 'npm', '1.0.2', range('1.0.0', { fixed: '1.0.3' }), true],
    ['the fix', 'npm', '1.0.3', range('1.0.0', { fixed: '1.0.3' }), false],
    ['the last affected', 'npm', '1.0.3', range('1.0.0', { lastAffected: '1.0.3' }), true],
    ['the one after it', 'npm', '1.0.4', range('1.0.0', { lastAffected: '1.0.3' }), false],
    ['a range from 0 with an end', 'npm', '1.0.4', range('0', { fixed: '1.0.3' }), false],
    ['an end without order', 'npm', '1.0.4', range('0', { fixed: 'next' }), false],
    ["Go's v", 'golang', 'v1.2.3', listed('1.2.3'), true],
    ["Python's order", 'pypi', '1.10', range('1.9'), true],
    ["Python's equal versions", 'pypi', '1.0', listed('1.0.0'), true],
    ["Maven's order", 'maven', '1.10', range('1.9'), true],
    ['four numbers', 'nuget', '1.2.3.4', range('1.2.3.1', { fixed: '1.2.3.5' }), true],
    ['four numbers after the fix', 'nuget', '1.2.3.5', range('1.2.3', { fixed: '1.2.3.5' }), false],
    ['a pre-release of a gem', 'gem', '2.0.0.rc1', range('1.0', { fixed: '2.0.0' }), true],
    ['a pre-release of the fix', 'gem', '2.0.0.pre1', range('2.0.0'), false],
    [
      'a preview of four numbers',
      'nuget',
      '1.2.3.4-preview1',
      range('0', { fixed: '1.2.3.4' }),
      true,
    ],
    ['a dev version', 'composer', '1.0-dev', range('0', { fixed: '1.0' }), true],
    ['a patch of the release', 'composer', '1.0.0-p1', range('1.0.0'), true],
    ['two numbers', 'composer', 'v1.2', range('1.0.0', { lastAffected: '1.2.0' }), true],
    ['a branch', 'composer', 'dev-main', range('1.0.0'), false],
  ])('answers for %s', (_, type, version, affected, expected) => {
    expect(isAffected(type, version, affected)).toBe(expected);
  });

  it('leaves out what npm puts in the place of removed malware', () => {
    // Many records list this version too: OSV copies every version the registry shows.
    for (const version of ['0.0.1-security', '0.0.1-security.0', '0.0.1-security.12']) {
      expect(isAffected('npm', version, range('0')), version).toBe(false);
      expect(isAffected('npm', version, listed(version)), version).toBe(false);
      expect(isAffected('gem', version, listed(version)), version).toBe(true);
    }
    // Names of real malware: only npm's own holding versions are harmless.
    for (const version of ['0.0.1-security-research', '9999.0.0-security-test']) {
      expect(isAffected('npm', version, listed(version)), version).toBe(true);
      expect(isAffected('npm', version, range('0')), version).toBe(true);
    }
  });
});
