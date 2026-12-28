import { describe, expect, it } from 'vitest';
import { purlOf } from '../vulnerabilities/purl';
import { MALWARE_ECOSYSTEMS, malwareTypeOf, normalizedName, type MalwareType } from './ecosystems';

describe('normalizedName', () => {
  it('is the same for names with the same package URL, so one key has one answer', () => {
    // The matches of the Vulnerabilities tab are stored by package URL, for every project at once.
    const names = ['com.acme:db', 'com.acme/db', 'a:b:c', 'a/b:c', 'a/b/c', '@a/b', 'A_b', 'a-b'];
    for (const type of Object.keys(MALWARE_ECOSYSTEMS) as MalwareType[]) {
      const byUrl = new Map<string | null, string>();
      for (const name of names) {
        const url = purlOf(type, name, '1.0.0');
        const normalized = normalizedName(type, name);
        expect(byUrl.get(url) ?? normalized, `${type} ${name}`).toBe(normalized);
        byUrl.set(url, normalized);
      }
    }
    expect(normalizedName('maven', 'com.acme/db')).toBe('com.acme:db');
  });
});

describe('malwareTypeOf', () => {
  it('maps the stored ecosystems to the registries that have a list', () => {
    expect(
      ['pnpm', 'uv', 'gradle', 'maven', 'gomod', 'hex', 'deb', 'constructor'].map(malwareTypeOf),
    ).toEqual(['npm', 'pypi', 'maven', 'maven', 'golang', null, null, null]);
  });
});
