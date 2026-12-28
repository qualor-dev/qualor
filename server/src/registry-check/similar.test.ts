import { describe, expect, it } from 'vitest';
import { budgetMs } from '../../test/perf';
import popular from './popular.json' with { type: 'json' };
import { similarPopular } from './similar';

describe('similarPopular', () => {
  it.each([
    ['npm', 'lodahs', 'lodash'], // two neighbours swapped
    ['npm', 'expresss', 'express'], // one letter more
    ['npm', 'expres', 'express'], // one letter less
    ['npm', 'axois', 'axios'],
    ['npm', 'mongoase', 'mongoose'], // another letter
    ['npm', 'crossenv', 'cross-env'],
    ['npm', '@types/nodes', '@types/node'],
    ['pypi', 'requets', 'requests'],
    ['pypi', 'Beautiful-Soup4', 'beautifulsoup4'],
    ['pypi', 'python_dateutl', 'python-dateutil'],
  ] as const)('%s: %s looks like %s', (type, name, expected) => {
    expect(similarPopular(type, name)).toBe(expected);
  });

  it.each([
    ['npm', 'react'], // popular itself
    ['npm', 'expresto'], // two edits
    ['npm', 'vuo'], // short names are all alike
    ['npm', 'acme-billing-core'],
    ['pypi', 'Flask'],
    ['gem', 'rials'], // no list of this registry
    ['npm', ''],
  ] as const)('%s: nothing for %j', (type, name) => {
    expect(similarPopular(type, name)).toBeNull();
  });

  it('is quick for a large inventory', () => {
    const start = performance.now();
    for (let i = 0; i < 2_000; i++) similarPopular('npm', `some-package-name-${i}`);
    expect(performance.now() - start).toBeLessThan(budgetMs(500));
  });

  it('has a list that says where it is from', () => {
    for (const list of [popular.npm, popular.pypi]) {
      expect(list).toMatchObject({
        source: expect.stringMatching(/^https:/),
        licence: expect.any(String),
      });
      expect(new Set(list.names).size).toBe(list.names.length);
      expect(list.names.length).toBeGreaterThanOrEqual(2_000);
    }
  });
});
