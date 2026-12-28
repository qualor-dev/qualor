import { describe, expect, it } from 'vitest';
import { budgetMs } from '../../test/perf';
import { excluder } from './exclude';

describe('excluder', () => {
  it.each([
    ['@acme/*', '@acme/ui', true],
    ['@acme/*', '@acme/ui/deep', true],
    ['@acme/*', '@acme-tools/ui', false],
    ['com.acme:*', 'com.acme:db', true],
    ['com.acme.*', 'com.acme.shop:db', true],
    ['*-internal', 'billing-internal', true],
    ['*-internal', 'billing-internal-x', false],
    ['acme*core*', 'acme-x-core-y', true],
    ['acme', 'acme', true],
    ['acme', 'acme2', false],
    ['*', 'anything', true],
    ['a*a', 'a', false],
    ['.*', 'anything', false],
  ])('%s and %s: %s', (pattern, name, expected) => {
    expect(excluder([pattern])(name)).toBe(expected);
  });

  it('would rather keep a name back: case and the separators - _ . do not matter', () => {
    expect(excluder(['ACME_*'])('acme-billing')).toBe(true);
    expect(excluder(['acme-billing'])('Acme.Billing')).toBe(true);
  });

  it('keeps everything without patterns, and any of several is enough', () => {
    expect(excluder([])('left-pad')).toBe(false);
    expect(excluder(['a*', 'left-*'])('left-pad')).toBe(true);
  });

  it('is quick for a pattern of many stars', () => {
    const isExcluded = excluder(['*a'.repeat(100) + 'b']);
    const start = performance.now();
    for (let i = 0; i < 200; i++) expect(isExcluded('a'.repeat(512))).toBe(false);
    expect(performance.now() - start).toBeLessThan(budgetMs(500));
  });
});
