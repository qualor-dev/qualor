import { describe, expect, it } from 'vitest';
import { forgejoApiRoot, forgejoBaseUrlProblem, FORGEJO_PR_NUMBER, parseRepoRef } from './url';

describe('forgejoBaseUrlProblem', () => {
  it.each([
    'https://git.example.org',
    'https://git.example.org/forgejo',
    'https://git.example.org:3000',
    'http://forgejo.lan:3000',
  ])('accepts the web address %s', (url) => {
    expect(forgejoBaseUrlProblem(url)).toBeNull();
  });

  it.each([
    'https://git.example.org/api/v1',
    'https://git.example.org/api',
    'https://git.example.org/forgejo/api/v1/',
  ])('refuses the API root %s with a hint', (url) => {
    expect(forgejoBaseUrlProblem(url)).toBe(
      'Use the address of the Forgejo web site, without /api/v1',
    );
  });
});

describe('forgejoApiRoot', () => {
  it('is the base address under /api/v1', () => {
    expect(forgejoApiRoot('https://git.example.org/forgejo')).toBe(
      'https://git.example.org/forgejo/api/v1',
    );
  });
});

describe('parseRepoRef', () => {
  it('splits owner/repo', () => {
    expect(parseRepoRef('acme/payments')).toEqual({ owner: 'acme', repo: 'payments' });
    expect(parseRepoRef('a.b_c-d/e.f')).toEqual({ owner: 'a.b_c-d', repo: 'e.f' });
  });

  it.each([
    '',
    'acme',
    'acme/',
    '/payments',
    'acme/payments/extra',
    '../payments',
    'acme/..',
    './x',
    'acme/pay ments',
    'acme/pay?ments',
    'acme/pay%2Fments',
    `${'a'.repeat(101)}/x`,
  ])('refuses %j', (ref) => {
    expect(parseRepoRef(ref)).toBeNull();
  });
});

describe('FORGEJO_PR_NUMBER', () => {
  it('is 1 to 10 digits, never starting with 0', () => {
    for (const ok of ['1', '12', '2147483647']) expect(FORGEJO_PR_NUMBER.test(ok)).toBe(true);
    for (const bad of ['0', '012', '', '12345678901', '1/2', '1 ', 'feature/x', '-1']) {
      expect(FORGEJO_PR_NUMBER.test(bad), bad).toBe(false);
    }
  });
});
