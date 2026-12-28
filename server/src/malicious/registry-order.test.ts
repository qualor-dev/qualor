import { describe, expect, it } from 'vitest';
import { compareInRegistry, type RegistryOrder } from './registry-order';

describe('compareInRegistry', () => {
  it.each<[RegistryOrder, string[]]>([
    // Each list from the lowest version to the highest.
    ['gem', ['1.0.0', '1.0.0.1', '1.2.3.4', '1.2.3.10', '1.10', '2']],
    ['gem', ['1.0.a', '1.0.a.2', '1.0.b1', '1.0.b2', '1.0.b10', '1.0.0', '1.0.1']],
    ['gem', ['2.0.0.beta', '2.0.0.dev', '2.0.0.pre1', '2.0.0.rc1', '2.0.0']],
    ['gem', ['1.0-1', '1.0', '1.0.1']], // RubyGems reads a hyphen as `.pre.`
    ['nuget', ['1.2.3.3', '1.2.3.4-preview1', '1.2.3.4-preview2', '1.2.3.4', '1.2.3.5']],
    ['nuget', ['1.0.0-1', '1.0.0-2', '1.0.0-10', '1.0.0-alpha', '1.0.0-alpha.1', '1.0.0']],
    ['nuget', ['1.0.0-beta10', '1.0.0-beta2', '1.0.0-dev', '1.0.0-p1', '1.0.0']],
    ['composer', ['1.0-dev', '1.0-alpha', '1.0-b1', '1.0-beta2', '1.0-RC1', '1.0', '1.0-p1']],
    ['composer', ['1.0.0', '1.0.0-patch1', '1.0.0-pl2', '1.0.0.1', '1.0.1']],
  ])('has the order of %s for %j', (order, versions) => {
    versions.forEach((a, i) => {
      versions.forEach((b, j) => {
        expect(compareInRegistry(order, a, b), `${a} and ${b}`).toBe(Math.sign(i - j));
      });
    });
  });

  it.each<[RegistryOrder, string, string]>([
    ['gem', '1.2', '1.2.0'],
    ['gem', '1.0-1', '1.0.pre.1'],
    ['nuget', '1.2.0.0', '1.2'],
    ['nuget', '1.0.0+build.5', '1.0.0'],
    ['nuget', '1.0.0-Beta', '1.0.0-beta'],
    ['nuget', '01.2', '1.2'],
    ['composer', 'v1.2', '1.2.0'],
    ['composer', '1.0-BETA1', '1.0.0-b1'],
    ['composer', '1.0-stable', '1.0'],
  ])('knows that for %s %s is %s', (order, a, b) => {
    expect(compareInRegistry(order, a, b)).toBe(0);
  });

  it('has no order for what does not start with a number', () => {
    expect(compareInRegistry('composer', 'dev-main', '1.0')).toBeNull();
    expect(compareInRegistry('gem', '1.0', '')).toBeNull();
  });

  it('takes any unknown word for a pre-release', () => {
    for (const order of ['gem', 'nuget', 'composer'] as const) {
      for (const word of ['constructor', 'valueof', 'nightly']) {
        expect(compareInRegistry(order, `1.0-${word}`, '1.0'), `${order} ${word}`).toBe(-1);
        expect(compareInRegistry(order, '1.0', `1.0-${word}`), `${order} ${word}`).toBe(1);
      }
    }
  });

  it('compares numbers of any length', () => {
    expect(compareInRegistry('gem', '1.99999999999999999998', '1.99999999999999999999')).toBe(-1);
  });
});
