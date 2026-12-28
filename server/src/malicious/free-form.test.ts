import { describe, expect, it } from 'vitest';
import { compareFreeForm } from './free-form';

describe('compareFreeForm', () => {
  it.each([
    // Each list from the lowest version to the highest.
    [['1.0.0', '1.0.0.1', '1.2.3.4', '1.2.3.10', '1.10', '2']],
    [
      [
        '2.0.0.dev',
        '2.0.0.alpha1',
        '2.0.0.beta',
        '2.0.0.beta2',
        '2.0.0.pre1',
        '2.0.0.rc1',
        '2.0.0',
      ],
    ],
    [['1.2.3.3', '1.2.3.4-preview1', '1.2.3.4-preview2', '1.2.3.4', '1.2.3.5']],
    [['1.0-dev', '1.0-RC1', '1.0', '1.0-p1', '1.0-patch2', '1.0.1']],
    [['0.9', '1.0.a', '1.0.0']],
  ])('puts %j in order', (versions) => {
    versions.forEach((a, i) => {
      versions.forEach((b, j) => {
        expect(compareFreeForm(a, b), `${a} and ${b}`).toBe(Math.sign(i - j));
      });
    });
  });

  it('knows equal versions in other words', () => {
    for (const [a, b] of [
      ['v1.2', '1.2.0'],
      ['1.2.0.0', '1.2'],
      ['1.0.0+build.5', '1.0.0'],
      ['1.0-BETA1', '1.0.beta.1'],
      ['01.2', '1.2'],
    ] as const) {
      expect(compareFreeForm(a, b), `${a} and ${b}`).toBe(0);
    }
  });

  it('has no order for what does not start with a number', () => {
    expect(compareFreeForm('dev-main', '1.0')).toBeNull();
    expect(compareFreeForm('1.0', '')).toBeNull();
  });

  it('compares numbers of any length', () => {
    expect(compareFreeForm('1.99999999999999999998', '1.99999999999999999999')).toBe(-1);
  });
});
