import { describe, expect, it } from 'vitest';
import { governingLanguage } from './profile-language';

describe('governingLanguage', () => {
  it.each([
    ['ruff', 'python', 'python'],
    ['qualor', 'typescript', 'typescript'],
    ['gitleaks', 'python', '*'],
    ['qualor', 'other', '*'],
    ['qualor', null, '*'],
  ])('governingLanguage(%s, %s) is %s', (engine, lang, expected) => {
    expect(governingLanguage(engine!, lang)).toBe(expected);
  });
});
