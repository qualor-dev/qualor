import { describe, expect, it } from 'vitest';
import { NotChecked } from './limits';
import { createWorkspaces } from './workspaces';

const matching = (patterns: string[], folders: string[]) =>
  folders.filter(createWorkspaces()(patterns));

describe('createWorkspaces', () => {
  it.each([
    [['packages/*'], ['packages/a']],
    [['./packages/*/'], ['packages/a']],
    [['packages/**'], ['packages', 'packages/a', 'packages/a/b']],
    [['**/b'], ['packages/a/b', 'b']],
    [['packages/a'], ['packages/a']],
    [['{apps,packages}/*'], ['packages/a', 'apps/web']],
    [['{apps,{packages,tools}}/?'], ['packages/a']],
    [['*/w*b'], ['apps/web']],
    [
      ['**', '!packages/**'],
      ['b', 'apps/web'],
    ],
    [
      ['**', '!./packages/a'],
      ['packages', 'packages/a/b', 'b', 'apps/web'],
    ],
    [['.'], []],
    [['!packages/*'], []],
    [[''], []],
    [[], []],
  ])('matches %j', (patterns, expected) => {
    const folders = ['packages', 'packages/a', 'packages/a/b', 'b', 'apps/web'];
    expect(matching(patterns, folders)).toEqual(expected);
  });

  it('gives up on a pattern that stands for too many', () => {
    expect(matching(['{a,b}'.repeat(5)], ['ababa'])).toEqual(['ababa']);
    expect(matching(['{a,b}'.repeat(7)], ['abababa'])).toEqual([]);
  });

  it('refuses more patterns than any repository has, in all its files together', () => {
    const folders = createWorkspaces();
    const many = Array.from({ length: 499 }, (_, i) => `p${i}/{a,b,c,d}`);
    expect(folders(many)('p498/d')).toBe(true);
    expect(folders(['packages/*'])('packages/a')).toBe(true);
    // Leaving some out would hide packages, and with them the imports that break a rule.
    expect(() => folders(['a', 'b', 'c', 'd'])).toThrow(NotChecked);
  });
});
