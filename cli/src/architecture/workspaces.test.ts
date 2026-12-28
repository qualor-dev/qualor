import { describe, expect, it } from 'vitest';
import { workspaceFolders } from './workspaces';

const matching = (patterns: string[], folders: string[]) =>
  folders.filter(workspaceFolders(patterns));

describe('workspaceFolders', () => {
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
});
