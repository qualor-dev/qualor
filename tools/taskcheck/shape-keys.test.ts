import { describe, expect, it } from 'vitest';
import { missingKeys } from './shape-keys';

describe('missingKeys', () => {
  it('is empty when the answer has every key and more', () => {
    expect(missingKeys({ a: 1, b: { c: 2 } }, { a: 'x', b: { c: 'y', d: 3 }, e: 4 })).toEqual([]);
  });

  it('names the paths the answer lacks, never a value', () => {
    expect(missingKeys({ a: 1, b: { c: 2, d: 3 } }, { b: { c: 'secret' } })).toEqual(['a', 'b.d']);
  });

  it('reads an array through its first element, and an empty one says nothing', () => {
    expect(missingKeys({ list: [{ x: 1, y: 2 }] }, { list: [{ x: 1 }, { x: 2, y: 3 }] })).toEqual([
      'list[].y',
    ]);
    expect(missingKeys({ list: [{ x: 1 }] }, { list: [] })).toEqual([]);
    expect(missingKeys({ list: [] }, { list: [{ x: 1 }] })).toEqual([]);
    expect(missingKeys([{ id: 1 }], { id: 1 })).toEqual(['(array)']);
  });

  it('names a value of the wrong kind, and leaves a skipped path unread', () => {
    expect(missingKeys({ a: { b: 1 } }, { a: 'text' })).toEqual(['a']);
    expect(missingKeys({ f: { x: 1 } }, { f: {} }, new Set(['f']))).toEqual([]);
    expect(missingKeys({ f: { x: 1 } }, {})).toEqual(['f']);
  });
});
