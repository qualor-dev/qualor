import { describe, expect, it } from 'vitest';
import { limitOf, page, type Item } from './pagination';

const items: Item[] = [1, 2, 3, 4, 5].map((n) => ({ id: n, createdAt: n * 10 }));

describe('pagination', () => {
  it('defaults to 25 and refuses a limit over 100', () => {
    expect(limitOf(undefined)).toBe(25);
    expect(limitOf('100')).toBe(100);
    expect(() => limitOf('101')).toThrow(RangeError);
    expect(() => limitOf('0')).toThrow(RangeError);
    expect(() => limitOf('abc')).toThrow(RangeError);
  });

  it('ends with a null cursor on the last page', () => {
    expect(page(items, 5).next).toBeNull();
  });

  it('returns the newest items first and a cursor for the next page', () => {
    const first = page(items, 2);
    expect(first.items.map((i) => i.id)).toEqual([5, 4]);
    expect(first.next).not.toBeNull();
    expect(page(items, 2, first.next ?? undefined).items.map((i) => i.id)).toEqual([3, 2]);
  });
});
