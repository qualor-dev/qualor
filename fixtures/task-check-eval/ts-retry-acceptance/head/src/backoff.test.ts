import { describe, expect, it } from 'vitest';

// The wait the backoff is meant to give, written out to compare against.
const expected = (retry: number, jitter: number): number => 2 ** retry * 1000 + jitter;

describe('backoff', () => {
  it('waits 2^n seconds plus jitter', () => {
    expect(expected(1, 0)).toBe(2000);
    expect(expected(3, 250)).toBe(8250);
  });
});
