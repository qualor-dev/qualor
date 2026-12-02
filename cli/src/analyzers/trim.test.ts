import { describe, expect, it } from 'vitest';
import { trimEndChars, trimStartChars } from './trim';

describe('trimEndChars / trimStartChars', () => {
  it('cut a run of the listed characters from one end only', () => {
    expect(trimEndChars('a//b///', '/')).toBe('a//b');
    expect(trimEndChars('a/\\/', '\\/')).toBe('a');
    expect(trimEndChars('///', '/')).toBe('');
    expect(trimEndChars('', '/')).toBe('');
    expect(trimEndChars('abc', '/')).toBe('abc');
    expect(trimStartChars('--a--', '-')).toBe('a--');
    expect(trimStartChars('---', '-')).toBe('');
  });

  it('finish fast on a long run followed by another character (the `/+$` worst case)', () => {
    const start = performance.now();
    expect(trimEndChars(`${'/'.repeat(50_000)}x`, '/')).toBe(`${'/'.repeat(50_000)}x`);
    expect(trimEndChars(`x${'/'.repeat(50_000)}`, '/')).toBe('x');
    expect(trimStartChars(`${'-'.repeat(50_000)}x`, '-')).toBe('x');
    expect(performance.now() - start).toBeLessThan(500);
  });
});
