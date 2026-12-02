import { describe, expect, it } from 'vitest';
import { trimBlanks, trimTrailing } from './trim';

describe('trimTrailing', () => {
  it('cuts the trailing run of one character only', () => {
    expect(trimTrailing('a//b///', '/')).toBe('a//b');
    expect(trimTrailing('///', '/')).toBe('');
    expect(trimTrailing('', '/')).toBe('');
    expect(trimTrailing('abc', '/')).toBe('abc');
    expect(trimTrailing('x==\n', '=')).toBe('x==\n');
  });

  it('is linear on a long run that does not end the text', () => {
    const text = `${'/'.repeat(50_000)}x`;
    const start = performance.now();
    expect(trimTrailing(text, '/')).toBe(text);
    expect(performance.now() - start).toBeLessThan(200);
  });
});

describe('trimBlanks', () => {
  it('cuts SP and HTAB at both ends, nothing else', () => {
    expect(trimBlanks(' \t a b \t ')).toBe('a b');
    expect(trimBlanks(' \t ')).toBe('');
    expect(trimBlanks('\u00a0a\n')).toBe('\u00a0a\n');
  });

  it('is linear on a long run of blanks inside the text', () => {
    const text = `a${' \t'.repeat(25_000)}b`;
    const start = performance.now();
    expect(trimBlanks(text)).toBe(text);
    expect(performance.now() - start).toBeLessThan(200);
  });
});
