import { describe, expect, it } from 'vitest';
import { trimChars, trimEndChars, trimStartChars } from './trim';

describe('trimEndChars, trimStartChars and trimChars', () => {
  it('cut the run of the listed characters at one end only', () => {
    expect(trimEndChars('a//b///', '/')).toBe('a//b');
    expect(trimEndChars('a/\\/', '\\/')).toBe('a');
    expect(trimEndChars('///', '/')).toBe('');
    expect(trimEndChars('', '/')).toBe('');
    expect(trimEndChars('abc', '/')).toBe('abc');
    expect(trimEndChars('x==\n', '=')).toBe('x==\n');
    expect(trimStartChars('--a--', '-')).toBe('a--');
    expect(trimStartChars('---', '-')).toBe('');
  });

  it('cut both ends with trimChars and keep the inside', () => {
    expect(trimChars('//a//b//', '/')).toBe('a//b');
    expect(trimChars('///', '/')).toBe('');
    expect(trimChars(' \t a b \t ', ' \t')).toBe('a b');
    expect(trimChars(' a\n', ' \t')).toBe(' a\n');
  });

  it('finish fast on long runs that do not end the text (the `/+$` worst case)', () => {
    const run = '/'.repeat(50_000);
    const start = performance.now();
    expect(trimEndChars(`${run}x`, '/')).toBe(`${run}x`);
    expect(trimEndChars(`x${run}`, '/')).toBe('x');
    expect(trimStartChars(`${run}x`, '/')).toBe('x');
    expect(trimChars(`a${run}b`, '/')).toBe(`a${run}b`);
    expect(performance.now() - start).toBeLessThan(500);
  });
});
