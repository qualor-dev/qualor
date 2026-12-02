import { describe, expect, it } from 'vitest';
import { trimTrailingSeparators, trimTrailingSlashes } from './trim-slashes';

const BACKSLASH = String.fromCharCode(92);

describe('trimTrailingSlashes', () => {
  it('removes every slash at the end, and only there', () => {
    expect(trimTrailingSlashes('https://h/qualor///')).toBe('https://h/qualor');
    expect(trimTrailingSlashes('/a//b/')).toBe('/a//b');
    expect(trimTrailingSlashes(`a${BACKSLASH}`)).toBe(`a${BACKSLASH}`);
    expect(trimTrailingSlashes('///')).toBe('');
    expect(trimTrailingSlashes('')).toBe('');
    expect(trimTrailingSlashes(`a${BACKSLASH}`)).toBe(`a${BACKSLASH}`);
  });

  it('takes one pass over a very long run of slashes', () => {
    const run = `a${'/'.repeat(50_000)}x${'/'.repeat(50_000)}`;
    const started = Date.now();
    expect(trimTrailingSlashes(run)).toBe(`a${'/'.repeat(50_000)}x`);
    expect(trimTrailingSlashes('/'.repeat(50_000) + 'x')).toBe('/'.repeat(50_000) + 'x');
    expect(Date.now() - started).toBeLessThan(1_000);
  });
});

describe('trimTrailingSeparators', () => {
  it('removes slashes and backslashes at the end', () => {
    const messy = `C:${BACKSLASH}work${BACKSLASH}x${BACKSLASH}/${BACKSLASH}`;
    expect(trimTrailingSeparators(messy)).toBe(`C:${BACKSLASH}work${BACKSLASH}x`);
    expect(trimTrailingSeparators('/home/x//')).toBe('/home/x');
    expect(trimTrailingSeparators('/home/x')).toBe('/home/x');
  });
});
