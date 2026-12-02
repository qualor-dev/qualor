import { describe, expect, it } from 'vitest';
import { trimTrailingSlashes } from './trailing-slash';

describe('trimTrailingSlashes', () => {
  it('cuts every slash at the end and nothing else', () => {
    expect(trimTrailingSlashes('https://x.test/a/')).toBe('https://x.test/a');
    expect(trimTrailingSlashes('https://x.test/a///')).toBe('https://x.test/a');
    expect(trimTrailingSlashes('https://x.test/a')).toBe('https://x.test/a');
    expect(trimTrailingSlashes('/a//b')).toBe('/a//b');
    expect(trimTrailingSlashes('///')).toBe('');
    expect(trimTrailingSlashes('')).toBe('');
  });

  it('is linear on a long run of slashes', () => {
    const start = Date.now();
    expect(trimTrailingSlashes(`${'/'.repeat(50_000)}x`)).toBe(`${'/'.repeat(50_000)}x`);
    expect(trimTrailingSlashes('/'.repeat(50_000))).toBe('');
    expect(Date.now() - start).toBeLessThan(1000);
  });
});
