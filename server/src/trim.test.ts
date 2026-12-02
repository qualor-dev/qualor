import { describe, expect, it } from 'vitest';
import { trimChar, trimEndChar } from './trim';

describe('trimEndChar', () => {
  it('drops only the run at the end', () => {
    expect(trimEndChar('a//b///', '/')).toBe('a//b');
    expect(trimEndChar('///', '/')).toBe('');
    expect(trimEndChar('', '/')).toBe('');
    expect(trimEndChar('abc', '/')).toBe('abc');
    expect(trimEndChar('a\\\\\\', '\\')).toBe('a');
  });

  it('is linear on a long run that does not end the string', () => {
    const started = performance.now();
    const text = `a${'/'.repeat(50_000)}b`;
    expect(trimEndChar(text, '/')).toBe(text);
    expect(performance.now() - started).toBeLessThan(200);
  });
});

describe('trimChar', () => {
  it('drops the runs at both ends and keeps the inside', () => {
    expect(trimChar('//a//b//', '/')).toBe('a//b');
    expect(trimChar('///', '/')).toBe('');
    expect(trimChar('a', '/')).toBe('a');
  });

  it('is linear on long runs inside the string', () => {
    const started = performance.now();
    const text = `a${'/'.repeat(50_000)}b${'/'.repeat(50_000)}c`;
    expect(trimChar(text, '/')).toBe(text);
    expect(performance.now() - started).toBeLessThan(200);
  });
});
