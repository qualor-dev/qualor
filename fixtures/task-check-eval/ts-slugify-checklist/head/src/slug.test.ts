import { describe, expect, it } from 'vitest';
import { slugify } from './slug';

describe('slugify', () => {
  it('replaces runs of punctuation with one hyphen and trims the ends', () => {
    expect(slugify('  Hello,   World! ')).toBe('hello-world');
  });

  it('cuts at 60 characters without a trailing hyphen', () => {
    expect(slugify(`${'a'.repeat(59)} b`)).toBe('a'.repeat(59));
  });
});
