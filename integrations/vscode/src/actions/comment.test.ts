import { describe, expect, it } from 'vitest';
import { COMMENT_MAX, commentProblem } from './comment';

describe('commentProblem', () => {
  it('requires a comment of at most 2 000 characters', () => {
    expect(commentProblem('  ')).toBe('A comment is required.');
    expect(commentProblem('x'.repeat(2_001))).toBe('At most 2,000 characters.');
    expect(commentProblem('not reachable')).toBeNull();
  });

  it('refuses a comment holding U+0000, which the server refuses', () => {
    for (const text of ['a\u0000b', '\u0000', ` x\u0000 `]) {
      expect(commentProblem(text), JSON.stringify(text)).toBe(
        'A comment cannot contain a NUL character.',
      );
    }
    expect(commentProblem('a\u0001b')).toBeNull();
  });

  it('counts the trimmed text, as the transition sends it', () => {
    expect(COMMENT_MAX).toBe(2_000);
    expect(commentProblem(` ${'x'.repeat(2_000)} `)).toBeNull();
  });
});
