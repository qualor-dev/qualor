import { describe, expect, it } from 'vitest';
import { COMMENT_MAX, commentProblem } from './comment';

describe('commentProblem', () => {
  it('requires a comment of at most 2 000 characters', () => {
    expect(commentProblem('  ')).toBe('A comment is required.');
    expect(commentProblem('x'.repeat(2_001))).toBe('At most 2,000 characters.');
    expect(commentProblem('not reachable')).toBeNull();
  });

  it('counts the trimmed text, as the transition sends it', () => {
    expect(COMMENT_MAX).toBe(2_000);
    expect(commentProblem(` ${'x'.repeat(2_000)} `)).toBeNull();
  });
});
