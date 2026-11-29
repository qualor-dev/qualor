import { describe, expect, it } from 'vitest';
import { branchUrl, issuesUrl, issueUrl } from './links';

describe('links', () => {
  it('builds the branch URL with encoded segments', () => {
    expect(branchUrl('https://q.example/', 'p 1', 'b/2')).toBe(
      'https://q.example/projects/p%201?branch=b%2F2',
    );
  });

  it('keeps a path prefix', () => {
    expect(branchUrl('https://h/qualor', 'p', 'b')).toBe('https://h/qualor/projects/p?branch=b');
  });

  it('builds the issues and issue URLs the same way', () => {
    expect(issuesUrl('https://q.example/', 'p 1', 'b/2')).toBe(
      'https://q.example/projects/p%201/issues?branch=b%2F2',
    );
    expect(issueUrl('https://q.example/', 'p 1', 'i/9')).toBe(
      'https://q.example/projects/p%201/issues/i%2F9',
    );
  });
});
