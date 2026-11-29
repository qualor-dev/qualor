import { describe, expect, it } from 'vitest';
import { openInVsCodeLink, VSCODE_OPEN_PREFIX } from './open-in-editor';

const base = {
  server: 'https://review.example.com',
  projectKey: 'acme/shop',
  path: 'src/a b.ts',
  line: 12,
  issueId: '0190a6c2-0000-7000-8000-0000000000a1',
};

describe('openInVsCodeLink', () => {
  it('starts with the extension prefix and encodes every value', () => {
    const link = openInVsCodeLink(base);
    expect(link.startsWith(VSCODE_OPEN_PREFIX)).toBe(true);
    expect(link).toBe(
      'vscode://qualor.qualor-vscode/open?server=https%3A%2F%2Freview.example.com' +
        '&project=acme%2Fshop&path=src%2Fa%20b.ts&line=12&issue=0190a6c2-0000-7000-8000-0000000000a1',
    );
  });

  it('makes the line a whole number of at least 1', () => {
    expect(openInVsCodeLink({ ...base, line: 0 })).toContain('&line=1&');
    expect(openInVsCodeLink({ ...base, line: 3.7 })).toContain('&line=3&');
    expect(openInVsCodeLink({ ...base, line: Number.NaN })).toContain('&line=1&');
  });
});
