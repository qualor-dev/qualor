import { describe, expect, it } from 'vitest';
import { MAX_MARKDOWN_CHARS } from './limits';
import { sanitizeMarkdown } from './markdown';

describe('sanitizeMarkdown', () => {
  it('escapes raw HTML but keeps code spans and fenced blocks as written', () => {
    expect(sanitizeMarkdown('<img src=x onerror=a()> `List<String>`\n```\n<b>\n```')).toBe(
      '&lt;img src=x onerror=a()> `List<String>`\n```\n<b>\n```',
    );
  });

  it('keeps a tilde fence open until a matching closing fence', () => {
    expect(sanitizeMarkdown('~~~\n<b>\n```\n<i>\n~~~\n<u>')).toBe(
      '~~~\n<b>\n```\n<i>\n~~~\n&lt;u>',
    );
  });

  it.each([
    'javascript:alert(1)',
    'command:workbench.action.terminal.new',
    'vscode://x',
    'data:text/html,x',
    ' JavaScript:x',
    'JaVaScRiPt:x',
    'java&#115;cript:x',
    'java&#x73;cript:x',
    'java\tscript:x',
    'vbscript:x',
    '/relative/path',
    '<javascript:x>',
  ])('drops the link target %s', (url) => {
    expect(sanitizeMarkdown(`[t](${url})`)).toBe('t');
  });

  it('drops a javascript link whose text is a code span', () => {
    expect(sanitizeMarkdown('[`x`](javascript:y)')).toBe('`x`');
  });

  it('keeps https, http and mailto links, with a title', () => {
    const md = '[a](https://x.test/p?q=1) [b](HTTP://x.test) [c](mailto:a@b.test "t")';
    expect(sanitizeMarkdown(md)).toBe(md);
  });

  it('removes images, whatever their scheme, and keeps the alt text', () => {
    expect(
      sanitizeMarkdown(
        '![pic](https://x.test/a.png) ![d](data:image/png;base64,AAAA) ![](https://x.test)',
      ),
    ).toBe('pic d ');
    expect(sanitizeMarkdown('[![a](u.png)](javascript:x)')).toBe('a');
  });

  it('kills autolinks and reference definitions with another scheme', () => {
    expect(sanitizeMarkdown('<https://x.test> <javascript:alert(1)>')).toBe(
      '&lt;https://x.test> &lt;javascript:alert(1)>',
    );
    expect(sanitizeMarkdown('[a][r]\n\n[r]: javascript:alert(1)\n[s]: https://x.test "t"')).toBe(
      '[a][r]\n\n\n[s]: https://x.test "t"',
    );
  });

  it('does not touch links inside a fenced block', () => {
    expect(sanitizeMarkdown('```\n[t](javascript:x)\n```')).toBe('```\n[t](javascript:x)\n```');
  });

  it('drops bidi, zero-width and control characters but keeps newlines and tabs', () => {
    expect(sanitizeMarkdown('a\u202eb\u200bc\u0000d\u001be\u0085f\ufeffg\r\n\th')).toBe(
      'abcdefg\n\th',
    );
  });

  it('bounds the length with a final ellipsis, also after escaping grows it', () => {
    const out = sanitizeMarkdown('x'.repeat(MAX_MARKDOWN_CHARS + 10));
    expect(out).toHaveLength(MAX_MARKDOWN_CHARS);
    expect(out.endsWith('\u2026')).toBe(true);
    expect(sanitizeMarkdown('abcdef', 4)).toBe('abc\u2026');
    expect(sanitizeMarkdown('abcd', 4)).toBe('abcd');
    expect(sanitizeMarkdown('<<', 4)).toBe('&lt\u2026');
  });
});
