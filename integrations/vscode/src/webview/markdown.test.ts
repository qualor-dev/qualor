import { describe, expect, it } from 'vitest';
import { contentSecurityPolicy, escapeHtml, pageHtml, renderMarkdown } from './markdown';

/** A real tag (not escaped text) that carries an event handler or a style attribute. */
const TAG_WITH_HANDLER = /<[^>]*\s(on\w+|style)=/i;

describe('renderMarkdown', () => {
  it('escapes raw HTML', () => {
    const html = renderMarkdown('<script>alert(1)</script>');
    expect(html).not.toContain('<script');
    expect(html).toContain('&lt;script&gt;');
  });

  it('escapes inline HTML, handlers and styles inside a paragraph', () => {
    const html = renderMarkdown('a <img src=x onerror="alert(1)"> b <b style="x">c</b>');
    expect(html).not.toMatch(/<img|<b[ >]/);
    expect(html).not.toMatch(TAG_WITH_HANDLER);
  });

  it('keeps https and http links with rel="noreferrer"', () => {
    expect(renderMarkdown('[docs](https://docs.example.com/a?b=1&c=2)')).toBe(
      '<p><a href="https://docs.example.com/a?b=1&amp;c=2" rel="noreferrer">docs</a></p>',
    );
    expect(renderMarkdown('[plain](http://example.com/)')).toContain('href="http://example.com/"');
  });

  it.each([
    'javascript:alert(1)',
    'JaVaScRiPt:alert(1)',
    'data:text/html,<b>x</b>',
    'command:workbench.action.reloadWindow',
    'vscode://file/etc/passwd',
    'file:///etc/passwd',
    '/relative/path',
    'relative.html',
    '//example.com/x',
    'http://',
  ])('drops the link %s and keeps its text', (href) => {
    const html = renderMarkdown(`[x](${href})`);
    expect(html).toBe('<p>x</p>');
  });

  it('escapes a link label and an autolink', () => {
    const html = renderMarkdown('[<b>x</b>](https://example.com) <https://example.com/y>');
    expect(html).not.toContain('<b>');
    expect(html).toContain('href="https://example.com/y"');
  });

  it('turns images into their alt text', () => {
    const html = renderMarkdown('![a "cat"](https://example.com/c.png)');
    expect(html).not.toContain('<img');
    expect(html).toContain('a &quot;cat&quot;');
  });

  it('escapes code blocks and inline code', () => {
    const html = renderMarkdown('`<i>x</i>`\n\n```js\n<script>alert(1)</script>\n```');
    expect(html).toContain('<code>&lt;i&gt;x&lt;/i&gt;</code>');
    expect(html).toContain('<pre><code>&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).not.toContain('<script');
  });

  it('renders headings, lists, tables and emphasis', () => {
    const html = renderMarkdown(
      [
        '## Title',
        '',
        '**bold** *em* ~~gone~~',
        '',
        '- one',
        '- two',
        '',
        '3. three',
        '4. four',
        '',
        '> quoted',
        '',
        '---',
        '',
        '| a | b |',
        '|---|---|',
        '| 1 | <x> |',
      ].join('\n'),
    );
    expect(html).toContain('<h2>Title</h2>');
    expect(html).toContain('<strong>bold</strong> <em>em</em> <del>gone</del>');
    expect(html).toContain('<ul><li>one</li><li>two</li></ul>');
    expect(html).toContain('<ol start="3"><li>three</li><li>four</li></ol>');
    expect(html).toContain('<blockquote><p>quoted</p></blockquote>');
    expect(html).toContain('<hr>');
    expect(html).toContain('<thead><tr><th>a</th><th>b</th></tr></thead>');
    expect(html).toContain('<td>&lt;x&gt;</td>');
  });

  it('never emits an event handler or a style attribute', () => {
    const html = renderMarkdown(
      '# h\n\n<div onclick="x()" style="color:red">z</div>\n\n[a](https://e.com "t\\" onmouseover=\\"x")',
    );
    expect(html).not.toMatch(TAG_WITH_HANDLER);
  });
});

describe('escapeHtml', () => {
  it('escapes the characters that end text and double-quoted attributes', () => {
    expect(escapeHtml('<a href="x">&')).toBe('&lt;a href=&quot;x&quot;&gt;&amp;');
  });
});

describe('pageHtml', () => {
  const base = {
    title: 'T',
    bodyHtml: '<p>b</p>',
    cspSource: 'vscode-webview:',
    styleUri: 's.css',
    link: null,
  };

  it('puts the strict CSP first in the page and no script anywhere', () => {
    const html = pageHtml(base);
    expect(html).toContain(
      `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src vscode-webview:; img-src vscode-webview:; font-src vscode-webview:;">`,
    );
    expect(html).not.toMatch(/<script/i);
    expect(html.indexOf('<head>\n<meta http-equiv="Content-Security-Policy"')).toBeGreaterThan(-1);
    expect(contentSecurityPolicy('x')).toBe(
      "default-src 'none'; style-src x; img-src x; font-src x;",
    );
  });

  it('escapes the title, the stylesheet and the link', () => {
    const html = pageHtml({
      ...base,
      title: '<b>"t"</b>',
      styleUri: 'a"b.css',
      link: { href: 'https://e.com/?a="1"&b', label: '<i>go</i>' },
    });
    expect(html).toContain('<title>&lt;b&gt;&quot;t&quot;&lt;/b&gt;</title>');
    expect(html).toContain('href="a&quot;b.css"');
    expect(html).toContain(
      'href="https://e.com/?a=&quot;1&quot;&amp;b" rel="noreferrer">&lt;i&gt;go&lt;/i&gt;</a>',
    );
  });
});
