import { describe, expect, it } from 'vitest';
import { sanitizeMarkdown } from '../../../../cli/src/lsp/connected/markdown';
import {
  MAX_ESCAPES,
  contentSecurityPolicy,
  escapeHtml,
  escapeText,
  pageHtml,
  renderMarkdown,
} from './markdown';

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

describe('character references in text', () => {
  it('shows named, decimal and hex references in text as their characters', () => {
    expect(renderMarkdown('x &lt; y &amp;&amp; z &copy;')).toBe(
      '<p>x &lt; y &amp;&amp; z &copy;</p>',
    );
    expect(renderMarkdown('- a &gt; b')).toBe('<ul><li>a &gt; b</li></ul>');
    expect(renderMarkdown('x &#60; y &#x3c;')).toBe('<p>x &lt; y &lt;</p>');
    expect(escapeText('&#60; &#x3c; &lt; &Aacute;')).toBe('&#60; &#x3c; &lt; &Aacute;');
  });

  it('escapes a bare & and anything that only looks like a reference', () => {
    expect(renderMarkdown('AT&T & co')).toBe('<p>AT&amp;T &amp; co</p>');
    const lookalikes = ['&;', '&#;', '&#x;', '&a;', '&#12345678;', '&#x1234567;', '&1a;'];
    lookalikes.push(`&${'a'.repeat(33)};`);
    for (const text of lookalikes) {
      expect(escapeText(text), text).toBe(`&amp;${text.slice(1)}`);
    }
    expect(escapeText(`&${'a'.repeat(32)};`)).toBe(`&${'a'.repeat(32)};`);
    // A backslash-escaped & stays literal.
    expect(renderMarkdown(`${String.fromCharCode(92)}&lt;`)).toBe('<p>&amp;lt;</p>');
  });

  it('keeps attribute values and code literal', () => {
    expect(renderMarkdown('[a](https://e.com/?x=&lt;)')).toBe(
      '<p><a href="https://e.com/?x=&amp;lt;" rel="noreferrer">a</a></p>',
    );
    expect(renderMarkdown('`&lt;`')).toBe('<p><code>&amp;lt;</code></p>');
    expect(escapeHtml('&lt;')).toBe('&amp;lt;');
  });

  it('lets no reference in text become markup', () => {
    const html = renderMarkdown(
      '&lt;script&gt;alert(1)&lt;/script&gt; &lt;img src=x onerror="alert(1)"&gt; &#60;b&#62;',
    );
    expect(html).not.toMatch(/<script|<img|<b>/);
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

describe('renderMarkdown on text that is costly to lex', () => {
  const BS = String.fromCharCode(92);
  const best = (f: () => void): number =>
    Math.min(
      ...[1, 2, 3].map(() => {
        const t = performance.now();
        f();
        return performance.now() - t;
      }),
    );

  it.each(['[', '![', '[a](', `${BS}[`])(
    'renders 64 KiB of %s, as the LSP sends it, in under 50 ms',
    (unit) => {
      const sent = sanitizeMarkdown(unit.repeat(Math.ceil(65_536 / unit.length)).slice(0, 65_536));
      let html = '';
      expect(best(() => (html = renderMarkdown(sent)))).toBeLessThan(50);
      expect(html.length).toBeGreaterThan(0);
    },
  );

  it('shows the text of an over-escaped input as it reads, with no markup or link', () => {
    const sent = sanitizeMarkdown(
      `<script>x</script> [a](https://e.com) ${'['.repeat(9_000)} **b**`,
    );
    const html = renderMarkdown(sent);
    expect(html.startsWith('<pre><code>')).toBe(true);
    expect(html).not.toMatch(/<(script|a|strong|em|img)[ >]/);
    expect(html).toContain('&lt;script&gt;x&lt;/script&gt;');
    expect(html).toContain('[a](&lt;https://e.com&gt;)');
    expect(html).not.toContain(`${BS}[`);
  });

  it('keeps markdown for a long normal document under the limit', () => {
    const section = [
      '## Why it matters',
      '',
      'Reading `eval(input)` runs *any* code. See [the guide](https://docs.example.com/eval).',
      '',
      '- first (a) item.',
      '- second item, with **bold** text!',
      '',
      '```js',
      'const x = [1, 2, 3].map((n) => n * 2);',
      '```',
      '',
    ].join('\n');
    const sent = sanitizeMarkdown(section.repeat(60));
    expect(sent.split(BS).length - 1).toBeLessThan(MAX_ESCAPES);
    const html = renderMarkdown(sent);
    expect(html).toContain('<h2>Why it matters</h2>');
    expect(html).toContain(
      '<a href="https://docs.example.com/eval" rel="noreferrer">the guide</a>',
    );
    expect(html).toContain('<ul>');
    expect(html).toContain('<pre><code>');
  });

  it('switches at the limit and not before', () => {
    const at = (n: number) => `${BS}[`.repeat(n);
    expect(renderMarkdown(at(MAX_ESCAPES))).toContain('<p>');
    expect(renderMarkdown(at(MAX_ESCAPES + 1)).startsWith('<pre><code>')).toBe(true);
  });
});
