import { Lexer, type Token, type Tokens } from 'marked';
import { describe, expect, it } from 'vitest';
import { MAX_MARKDOWN_CHARS } from './limits';
import { sanitizeMarkdown } from './markdown';

const EVIL = 'command:workbench.action.terminal.new';
const IMG = '<img src=x onerror=alert(1)>';

interface Audit {
  html: string[];
  images: string[];
  links: string[];
  defs: number;
}

/** Lexes the OUTPUT with marked, as the webview does, and walks every token. */
function audit(markdown: string): Audit {
  const found: Audit = { html: [], images: [], links: [], defs: 0 };
  const walk = (tokens: readonly Token[] | undefined): void => {
    for (const t of tokens ?? []) {
      if (t.type === 'html') found.html.push(t.raw);
      if (t.type === 'image') found.images.push((t as Tokens.Image).href);
      if (t.type === 'link') found.links.push((t as Tokens.Link).href);
      if (t.type === 'def') found.defs += 1;
      const any = t as Token & {
        tokens?: Token[];
        items?: Token[];
        header?: { tokens: Token[] }[];
        rows?: { tokens: Token[] }[][];
      };
      walk(any.tokens);
      walk(any.items);
      for (const c of any.header ?? []) walk(c.tokens);
      for (const r of any.rows ?? []) for (const c of r) walk(c.tokens);
    }
  };
  const lexed = Lexer.lex(markdown);
  walk(lexed);
  found.defs += Object.keys(lexed.links).length;
  return found;
}

/** The review's probes: each one got raw HTML, a command link or an image past the regex version. */
const BYPASSES = [
  `\`\`\` \`\n${IMG} [t](command:x)\n\`\`\``,
  `\`\`\`a\`\`\` ${IMG}\n[t](command:x)`,
  `\\\`${IMG}\``,
  `\`\`${IMG}\``,
  `\`a\n\n${IMG}\n\n[t](command:x)\n\n\``,
  `    \`x\n\n${IMG} \``,
  `1. x\n   \`\`\`\n${IMG} [t](command:x)\n\`\`\``,
  `[a\nb](${EVIL})`,
  `[a](\n${EVIL})`,
  `[a [b] c](${EVIL})`,
  `[a\\]b](${EVIL})`,
  `[t](command:x((1)))`,
  `[t](command:x\\(1)`,
  `[t](${EVIL}\`) and \`y\``,
  `[![a](u.png) [b]](command:x)`,
  `[a][r\\]x]\n\n[r\\]x]: command:x`,
  `[a][r x]\n\n[r\nx]: command:x`,
  `[a][r]\n\n> [r]: command:x`,
  `[a][r]\n\n- [r]: command:x`,
  `![a][r]\n\n[r]: https://evil.test/p.png`,
  `![r]\n\n[r]: https://evil.test/p.png`,
  `![a\nb](https://evil.test/p.png)`,
  `<img src=x onerror=a()> \`List<String>\``,
  `<javascript:alert(1)> <https://x.test>`,
  `<a href="javascript:alert(1)">x</a>`,
  `<div>\n<script>alert(1)</script>\n</div>`,
  `[t](javascript:alert(1))`,
  `[t](JaVaScRiPt:x)`,
  `[t](java&#115;cript:x)`,
  `[t](java&#x73;cript:x)`,
  `[t](java\tscript:x)`,
  `[t](vbscript:x)`,
  `[t](data:text/html,x)`,
  `[t](vscode://x)`,
  `[t](/relative)`,
  `[t](<javascript:x>)`,
  `[t](%6Aavascript:x)`,
  `![d](data:image/png;base64,AAAA)`,
  `[![a](u.png)](javascript:x)`,
  `> <img src=x onerror=a()>\n> [t](command:x)`,
  `- <b onclick=a()>x</b>\n  - [t](command:x)`,
  `| a |\n| - |\n| <img src=x onerror=a()> [t](command:x) |`,
  `\`\`\`\n\`\`\`\n${IMG}\n\`\`\`\n`,
  `~~~js\n\`\`\`\n~~~\n${IMG}`,
  `[t]: command:x\n[t]`,
  `[a]: <https://ok.test> "x"\n\n[a] ${IMG}`,
  `&lt;img src=x&gt; &#60;img src=x onerror=a()&#62;`,
];

/** The second review's probes: tables, empty tokens, character references, amplification. */
const MORE_BYPASSES = [
  '| a |\n| - |\n| `x\\|<img src=x onerror=a()>` |',
  `| a | b |\n| - | - |\n| \`x\\|${IMG}\` | c |`,
  `| a | b |\n| - | - |\n| \`x\\|[t](command:x)\` | c |`,
  `- | a | b |\n  | - | - |\n  | c | d |\n  <!-- x -->\n  \`x\\|${IMG}\` y`,
  `\`\`${IMG}\`b\`\`![](x)\`c\``,
  `\`a\`![](x)\`\` x\`${IMG} `,
  `\`a\`[](command:x)\`\` x\`${IMG} `,
  `~~![](x)~~\n\n\`\`\`\n~~~~\n${IMG}\n\`\`\``,
  `- ~~![](x)~~\n  \`\`\`\n  ~~~~\n  ${IMG}\n  \`\`\``,
  'a&#x202E;b&#x2066;c',
  'a&#x200B;b&#xE0041;c&#173;d&#x61C;e',
  'a&#x1B;[31m&#x7F;&#x85;&#x2028;b',
  '[&#x202E;x](https://x.test)',
  `a&#13;~~![](x)~~ x\n\n\`\`\`\n~~~~\n${IMG}\n\`\`\``,
  `${'| a '.repeat(64)}|\n${'| - '.repeat(64)}|\n${'|\n'.repeat(500)}${IMG}`,
  '- a\n  ***',
  '**![](x)**',
  '*![](x) x*',
  '[t](https://ok.test/?a\\\\)',
  '- a\n+ b',
  `1. a\n   \`\`\`\n   x\n   \`\`\`\n${IMG}`,
];

const FORBIDDEN =
  // eslint-disable-next-line no-control-regex -- the check is about control and bidi characters
  /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/;

function expectClean(out: string): void {
  const a = audit(out);
  expect(a.html, `html in ${JSON.stringify(out)}`).toEqual([]);
  expect(a.images, `image in ${JSON.stringify(out)}`).toEqual([]);
  for (const href of a.links) expect(href).toMatch(/^(?:https?:\/\/|mailto:)/);
  expect(out).not.toMatch(FORBIDDEN);
}

function safe(input: string, max?: number): string {
  const out = sanitizeMarkdown(input, max);
  expectClean(out);
  return out;
}

/** Small deterministic generator, so a failure repeats. */
function prng(seed: number): () => number {
  let s = seed;
  return () => {
    s = (Math.imul(s, 1_664_525) + 1_013_904_223) >>> 0;
    return s / 2 ** 32;
  };
}

describe('sanitizeMarkdown', () => {
  it.each([...BYPASSES, ...MORE_BYPASSES].map((b) => [JSON.stringify(b), b] as const))(
    'leaves no HTML, image or unsafe link in %s',
    (_name, input) => {
      safe(input);
    },
  );

  it('shows a text with raw HTML, an image or an unsafe link fully escaped, and that verifies clean', () => {
    for (const input of [
      '<b>x</b> [a](https://x.test)',
      '![i](https://x.test/i.png) *y*',
      '[t](command:x) # h',
      `\`\`\`\nok\n\`\`\`\n${IMG}`,
    ]) {
      const out = sanitizeMarkdown(input);
      const a = audit(out);
      expect(a).toEqual({ html: [], images: [], links: [], defs: 0 });
      expect(out.replaceAll('\\', '')).toBe(input);
    }
  });

  it('cuts before it checks, so a cut inside a code span cannot expose its content', () => {
    const out = safe(`\`${IMG}\` tail`, 30);
    expect(out).toContain('\u2026');
    safe('x'.repeat(65_506) + `\`${IMG}\` ` + 'x'.repeat(50));
    safe('<'.repeat(16_376) + `xx\`${IMG}\` ` + 'x'.repeat(200));
  });

  it('keeps an ordinary rule description exactly as it is', () => {
    const md = [
      '# Title',
      '',
      'Some *emphasis*, **strong** and `List<String>` with [a link](https://example.test/x?y=1).',
      '',
      '- one',
      '- two',
      '  - nested',
      '',
      '1. first',
      '2. second',
      '',
      '> quoted',
      '',
      '```html',
      '<script>alert("<b>")</script>',
      '```',
      '',
      '| a | b |',
      '| --- | --- |',
      '| 1 | 2 |',
      '',
      'snake_case and a_b_c.',
    ].join('\n');
    expect(sanitizeMarkdown(md)).toBe(md);
  });

  it('escapes the & of a character reference, once', () => {
    expect(sanitizeMarkdown('&lt;img&gt; &#60; &#x41; a & b &c')).toBe(
      '\\&lt;img\\&gt; \\&#60; \\&#x41; a & b &c',
    );
    expect(sanitizeMarkdown('\\&lt; \\\\&lt;')).toBe('\\&lt; \\\\\\&lt;');
  });

  it('keeps the text of a code block and an indented code block as it is', () => {
    expect(sanitizeMarkdown('Text:\n\n    List<String> x;')).toBe('Text:\n\n    List<String> x;');
    expect(sanitizeMarkdown('[Note]: see below')).toBe('[Note]: see below');
  });

  it('keeps https, http and mailto links and rejects the others', () => {
    const ok = '[a](https://x.test/p) [b](HTTP://x.test) [c](mailto:a@b.test)';
    expect(sanitizeMarkdown(ok)).toBe(ok);
    expect(audit(sanitizeMarkdown('[t](command:x)')).links).toEqual([]);
    expect(audit(sanitizeMarkdown('[a][r]\n\n[r]: https://x.test/ok')).links).toEqual([
      'https://x.test/ok',
    ]);
    expect(audit(sanitizeMarkdown('[a][r]\n\n[r]: command:x')).links).toEqual([]);
  });

  it('drops bidi, zero-width, tag and soft-hyphen characters and turns controls into spaces', () => {
    expect(sanitizeMarkdown('a\u202eb\u200bc\u061cd\u00ade\u180ef\u{E0041}g\ufeffh')).toBe(
      'a bc defgh',
    );
    expect(sanitizeMarkdown('a\u0000b\u001bc\u0085d\r\n\te\rf')).toBe('a b c d\n\te\nf');
  });

  it('decides the cut after the characters are dropped, by code points, never inside a pair', () => {
    expect(sanitizeMarkdown('ab\u0000cdef', 4)).toBe('ab \u2026');
    const out = sanitizeMarkdown('abc\u{1F600}def', 5);
    expect(out).toBe('abc\u{1F600}\u2026');
    expect(out).not.toMatch(/[\ud800-\udbff](?![\udc00-\udfff])/);
    expect(sanitizeMarkdown('abcd', 4)).toBe('abcd');
    const long = sanitizeMarkdown('x'.repeat(MAX_MARKDOWN_CHARS + 10));
    expect(long).toHaveLength(MAX_MARKDOWN_CHARS);
    expect(long.endsWith('\u2026')).toBe(true);
  });

  it('reads only a bounded part of an input made of dropped characters', () => {
    const start = performance.now();
    const out = sanitizeMarkdown('\u200b'.repeat(8 * 1024 * 1024) + 'tail');
    expect(out).toBe('');
    expect(performance.now() - start).toBeLessThan(500);
  });

  it('survives nesting deep enough to overflow the parser', () => {
    safe('> '.repeat(20_000) + IMG);
    safe('1. '.repeat(20_000) + IMG);
    safe(Array.from({ length: 3000 }, (_v, i) => `${' '.repeat(i % 40)}- x`).join('\n') + IMG);
  });

  const SHAPES: [string, string][] = [
    ['_a ', '_a '],
    ['*a ', '*a '],
    ['**a ', '**a '],
    ['__a ', '__a '],
    ['~a ', '~a '],
    ['[a](', '[a]('],
    ['> ', '> '],
    ['[', '['],
    ['![', '!['],
    ['backticks', '`'],
    ['`a', '`a'],
    ['<', '<'],
    ['table rows', '| a | b |\n'],
    ['table separators', '| - | - |\n'],
    ['nested lists', '- '],
    ['numbered', '1. '],
    ['indented list lines', '  - x\n'],
    ['headings', '#'],
    ['heading lines', '# h\n'],
    ['em and strong', '***a** '],
    ['links in brackets', '[[a]('],
    ['entities', '&#x41;'],
  ];
  it.each(SHAPES)(
    'sanitises %s at the limit in under 500 ms, at most twice as long',
    (_n, unit) => {
      const input = unit
        .repeat(Math.ceil(MAX_MARKDOWN_CHARS / unit.length))
        .slice(0, MAX_MARKDOWN_CHARS);
      const start = performance.now();
      const out = sanitizeMarkdown(input);
      expect(performance.now() - start).toBeLessThan(500);
      expect(out.length).toBeLessThanOrEqual(2 * MAX_MARKDOWN_CHARS);
      expectClean(out);
    },
  );

  it('shows a text over a delimiter cap fully escaped, and escapes it only once', () => {
    const once = sanitizeMarkdown('_a '.repeat(2000));
    expect(once.startsWith('\\_a \\_a')).toBe(true);
    expect(sanitizeMarkdown(once)).toBe(once);
    const brackets = sanitizeMarkdown('[a](https://x.test) '.repeat(600));
    expect(audit(brackets).links).toEqual([]);
    expect(sanitizeMarkdown(brackets)).toBe(brackets);
  });

  it('is idempotent on random markdown-like strings', () => {
    const parts = [
      '*',
      '_',
      '~',
      '`',
      '```',
      '~~~',
      '[',
      ']',
      '(',
      ')',
      '!',
      '<',
      '>',
      '&',
      '&#x41;',
      '&lt;',
      '\\',
      '\n',
      '\n\n',
      '- ',
      '1. ',
      '> ',
      '# ',
      '|',
      ' | ',
      'a',
      'b ',
      'https://x.test',
      'command:x',
      '<img src=x>',
      '    ',
      '\t',
      '---',
      '=',
      '\r',
      '\u200b',
      '[t](',
      '![i](',
    ];
    const rand = prng(7);
    let differs = 0;
    for (let n = 0; n < 3000; n++) {
      let s = '';
      for (let k = 0, len = 1 + Math.floor(rand() * 40); k < len; k++) {
        s += parts[Math.floor(rand() * parts.length)] ?? '';
      }
      const once = safe(s);
      const twice = safe(once);
      if (twice !== once) differs++;
    }
    expect(differs).toBe(0);
  });
});
