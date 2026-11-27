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

function expectSafe(input: string, max?: number): string {
  const out = sanitizeMarkdown(input, max);
  const a = audit(out);
  expect(a.html, `html in ${JSON.stringify(out)}`).toEqual([]);
  expect(a.images, `image in ${JSON.stringify(out)}`).toEqual([]);
  expect(a.defs).toBe(0);
  for (const href of a.links) expect(href).toMatch(/^https?:\/\//);
  return out;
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

describe('sanitizeMarkdown', () => {
  it.each(BYPASSES.map((b) => [JSON.stringify(b), b] as const))(
    'leaves no HTML, image, definition or non-http(s) link in %s',
    (_name, input) => {
      expectSafe(input);
    },
  );

  it('cuts before it lexes, so a cut inside a code span cannot expose its content', () => {
    const out = expectSafe(`\`${IMG}\` tail`, 30);
    expect(out).toContain('\u2026');
    expectSafe('x'.repeat(65_506) + `\`${IMG}\` ` + 'x'.repeat(50));
    expectSafe('<'.repeat(16_376) + `xx\`${IMG}\` ` + 'x'.repeat(200));
  });

  it('escapes raw HTML as text and keeps code spans and fenced blocks as code', () => {
    const out = sanitizeMarkdown('<img src=x onerror=a()> `List<String>`\n```\n<b>\n```');
    expect(out).toBe('\\<img src\\=x onerror\\=a\\(\\)\\> ` List<String> `\n\n```\n<b>\n```');
    expect(audit(out).html).toEqual([]);
  });

  it('uses a fence longer than any backtick run in code and a safe language word', () => {
    expect(sanitizeMarkdown('````js x\na ``` b\n````')).toBe('````js\na ``` b\n````');
    expect(sanitizeMarkdown('```<script>\nx\n```')).toBe('```\nx\n```');
    expectSafe('```\n````\n```\n\n<b>');
  });

  it('keeps ordinary rule-description markdown', () => {
    const md = [
      '# Title',
      '',
      'Some *emphasis*, **strong** and `code` with [a link](https://example.test/x?y=1).',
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
      '```java',
      'String s = "<b>";',
      '```',
      '',
      '| a | b |',
      '| --- | --- |',
      '| 1 | 2 |',
      '',
      '---',
    ].join('\n');
    const out = expectSafe(md);
    const types = (s: string): string[] => Lexer.lex(s).map((t) => t.type);
    expect(types(out)).toEqual(types(md));
    expect(out).toContain('# Title');
    expect(out).toContain('[a link](<https://example.test/x?y=1>)');
    expect(out).toContain('```java\nString s = "<b>";\n```');
    expect(out).toContain('- one\n- two\n  - nested');
    expect(out).toContain('1. first\n2. second');
    expect(out).toContain('> quoted');
    expect(out).toContain('| a | b |');
    expect(audit(out).links).toEqual(['https://example.test/x?y=1']);
  });

  it('keeps an indented code block as code and prose that looks like a definition', () => {
    expect(sanitizeMarkdown('Text:\n\n    List<String> x;')).toBe(
      'Text\\:\n\n```\nList<String> x;\n```',
    );
    expect(sanitizeMarkdown('[Note]: see below')).toBe('\\[Note\\]\\: see below');
  });

  it('keeps https and http links and turns images and other links into text', () => {
    expect(audit(sanitizeMarkdown('[a](https://x.test/p) [b](HTTP://x.test)')).links).toEqual([
      'https://x.test/p',
      'http://x.test/',
    ]);
    expect(sanitizeMarkdown('![pic](https://x.test/a.png)')).toBe('pic');
    expect(sanitizeMarkdown('[t](command:x)')).toBe('t');
  });

  it('is idempotent on a sample', () => {
    const sample = [
      '# H *x*',
      'a <b>x</b> &amp; \\* [l](https://x.test) ![i](https://x.test/i.png)',
      '- a\n  - b\n\n  ```\n  ``` c\n  ```',
      '> q\n> > r',
      '| a | b |\n|:-|-:|\n| `x|y` | [c](javascript:x) |',
      '[ref]: https://x.test\n\n[ref] and [t][ref]',
      '1. a\n\n   b\n2. c',
      'hard  \nbreak and ~~del~~',
    ].join('\n\n');
    const once = sanitizeMarkdown(sample);
    expect(sanitizeMarkdown(once)).toBe(once);
  });

  it('resolves a reference link through the href check', () => {
    expect(audit(sanitizeMarkdown('[a][r]\n\n[r]: https://x.test/ok')).links).toEqual([
      'https://x.test/ok',
    ]);
    expect(sanitizeMarkdown('[a][r]\n\n[r]: command:x')).toBe('a');
  });

  it('drops bidi, zero-width, tag and soft-hyphen characters and turns controls into spaces', () => {
    expect(sanitizeMarkdown('a\u202eb\u200bc\u061cd\u00ade\u180ef\u{E0041}g\ufeffh')).toBe(
      'a bc defgh',
    );
    expect(sanitizeMarkdown('a\u0000b\u001bc\u0085d\r\n\te')).toBe('a b c d\ne');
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

  it('survives nesting deep enough to overflow the parser', () => {
    const out = expectSafe('> '.repeat(20_000) + IMG);
    expect(out).not.toMatch(/(?<!\\)</);
  });

  // marked itself is quadratic on these (the webview's engine too); the bound is the stack-overflow
  // guard plus the 64 KiB input limit, not a promise of speed
  it.each(['> ', '[a]('])('sanitises 64 KiB of %j in bounded time', (unit) => {
    const input = unit.repeat(Math.ceil(65_536 / unit.length)).slice(0, 65_536);
    const start = performance.now();
    sanitizeMarkdown(input);
    expect(performance.now() - start).toBeLessThan(5000);
  });

  it.each(['[', '![', '`', '<', '- ', '*', '_', '`a'])(
    'sanitises 64 KiB of %j in under 500 ms',
    (unit) => {
      const input = unit.repeat(Math.ceil(65_536 / unit.length)).slice(0, 65_536);
      const start = performance.now();
      sanitizeMarkdown(input);
      expect(performance.now() - start).toBeLessThan(500);
    },
  );
});
