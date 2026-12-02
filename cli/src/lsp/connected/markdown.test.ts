import { Lexer, Parser, type Token, type Tokens } from 'marked';
import { describe, expect, it } from 'vitest';
import { MAX_MARKDOWN_CHARS } from './limits';
import { sanitizeMarkdown } from './markdown';

const EVIL = 'command:workbench.action.terminal.new';
const IMG = '<img src=x onerror=alert(1)>';

interface Audit {
  html: string[];
  images: string[];
  tables: number;
  links: string[];
  references: string[];
}

const REFERENCE = /&(?:#[xX]?[0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]*);/;

/** Lexes the OUTPUT with marked, as the webview does, and walks every token. */
function audit(markdown: string): Audit {
  const found: Audit = { html: [], images: [], tables: 0, links: [], references: [] };
  const walk = (tokens: readonly Token[] | undefined): void => {
    for (const t of tokens ?? []) {
      if (t.type === 'html') found.html.push(t.raw);
      if (t.type === 'image') found.images.push((t as Tokens.Image).href);
      if (t.type === 'table') found.tables += 1;
      if (t.type === 'link') {
        const link = t as Tokens.Link;
        found.links.push(link.href);
        if (REFERENCE.test(link.href)) found.references.push(link.href);
      }
      const leaf = (t as Token & { tokens?: Token[] }).tokens === undefined;
      if (t.type === 'text' && leaf && REFERENCE.test(t.raw)) found.references.push(t.raw);
      const any = t as Token & { tokens?: Token[]; items?: Token[] };
      walk(any.tokens);
      walk(any.items);
    }
  };
  walk(Lexer.lex(markdown));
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

/** The third review's probes: fence heads that dodged the caps, autolinks, tables. */
const ROUND2_BYPASSES = [
  '```\nx\n```~\n\n' + '_a '.repeat(500),
  '~~~\nx\n~~~`\n\n' + '*a '.repeat(500),
  '- ```\n  x\n  ```\n\n' + '~a '.repeat(500),
  `<div>\n\`\`\`\n</div>\n\n${'_a '.repeat(500)}`,
  '<https://evil.test/&#x202E;moc.elgoog>',
  'see https://evil.test/&#x202E;moc.elgoog for details',
  'www.evil.test/&#x202E;moc.elgoog x',
  '<https://evil.test/&rlm;x>',
  '<https://evil.test/a&ZeroWidthSpace;b>',
  'https://x.test/a&shy;b',
  '&#8238;',
  '[a](https://evil.test/&#x202E;x)',
  '[a](<https://evil.test/&#x202E;x>)',
  'a@b.test and <a@b.test>',
  `${'| a '.repeat(200)}|\n${'| - '.repeat(200)}|\n${'|\n'.repeat(200)}`,
  '> - a\nb\n'.repeat(50),
  '!'.repeat(500),
  '```\n```\n'.repeat(20) + IMG,
  `\`\`\`\`\n\`\`\`\n${IMG}\n\`\`\`\n\`\`\`\``,
  `\`\`\`js\n${IMG}`,
  `- a\n  - b\n    - c\n      - d\n        - ${IMG}`,
  `> > > > > ${IMG}`,
  `# ${IMG}\n## [t](command:x)`,
  `1) ${IMG}\n2) [t](https://ok.test/a b)`,
];

const FORBIDDEN =
  // eslint-disable-next-line no-control-regex -- the check is about control and bidi characters
  /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/;

function expectClean(out: string): void {
  const a = audit(out);
  expect(a.html, `html in ${JSON.stringify(out)}`).toEqual([]);
  expect(a.images, `image in ${JSON.stringify(out)}`).toEqual([]);
  expect(a.tables, `table in ${JSON.stringify(out)}`).toBe(0);
  expect(a.references, `reference in ${JSON.stringify(out)}`).toEqual([]);
  for (const href of a.links) expect(href).toMatch(/^https?:\/\//);
  expect(out).not.toMatch(FORBIDDEN);
}

function safe(input: string, max?: number): string {
  const out = sanitizeMarkdown(input, max);
  expectClean(out);
  return out;
}

/** The fastest of `runs` calls of `f` in ms, with its result: one slow run on a busy host is not a failure. */
function fastest<T>(f: () => T, runs = 3): [number, T] {
  const start = performance.now();
  const value = f();
  let best = performance.now() - start;
  for (let n = 1; n < runs; n++) {
    const again = performance.now();
    f();
    best = Math.min(best, performance.now() - again);
  }
  return [best, value];
}

/** marked's own HTML of `md`, to compare two outputs as the webview would show them. */
const html = (md: string): string => Parser.parse(Lexer.lex(md));

/** The depth of an output line's quote marker (`> ` per level). */
const quoteDepth = (line: string): number => (/^(?:> )*/.exec(line)?.[0].length ?? 0) / 2;
const emptyQuote = (line: string): boolean => /^(?:> )+$/.test(line);

/**
 * The output without the lines the emitter adds after an empty quote line: an empty line at depth
 * e (a blank line at 0) right after an empty quote line two or more levels deeper, before a line
 * with text at depth e. Fenced lines are left alone.
 */
function withoutSeparators(out: string): string {
  const lines = out.split('\n');
  let fence: string | null = null;
  return lines
    .filter((line, n) => {
      if (fence !== null) {
        if (line === fence) fence = null;
        return true;
      }
      const open = /^`{3,}/.exec(line);
      if (open !== null) {
        fence = open[0];
        return true;
      }
      const before = lines[n - 1];
      const after = lines[n + 1];
      if (before === undefined || after === undefined || !emptyQuote(before)) return true;
      const e = quoteDepth(line);
      return (
        line !== '> '.repeat(e) ||
        quoteDepth(before) - e < 2 ||
        after === '' ||
        emptyQuote(after) ||
        quoteDepth(after) !== e
      );
    })
    .join('\n');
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
  it.each(
    [...BYPASSES, ...MORE_BYPASSES, ...ROUND2_BYPASSES].map(
      (b) => [JSON.stringify(b).slice(0, 90), b] as const,
    ),
  )('leaves no HTML, image, table, reference or unsafe link in %s', (_name, input) => {
    safe(input);
  });

  it('writes the n1 table input as text', () => {
    const out = safe('| a |\n| - |\n| `x\\|<img src=x onerror=a()>` |');
    expect(out).not.toContain('\n| -');
  });

  it('cuts before it writes, so a cut inside a code span cannot expose its content', () => {
    const out = safe(`\`${IMG}\` tail`, 30);
    expect(out).toContain('\u2026');
    safe('x'.repeat(65_506) + `\`${IMG}\` ` + 'x'.repeat(50));
    safe('<'.repeat(16_376) + `xx\`${IMG}\` ` + 'x'.repeat(200));
  });

  it('keeps the structure of an ordinary rule description and its code untouched', () => {
    const md = [
      '# Title',
      '',
      'Some text, `List<String>`, `int *p = &x;` and a [link](https://example.test/x?y=1&z=2).',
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
      '<script>alert("<b>&amp;")</script>',
      '```',
    ].join('\n');
    const out = safe(md);
    expect(out).toContain('# Title\n');
    expect(out).toContain('` List<String> `');
    expect(out).toContain('` int *p = &x; `');
    expect(out).toContain('[link](<https://example.test/x?y=1\\&z=2>)');
    expect(out).toContain('- one\n- two\n  - nested');
    expect(out).toContain('1. first\n1. second');
    expect(out).toContain('> quoted');
    expect(out).toContain('```html\n<script>alert("<b>&amp;")</script>\n```');
    const types = Lexer.lex(out)
      .map((t) => t.type)
      .filter((t) => t !== 'space');
    expect(types).toEqual(['heading', 'paragraph', 'list', 'list', 'blockquote', 'code']);
    expect(audit(out).links).toEqual(['https://example.test/x?y=1&z=2']);
  });

  it('writes a fence longer than any backtick run in its content and a safe language word', () => {
    expect(sanitizeMarkdown('~~~js x\na ``` b\n~~~')).toBe('````js\na ``` b\n````');
    expect(sanitizeMarkdown('```<script>\nx\n```')).toBe('```\nx\n```');
    expect(sanitizeMarkdown('```\nx')).toBe('```\nx\n```');
    safe('```\n````\n```\n\n<b>');
  });

  it('shows emphasis, tables, html, images and references as escaped text', () => {
    expect(sanitizeMarkdown('*a* **b** ~~c~~')).toBe('\\*a\\* \\*\\*b\\*\\* \\~\\~c\\~\\~');
    expect(sanitizeMarkdown('| a |\n| - |')).toBe('\\| a \\|\n\\| \\- \\|');
    // an image: its "!" is escaped, so what is left is a plain link
    expect(sanitizeMarkdown('<b>x</b> ![i](https://x.test/i.png)')).toBe(
      '\\<b\\>x\\<\\/b\\> \\![i](<https://x.test/i.png>)',
    );
    expect(audit(sanitizeMarkdown('![i](https://x.test/i.png)')).images).toEqual([]);
    expect(sanitizeMarkdown('&lt; &#x41; a & b')).toBe('\\&lt\\; \\&\\#x41\\; a \\& b');
    expect(sanitizeMarkdown('[Note]: see below')).toBe('\\[Note\\]\\: see below');
  });

  it('keeps https and http links and drops the others to text', () => {
    expect(sanitizeMarkdown('[a](https://x.test/p) [b](HTTP://x.test)')).toBe(
      '[a](<https://x.test/p>) [b](<HTTP://x.test>)',
    );
    expect(audit(sanitizeMarkdown('[t](command:x) [u](mailto:a@b.test)')).links).toEqual([]);
    expect(audit(sanitizeMarkdown('[a][r]\n\n[r]: https://x.test/ok')).links).toEqual([]);
    expect(audit(sanitizeMarkdown('[a](https://x.test/' + 'a'.repeat(3000) + ')')).links).toEqual(
      [],
    );
  });

  it('writes the quote marker on the lazy lines of a quote, so marked reads it in linear time', () => {
    expect(sanitizeMarkdown('> a\nb')).toBe('> a\n> b');
    expect(sanitizeMarkdown('>>> a\nb\nc')).toBe('> > > a\n> > > b\n> > > c');
    // a blank, heading, list or fence line ends the quote, and an empty quote line has no paragraph
    expect(sanitizeMarkdown('> a\n\nb')).toBe('> a\n\nb');
    expect(sanitizeMarkdown('> a\n# h\nb')).toBe('> a\n# h\nb');
    expect(sanitizeMarkdown('> a\n- b\nc')).toBe('> a\n- b\nc');
    expect(sanitizeMarkdown('> a\n```\nx\n```\nb')).toBe('> a\n```\nx\n```\nb');
    expect(sanitizeMarkdown('>\nb')).toBe('> \nb');
    // the lazy line was in the quote's paragraph before, and it still is
    const [quote] = Lexer.lex(sanitizeMarkdown('> a\nb\n\nc'));
    expect(quote?.type).toBe('blockquote');
    expect((quote as Tokens.Blockquote).text).toBe('a\nb');
  });

  it('keeps a shallower quote line in the deeper paragraph it continues, as markdown does', () => {
    expect(sanitizeMarkdown('> > a\n> b')).toBe('> > a\n> > b');
    expect(sanitizeMarkdown('>a\n>>b\n>c\nd')).toBe('> a\n> > b\n> > c\n> > d');
    // an empty quote line ends the paragraph, so the next line keeps its own depth
    expect(sanitizeMarkdown('> > a\n>\n> b')).toBe('> > a\n> \n> b');
    const [outer] = Lexer.lex(sanitizeMarkdown('> > a\n> b'));
    const [inner] = (outer as Tokens.Blockquote).tokens;
    expect((inner as Tokens.Blockquote).text).toBe('a\nb');
  });

  it('ends an empty quote line before a line two or more levels shallower, which renders the same', () => {
    // [input, output, the output without the added line]
    const cases: [string, string, string][] = [
      ['>>>\nc', '> > > \n\nc', '> > > \nc'],
      ['>>\n.', '> > \n\n\\.', '> > \n\\.'],
      ['>>>\n>b', '> > > \n> \n> b', '> > > \n> b'],
      ['> a\n>>>\n>b', '> a\n> > > \n> \n> b', '> a\n> > > \n> b'],
      ['>a\n>>\nc', '> a\n> > \n\nc', '> a\n> > \nc'],
      ['>>>\n# h', '> > > \n\n# h', '> > > \n# h'],
      ['>>>\n- b', '> > > \n\n- b', '> > > \n- b'],
      ['>>>\n```\nx\n```', '> > > \n\n```\nx\n```', '> > > \n```\nx\n```'],
    ];
    for (const [input, out, without] of cases) {
      expect(sanitizeMarkdown(input), input).toBe(out);
      expect(withoutSeparators(out)).toBe(without);
      expect(html(out), input).toBe(html(without));
    }
    // One level shallower, or another empty quote line: nothing is added.
    expect(sanitizeMarkdown('>>\n>b')).toBe('> > \n> b');
    expect(sanitizeMarkdown('>>>\n>>b')).toBe('> > > \n> > b');
    expect(sanitizeMarkdown('>>>\n>\n>b')).toBe('> > > \n> \n> b');
    expect(sanitizeMarkdown('>>>\n\nc')).toBe('> > > \n\nc');
  });

  it('renders the same with and without the lines it adds after empty quote lines', () => {
    const atoms = ['>', '>>', '>>>', '> ', 'a', 'b c', '.', '>b', '>>b', '> a', '>>> a'];
    const blocks = ['- x', '1. y', '# h', '', '```', '`c`', '> - q', '>\t>', '[l](https://a.test)'];
    const all = [...atoms, ...atoms, ...blocks];
    const rand = prng(5);
    let added = 0;
    for (let n = 0; n < 5000; n++) {
      const input = Array.from(
        { length: 1 + Math.floor(rand() * 8) },
        () => all[Math.floor(rand() * all.length)] ?? '',
      ).join('\n');
      const out = sanitizeMarkdown(input);
      const without = withoutSeparators(out);
      if (without === out) continue;
      added += 1;
      expect(html(out), JSON.stringify(input)).toBe(html(without));
    }
    expect(added).toBeGreaterThan(500);
  });

  it('writes the quotes of a document as text past 256 lines with a quote marker', () => {
    const quotes = (n: number) => Array.from({ length: n }, (_v, i) => `> q${i}`).join('\n\n');
    const kept = sanitizeMarkdown(quotes(256));
    expect(kept.split('\n').filter((l) => l.startsWith('> '))).toHaveLength(256);
    expect(Lexer.lex(kept).filter((t) => t.type === 'blockquote')).toHaveLength(256);
    const text = sanitizeMarkdown(quotes(257));
    expect(text.split('\n\n').slice(0, 2)).toEqual(['\\> q0', '\\> q1']);
    expect(Lexer.lex(text).some((t) => t.type === 'blockquote')).toBe(false);
    expect(sanitizeMarkdown(text)).toBe(text);
    // A lazy line and an added empty quote line carry the marker, so they count.
    expect(sanitizeMarkdown('> a' + '\nb'.repeat(255))).toMatch(/^> a\n> b\n/);
    expect(sanitizeMarkdown('> a' + '\nb'.repeat(256))).toMatch(/^\\> a\nb\n/);
    expect(sanitizeMarkdown('>>>\n>b\n'.repeat(85) + '> x')).toMatch(/^> > > \n> \n> b\n/);
    expect(sanitizeMarkdown('>>>\n>b\n'.repeat(85) + '> x\n> y')).toMatch(/^\\>\\>\\>\n\\>b\n/);
    // Fenced lines do not.
    expect(sanitizeMarkdown('```\n' + '> x\n'.repeat(300) + '```\n> q')).toMatch(/```\n> q$/);
  });

  it('pairs code spans as markdown does: a backslash inside code escapes nothing', () => {
    const spans = (md: string): string[] => {
      const found: string[] = [];
      const walk = (tokens: readonly Token[] | undefined): void => {
        for (const t of tokens ?? []) {
          if (t.type === 'codespan') found.push((t as Tokens.Codespan).text);
          walk((t as Token & { tokens?: Token[] }).tokens);
        }
      };
      walk(Lexer.lex(md));
      return found;
    };
    const path = 'Use `\\` to escape, and `C:\\dir\\` is a path.';
    expect(spans(path)).toEqual(['\\', 'C:\\dir\\']);
    expect(sanitizeMarkdown(path)).toBe('Use ` \\ ` to escape\\, and ` C:\\dir\\ ` is a path\\.');
    for (const md of [path, '`foo\\`bar`', '\\``a`', '`a\\\\`', '``a\\``b``', '`a\\` `b\\`']) {
      expect(spans(safe(md)), md).toEqual(spans(md));
    }
  });

  it('keeps a list nested under a numbered item nested', () => {
    const md = '1. Step\n   - detail\n   - more\n2. Next';
    expect(sanitizeMarkdown(md)).toBe('1. Step\n   - detail\n   - more\n1. Next');
    const [list] = Lexer.lex(sanitizeMarkdown(md));
    expect((list as Tokens.List).items.map((i) => i.tokens.map((t) => t.type))).toEqual([
      ['text', 'list'],
      ['text'],
    ]);
    const deep = '- a\n  1. b\n     - c\n       1. d\n     - e';
    expect(sanitizeMarkdown(deep)).toBe(deep);
    // two spaces under a numbered item are not enough to nest in markdown, so they do not here; a
    // tab goes on to column four, which is
    expect(sanitizeMarkdown('1. a\n  - b')).toBe('1. a\n- b');
    expect(sanitizeMarkdown('1. a\n\t- b')).toBe('1. a\n   - b');
  });

  it('drops bidi, zero-width, tag and soft-hyphen characters and turns controls into spaces', () => {
    expect(sanitizeMarkdown('a\u202eb\u200bc\u061cd\u00ade\u180ef\u{E0041}g\ufeffh')).toBe(
      'a bc defgh',
    );
    expect(sanitizeMarkdown('a\u0000b\u001bc\u0085d\r\n\te\rf')).toBe('a b c d\ne\nf');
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
    const input = '\u200b'.repeat(8 * 1024 * 1024) + 'tail';
    const [ms, out] = fastest(() => sanitizeMarkdown(input));
    expect(out).toBe('');
    expect(ms).toBeLessThan(200);
  });

  it('keeps nesting bounded', () => {
    const out = safe('> '.repeat(20_000) + IMG);
    expect(out.split('\n')[0]?.startsWith('> > > ')).toBe(true);
    safe('1. '.repeat(20_000) + IMG);
    safe(Array.from({ length: 3000 }, (_v, i) => `${' '.repeat(i % 40)}- x`).join('\n') + IMG);
  });

  const unitShape = (unit: string): string =>
    unit.repeat(Math.ceil(MAX_MARKDOWN_CHARS / unit.length)).slice(0, MAX_MARKDOWN_CHARS);
  /** A depth-3 quote line, then lazy lines of one character: the longest output per input character. */
  const LAZY_DOTS = '>>>.' + '\n.'.repeat((MAX_MARKDOWN_CHARS - 4) / 2);
  /** `n` empty depth-3 quote lines, each followed by a long line: the rest of the limit is lazy text. */
  const quoteLinesShape = (n: number): string => {
    const line = 'c'.repeat(Math.floor(MAX_MARKDOWN_CHARS / n) - 5);
    return `>>>\n${line}\n`.repeat(n).slice(0, MAX_MARKDOWN_CHARS);
  };
  const SHAPES: [string, string][] = [
    ['_a ', unitShape('_a ')],
    ['*a ', unitShape('*a ')],
    ['**a ', unitShape('**a ')],
    ['__a ', unitShape('__a ')],
    ['~a ', unitShape('~a ')],
    ['[a](', unitShape('[a](')],
    ['> ', unitShape('> ')],
    ['[', unitShape('[')],
    ['![', unitShape('![')],
    ['!', unitShape('!')],
    ['a!', unitShape('a!')],
    ['backticks', unitShape('`')],
    ['`a', unitShape('`a')],
    ['<', unitShape('<')],
    ['table rows', unitShape('| a | b |\n')],
    ['table separators', unitShape('| - | - |\n')],
    ['wide table', `${'| a '.repeat(4096)}|\n${'| - '.repeat(4096)}|\n${'|\n'.repeat(14_000)}`],
    ['nested lists', unitShape('- ')],
    ['numbered', unitShape('1. ')],
    ['indented list lines', unitShape('  - x\n')],
    ['headings', unitShape('#')],
    ['heading lines', unitShape('# h\n')],
    ['em and strong', unitShape('***a** ')],
    ['quote and lazy list', unitShape('> - a\nb\n')],
    ['entities', unitShape('&#x41;')],
    ['fence head then _a', '```\nx\n```~\n\n' + unitShape('_a ')],
    ['tilde head then *a', '~~~\nx\n~~~`\n\n' + unitShape('*a ')],
    ['list fence head then ~a', '- ```\n  x\n  ```\n\n' + unitShape('~a ')],
    ['html head then [a](', '<div>\n```\n</div>\n\n' + unitShape('[a](')],
    ['unclosed fences', unitShape('```\n')],
    ['links', unitShape('[a](https://x.test/b) ')],
    ['unterminated links', unitShape('[a](https://x.test/b')],
    ['code spans', unitShape('`a` ``b`` ```')],
    ['quote and lazy line', unitShape('>a\nb\n')],
    ['quote, space and lazy line', unitShape('> a\nb\n')],
    ['quote and lazy punctuation', unitShape('>a\n.\n')],
    ['quote and two lazy lines', unitShape('>a\nb\nc\n')],
    ['deep quote and lazy line', unitShape('>>>a\nb\n')],
    ['deep spaced quote and lazy line', unitShape('> > > a\nb\n')],
    ['empty quote line and text', unitShape('>\nb\n')],
    ['list and lazy line', unitShape('- a\nb\n')],
    ['numbered and lazy line', unitShape('1. a\nb\n')],
    ['numbered and nested list', unitShape('1. a\n   - b\n')],
    ['[]', unitShape('[]')],
    ['[a]', unitShape('[a]')],
    ['\\[', unitShape('\\[')],
    ['[a\\](', unitShape('[a\\](')],
    ['fence with one long backtick run', '```\nx' + '`'.repeat(MAX_MARKDOWN_CHARS - 6) + 'x'],
    ['code span with one long backtick run', '`x' + '`'.repeat(MAX_MARKDOWN_CHARS - 4) + 'x`'],
    ['lazy dots under a deep quote', LAZY_DOTS],
    ['shallower quote line', unitShape('>>a\n>b\n')],
    ['shallower quote punctuation', unitShape('>>a\n>.\n')],
    ['shallower quote line and lazy line', unitShape('>>a\n>b\nc\n')],
    ['lazy line and shallower quote line', unitShape('>>a\nb\n>c\n')],
    ['deeper and shallower quote lines', unitShape('>a\n>>b\n')],
    ['deeper quote line and lazy line', unitShape('>a\n>>b\nc\n')],
    ['shallower line under a deep quote', unitShape('>>>a\n>b\n')],
    ['empty deep quote line and lazy line', unitShape('>>>\nc\n')],
    ['empty quote line and lazy line', unitShape('>>\nc\n')],
    ['empty quote line and lazy punctuation', unitShape('>>\n.\n')],
    ['empty deep quote line and shallow quote line', unitShape('>>>\n>b\n')],
    ['quote, empty deep quote line, shallow quote line', unitShape('> a\n>>>\n>b\n')],
    ['quote, empty quote line, lazy line', unitShape('>a\n>>\nc\n')],
    ['quote, empty deep quote line, lazy line', unitShape('>a\n>>>\nc\n')],
    ['deeper quote, empty quote line, lazy line', unitShape('>>a\n>>>\nc\n')],
    ['deep quote, empty deep quote line, lazy line', unitShape('>>>a\n>>>\nc\n')],
    ['deeper quote, empty quote line, lazy punctuation', unitShape('>>a\n>>\n.\n')],
    ['deeper quote, empty quote line, lazy text', unitShape('>>a\n>>\nc\n')],
    ['deep quote, lazy line, empty quote line, lazy line', unitShape('>>>a\nb\n>>\nc\n')],
    ['deep quote, empty quote line, lazy line', unitShape('>>>a\n>>\nc\n')],
    ['spaced quote, empty quote line, lazy line', unitShape('> > a\n> > \nc\n')],
    ['empty deep quote line and shallow punctuation', unitShape('>>>\n>.\n')],
    ['empty deep quote line and heading', unitShape('>>>\n# b\n')],
    ['empty deep quote line and list item', unitShape('>>>\n- b\n')],
    ['empty deep quote line and fence', unitShape('>>>\n```\nx\n```\n')],
    ['256 quote lines and long lines', quoteLinesShape(256)],
    ['257 quote lines and long lines', quoteLinesShape(257)],
  ];
  /**
   * marked's reflink pre-pass tries a label of up to 999 escapes at every `[` of the output, even an
   * escaped one: linear, but about 5 microseconds per `[` (300-400 ms for 64 KiB of `[` here, 1.3 s in
   * CI's test job under coverage). Leaving `[` unescaped is not safe, so these shapes get a higher
   * bound (an accepted residual; the webview may cap its own input later).
   */
  const BRACKETS = new Set(['[', '![', '[a](', '[]', '[a]', '\\[', '[a\\](']);
  it.each(SHAPES)(
    'sanitises %s at the limit in under 200 ms, into at most 4.5 x the limit, which marked lexes in under 250 ms',
    (name, input) => {
      const [ms, out] = fastest(() => sanitizeMarkdown(input));
      expect(ms, `sanitising ${name}`).toBeLessThan(200);
      expect(out.length).toBeLessThanOrEqual(4.5 * MAX_MARKDOWN_CHARS);
      // 250 ms: marked lexes the longest linear outputs in 100 to 130 ms on a GitHub runner (CI,
      // 2026-12-02); a quadratic shape at this size takes seconds.
      const bound = BRACKETS.has(name) ? 3000 : 250;
      const [lexMs] = fastest(() => Lexer.lex(out));
      expect(lexMs, `lex of ${name}`).toBeLessThan(bound);
      const found = audit(out);
      expect(found.html).toEqual([]);
      expect(found.images).toEqual([]);
      expect(found.tables).toBe(0);
      expect(found.references).toEqual([]);
      // The quotes themselves, without the cap on quote lines: linear for marked too.
      const quotes = sanitizeMarkdown(input, MAX_MARKDOWN_CHARS, Infinity);
      if (quotes !== out) {
        expect(quotes.length).toBeLessThanOrEqual(4.5 * MAX_MARKDOWN_CHARS);
        const [quotesMs] = fastest(() => Lexer.lex(quotes));
        expect(quotesMs, `lex of ${name} without the cap`).toBeLessThan(bound);
      }
    },
  );

  it('writes at most 4.5 x maxChars, which only a long backtick run or lazy quote lines come near', () => {
    const fence = sanitizeMarkdown('```\nx' + '`'.repeat(MAX_MARKDOWN_CHARS - 6) + 'x');
    const span = sanitizeMarkdown('`x' + '`'.repeat(MAX_MARKDOWN_CHARS - 4) + 'x`');
    expect(fence.length).toBeGreaterThan(2.99 * MAX_MARKDOWN_CHARS);
    expect(span.length).toBeGreaterThan(2.99 * MAX_MARKDOWN_CHARS);
    for (const out of [fence, span, sanitizeMarkdown(LAZY_DOTS)]) {
      expect(out.length).toBeLessThanOrEqual(4.5 * MAX_MARKDOWN_CHARS);
    }
    // Lazy dots come near only while they carry the marker: up to the 256 quote lines.
    const dots = '>>>.' + '\n.'.repeat(255);
    const lazy = sanitizeMarkdown(dots, dots.length);
    expect(lazy.length).toBeGreaterThan(4.48 * dots.length);
    expect(lazy.length).toBeLessThanOrEqual(4.5 * dots.length);
    expect(sanitizeMarkdown(LAZY_DOTS, MAX_MARKDOWN_CHARS, Infinity).length).toBeGreaterThan(
      4.49 * MAX_MARKDOWN_CHARS,
    );
    expect(sanitizeMarkdown('>>>.\n.\n.\n.', 8)).toBe('> > > \\.\n> > > \\.\n> > > \u2026');
  });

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
    '[t](https://x.test)',
    '`a`',
    '<https://x.test/&#x202E;>',
    'www.x.test',
    'a@b.test',
    '\n```\n',
    '\n~~~\n',
    '\n   ',
    '\n  - ',
    '\n   1. ',
    '\\`',
    '>',
  ];
  function fuzzSample(seed: number, count: number): string[] {
    const rand = prng(seed);
    const samples: string[] = [];
    for (let n = 0; n < count; n++) {
      let s = '';
      for (let k = 0, len = 1 + Math.floor(rand() * 40); k < len; k++) {
        s += parts[Math.floor(rand() * parts.length)] ?? '';
      }
      samples.push(s);
    }
    return samples;
  }

  it('is safe on random markdown-like strings', () => {
    const samples = fuzzSample(11, 4000);
    // `safe` checks each output (expectClean) as it goes
    expect(samples.map((s) => safe(s))).toHaveLength(samples.length);
  });

  it('is idempotent on random markdown-like strings', () => {
    let differs = 0;
    let example = '';
    for (const s of fuzzSample(7, 4000)) {
      const once = safe(s);
      const twice = safe(once);
      if (twice !== once) {
        differs++;
        example = JSON.stringify([s, once, twice]);
      }
    }
    expect(differs, example).toBe(0);
  });
});
