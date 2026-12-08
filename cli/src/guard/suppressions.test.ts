import { describe, expect, it } from 'vitest';
import { testParsers } from '../../test/parsers';
import type { GrammarId } from '../parse/grammars';
import {
  addedMarkers,
  covers,
  isProse,
  lineBefore,
  listBefore,
  markersByLine,
  markersIn,
  narrowings,
  proseMarkers,
  reachOf,
  suppressionFinding,
  type Marker,
} from './suppressions';
import type { Hunk } from './types';

/** The markers of a source; without a grammar it is read line by line as the file `path`. */
async function scan(grammar: GrammarId | null, source: string, path = 'a.yml'): Promise<Marker[]> {
  if (grammar === null) return markersByLine(path, source);
  const parsers = await testParsers();
  const tree = parsers.parse(grammar, source);
  if (tree === null) throw new Error('parse timed out');
  try {
    return markersIn(grammar, tree.rootNode, source);
  } finally {
    tree.delete();
  }
}

const lines = (...rows: string[]): string => rows.join('\n');
const known = new Set(['src/a.ts', 'src/b.ts']);

async function compare(
  grammar: GrammarId | null,
  base: string,
  head: string,
  path = 'src/a.ts',
): Promise<ReturnType<typeof suppressionFinding>> {
  const added = addedMarkers(await scan(grammar, base), await scan(grammar, head));
  return suppressionFinding(path, added, known);
}

describe('suppressionFinding', () => {
  it('an added eslint-disable-next-line gives one finding at its line', async () => {
    const finding = await compare(
      'typescript',
      lines('const a = 1;', 'log(a);'),
      lines('const a = 1;', '', '// eslint-disable-next-line no-console', 'console.log(a);'),
    );
    expect(finding).toMatchObject({
      engineId: 'guard',
      ruleId: 'suppression-added',
      location: { path: 'src/a.ts', startLine: 3 },
      message:
        'This change adds a comment that hides findings: `eslint-disable-next-line no-console`.',
    });
  });

  it('a comment the file keeps is not added; two added copies of one marker are counted', async () => {
    const base = lines('// @ts-ignore', 'a();', 'b();');
    expect(await compare('typescript', base, lines('a();', '// @ts-ignore', 'b();'))).toBeNull();
    const two = await compare(
      'typescript',
      base,
      lines('// @ts-ignore', 'a();', '// @ts-ignore', 'b();', '// @ts-ignore', 'c();'),
    );
    expect(two?.message).toBe('This change adds 2 markers that hide findings: `@ts-ignore` (2).');
    expect(two?.location?.startLine).toBe(3);
    const other = await compare('typescript', base, lines('// @ts-ignore', '// NOSONAR', 'a();'));
    expect(other?.message).toBe('This change adds a comment that hides findings: `NOSONAR`.');
  });

  it('a marker inside a string literal is not a suppression', async () => {
    expect(await scan('typescript', 'const s = "// eslint-disable-next-line";')).toEqual([]);
    expect(
      await scan('python', 's = "# noqa"\n"""# nosec\ndocs"""\nx = 1  # noqa: E501\n'),
    ).toEqual([
      { text: 'noqa: E501', line: 4, kind: 'comment', hides: 'findings', before: 'x = 1  # ' },
    ]);
  });

  it('a keyword matches as a whole token, longest form first', async () => {
    const found = await scan(
      'typescript',
      lines('// NOLINTNEXTLINE(x)', '/* eslint-disable */', '// nolinting is not a marker'),
    );
    expect(found.map((m) => m.text)).toEqual(['NOLINTNEXTLINE(x)', 'eslint-disable']);
  });

  it('Java @SuppressWarnings, Kotlin @Suppress, C# [SuppressMessage] and #pragma warning disable are found', async () => {
    expect(
      await scan('java', 'class A {\n  @SuppressWarnings("unchecked")\n  void f() {}\n}'),
    ).toEqual([
      {
        text: '@SuppressWarnings("unchecked")',
        line: 2,
        kind: 'annotation',
        hides: 'findings',
        before: '  ',
      },
    ]);
    expect(await scan('kotlin', '@Suppress("UNUSED")\nfun f() {}')).toEqual([
      { text: '@Suppress("UNUSED")', line: 1, kind: 'annotation', hides: 'findings', before: '' },
    ]);
    const cs = await scan(
      'csharp',
      lines(
        '#pragma warning disable CS0168',
        '[SuppressMessage("Style", "IDE0060")]',
        'class A {}',
      ),
    );
    expect(cs).toEqual([
      {
        text: '#pragma warning disable CS0168',
        line: 1,
        kind: 'pragma',
        hides: 'findings',
        before: '',
      },
      {
        text: '[SuppressMessage("Style", "IDE0060")]',
        line: 2,
        kind: 'attribute',
        hides: 'findings',
        before: '[',
      },
    ]);
    const pragma = suppressionFinding('src/a.ts', [cs[0] as Marker], known);
    expect(pragma?.message).toBe(
      'This change adds a pragma that hides findings: `#pragma warning disable CS0168`.',
    );
    const attr = suppressionFinding('src/a.ts', [cs[1] as Marker], known);
    expect(attr?.message).toContain('adds an attribute that hides findings');
    const ann = suppressionFinding(
      'src/a.ts',
      [{ text: '@Suppress("x")', line: 1, kind: 'annotation', hides: 'findings' }],
      known,
    );
    expect(ann?.message).toContain('adds an annotation that hides findings');
  });

  it('coverage markers say "lines from coverage" and a mix says "findings or coverage"', async () => {
    const cs = await scan('csharp', '[ExcludeFromCodeCoverage]\nclass A {}');
    expect(cs).toEqual([
      {
        text: '[ExcludeFromCodeCoverage]',
        line: 1,
        kind: 'attribute',
        hides: 'coverage',
        before: '[',
      },
    ]);
    const cov = await compare('typescript', '', '/* istanbul ignore next */\nfoo();');
    expect(cov?.message).toBe(
      'This change adds a comment that hides lines from coverage: `istanbul ignore next`.',
    );
    const mix = await compare(
      'python',
      '',
      lines('x = 1  # pragma: no cover', 'y = 2  # noqa', 'z = 3  # type: ignore'),
    );
    expect(mix?.message).toBe(
      'This change adds 3 markers that hide findings or coverage: `pragma: no cover`, `noqa` and `type: ignore`.',
    );
  });

  it('a YAML or shell file is scanned line by line', async () => {
    const yaml = await scan(null, lines('a: 1', 'b: 2 # nosemgrep: rule', 'echo hi # NOSONAR'));
    expect(yaml).toEqual([
      { text: 'nosemgrep: rule', line: 2, kind: 'line', hides: 'findings', before: 'b: 2 # ' },
      { text: 'NOSONAR', line: 3, kind: 'line', hides: 'findings', before: 'echo hi # ' },
    ]);
    const finding = await compare(null, 'a: 1', lines('a: 1', 'b: 2 # nosec'), 'src/b.ts');
    expect(finding?.location).toEqual({ path: 'src/b.ts', startLine: 2 });
  });

  it('a marker read line by line is called a marker, since it may sit in a string (Rulings PF48, PF49)', async () => {
    const yaml = await compare(null, 'a: 1', lines('a: 1', 'run: echo "# nosec"'));
    expect(yaml?.message).toBe('This change adds a marker that hides findings: `nosec"`.');
    // Read through a grammar, it keeps its noun.
    const ts = await compare('typescript', 'a();', lines('// nosec', 'a();'));
    expect(ts?.message).toBe('This change adds a comment that hides findings: `nosec`.');
  });

  it('a renamed file compares with its old path', async () => {
    const base = await scan('typescript', '// eslint-disable-next-line\nfoo();');
    const head = await scan('typescript', '\n// eslint-disable-next-line\nfoo();');
    expect(suppressionFinding('src/b.ts', addedMarkers(base, head), known)).toBeNull();
    const added = await scan('typescript', '// eslint-disable-next-line\n// NOSONAR\nfoo();');
    const finding = suppressionFinding('src/b.ts', addedMarkers(base, added), known);
    expect(finding).toMatchObject({ location: { path: 'src/b.ts', startLine: 2 } });
  });

  it('gives the same identity for the same added markers and cuts the message text at 80 characters', async () => {
    const written = `NOSONAR ${'x '.repeat(60)}`.trim();
    expect((await scan('typescript', `// ${written}`))[0]?.text).toBe(written);
    expect((await compare('typescript', '', `// ${written}`))?.message).toBe(
      `This change adds a comment that hides findings: \`${written.slice(0, 80)}\`.`,
    );
    const a = suppressionFinding('src/a.ts', await scan('typescript', '// noqa'), known);
    const b = suppressionFinding('src/a.ts', await scan('typescript', '\n\n// noqa'), known);
    expect(a?.lineHash).toBe(b?.lineHash);
    expect(a?.location?.startLine).toBe(1);
  });

  it('lists up to three distinct markers and counts the rest', async () => {
    const finding = await compare(
      'typescript',
      '',
      lines('// noqa', '// nosec', '// NOPMD', '// nolint', '// NOSONAR'),
    );
    expect(finding?.message).toBe(
      'This change adds 5 markers that hide findings: `noqa`, `nosec`, `NOPMD` and 2 more.',
    );
  });

  it('a path outside the report has no location', async () => {
    const finding = await compare('typescript', '', '// noqa', 'other.ts');
    expect(finding?.location).toBeNull();
  });
});

describe('the markers and spellings of the analyzers Qualor runs (Ruling P50)', () => {
  it.each([
    [
      'ast-grep-ignore',
      'typescript',
      '// ast-grep-ignore: no-console',
      'ast-grep-ignore: no-console',
    ],
    [
      'rubocop:todo',
      'ruby',
      'x = 1 # rubocop:todo Layout/LineLength',
      'rubocop:todo Layout/LineLength',
    ],
    ['trivy:ignore', null, '#trivy:ignore:AVD-AWS-0086', 'trivy:ignore:AVD-AWS-0086'],
    [
      'HTMLHint rule:false',
      'html',
      '<!-- htmlhint attr-lowercase:false -->',
      'htmlhint attr-lowercase:false',
    ],
    ['ESLint rule: off', 'typescript', '/* eslint no-console: off */', 'eslint no-console: off'],
    ['ESLint rule: 0', 'typescript', '/* eslint no-console: 0 */', 'eslint no-console: 0'],
    [
      'ESLint rule: "off"',
      'typescript',
      '/* eslint eqeqeq: "off", curly: "error" */',
      'eslint eqeqeq: "off", curly: "error"',
    ],
    [
      "ESLint rule: 'off'",
      'javascript',
      "/* eslint curly: 'error', eqeqeq: 'off' */",
      "eslint curly: 'error', eqeqeq: 'off'",
    ],
    [
      'ESLint rule: ["off", …]',
      'typescript',
      '/* eslint quotes: ["off", "double"] */',
      'eslint quotes: ["off", "double"]',
    ],
    [
      'ESLint rule: [0, …]',
      'typescript',
      '/* eslint quotes: [0, "double"] -- not now */',
      'eslint quotes: [0, "double"] -- not now',
    ],
    [
      'node:coverage ignore',
      'javascript',
      '/* node:coverage ignore next */',
      'node:coverage ignore next',
    ],
    ['node:coverage disable', 'javascript', '/* node:coverage disable */', 'node:coverage disable'],
    ['# type:ignore', 'python', 'x = f()  # type:ignore', 'type:ignore'],
    ['#type: ignore', 'python', 'x = f()  #type: ignore', 'type: ignore'],
    ['# pragma:no cover', 'python', 'if x:  # pragma:no cover\n    y()', 'pragma:no cover'],
    ['# NOQA', 'python', 'import os  # NOQA', 'NOQA'],
    ['# PRAGMA: NO COVER', 'python', 'if x:  # PRAGMA: NO COVER\n    y()', 'PRAGMA: NO COVER'],
  ] as const)('%s is a marker', async (_label, grammar, source, text) => {
    const found = await scan(grammar, source);
    expect(found.map((m) => m.text)).toEqual([text]);
    // Read line by line, without a grammar, it is a marker (Ruling PF49).
    expect(found[0]?.kind).toBe(grammar === null ? 'line' : 'comment');
  });

  it.each([
    ['node:coverage ignore', '/* node:coverage ignore next */'],
    ['node:coverage disable', '/* node:coverage disable */'],
    ['# pragma:no cover', '# pragma:no cover'],
    ['# PRAGMA: NO COVER', '# PRAGMA: NO COVER'],
  ])('%s hides lines from coverage', async (_label, source) => {
    expect((await scan(null, source)).map((m) => m.hides)).toEqual(['coverage']);
  });

  it('Java @SuppressFBWarnings is a marker', async () => {
    expect(
      await scan('java', 'class A {\n  @SuppressFBWarnings("EI_EXPOSE_REP")\n  void f() {}\n}'),
    ).toEqual([
      {
        text: '@SuppressFBWarnings("EI_EXPOSE_REP")',
        line: 2,
        kind: 'annotation',
        hides: 'findings',
        before: '  ',
      },
    ]);
  });

  it('Kotlin @SuppressWarnings, which detekt honours, is a marker', async () => {
    expect(await scan('kotlin', '@SuppressWarnings("UnusedPrivateMember")\nfun f() {}')).toEqual([
      {
        text: '@SuppressWarnings("UnusedPrivateMember")',
        line: 1,
        kind: 'annotation',
        hides: 'findings',
        before: '',
      },
    ]);
  });

  it('what is no ESLint rule configuration comment gives no marker', async () => {
    // ESLint reads rule configuration from block comments only.
    expect(await scan('typescript', '// eslint no-console: off')).toEqual([]);
    expect(await scan('typescript', '/** eslint no-console: off */')).toEqual([]);
    expect(await scan('typescript', '/* eslint-env node */')).toEqual([]);
    expect(await scan('html', '<!-- htmlhint tag-pair,id-class-value:underline -->')).toEqual([]);
  });

  // B1e: any text after `eslint` but a description is rule configuration, the object form too.
  it('a rule configuration in the object form is reported; an empty `/* eslint */` is not', async () => {
    expect(
      (await scan('typescript', '/* eslint { "no-console": "off" } */')).map((m) => m.text),
    ).toEqual(['eslint { "no-console": "off" }']);
    expect(await scan('typescript', '/* eslint */')).toEqual([]);
    expect(await scan('typescript', '/* eslint -- a description only */')).toEqual([]);
  });

  // Ruling P52: every net-added ESLint rule configuration comment, whatever it sets.
  it.each(['"off"', '"OFF"', '0', '+0', '0x0', '"warn"', '2', '["error", 1000]'])(
    'the rule configuration `no-console: %s` is reported once when added',
    async (value) => {
      const finding = await compare(
        'typescript',
        'a();',
        `/* eslint no-console: ${value} */\na();`,
      );
      expect(finding?.message).toBe(
        `This change adds a comment that hides findings: \`eslint no-console: ${value}\`.`,
      );
    },
  );

  it.each([
    ['"no-console": "warn"', 'a double-quoted'],
    ["'@typescript-eslint/no-explicit-any': 2", 'a single-quoted'],
  ])('the rule configuration `%s` with %s rule name is reported', async (entry) => {
    expect((await scan('typescript', `/* eslint ${entry} */`)).map((m) => m.text)).toEqual([
      `eslint ${entry}`,
    ]);
  });

  it('a rule configuration with a description is reported with it', async () => {
    expect(
      (await scan('typescript', '/* eslint complexity: ["error", 1000] -- legacy */')).map(
        (m) => m.text,
      ),
    ).toEqual(['eslint complexity: ["error", 1000] -- legacy']);
  });

  it('a moved rule configuration comment is not reported', async () => {
    const base = lines('/* eslint curly: 2 */', 'a();', 'b();');
    expect(
      await compare('typescript', base, lines('a();', '/* eslint curly: 2 */', 'b();')),
    ).toBeNull();
  });

  it('in a comment node only a directive that opens the comment counts; a line counts any', async () => {
    const nested = '/* see below /* eslint no-console: off */';
    expect(await scan('typescript', nested)).toEqual([]);
    expect(await scan(null, nested)).toHaveLength(1);
    // A string holding `/*` before the comment does not hide it on a line read without a grammar.
    expect(await scan(null, 'const s = "/*"; /* eslint no-console: off */')).toHaveLength(1);
  });

  it('reads many markers on one long line in linear time', async () => {
    expect(await scan(null, '# noqa '.repeat(50_000))).toHaveLength(50_000);
    expect(await scan(null, '/* eslint a: '.repeat(50_000))).toHaveLength(50_000);
    expect(await scan(null, '/* eslint '.repeat(50_000))).toHaveLength(49_999);
    expect(await scan(null, '/* eslint -- '.repeat(50_000))).toEqual([]);
  });

  // B1b: coverage.py searches for its pragma; it needs no word boundary after it.
  it.each([
    ['# pragma: no coverage', 'x = 1  # pragma: no coverage', 'pragma: no coverage', 'x = 1  # '],
    ['#pragma:no cover', 'x = 1  #pragma:no cover', 'pragma:no cover', 'x = 1  #'],
    ['# PRAGMA: NO COVER', 'x = 1  # PRAGMA: NO COVER', 'PRAGMA: NO COVER', 'x = 1  # '],
  ])(
    'the coverage.py pragma %s hides lines from coverage',
    async (_label, source, text, before) => {
      expect(await scan('python', source)).toEqual([
        { text, line: 1, kind: 'comment', hides: 'coverage', before },
      ]);
    },
  );
});

// B1f: base and head markers match by their whole text; only the message cuts it at 80 characters.
describe('long markers match by their whole text', () => {
  const rules = Array.from({ length: 12 }, (_, i) => `rule-${i}: "error"`).join(', ');
  const list = Array.from({ length: 15 }, (_, i) => `rule-${i}`).join(', ');

  it('a long ESLint rule configuration comment extended at its end is reported', async () => {
    const finding = await compare(
      'typescript',
      `/* eslint ${rules} */\na();`,
      `/* eslint ${rules}, no-console: "off" */\na();`,
    );
    expect(finding?.message).toBe(
      `This change adds a comment that hides findings: \`${`eslint ${rules}`.slice(0, 80)}\`.`,
    );
  });

  it('a long eslint-disable-next-line whose rule list changes after character 80 is reported', async () => {
    const finding = await compare(
      'typescript',
      `// eslint-disable-next-line ${list}\na();`,
      `// eslint-disable-next-line ${list.replace('rule-14', 'no-console')}\na();`,
    );
    expect(finding).toMatchObject({ ruleId: 'suppression-added', location: { startLine: 1 } });
  });

  it('the same long comment moved to another line is not reported', async () => {
    const comment = `// eslint-disable-next-line ${list}`;
    expect(
      await compare('typescript', lines(comment, 'a();', 'b();'), lines('a();', comment, 'b();')),
    ).toBeNull();
  });
});

describe('prose and copied markers (Rulings PF17, PF20)', () => {
  const marker = (text: string, line: number): Marker => ({
    text,
    line,
    kind: 'comment',
    hides: 'findings',
  });

  it('prose files are known by their extension, in any case', () => {
    const prose = ['README.md', 'a/b.mdx', 'c.markdown', 'd.rst', 'e.adoc', 'f.asciidoc', 'g.txt'];
    for (const p of [...prose, 'SHOUT.MD']) expect(isProse(p)).toBe(true);
    for (const p of ['a.ts', 'md', 'a.md.ts', 'b.txt.tmpl', 'c.yml', 'Dockerfile', 'd.textile']) {
      expect(isProse(p)).toBe(false);
    }
  });

  it('in prose only gitleaks:allow is read, line by line, as those words alone (Rulings PF25, PF41)', () => {
    const text = lines(
      'Write `# nosec` or `/* eslint-disable */` on the line before.',
      'Use #trivy:ignore:<id> above a resource.',
      'Mark the sample with gitleaks:allow at its end.',
      '| `gitleaks:allow` | a table cell |',
      'A plain sentence.',
    );
    expect(proseMarkers(text)).toEqual([
      {
        text: 'gitleaks:allow',
        line: 3,
        kind: 'line',
        hides: 'findings',
        before: 'Mark the sample with ',
      },
      { text: 'gitleaks:allow', line: 4, kind: 'line', hides: 'findings', before: '| `' },
    ]);
    expect(proseMarkers(lines('Write `# nosec` here.', 'And `// NOSONAR` there.'))).toEqual([]);
  });

  it('with the added lines known, a base marker takes a copy on an unchanged line first', () => {
    const head = [marker('noqa', 9), marker('noqa', 1), marker('noqa', 6), marker('noqa', 4)];
    const base = [marker('noqa', 1), marker('noqa', 3)];
    // Without the diff the earliest copies count as the old ones.
    expect(addedMarkers(base, head)).toEqual([marker('noqa', 6), marker('noqa', 9)]);
    // Lines 4 and 9 are new: the copies on lines 1 and 6 are the old ones.
    const added = (line: number) => line === 4 || line === 9;
    expect(addedMarkers(base, head, added)).toEqual([marker('noqa', 4), marker('noqa', 9)]);
  });

  it('a marker kept on an edited line is not new', () => {
    // `x = 1  # noqa` became `x = 2  # noqa`: line 2 is an added line, and the base has the text.
    expect(addedMarkers([marker('noqa', 2)], [marker('noqa', 2)], (line) => line === 2)).toEqual(
      [],
    );
  });
});

describe('gitleaks:allow as Gitleaks reads it (Ruling PF41)', () => {
  const allow = (line: number, before: string): Marker => ({
    text: 'gitleaks:allow',
    line,
    kind: 'line',
    hides: 'findings',
    before,
  });

  it('is read anywhere on a line, inside a longer word too', async () => {
    expect(await scan('typescript', 'export const t = "x"; // gitleaks:allowed')).toEqual([
      allow(1, 'export const t = "x"; // '),
    ]);
    expect(await scan('python', 'token = "x"  # gitleaks:allowlist')).toEqual([
      allow(1, 'token = "x"  # '),
    ]);
    expect(await scan('go', 'package demo\n\nvar t = "x" // xgitleaks:allow_x')).toEqual([
      allow(3, 'var t = "x" // x'),
    ]);
  });

  it('is read in code and strings too, in files with a grammar and without', async () => {
    expect(await scan('typescript', 'const s = "gitleaks:allow";')).toEqual([
      allow(1, 'const s = "'),
    ]);
    expect(await scan('python', 'MARK = """\ngitleaks:allow\n"""')).toEqual([allow(2, '')]);
    expect(await scan(null, 'token: x # gitleaks:allow')).toEqual([allow(1, 'token: x # ')]);
  });

  it('is one marker in a comment, never two, and ends the text of a marker before it', async () => {
    expect(await scan('typescript', 'a(); // gitleaks:allow')).toEqual([allow(1, 'a(); // ')]);
    expect(await scan('typescript', '/* first\n   gitleaks:allow */')).toEqual([allow(2, '   ')]);
    expect(await scan('python', 'x = "a"  # NOSONAR gitleaks:allow and why')).toEqual([
      { text: 'NOSONAR', line: 1, kind: 'comment', hides: 'findings', before: 'x = "a"  # ' },
      allow(1, 'x = "a"  # NOSONAR '),
    ]);
  });

  it('with a blank after its colon it is no marker, as Gitleaks ignores it', async () => {
    expect(await scan('typescript', 'export const t = "x"; // gitleaks: allow')).toEqual([]);
    expect(await scan(null, 'token: x # gitleaks: allow')).toEqual([]);
    expect(proseMarkers('Mark it with gitleaks: allow.')).toEqual([]);
  });

  it('a message calls it a marker, not a comment', () => {
    const finding = suppressionFinding('src/a.ts', [allow(1, 'const s = "')], known);
    expect(finding?.message).toBe(
      'This change adds a marker that hides findings: `gitleaks:allow`.',
    );
  });
});

describe('block comments in files read line by line (Ruling PF44)', () => {
  const before = async (path: string, source: string) =>
    (await scan(null, source, path)).map((m) => m.before);

  it('a marker on a line that starts inside a block comment has no place', async () => {
    expect(
      await before('a.scss', lines('/* note:', '   stylelint-disable a, b */', 'a {}')),
    ).toEqual([undefined]);
    // Its own opener does not help: the comment opened above is still open.
    expect(await before('a.scss', lines('/* note:', '/* stylelint-disable a, b */'))).toEqual([
      undefined,
    ]);
    expect(
      await before('a.vue', lines('<!--', '  eslint-disable-next-line vue/no-v-html', '-->')),
    ).toEqual([undefined]);
    // The comment stays open over lines without markers.
    expect(await before('a.scss', lines('/* a', '', 'b', '   stylelint-disable a */'))).toEqual([
      undefined,
    ]);
    // A closer needs a `*` of its own: `/*/` opens a comment and leaves it open.
    expect(await before('a.scss', lines('/*/', '   stylelint-disable a */'))).toEqual([undefined]);
  });

  it('a comment closed before its line ends leaves the next line its place', async () => {
    expect(await before('a.scss', lines('/* note: */', '/* stylelint-disable a */'))).toEqual([
      '/* ',
    ]);
    expect(await before('a.scss', lines('/* a', 'b */', 'key: 1 # nosec'))).toEqual(['key: 1 # ']);
    expect(
      await before(
        'a.vue',
        lines('<!-- a --> b', '<!-- eslint-disable-next-line vue/no-v-html -->'),
      ),
    ).toEqual(['<!-- ']);
    // A marker on the line its comment opens keeps its place.
    expect(await before('a.scss', '/* note: stylelint-disable a */')).toEqual(['/* note: ']);
    expect(
      await before('a.scss', lines('a {}', '/* note:', '   b */', '/* stylelint-disable a */')),
    ).toEqual(['/* ']);
  });
});

describe('block comments in every kind but those without them (Rulings PF48, V35)', () => {
  const before = (path: string, ...rows: string[]) =>
    markersByLine(path, lines(...rows)).map((m) => m.before);

  it('a glob or a string opens no block comment in YAML, a Dockerfile or another kind without block comments', () => {
    expect(before('.github/workflows/ci.yml', "paths: ['docs/**']", 'a: 1 # nosec')).toEqual([
      'a: 1 # ',
    ]);
    expect(before('Dockerfile', 'COPY src/* ./', 'RUN make # nosec')).toEqual(['RUN make # ']);
    expect(before('a.yml', '<!-- not a comment', 'a: 1 # nosec')).toEqual(['a: 1 # ']);
    const kinds = [
      'deploy/values.yaml',
      'docker/Dockerfile.prod',
      'api.dockerfile',
      'Containerfile',
      'build.sh',
      'scripts/ci.bash',
      'pyproject.toml',
      'tox.ini',
      'setup.cfg',
      'nginx.conf',
      '.editorconfig',
      'app.properties',
      '.env',
      '.env.local',
      'prod.env',
      'src/glob.py',
      'lib/glob.rb',
      'Gemfile',
      'Rakefile',
      'tools/glob.pl',
      'R/glob.R',
      'build.ps1',
      'Makefile',
      'rules.mk',
      '.gitignore',
      'web/.dockerignore',
      '.prettierignore',
    ];
    for (const path of kinds) {
      expect([path, before(path, "GLOB = 'src/*' <!--", 'a = 1 # nosec')]).toEqual([
        path,
        ['a = 1 # '],
      ]);
    }
  });

  it('every other kind keeps them, an unknown one too, and a grammar language read after its parse took too long', () => {
    const kinds = [
      'a.css',
      'a.scss',
      'a.less',
      'a.html',
      'a.xml',
      'a.vue',
      'a.svelte',
      'src/main.rs',
      'db/schema.sql',
      'infra/main.tf',
      'build.gradle',
      'Views/Index.cshtml',
      'a.unknown',
      'LICENSE',
      'src/big.ts',
      'src/Big.java',
    ];
    for (const path of kinds) {
      expect([path, before(path, '/* a', 'stylelint-disable b */')]).toEqual([path, [undefined]]);
      expect([path, before(path, '<!-- a', 'eslint-disable-next-line b -->')]).toEqual([
        path,
        [undefined],
      ]);
    }
    // An S3 ARN in Terraform opens one too: the markers below it have no place, which reports more.
    expect(
      before('infra/main.tf', 'resources = ["arn:aws:s3:::logs/*"]', '#trivy:ignore:x'),
    ).toEqual([undefined]);
  });
});

describe('Kotlin file and bracketed annotations (Ruling PF42)', () => {
  const annotation = (text: string, line: number, before: string): Marker => ({
    text,
    line,
    kind: 'annotation',
    hides: 'findings',
    before,
  });

  it('a file annotation that names Suppress is a marker, also in brackets', async () => {
    expect(
      await scan('kotlin', lines('@file:Suppress("UNUSED_PARAMETER")', 'package demo')),
    ).toEqual([annotation('@file:Suppress("UNUSED_PARAMETER")', 1, '')]);
    expect(
      await scan(
        'kotlin',
        lines('@file:[Suppress("MagicNumber") JvmName("DemoKt")]', 'package demo'),
      ),
    ).toEqual([annotation('@file:[Suppress("MagicNumber") JvmName("DemoKt")]', 1, '')]);
  });

  it('a bracketed annotation that names Suppress is a marker, with or without a use-site target', async () => {
    expect(
      await scan(
        'kotlin',
        lines('package demo', '', '@[Suppress("UNUSED_PARAMETER")]', 'fun run(unused: Int) {}'),
      ),
    ).toEqual([annotation('@[Suppress("UNUSED_PARAMETER")]', 3, '')]);
    expect(
      await scan(
        'kotlin',
        lines(
          'class Demo {',
          '  @get:[Suppress("MagicNumber") Inject]',
          '  val size: Int = 1',
          '}',
        ),
      ),
    ).toEqual([annotation('@get:[Suppress("MagicNumber") Inject]', 2, '  ')]);
  });

  it('a Suppress without arguments names nothing, so it is no marker, alone or in brackets (Ruling PF48)', async () => {
    const texts = async (...rows: string[]) =>
      (await scan('kotlin', lines(...rows))).map((m) => m.text);
    expect(await texts('@Suppress', 'fun run() {}')).toEqual([]);
    expect(await texts('@Suppress()', 'fun run() {}')).toEqual([]);
    expect(await texts('@SuppressWarnings', 'fun run() {}')).toEqual([]);
    expect(await texts('@file:Suppress', 'package demo')).toEqual([]);
    expect(await texts('@[Suppress Inject]', 'fun run() {}')).toEqual([]);
    expect(await texts('class Demo {', '  @get:Suppress', '  val size: Int = 1', '}')).toEqual([]);
    expect(await texts('fun run() {', '  val x = @Suppress (2)', '}')).toEqual([]);
    // With an argument it is one, its arguments outside the node too (`@Suppress` then `("X")`).
    expect(await texts('@Suppress("X")', 'fun run() {}')).toEqual(['@Suppress("X")']);
    expect(await texts('@[Suppress Inject SuppressWarnings("X")]', 'fun run() {}')).toEqual([
      '@[Suppress Inject SuppressWarnings("X")]',
    ]);
  });

  it("the text holds the annotation's own arguments only", async () => {
    const texts = async (...rows: string[]) =>
      (await scan('kotlin', lines(...rows))).map((m) => m.text);
    expect(
      await texts(
        'fun run() {',
        '  val a = @Suppress("X")(y)',
        '  val b = @[Suppress("X") Inject](z)',
        '  val c = @Suppress("Y") (1)',
        '}',
      ),
    ).toEqual(['@Suppress("X")', '@[Suppress("X") Inject]', '@Suppress("Y")']);
  });

  it('a file or bracketed annotation that names no suppression is no marker', async () => {
    expect(
      await scan(
        'kotlin',
        lines('@file:JvmName("DemoKt")', 'package demo', '', '@[JvmStatic]', 'fun run() {}'),
      ),
    ).toEqual([]);
  });

  it('a file target is part of the directive; the rules of a bracketed annotation are not read', () => {
    const plain = reachOf(annotation('@Suppress("UNUSED_PARAMETER", "MagicNumber")', 1, ''));
    const file = reachOf(annotation('@file:Suppress("UNUSED_PARAMETER")', 1, ''));
    expect(file?.directive).toBe('file:Suppress');
    expect(plain !== null && file !== null && covers(plain, file)).toBe(false);
    expect(reachOf(annotation('@[Suppress("UNUSED_PARAMETER")]', 1, ''))).toBeNull();
    expect(reachOf(annotation('@get:[Suppress("MagicNumber") Inject]', 1, ''))).toBeNull();
  });
});

describe('a tool prefix and a list target in the marker text (Ruling PF45)', () => {
  const placed = async (grammar: GrammarId, source: string) =>
    (await scan(grammar, source)).map((m) => [m.text, m.before]);

  it('a noqa marker starts at a `ruff:` or `flake8:` prefix right before it', async () => {
    expect(await scan('python', lines('import os', 'x = 1  # ruff: noqa: E501'))).toEqual([
      {
        text: 'ruff: noqa: E501',
        line: 2,
        kind: 'comment',
        hides: 'findings',
        before: 'x = 1  # ',
      },
    ]);
    expect(await placed('python', '# flake8:noqa')).toEqual([['flake8:noqa', '# ']]);
    // In any case, as the keyword.
    expect(await placed('python', '# Ruff: NOQA')).toEqual([['Ruff: NOQA', '# ']]);
    // Words between the prefix and the keyword, or a prefix inside a longer word, leave it out.
    expect(await placed('python', '# ruff: see noqa')).toEqual([['noqa', '# ruff: see ']]);
    expect(await placed('python', '# myruff: noqa')).toEqual([['noqa', '# myruff: ']]);
  });

  it("a C# attribute's text holds its list's target", async () => {
    const texts = async (...rows: string[]) =>
      (await scan('csharp', lines(...rows))).map((m) => m.text);
    expect(await texts('[assembly: SuppressMessage("Design", "CA1062")]', 'class Demo {}')).toEqual(
      ['[assembly: SuppressMessage("Design", "CA1062")]'],
    );
    expect(
      await texts('[module:', '    SuppressMessage("Design", "CA1062")]', 'class Demo {}'),
    ).toEqual(['[module: SuppressMessage("Design", "CA1062")]']);
    expect(
      await texts(
        'class Demo {',
        '  [return: Obsolete, SuppressMessage("Style", "IDE0060")]',
        '  int Run() => 1;',
        '}',
      ),
    ).toEqual(['[return: SuppressMessage("Style", "IDE0060")]']);
    expect(await texts('[SuppressMessage("Design", "CA1062")]', 'class Demo {}')).toEqual([
      '[SuppressMessage("Design", "CA1062")]',
    ]);
  });

  it('a prefix or a target is part of the directive', () => {
    const comment = (text: string): Marker => ({
      text,
      line: 1,
      kind: 'comment',
      hides: 'findings',
    });
    const attribute = (text: string): Marker => ({
      text,
      line: 1,
      kind: 'attribute',
      hides: 'findings',
    });
    expect(reachOf(comment('ruff: noqa: E501, W291'))).toEqual({
      directive: 'ruff: noqa',
      rules: new Set(['E501', 'W291']),
    });
    expect(reachOf(comment('flake8: noqa'))).toEqual({ directive: 'flake8: noqa', rules: 'all' });
    expect(reachOf(attribute('[assembly: SuppressMessage("Design", "CA1062")]'))).toEqual({
      directive: 'assembly:SuppressMessage',
      rules: new Set(['Design:CA1062']),
    });
    expect(reachOf(attribute('[return: ExcludeFromCodeCoverage]'))).toEqual({
      directive: 'return:ExcludeFromCodeCoverage',
      rules: 'all',
    });
    const covered = (old: Marker, edited: Marker) => {
      const a = reachOf(old);
      const b = reachOf(edited);
      return a !== null && b !== null && covers(a, b);
    };
    expect(covered(comment('ruff: noqa: E501, W291'), comment('ruff: noqa: E501'))).toBe(true);
    expect(covered(comment('noqa: E501, W291'), comment('ruff: noqa: E501'))).toBe(false);
    const attr = 'SuppressMessage("Design", "CA1062")';
    expect(covered(attribute(`[${attr}]`), attribute(`[assembly: ${attr}]`))).toBe(false);
  });
});

describe('a C# attribute spelled with global:: (Ruling PF49)', () => {
  const QUALIFIED = 'System.Diagnostics.CodeAnalysis';

  it('SuppressMessage and ExcludeFromCodeCoverage after global:: are markers when added, written as the file says', async () => {
    const base = lines('class Demo {', '  void Run() {}', '}');
    const head = lines(
      'class Demo {',
      `  [global::${QUALIFIED}.SuppressMessage("Design", "CA1062")]`,
      `  [global :: ${QUALIFIED}.ExcludeFromCodeCoverage]`,
      '  void Run() {}',
      '}',
    );
    expect(await scan('csharp', head)).toEqual([
      {
        text: `[global::${QUALIFIED}.SuppressMessage("Design", "CA1062")]`,
        line: 2,
        kind: 'attribute',
        hides: 'findings',
        before: '  [',
      },
      {
        text: `[global :: ${QUALIFIED}.ExcludeFromCodeCoverage]`,
        line: 3,
        kind: 'attribute',
        hides: 'coverage',
        before: '  [',
      },
    ]);
    expect((await compare('csharp', base, head))?.message).toBe(
      `This change adds 2 markers that hide findings or coverage: \`[global::${QUALIFIED}.SuppressMessage("Design", "CA1062")]\` and \`[global :: ${QUALIFIED}.ExcludeFromCodeCoverage]\`.`,
    );
  });

  it('a list target and the Attribute suffix stay part of the text; another attribute after global:: is no marker', async () => {
    const texts = async (...rows: string[]) =>
      (await scan('csharp', lines(...rows))).map((m) => m.text);
    expect(
      await texts(
        `[assembly: global::${QUALIFIED}.SuppressMessage("Design", "CA1062")]`,
        'class Demo {',
        `  [global::${QUALIFIED}.SuppressMessageAttribute("Microsoft.Performance", "CA1811:AvoidUncalledPrivateCode")]`,
        '  [global::System.Diagnostics.DebuggerNonUserCodeAttribute()]',
        '  void Run() {}',
        '}',
      ),
    ).toEqual([
      `[assembly: global::${QUALIFIED}.SuppressMessage("Design", "CA1062")]`,
      `[global::${QUALIFIED}.SuppressMessageAttribute("Microsoft.Performance", "CA1811:AvoidUncalledPrivateCode")]`,
    ]);
  });

  it('what a global:: attribute hides is read as without it', () => {
    const attribute = (text: string): Marker => ({
      text,
      line: 1,
      kind: 'attribute',
      hides: 'findings',
    });
    expect(
      reachOf(attribute(`[global::${QUALIFIED}.SuppressMessage("Design", "CA1062")]`)),
    ).toEqual({ directive: 'SuppressMessage', rules: new Set(['Design:CA1062']) });
    expect(
      reachOf(attribute(`[assembly: global::${QUALIFIED}.SuppressMessage("Design", "CA1062")]`)),
    ).toEqual({ directive: 'assembly:SuppressMessage', rules: new Set(['Design:CA1062']) });
    expect(reachOf(attribute(`[global :: ${QUALIFIED}.ExcludeFromCodeCoverage]`))).toEqual({
      directive: 'ExcludeFromCodeCoverage',
      rules: 'all',
    });
  });
});

describe('what an edited marker hides (Rulings PF29, PF31, PF37)', () => {
  const marker = (
    text: string,
    line = 1,
    kind: Marker['kind'] = 'comment',
    before = '',
  ): Marker => ({
    text,
    line,
    kind,
    hides: 'findings',
    before,
  });
  /** The reach with its rules sorted, or null when the rules cannot be read. */
  const read = (m: Marker) => {
    const reach = reachOf(m);
    if (reach === null) return null;
    return {
      directive: reach.directive,
      rules: reach.rules === 'all' ? 'all' : [...reach.rules].sort(),
    };
  };

  it.each([
    ['eslint-disable-next-line no-console -- why', 'eslint-disable-next-line', ['no-console']],
    ['eslint-disable-line', 'eslint-disable-line', 'all'],
    ['eslint-disable-next-line -- only a reason', 'eslint-disable-next-line', 'all'],
    [
      'eslint-disable no-alert, @typescript-eslint/no-explicit-any',
      'eslint-disable',
      ['@typescript-eslint/no-explicit-any', 'no-alert'],
    ],
    [
      'stylelint-disable-next-line color-no-hex -- brand colour',
      'stylelint-disable-next-line',
      ['color-no-hex'],
    ],
    ['nolint:golint,staticcheck // why', 'nolint', ['golint', 'staticcheck']],
    ['nolint', 'nolint', 'all'],
    ['nolint // why', 'nolint', 'all'],
    // golangci-lint reads `all` as every linter (Ruling PF33).
    ['nolint:all', 'nolint', 'all'],
    ['nolint:errcheck,all // why', 'nolint', 'all'],
    [
      'NOLINTNEXTLINE(bugprone-demo-check, cert-demo)',
      'NOLINTNEXTLINE',
      ['bugprone-demo-check', 'cert-demo'],
    ],
    ['NOLINT', 'NOLINT', 'all'],
    ['NOLINTBEGIN(readability-*)', 'NOLINTBEGIN', ['readability-*']],
    ['type: ignore[attr-defined, misc]', 'type: ignore', ['attr-defined', 'misc']],
    // The directive is the keyword as written, a blank after its colon and its case included
    // (Ruling PF37).
    ['type:ignore', 'type:ignore', 'all'],
    ['type: ignore[misc] # why', 'type: ignore', ['misc']],
    ['noqa: E501, W291', 'noqa', ['E501', 'W291']],
    ['noqa:E501 F401', 'noqa', ['E501', 'F401']],
    ['NOQA', 'NOQA', 'all'],
    // Only a list of gosec ids is read (I1).
    ['nosec G101 G102 -- reviewed', 'nosec', ['G101', 'G102']],
    ['nosec: G304', 'nosec', ['G304']],
    ['nosec', 'nosec', 'all'],
    [
      'nosemgrep: demo.rules.shell-call, demo.rules.eval',
      'nosemgrep',
      ['demo.rules.eval', 'demo.rules.shell-call'],
    ],
    ['nosemgrep', 'nosemgrep', 'all'],
    ['ast-grep-ignore: no-demo-call', 'ast-grep-ignore', ['no-demo-call']],
    ['lint:ignore SA1019 the old call is needed', 'lint:ignore', ['SA1019']],
    ['lint: ignore SA1019 the old call is needed', 'lint: ignore', ['SA1019']],
    ['lint:file-ignore ST1000,ST1003 generated', 'lint:file-ignore', ['ST1000', 'ST1003']],
    [
      'rubocop:disable Style/DemoCop, Layout/DemoWidth',
      'rubocop:disable',
      ['Layout/DemoWidth', 'Style/DemoCop'],
    ],
    ['rubocop: disable Style/DemoCop', 'rubocop: disable', ['Style/DemoCop']],
    // RuboCop reads `all` only as the whole list (I2).
    ['rubocop:todo all', 'rubocop:todo', 'all'],
    ['rubocop:disable all', 'rubocop:disable', 'all'],
    ['rubocop:disable Style/DemoCop, all', 'rubocop:disable', ['Style/DemoCop', 'all']],
    ['rubocop:todo all, Style/DemoCop', 'rubocop:todo', ['Style/DemoCop', 'all']],
    [
      'swiftlint:disable:next force_cast line_length',
      'swiftlint:disable:next',
      ['force_cast', 'line_length'],
    ],
    ['swiftlint: disable:next force_cast', 'swiftlint: disable:next', ['force_cast']],
    ['swiftlint:disable all', 'swiftlint:disable', 'all'],
    ['swiftlint:disable force_cast all', 'swiftlint:disable', 'all'],
    [
      '@phpstan-ignore argument.type (why), method.notFound',
      '@phpstan-ignore',
      ['argument.type', 'method.notFound'],
    ],
    ['@phpstan-ignore-next-line', '@phpstan-ignore-next-line', 'all'],
    ['cppcheck-suppress nullPointer', 'cppcheck-suppress', ['nullPointer']],
    ['cppcheck-suppress[nullPointer,uninitvar]', 'cppcheck-suppress', ['nullPointer', 'uninitvar']],
    ['trivy:ignore:AVD-DEMO-0001', 'trivy:ignore', ['AVD-DEMO-0001']],
    ['trivy: ignore:AVD-DEMO-0001', 'trivy: ignore', ['AVD-DEMO-0001']],
    ['@ts-expect-error any words', '@ts-expect-error', 'all'],
    ['@ts-ignore', '@ts-ignore', 'all'],
    ['NOSONAR the reason', 'NOSONAR', 'all'],
    ['NOPMD - the reason', 'NOPMD', 'all'],
    ['gitleaks:allow', 'gitleaks:allow', 'all'],
  ])('the comment `%s` has the directive %s and the rules %j', (text, directive, rules) => {
    expect(read(marker(text))).toEqual({ directive, rules });
  });

  it.each([
    'eslint no-console: off',
    'htmlhint attr-lowercase:false',
    'istanbul ignore next',
    'c8 ignore next',
    'pragma: no cover',
    '@codeCoverageIgnore',
    'nolint because',
    'noqa: E501 the line is long',
    'eslint-disable-next-line no-console because',
    'nosec because',
    // A nosec list that is not all gosec ids: gosec reads only `G` and three digits, and only
    // Bandit's own table tells its ids (I1).
    'nosec B101',
    'nosec G104 G10',
    'nosec B307 B999',
    'nosec G1040',
    'nosec g104',
    'nosec G104 B101',
    'trivy:ignore:AVD-DEMO-0001[exp:2030-01-01]',
    // ESLint takes a description only after `--` with blanks on both sides.
    'eslint-disable-next-line no-console --',
    'noqa:',
    // Malformed where the tool wants a rule or a reason: it hides nothing, so it is never "all".
    'lint:ignore',
    'lint:ignore SA1019',
    'rubocop:disable',
    'swiftlint:disable',
    'swiftlint:disable:next force_cast - why',
    '@phpstan-ignore',
    'cppcheck-suppress',
    'trivy:ignore',
  ])('the rules of `%s` cannot be read', (text) => {
    expect(read(marker(text))).toBeNull();
  });

  it.each([
    '@Suppress',
    '@SuppressWarnings()',
    '@SuppressWarnings({})',
    '@Suppress("")',
    '@Suppress("$DEMO_RULE")',
    '@SuppressWarnings(Names.ALL)',
  ])('the rules of the annotation `%s` cannot be read', (text) => {
    expect(read(marker(text, 1, 'annotation'))).toBeNull();
  });

  it('the arguments of an annotation are read token by token', () => {
    const rules = (text: string) => read(marker(text, 1, 'annotation'))?.rules;
    // Blanks, commas, braces and brackets separate; `value =` and `names =` are skipped.
    expect(rules('@Suppress( "A" ,\n  "B" )')).toEqual(['A', 'B']);
    expect(rules('@SuppressWarnings(value = {"a", "b"})')).toEqual(['a', 'b']);
    expect(rules('@Suppress(names=["X"])')).toEqual(['X']);
    // A justification is no rule, whatever it holds, escaped quotes included.
    expect(rules('@SuppressFBWarnings(justification = "say \\"no\\"", value = "R")')).toEqual([
      'R',
    ]);
    // An escape inside a literal stays part of it.
    expect(rules('@Suppress("a\\"b")')).toEqual(['a\\"b']);
    // Anything else is not a token: the annotation cannot be read.
    expect(rules('@Suppress(NAME)')).toBeUndefined();
    expect(rules('@Suppress("A" + "B")')).toBeUndefined();
    expect(rules('@Suppress(other = "A")')).toBeUndefined();
    expect(rules('@Suppress("A)')).toBeUndefined();
    expect(rules('@Suppress(justification = "only")')).toBeUndefined();
  });

  it('annotations, attributes and pragmas have their rules read too', () => {
    expect(read(marker('@SuppressWarnings({"unchecked", "rawtypes"})', 1, 'annotation'))).toEqual({
      directive: 'SuppressWarnings',
      rules: ['rawtypes', 'unchecked'],
    });
    expect(
      read(
        marker(
          '@SuppressFBWarnings(value = "NP_DEMO", justification = "checked")',
          1,
          'annotation',
        ),
      ),
    ).toEqual({ directive: 'SuppressFBWarnings', rules: ['NP_DEMO'] });
    expect(read(marker('@file:Suppress("UNUSED")', 1, 'annotation'))).toEqual({
      directive: 'file:Suppress',
      rules: ['UNUSED'],
    });
    expect(read(marker('@Suppress(names = ["UNUSED", "DEMO"])', 1, 'annotation'))).toEqual({
      directive: 'Suppress',
      rules: ['DEMO', 'UNUSED'],
    });
    // The category and the check id are one pair: `CA1062:Name` is the id CA1062.
    expect(
      read(
        marker(
          '[SuppressMessage("Style", "IDE0060:Remove unused parameter", Justification = "API")]',
          1,
          'attribute',
        ),
      ),
    ).toEqual({ directive: 'SuppressMessage', rules: ['Style:IDE0060'] });
    expect(
      read(
        marker(
          '[SuppressMessage("Design", "CA1062", Scope = "member", Target = "~M:Demo.Run")]',
          1,
          'attribute',
        ),
      ),
    ).toEqual({
      directive: 'SuppressMessage(Scope=member, Target=~M:Demo.Run)',
      rules: ['Design:CA1062'],
    });
    expect(
      read(marker('[ExcludeFromCodeCoverage(Justification = "demo")]', 1, 'attribute')),
    ).toEqual({
      directive: 'ExcludeFromCodeCoverage',
      rules: 'all',
    });
    expect(read(marker('#pragma warning disable CS0618, CS1998 // old call', 1, 'pragma'))).toEqual(
      {
        directive: '#pragma warning disable',
        rules: ['CS0618', 'CS1998'],
      },
    );
    expect(read(marker('#pragma warning disable', 1, 'pragma'))).toEqual({
      directive: '#pragma warning disable',
      rules: 'all',
    });
  });

  it('an old reach covers a new one with the same directive and no rule it did not name', () => {
    const reach = (text: string) => reachOf(marker(text));
    const covered = (old: string, edited: string) => {
      const a = reach(old);
      const b = reach(edited);
      return a !== null && b !== null && covers(a, b);
    };
    expect(covered('nolint:golint,staticcheck', 'nolint:staticcheck')).toBe(true);
    expect(covered('nolint:staticcheck', 'nolint:golint,staticcheck')).toBe(false);
    expect(covered('nolint', 'nolint:errcheck')).toBe(true);
    expect(covered('nolint:errcheck', 'nolint')).toBe(false);
    expect(covered('nolint', 'nolint // why')).toBe(true);
    expect(covered('nolint:all', 'nolint:errcheck')).toBe(true);
    expect(covered('nolint:errcheck', 'nolint:all')).toBe(false);
    expect(covered('rubocop:disable all', 'rubocop:disable Style/DemoCop')).toBe(true);
    expect(covered('rubocop:disable Style/DemoCop, all', 'rubocop:disable Metrics/DemoSize')).toBe(
      false,
    );
    expect(covered('nosec G104 G304', 'nosec G104')).toBe(true);
    expect(covered('nosec G104 G10', 'nosec G10')).toBe(false);
    expect(covered('eslint-disable-next-line no-console', 'eslint-disable no-console')).toBe(false);
    expect(covered('noqa: E501', 'nosec')).toBe(false);
    // A directive is compared as written: neither spelling covers the other (Ruling PF37).
    expect(covered('lint: ignore SA1019 why', 'lint:ignore SA1019 why')).toBe(false);
    expect(covered('lint:ignore SA1019 why', 'lint: ignore SA1019 why')).toBe(false);
    // Swapping the category and the check id names another check.
    const attribute = (category: string, check: string) =>
      reachOf(marker(`[SuppressMessage("${category}", "${check}")]`, 1, 'attribute'));
    const old = attribute('CA1001', 'CA1002');
    const swapped = attribute('CA1002', 'CA1001');
    expect(old !== null && swapped !== null && covers(old, swapped)).toBe(false);
  });

  /** Each gained marker that a removed marker covers in place, as the two lines (`narrowings`). */
  const narrowed = (gained: readonly Marker[], lost: readonly Marker[], hunks: readonly Hunk[]) =>
    [...narrowings(gained, lost, hunks)].map(([m, old]) => [m.line, old.line]);

  it('a removed marker covers one narrower marker of the same hunk, in line order', () => {
    const hunk = { oldStart: 4, oldCount: 1, newStart: 4, newCount: 2 };
    const was = marker('nolint:errcheck,gosec', 4);
    const narrower = marker('nolint:errcheck', 4);
    expect(narrowings([narrower, marker('nolint:gosec', 5)], [was], [hunk])).toEqual(
      new Map([[narrower, was]]),
    );
    // A gained marker outside the removed marker's hunk is new.
    const far = [hunk, { oldStart: 9, oldCount: 0, newStart: 11, newCount: 1 }];
    expect(narrowed([marker('nolint:errcheck', 11)], [was], far)).toEqual([]);
    // With no hunks, nothing is covered.
    expect(narrowed([narrower], [was], [])).toEqual([]);
    // A comment never covers an annotation, whatever their directives read.
    const annotation = marker('@NOSONAR("demo")', 4, 'annotation');
    expect(narrowed([annotation], [marker('NOSONAR', 4)], [hunk])).toEqual([]);
    // A comment read line by line, when one side's parse took too long, is still a comment.
    const read = marker('nolint:errcheck,gosec', 4, 'line');
    expect(narrowed([marker('nolint:errcheck', 4, 'line')], [was], [hunk])).toEqual([[4, 4]]);
    expect(narrowed([narrower], [read], [hunk])).toEqual([[4, 4]]);
  });

  it('a removed marker covers a gained one only at the same offset in the same hunk (Ruling PF32)', () => {
    // One hunk replaces lines 3 to 6 with four new lines.
    const hunk = { oldStart: 3, oldCount: 4, newStart: 3, newCount: 4 };
    const lost = [marker('nolint:errcheck,gosec', 3)];
    expect(narrowed([marker('nolint:errcheck', 3)], lost, [hunk])).toEqual([[3, 3]]);
    expect(narrowed([marker('nolint:errcheck', 5)], lost, [hunk])).toEqual([]);
    // The offset counts from each side's first line, wherever the hunk sits.
    const lower = { oldStart: 3, oldCount: 2, newStart: 8, newCount: 2 };
    const old = [marker('nolint:errcheck,gosec', 4)];
    expect(narrowed([marker('nolint:errcheck', 9)], old, [lower])).toEqual([[9, 4]]);
    expect(narrowed([marker('nolint:errcheck', 8)], old, [lower])).toEqual([]);
    // A hunk that grows has no old line past its old ones: the next hunk's removed line is not it.
    const grows = { oldStart: 3, oldCount: 1, newStart: 3, newCount: 3 };
    const next = { oldStart: 5, oldCount: 1, newStart: 7, newCount: 1 };
    const there = [marker('nolint:errcheck,gosec', 5)];
    expect(narrowed([marker('nolint:errcheck', 5)], there, [grows, next])).toEqual([]);
  });

  it('a removed marker covers a gained one only with the same text before each (Rulings PF37, PF38)', () => {
    const hunk = { oldStart: 4, oldCount: 1, newStart: 4, newCount: 1 };
    const was = marker('nolint:errcheck,gosec', 4, 'comment', '\t_ = load() //');
    const same = marker('nolint:errcheck', 4, 'comment', '\t_ = load() //');
    expect(narrowed([same], [was], [hunk])).toEqual([[4, 4]]);
    // Alone on its line, behind a blank, after other code or indented otherwise, it is new.
    for (const before of ['\t//', '\t_ = load() // ', '\t_ = save() //', '    _ = load() //']) {
      expect(narrowed([marker('nolint:errcheck', 4, 'comment', before)], [was], [hunk])).toEqual(
        [],
      );
    }
    // A marker whose place is not known neither covers nor is covered.
    const unknown: Marker = { ...same, before: undefined };
    const lostUnknown: Marker = { ...was, before: undefined };
    expect(narrowed([unknown], [lostUnknown], [hunk])).toEqual([]);
    expect(narrowed([same], [lostUnknown], [hunk])).toEqual([]);
    expect(narrowed([unknown], [was], [hunk])).toEqual([]);
  });

  it('each marker carries the text before it, from the first line of its comment or attribute list (Rulings PF37, PF38)', async () => {
    const before = async (grammar: GrammarId | null, source: string) =>
      (await scan(grammar, source)).map((m) => m.before);
    // After code and the comment opener, and after words in the comment.
    expect(
      await before(
        'go',
        lines('package demo', '', 'func run() {', '\t_ = load() //nolint:errcheck', '}'),
      ),
    ).toEqual(['\t_ = load() //']);
    // A `ruff:` prefix is part of the marker, not of the text before it (Ruling PF45).
    expect(await before('python', lines('import os', '# ruff: noqa: E501'))).toEqual(['# ']);
    expect(await before('typescript', '// note: eslint-disable-next-line no-console')).toEqual([
      '// note: ',
    ]);
    // Two markers in one comment. A marker on a later line of a block comment carries the comment's
    // earlier lines and the text before the comment (Ruling PF38).
    expect(await before('typescript', 'a(); // NOSONAR and NOPMD')).toEqual([
      'a(); // ',
      'a(); // NOSONAR and ',
    ]);
    expect(await before('typescript', lines('a(); /* first', '   NOSONAR */'))).toEqual([
      'a(); /* first\n   ',
    ]);
    // Characters outside ASCII count as JavaScript counts them.
    expect(await before('typescript', 'const s = "é𝒳"; // NOSONAR')).toEqual([
      'const s = "é𝒳"; // ',
    ]);
    // A line read without a grammar.
    expect(await before(null, 'key: 1 # nosec')).toEqual(['key: 1 # ']);
    // Annotations and pragmas: the text before the node on its line.
    expect(
      await before(
        'java',
        lines('class A {', '  @Deprecated @SuppressWarnings("unchecked")', '  void f() {}', '}'),
      ),
    ).toEqual(['  @Deprecated ']);
    expect(
      await before('kotlin', lines('class A {', '    @Suppress("UNUSED") fun f() {}', '}')),
    ).toEqual(['    ']);
    // An attribute: the text from the first line of its list, a target and earlier attributes
    // included, also from the lines above (Ruling PF38).
    expect(
      await before(
        'csharp',
        lines(
          '[assembly: SuppressMessage("Design", "CA1062")]',
          '[module:',
          '    SuppressMessage("Design", "CA1063")]',
          'class A {',
          '  [Obsolete, SuppressMessage("Style", "IDE0060")]',
          '  void F() {}',
          '  [Obsolete,',
          '   SuppressMessage("Style", "IDE0061")]',
          '  void G() {}',
          '  #pragma warning disable CS0168',
          '}',
        ),
      ),
    ).toEqual(['[assembly: ', '[module:\n    ', '  [Obsolete, ', '  [Obsolete,\n   ', '  ']);
  });

  it('an attribute outside an attribute list has no place (Ruling PF38)', () => {
    const text = 'x [assembly: Demo]';
    const list = { type: 'global_attribute', startIndex: 2, startPosition: { row: 0, column: 2 } };
    expect(listBefore(text, { startIndex: 13, parent: list })).toBe('x [assembly: ');
    expect(listBefore(text, { startIndex: 13, parent: { ...list, type: 'attribute_list' } })).toBe(
      'x [assembly: ',
    );
    expect(
      listBefore(text, { startIndex: 13, parent: { ...list, type: 'ERROR' } }),
    ).toBeUndefined();
    expect(listBefore(text, { startIndex: 13, parent: null })).toBeUndefined();
    // A list whose column leads to no line start gives no place either.
    const lost = { ...list, startPosition: { row: 0, column: 1 } };
    expect(listBefore(text, { startIndex: 13, parent: lost })).toBeUndefined();
  });

  it('the text before a node is read from its column; a column that leads to no line start gives no place', () => {
    const text = 'ab\ncd ef';
    const at = (startIndex: number, column: number) =>
      lineBefore(text, { startIndex, startPosition: { row: 1, column } });
    expect(at(6, 3)).toBe('cd ');
    expect(at(3, 0)).toBe('');
    expect(at(6, 4)).toBeUndefined();
    expect(at(6, 7)).toBeUndefined();
    expect(lineBefore('ab', { startIndex: 1, startPosition: { row: 0, column: 1 } })).toBe('a');
  });
});

describe('markers kept on an edited line or moved (Ruling PF47)', () => {
  const marker = (
    text: string,
    line: number,
    kind: Marker['kind'] = 'comment',
    hides: Marker['hides'] = 'findings',
  ): Marker => ({ text, line, kind, hides, before: '' });

  it('a marker kept on an edited line, or moved onto another line, has its own statement', () => {
    const edited = suppressionFinding('src/a.ts', [], known, {
      edited: [marker('gitleaks:allow', 2, 'line')],
    });
    expect(edited).toMatchObject({
      ruleId: 'suppression-added',
      location: { path: 'src/a.ts', startLine: 2 },
      message: 'This change edits a line where a marker hides findings: `gitleaks:allow`.',
    });
    const moved = suppressionFinding('src/a.ts', [], known, { moved: [marker('noqa', 4)] });
    expect(moved?.message).toBe(
      'This change moves a comment that hides findings onto another line: `noqa`.',
    );
    const cover = suppressionFinding('src/a.ts', [], known, {
      edited: [marker('pragma: no cover', 1, 'comment', 'coverage')],
    });
    expect(cover?.message).toBe(
      'This change edits a line where a comment hides lines from coverage: `pragma: no cover`.',
    );
    expect(suppressionFinding('src/a.ts', [], known, { edited: [], moved: [] })).toBeNull();
  });

  it('one finding holds a statement per change, at the first marker of the first statement', () => {
    const finding = suppressionFinding('src/a.ts', [marker('NOSONAR', 7)], known, {
      edited: [marker('noqa', 2), marker('noqa', 5)],
      moved: [marker('gitleaks:allow', 9, 'line')],
    });
    expect(finding).toMatchObject({
      location: { path: 'src/a.ts', startLine: 7 },
      message:
        'This change adds a comment that hides findings: `NOSONAR`. This change edits lines where 2 markers hide findings: `noqa` (2). This change moves a marker that hides findings onto another line: `gitleaks:allow`.',
    });
    const two = suppressionFinding('src/a.ts', [], known, {
      moved: [marker('noqa', 3), marker('NOSONAR', 8)],
    });
    expect(two?.message).toBe(
      'This change moves 2 markers that hide findings onto other lines: `noqa` and `NOSONAR`.',
    );
    expect(two?.location?.startLine).toBe(3);
  });

  it('the identity tells an added marker from one kept on an edited line or moved, not by line', () => {
    const added = suppressionFinding('src/a.ts', [marker('noqa', 2)], known);
    const edited = suppressionFinding('src/a.ts', [], known, { edited: [marker('noqa', 2)] });
    const moved = suppressionFinding('src/a.ts', [], known, { moved: [marker('noqa', 2)] });
    expect(new Set([added?.lineHash, edited?.lineHash, moved?.lineHash]).size).toBe(3);
    const lower = suppressionFinding('src/a.ts', [], known, { edited: [marker('noqa', 9)] });
    expect(lower?.lineHash).toBe(edited?.lineHash);
  });
});
