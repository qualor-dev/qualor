import { describe, expect, it } from 'vitest';
import { testParsers } from '../../test/parsers';
import type { GrammarId } from '../parse/grammars';
import { markersIn, suppressionFinding, type Marker } from './suppressions';

async function scan(grammar: GrammarId | null, source: string): Promise<Marker[]> {
  if (grammar === null) return markersIn(null, null, source);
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
  return suppressionFinding(path, await scan(grammar, base), await scan(grammar, head), known);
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

  it('a moved comment gives nothing; two added copies of one marker are counted', async () => {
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
    ).toEqual([{ text: 'noqa: E501', line: 4, kind: 'comment', hides: 'findings' }]);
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
      { text: '@SuppressWarnings("unchecked")', line: 2, kind: 'annotation', hides: 'findings' },
    ]);
    expect(await scan('kotlin', '@Suppress("UNUSED")\nfun f() {}')).toEqual([
      { text: '@Suppress("UNUSED")', line: 1, kind: 'annotation', hides: 'findings' },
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
      { text: '#pragma warning disable CS0168', line: 1, kind: 'pragma', hides: 'findings' },
      {
        text: '[SuppressMessage("Style", "IDE0060")]',
        line: 2,
        kind: 'attribute',
        hides: 'findings',
      },
    ]);
    const pragma = suppressionFinding('src/a.ts', [], [cs[0] as Marker], known);
    expect(pragma?.message).toBe(
      'This change adds a pragma that hides findings: `#pragma warning disable CS0168`.',
    );
    const attr = suppressionFinding('src/a.ts', [], [cs[1] as Marker], known);
    expect(attr?.message).toContain('adds an attribute that hides findings');
    const ann = suppressionFinding(
      'src/a.ts',
      [],
      [{ text: '@Suppress("x")', line: 1, kind: 'annotation', hides: 'findings' }],
      known,
    );
    expect(ann?.message).toContain('adds an annotation that hides findings');
  });

  it('coverage markers say "lines from coverage" and a mix says "findings or coverage"', async () => {
    const cs = await scan('csharp', '[ExcludeFromCodeCoverage]\nclass A {}');
    expect(cs).toEqual([
      { text: '[ExcludeFromCodeCoverage]', line: 1, kind: 'attribute', hides: 'coverage' },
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
      { text: 'nosemgrep: rule', line: 2, kind: 'comment', hides: 'findings' },
      { text: 'NOSONAR', line: 3, kind: 'comment', hides: 'findings' },
    ]);
    const finding = await compare(null, 'a: 1', lines('a: 1', 'b: 2 # nosec'), 'src/b.ts');
    expect(finding?.location).toEqual({ path: 'src/b.ts', startLine: 2 });
  });

  it('a renamed file compares with its old path', async () => {
    const base = await scan('typescript', '// eslint-disable-next-line\nfoo();');
    const head = await scan('typescript', '\n// eslint-disable-next-line\nfoo();');
    expect(suppressionFinding('src/b.ts', base, head, known)).toBeNull();
    const added = await scan('typescript', '// eslint-disable-next-line\n// NOSONAR\nfoo();');
    const finding = suppressionFinding('src/b.ts', base, added, known);
    expect(finding).toMatchObject({ location: { path: 'src/b.ts', startLine: 2 } });
  });

  it('gives the same identity for the same added markers and cuts the text at 80 characters', async () => {
    const long = `// NOSONAR ${'x '.repeat(60)}`;
    const found = await scan('typescript', long);
    expect(found[0]?.text).toHaveLength(80);
    const a = suppressionFinding('src/a.ts', [], await scan('typescript', '// noqa'), known);
    const b = suppressionFinding('src/a.ts', [], await scan('typescript', '\n\n// noqa'), known);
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
    expect(found[0]?.kind).toBe('comment');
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
      },
    ]);
  });

  it('rule configuration that keeps every rule on is no marker', async () => {
    expect(await scan('typescript', '/* eslint no-console: "error", curly: 2 */')).toEqual([]);
    expect(await scan('typescript', '/* eslint quotes: ["error", "double"] */')).toEqual([]);
    expect(await scan('typescript', '/* eslint max-len: ["error", { "code": 0 }] */')).toEqual([]);
    // ESLint reads rule configuration from block comments only.
    expect(await scan('typescript', '// eslint no-console: off')).toEqual([]);
    expect(await scan('html', '<!-- htmlhint tag-pair,id-class-value:underline -->')).toEqual([]);
  });

  // B1a: ESLint reads the body like an object and a severity string in any case.
  it.each([
    ['upper-case "OFF"', '/* eslint no-console: "OFF" */', 'eslint no-console: "OFF"'],
    ["mixed-case 'Off'", "/* eslint no-console: 'Off' */", "eslint no-console: 'Off'"],
    ['a double-quoted rule name', '/* eslint "no-console": "off" */', 'eslint "no-console": "off"'],
    [
      'a single-quoted rule name',
      "/* eslint '@typescript-eslint/no-explicit-any': 0 */",
      "eslint '@typescript-eslint/no-explicit-any': 0",
    ],
    [
      'an options array after a quoted rule name',
      '/* eslint "quotes": ["Off", "double"] */',
      'eslint "quotes": ["Off", "double"]',
    ],
  ])('ESLint rule configuration with %s turns a rule off', async (_label, source, text) => {
    expect((await scan('typescript', source)).map((m) => m.text)).toEqual([text]);
  });

  it.each([
    '/* eslint "no-console": "warn" */',
    "/* eslint 'curly': 'ERROR' */",
    '/* eslint no-console: 1, "curly": 2 */',
    '/* eslint "quotes": ["Error", "double"] */',
    '/* eslint no-multiple-empty-lines: ["error", { "max": 0, "maxEOF": 0 }] */',
  ])('ESLint rule configuration %s keeps every rule on', async (source) => {
    expect(await scan('typescript', source)).toEqual([]);
  });

  // B1c: a severity is off when it parses to the number 0 or to "off" in any case.
  it.each([
    ['0.0', '/* eslint no-console: 0.0 */'],
    ['-0', '/* eslint no-console: -0 */'],
    ['[0.0, …]', '/* eslint quotes: [0.0, "double"] */'],
    ['"OFF"', '/* eslint no-console: "OFF" */'],
  ])('the severity %s turns a rule off', async (_label, source) => {
    expect(await scan('typescript', source)).toHaveLength(1);
  });

  it('the severity "0" is no severity ESLint accepts, so it turns nothing off', async () => {
    expect(await scan('typescript', '/* eslint no-console: "0" */')).toEqual([]);
  });

  // B1d: a description starts at blank, two or more dashes, blank; text in strings ends nothing.
  it.each([
    [
      'dashes inside a string',
      '/* eslint a: ["error", "x --y"], no-console: off */',
      'eslint a: ["error", "x --y"], no-console: off',
    ],
    [
      'a comment opener inside a string',
      '/* eslint a: ["error", "/*"], no-console: off */',
      'eslint a: ["error", "/*"], no-console: off',
    ],
    [
      'a description',
      '/* eslint no-console: off -- legacy code */',
      'eslint no-console: off -- legacy code',
    ],
  ])('ESLint rule configuration with %s is read to its end', async (_label, source, text) => {
    expect((await scan('typescript', source)).map((m) => m.text)).toEqual([text]);
  });

  it('an ESLint directive inside an open block comment is comment text', async () => {
    expect(await scan(null, '/* see below /* eslint no-console: off */')).toEqual([]);
    expect(await scan(null, 'a(); /* x */ b(); /* eslint no-console: off */')).toHaveLength(1);
  });

  it('reads many markers on one long line in linear time', async () => {
    expect(await scan(null, '# noqa '.repeat(50_000))).toHaveLength(50_000);
    expect(await scan(null, '/* eslint a: '.repeat(50_000))).toEqual([]);
    // Escaped quotes keep a string open across every later directive.
    expect(await scan(null, `/* eslint "${'\\"/* eslint '.repeat(50_000)}`)).toEqual([]);
  });

  // B1b: coverage.py searches for its pragma; it needs no word boundary after it.
  it.each([
    ['# pragma: no coverage', 'x = 1  # pragma: no coverage', 'pragma: no coverage'],
    ['#pragma:no cover', 'x = 1  #pragma:no cover', 'pragma:no cover'],
    ['# PRAGMA: NO COVER', 'x = 1  # PRAGMA: NO COVER', 'PRAGMA: NO COVER'],
  ])('the coverage.py pragma %s hides lines from coverage', async (_label, source, text) => {
    expect(await scan('python', source)).toEqual([
      { text, line: 1, kind: 'comment', hides: 'coverage' },
    ]);
  });
});
