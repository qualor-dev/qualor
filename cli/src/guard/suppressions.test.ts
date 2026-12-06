import { describe, expect, it } from 'vitest';
import { testParsers } from '../../test/parsers';
import type { GrammarId } from '../parse/grammars';
import {
  addedMarkers,
  isProse,
  markersIn,
  proseMarkers,
  suppressionFinding,
  withoutMoved,
  type Marker,
} from './suppressions';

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
    ['# pragma: no coverage', 'x = 1  # pragma: no coverage', 'pragma: no coverage'],
    ['#pragma:no cover', 'x = 1  #pragma:no cover', 'pragma:no cover'],
    ['# PRAGMA: NO COVER', 'x = 1  # PRAGMA: NO COVER', 'PRAGMA: NO COVER'],
  ])('the coverage.py pragma %s hides lines from coverage', async (_label, source, text) => {
    expect(await scan('python', source)).toEqual([
      { text, line: 1, kind: 'comment', hides: 'coverage' },
    ]);
  });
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

describe('prose, moved and copied markers (Rulings PF17, PF20)', () => {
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

  it('in prose only gitleaks:allow is read, line by line (Ruling PF25)', () => {
    const text = lines(
      'Write `# nosec` or `/* eslint-disable */` on the line before.',
      'Use #trivy:ignore:<id> above a resource.',
      'Mark the sample with gitleaks:allow at its end.',
      'A plain sentence.',
    );
    expect(proseMarkers(text)).toEqual([
      { text: 'gitleaks:allow at its end.', line: 3, kind: 'comment', hides: 'findings' },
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

  it('the markers of deleted files offset the same texts in the added files, in path order', () => {
    const added = new Map([
      ['src/b.ts', [marker('noqa', 2), marker('NOSONAR', 5)]],
      ['src/a.ts', [marker('noqa', 7)]],
    ]);
    const kept = withoutMoved(added, [marker('noqa', 1), marker('nosec', 3)]);
    expect([...kept]).toEqual([
      ['src/a.ts', []],
      ['src/b.ts', [marker('noqa', 2), marker('NOSONAR', 5)]],
    ]);
    expect(withoutMoved(added, [])).toEqual(added);
  });
});
