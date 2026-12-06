import { describe, expect, it } from 'vitest';
import { testParsers } from '../../test/parsers';
import type { GrammarId } from '../parse/grammars';
import {
  addedMarkers,
  covers,
  isLineMarker,
  isProse,
  markersIn,
  MOVE_SIMILARITY,
  proseMarkers,
  reachOf,
  suppressionFinding,
  withCode,
  withoutMoved,
  withoutNarrowed,
  type Coded,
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

  it('the markers of deleted files offset the same texts in the files that gain them, in the order given', () => {
    // Every file here is one the change adds, where a marker moves by its text alone.
    const coded = (m: Marker): Coded => ({ marker: m, code: [] });
    const into = (path: string, ...markers: Marker[]) => ({
      path,
      added: true,
      markers: markers.map(coded),
    });
    const files = [
      into('src/b.ts', marker('noqa', 2), marker('NOSONAR', 5)),
      into('src/a.ts', marker('noqa', 7)),
    ];
    const kept = withoutMoved(files, [coded(marker('noqa', 1)), coded(marker('nosec', 3))]);
    expect([...kept]).toEqual([
      ['src/b.ts', [marker('NOSONAR', 5)]],
      ['src/a.ts', [marker('noqa', 7)]],
    ]);
    expect([...withoutMoved(files, [])]).toEqual([
      ['src/b.ts', [marker('noqa', 2), marker('NOSONAR', 5)]],
      ['src/a.ts', [marker('noqa', 7)]],
    ]);
  });
});

describe('markers moved into a kept file with their code (Rulings PF32, PF33)', () => {
  const marker = (text: string, line: number, kind: Marker['kind'] = 'comment'): Marker => ({
    text,
    line,
    kind,
    hides: 'findings',
  });
  const coded = (m: Marker, code: readonly string[]): Coded => ({ marker: m, code });
  const into = (path: string, added: boolean, ...markers: Coded[]) => ({ path, added, markers });
  /** The code of each marker of a source, as a move reads it. */
  async function codes(grammar: GrammarId | null, source: string) {
    return withCode(source, grammar, await scan(grammar, source)).map((entry) => entry.code);
  }

  it.each([
    ['comment', 'eslint-disable-next-line no-console'],
    ['comment', 'eslint-disable-line'],
    ['comment', 'stylelint-disable-line color-no-hex'],
    ['comment', 'stylelint-disable-next-line color-no-hex'],
    ['comment', 'nolint:errcheck'],
    ['comment', 'NOLINT'],
    ['comment', 'NOLINTNEXTLINE(bugprone-demo-check)'],
    ['comment', '@ts-ignore'],
    ['comment', '@ts-expect-error old API'],
    ['comment', 'NOSONAR'],
    ['comment', 'NOPMD'],
    ['comment', 'nosec B101'],
    ['comment', 'nosemgrep: demo.rules.eval'],
    ['comment', 'lint:ignore SA1019 the old call is needed'],
    ['comment', 'gitleaks:allow'],
    ['comment', 'cppcheck-suppress nullPointer'],
    ['comment', '@phpstan-ignore argument.type'],
    ['comment', '@phpstan-ignore-line'],
    ['comment', '@phpstan-ignore-next-line'],
    ['comment', 'swiftlint:disable:next force_cast'],
    ['comment', 'swiftlint:disable:this force_cast'],
    ['comment', 'swiftlint:disable:previous force_cast'],
    ['comment', 'ast-grep-ignore: no-demo-call'],
    ['comment', 'trivy:ignore:AVD-DEMO-0001'],
    ['annotation', '@SuppressWarnings("unchecked")'],
    ['annotation', '@get:Suppress("UNUSED")'],
    ['attribute', '[SuppressMessage("Design", "CA1031", MessageId = "demo")]'],
    ['attribute', '[ExcludeFromCodeCoverage]'],
  ] as const)('the %s `%s` reaches one line or one declaration (Ruling PF33)', (kind, text) => {
    expect(isLineMarker(marker(text, 1, kind))).toBe(true);
  });

  it.each([
    ['comment', 'eslint-disable no-console'],
    ['comment', 'stylelint-disable color-no-hex'],
    ['comment', 'NOLINTBEGIN(readability-*)'],
    ['comment', '@ts-nocheck'],
    ['comment', 'noqa: E501'],
    ['comment', 'type: ignore'],
    ['comment', 'rubocop:disable Style/DemoCop'],
    ['comment', 'rubocop:todo Style/DemoCop'],
    ['comment', 'swiftlint:disable force_cast'],
    ['comment', 'lint:file-ignore ST1000 generated'],
    ['comment', 'cppcheck-suppress-file nullPointer'],
    ['comment', 'istanbul ignore next'],
    ['comment', 'eslint no-console: off'],
    ['comment', 'nolint because'],
    ['annotation', '@file:Suppress("UNUSED")'],
    ['annotation', '@SuppressWarnings(Names.ALL)'],
    [
      'attribute',
      '[SuppressMessage("Design", "CA1031", Scope = "member", Target = "~M:Demo.Run")]',
    ],
    ['attribute', '[SuppressMessage("Design", "CA1031", Target = "~M:Demo.Run")]'],
    ['pragma', '#pragma warning disable CS0618'],
  ] as const)(
    'the %s `%s` reaches a range, the whole file, or what cannot be read (Ruling PF33)',
    (kind, text) => {
      expect(isLineMarker(marker(text, 1, kind))).toBe(false);
    },
  );

  it.each([
    ['typescript', lines('run(1); // reviewed, NOSONAR'), ['run', '1']],
    ['tsx', lines('// reviewed, NOSONAR', '@Component()', 'class Demo {}'), ['class', 'Demo']],
    ['javascript', lines('/* reviewed, NOSONAR */ run(1);'), ['run', '1']],
    [
      'java',
      lines('class A {', '  // reviewed, NOSONAR', '  @Deprecated', '  void run() {}', '}'),
      ['void', 'run'],
    ],
    ['kotlin', lines('// reviewed, NOSONAR', '@Deprecated("old")', 'fun run() {}'), ['fun', 'run']],
    [
      'swift',
      lines('// reviewed, NOSONAR', '@available(iOS 13, *)', 'func run() {}'),
      ['func', 'run'],
    ],
    [
      'csharp',
      lines('class A {', '  // reviewed, NOSONAR', '  [Obsolete]', '  void Run() {}', '}'),
      ['void', 'Run'],
    ],
    [
      'go',
      lines('package demo', '', 'func run() {', '\tload() // reviewed, NOSONAR', '}'),
      ['load'],
    ],
    ['c', lines('void run(void) {', '  load(); // reviewed, NOSONAR', '}'), ['load']],
    ['cpp', lines('void run() {', '  load(); /* reviewed, NOSONAR */', '}'), ['load']],
    [
      'php',
      lines('<?php', '# reviewed, NOSONAR', '#[Deprecated]', 'function run() {}'),
      ['function', 'run'],
    ],
    [
      'python',
      lines('# reviewed, nosec', '@app.get("/run")', 'def run():', '    pass'),
      ['def', 'run'],
    ],
    ['ruby', lines('load(1) # reviewed, NOSONAR'), ['load', '1']],
    ['html', lines('<!-- reviewed, NOSONAR -->', '<p>Run</p>'), ['p', 'Run', 'p']],
    ['css', lines('/* reviewed, NOSONAR */', 'a { color: red; }'), ['a', 'color', 'red']],
    [null, lines('// reviewed, NOSONAR', '#[derive(Debug)]', 'struct Demo;'), ['struct', 'Demo']],
  ] as const)(
    'in %s comments, annotations and attributes are no code (Ruling PF33)',
    async (grammar, source, code) => {
      expect(await codes(grammar, source)).toEqual([code]);
    },
  );

  it("a marker's code is the code on its line, or else the next line that holds code (Ruling PF33)", async () => {
    // A trailing comment: the code before it.
    expect(await codes('python', lines('total = load(path)  # nosec', 'print(total)'))).toEqual([
      ['total', 'load', 'path'],
    ]);
    // Code after the marker on its last line.
    expect(await codes('typescript', lines('/* NOSONAR', ' */ run(2);', 'stop();'))).toEqual([
      ['run', '2'],
    ]);
    // Blank lines, braces and comment lines are read through.
    const ts = lines(
      '// NOSONAR',
      '',
      '{',
      '  // the reason',
      '  /* and',
      '     more */',
      '  run(1);',
    );
    expect(await codes('typescript', [ts, '}'].join('\n'))).toEqual([['run', '1']]);
    // So is a stack of attributes, also one over two lines, down to the declaration.
    const cs = lines(
      'class A {',
      '  [SuppressMessage("Design", "CA1031")]',
      '  [Obsolete(',
      '    "Use B")]',
      '  [return: NotNull]',
      '  internal static object Foo(int a) => a;',
      '}',
    );
    expect(await codes('csharp', cs)).toEqual([
      ['internal', 'static', 'object', 'Foo', 'int', 'a', 'a'],
    ]);
    // A marker inside a list of attributes over two lines, where its own text is not written.
    const list = lines(
      'class A {',
      '  [Obsolete, SuppressMessage("Design", "CA1031",',
      '    Justification = "logged")]',
      '  void Run() {}',
      '}',
    );
    expect(await codes('csharp', list)).toEqual([['void', 'Run']]);
    // A bracket inside a string does not close an annotation's arguments.
    const java = lines(
      'class A {',
      '  @SuppressWarnings({',
      '      "unchecked", "rawtypes"})',
      '  @Tag("slow) path")',
      '  void run() {}',
      '}',
    );
    expect(await codes('java', java)).toEqual([['void', 'run']]);
    // A marker is never its own code, also where it follows code over two lines.
    expect(await codes('kotlin', '@Suppress("UNUSED") fun f(x: Int) = x')).toEqual([
      ['fun', 'f', 'x', 'Int', 'x'],
    ]);
    const parameter = lines(
      'class A {',
      '  void run(@SuppressWarnings({',
      '      "unused"}) int x) {}',
      '}',
    );
    expect(await codes('java', parameter)).toEqual([['void', 'run']]);
    // Nothing after the marker: no code.
    expect(await codes('typescript', lines('run();', '// NOSONAR', '}'))).toEqual([[]]);
  });

  it('files without a grammar and prose files keep the words that are not comments (Ruling PF33)', async () => {
    const tf = lines('#trivy:ignore:demo-check', 'resource "demo_bucket" "logs" {', '}');
    expect(await codes(null, tf)).toEqual([['resource', '"demo_bucket"', '"logs"']]);
    // A `#` starts a comment only after a blank; a URL keeps its `//`.
    expect(await codes(null, 'curl https://demo.example/v1#top  # nosec')).toEqual([
      ['curl', 'https', 'demo', 'example', 'v1', 'top'],
    ]);
    // Prose has no comments: the words before the marker are its code.
    const prose = 'Call https://demo.example // or run demo # with DEMO123 gitleaks:allow';
    expect(withCode(prose, 'prose', proseMarkers(prose)).map((entry) => entry.code)).toEqual([
      ['Call', 'https', 'demo', 'example', 'or', 'run', 'demo', 'with', 'DEMO123'],
    ]);
  });

  it('a marker over several lines knows its last line', async () => {
    const span = (markers: Marker[]) => markers.map((m) => [m.line, m.lastLine]);
    const cs = await scan(
      'csharp',
      lines(
        'class A {',
        '  [SuppressMessage("Design", "CA1031",',
        '    Justification = "logged")]',
        '  void Run() {}',
        '  [ExcludeFromCodeCoverage',
        '  ]',
        '  void Walk() {}',
        '}',
      ),
    );
    // An attribute ends with its list's `]`.
    expect(span(cs)).toEqual([
      [2, 3],
      [5, 6],
    ]);
    const ts = await scan(
      'typescript',
      lines('/* eslint-disable no-console', ' */', 'f();', '// NOSONAR'),
    );
    expect(span(ts)).toEqual([
      [1, 2],
      [4, undefined],
    ]);
    const java = lines(
      'class A {',
      '  @SuppressWarnings({',
      '      "unchecked", "rawtypes"})',
      '  void run() {}',
      '}',
    );
    expect(span(await scan('java', java))).toEqual([[2, 3]]);
    const kotlin = lines('@Suppress(', '    "UNUSED",', ')', 'fun f() {}');
    expect(span(await scan('kotlin', kotlin))).toEqual([[1, 3]]);
  });

  it('a kept file takes a deleted line marker only over code at least 80 % the same; an added file by its text alone (Ruling PF33)', () => {
    expect(MOVE_SIMILARITY).toBe(0.8);
    const gained = marker('NOSONAR', 4);
    const from = (code: readonly string[]) => [coded(marker('NOSONAR', 1), code)];
    const kept = (code: readonly string[], deleted: Coded[]) => [
      ...withoutMoved([into('k.ts', false, coded(gained, code))], deleted),
    ];
    const method = from(['internal', 'static', 'void', 'Foo', 'int', 'a']);
    // One token of six changed: a Dice of 10/12.
    expect(kept(['private', 'static', 'void', 'Foo', 'int', 'a'], method)).toEqual([['k.ts', []]]);
    // Two of six: 8/12.
    expect(kept(['private', 'static', 'void', 'Bar', 'int', 'a'], method)).toEqual([
      ['k.ts', [gained]],
    ]);
    // Exactly 0.8 is enough: 8/10.
    expect(kept(['a', 'b', 'c', 'd', 'f'], from(['a', 'b', 'c', 'd', 'e']))).toEqual([
      ['k.ts', []],
    ]);
    // An added file takes it by its text alone.
    const added = withoutMoved([into('n.ts', true, coded(gained, ['other']))], method);
    expect([...added]).toEqual([['n.ts', []]]);
  });

  it('no code matches only no code (Ruling PF33)', () => {
    const gained = marker('NOSONAR', 3);
    const kept = (code: readonly string[], deleted: readonly string[]) => [
      ...withoutMoved(
        [into('k.ts', false, coded(gained, code))],
        [coded(marker('NOSONAR', 9), deleted)],
      ),
    ];
    expect(kept([], [])).toEqual([['k.ts', []]]);
    expect(kept(['run'], [])).toEqual([['k.ts', [gained]]]);
    expect(kept([], ['run'])).toEqual([['k.ts', [gained]]]);
  });

  it('a kept file never takes a marker that reaches a range or the whole file, whatever its code (Ruling PF33)', () => {
    const code = ['run', '1'];
    for (const gained of [
      marker('eslint-disable no-console', 2),
      marker('noqa', 2),
      marker('istanbul ignore next', 2),
      marker('#pragma warning disable', 2, 'pragma'),
      marker('@file:Suppress("UNUSED")', 2, 'annotation'),
    ]) {
      const deleted = [coded({ ...gained, line: 7 }, code)];
      expect([...withoutMoved([into('k', false, coded(gained, code))], deleted)]).toEqual([
        ['k', [gained]],
      ]);
      expect([...withoutMoved([into('n', true, coded(gained, code))], deleted)]).toEqual([
        ['n', []],
      ]);
    }
  });

  it('a gained marker takes the deleted copy whose code is the most like its own (Ruling PF33)', () => {
    const deleted = [
      coded(marker('NOSONAR', 1), ['a', 'b', 'c', 'd', 'e', 'x']),
      coded(marker('NOSONAR', 9), ['a', 'b', 'c', 'd', 'e', 'f']),
    ];
    // The first matches both copies, the better one at 1.0; the second matches only the other.
    const first = coded(marker('NOSONAR', 2), ['a', 'b', 'c', 'd', 'e', 'f']);
    const second = coded(marker('NOSONAR', 6), ['a', 'b', 'c', 'd', 'e', 'x', 'y', 'z']);
    expect([...withoutMoved([into('k.ts', false, first, second)], deleted)]).toEqual([
      ['k.ts', []],
    ]);
  });

  it('among added files a copy goes first to the one its code moved to, whatever the marker reaches (Ruling PF33)', () => {
    const range = marker('eslint-disable no-console', 1);
    const both = withoutMoved(
      [into('a.ts', true, coded(range, ['other'])), into('b.ts', true, coded(range, ['load']))],
      [coded(range, ['load'])],
    );
    expect([...both]).toEqual([
      ['a.ts', [range]],
      ['b.ts', []],
    ]);
  });

  it('the code under many markers is read in one pass down the file (Ruling PF33)', () => {
    // A scan from each marker would take minutes here, past the test's time limit.
    const count = 50_000;
    const text = [...Array.from({ length: count }, () => '// NOSONAR'), 'run(1);'].join('\n');
    const markers = Array.from({ length: count }, (_, i) => marker('NOSONAR', i + 1));
    const read = withCode(text, 'typescript', markers);
    expect(read.every((entry) => entry.code.join() === 'run,1')).toBe(true);
  });

  it('moves with their code go to added files first, then to kept files; added files take what is left by text', () => {
    const deleted = [coded(marker('NOSONAR', 1), ['p1']), coded(marker('NOSONAR', 5), ['p2'])];
    // The added file's copy sits over other code, the kept file's over p1: both are offset.
    const both = withoutMoved(
      [
        into('n.ts', true, coded(marker('NOSONAR', 3), ['p3'])),
        into('k.ts', false, coded(marker('NOSONAR', 8), ['p1'])),
      ],
      deleted,
    );
    expect([...both]).toEqual([
      ['n.ts', []],
      ['k.ts', []],
    ]);
    // One copy over p1, wanted by an added and a kept file: the added file has it (Ruling PF31).
    const one = withoutMoved(
      [
        into('n.ts', true, coded(marker('NOSONAR', 3), ['p1'])),
        into('k.ts', false, coded(marker('NOSONAR', 8), ['p1'])),
      ],
      deleted.slice(0, 1),
    );
    expect([...one]).toEqual([
      ['n.ts', []],
      ['k.ts', [marker('NOSONAR', 8)]],
    ]);
  });
});

describe('what an edited marker hides (Rulings PF29, PF31)', () => {
  const marker = (text: string, line = 1, kind: Marker['kind'] = 'comment'): Marker => ({
    text,
    line,
    kind,
    hides: 'findings',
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
    ['type:ignore', 'type: ignore', 'all'],
    ['type: ignore[misc] # why', 'type: ignore', ['misc']],
    ['noqa: E501, W291', 'noqa', ['E501', 'W291']],
    ['noqa:E501 F401', 'noqa', ['E501', 'F401']],
    ['NOQA', 'noqa', 'all'],
    ['nosec G101 G102 -- reviewed', 'nosec', ['G101', 'G102']],
    ['nosec B101', 'nosec', ['B101']],
    ['nosec', 'nosec', 'all'],
    [
      'nosemgrep: demo.rules.shell-call, demo.rules.eval',
      'nosemgrep',
      ['demo.rules.eval', 'demo.rules.shell-call'],
    ],
    ['nosemgrep', 'nosemgrep', 'all'],
    ['ast-grep-ignore: no-demo-call', 'ast-grep-ignore', ['no-demo-call']],
    ['lint:ignore SA1019 the old call is needed', 'lint:ignore', ['SA1019']],
    ['lint:file-ignore ST1000,ST1003 generated', 'lint:file-ignore', ['ST1000', 'ST1003']],
    [
      'rubocop:disable Style/DemoCop, Layout/DemoWidth',
      'rubocop:disable',
      ['Layout/DemoWidth', 'Style/DemoCop'],
    ],
    ['rubocop:todo all', 'rubocop:todo', 'all'],
    [
      'swiftlint:disable:next force_cast line_length',
      'swiftlint:disable:next',
      ['force_cast', 'line_length'],
    ],
    ['swiftlint:disable all', 'swiftlint:disable', 'all'],
    [
      '@phpstan-ignore argument.type (why), method.notFound',
      '@phpstan-ignore',
      ['argument.type', 'method.notFound'],
    ],
    ['@phpstan-ignore-next-line', '@phpstan-ignore-next-line', 'all'],
    ['cppcheck-suppress nullPointer', 'cppcheck-suppress', ['nullPointer']],
    ['cppcheck-suppress[nullPointer,uninitvar]', 'cppcheck-suppress', ['nullPointer', 'uninitvar']],
    ['trivy:ignore:AVD-DEMO-0001', 'trivy:ignore', ['AVD-DEMO-0001']],
    ['@ts-expect-error any words', '@ts-expect-error', 'all'],
    ['@ts-ignore', '@ts-ignore', 'all'],
    ['NOSONAR the reason', 'NOSONAR', 'all'],
    ['NOPMD - the reason', 'NOPMD', 'all'],
    ['gitleaks:allow sample value', 'gitleaks:allow', 'all'],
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
    expect(covered('eslint-disable-next-line no-console', 'eslint-disable no-console')).toBe(false);
    expect(covered('noqa: E501', 'nosec')).toBe(false);
    // Swapping the category and the check id names another check.
    const attribute = (category: string, check: string) =>
      reachOf(marker(`[SuppressMessage("${category}", "${check}")]`, 1, 'attribute'));
    const old = attribute('CA1001', 'CA1002');
    const swapped = attribute('CA1002', 'CA1001');
    expect(old !== null && swapped !== null && covers(old, swapped)).toBe(false);
  });

  it('a removed marker covers one narrower marker of the same hunk, in line order', () => {
    const hunk = { oldStart: 4, oldCount: 1, newStart: 4, newCount: 2 };
    const lost = [marker('nolint:errcheck,gosec', 4)];
    const gained = [marker('nolint:errcheck', 4), marker('nolint:gosec', 5)];
    expect(withoutNarrowed(gained, lost, [hunk])).toEqual([marker('nolint:gosec', 5)]);
    // A gained marker outside the removed marker's hunk is new.
    const far = [hunk, { oldStart: 9, oldCount: 0, newStart: 11, newCount: 1 }];
    expect(withoutNarrowed([marker('nolint:errcheck', 11)], lost, far)).toEqual([
      marker('nolint:errcheck', 11),
    ]);
    // With no hunks, nothing is covered.
    expect(withoutNarrowed([marker('nolint:errcheck', 4)], lost, [])).toEqual([
      marker('nolint:errcheck', 4),
    ]);
    // A comment never covers an annotation, whatever their directives read.
    const annotation = marker('@NOSONAR("demo")', 4, 'annotation');
    expect(withoutNarrowed([annotation], [marker('NOSONAR', 4)], [hunk])).toEqual([annotation]);
  });

  it('a removed marker covers a gained one only at the same offset in the same hunk (Ruling PF32)', () => {
    // One hunk replaces lines 3 to 6 with four new lines.
    const hunk = { oldStart: 3, oldCount: 4, newStart: 3, newCount: 4 };
    const lost = [marker('nolint:errcheck,gosec', 3)];
    expect(withoutNarrowed([marker('nolint:errcheck', 3)], lost, [hunk])).toEqual([]);
    expect(withoutNarrowed([marker('nolint:errcheck', 5)], lost, [hunk])).toEqual([
      marker('nolint:errcheck', 5),
    ]);
    // The offset counts from each side's first line, wherever the hunk sits.
    const lower = { oldStart: 3, oldCount: 2, newStart: 8, newCount: 2 };
    const old = [marker('nolint:errcheck,gosec', 4)];
    expect(withoutNarrowed([marker('nolint:errcheck', 9)], old, [lower])).toEqual([]);
    expect(withoutNarrowed([marker('nolint:errcheck', 8)], old, [lower])).toEqual([
      marker('nolint:errcheck', 8),
    ]);
    // A hunk that grows has no old line past its old ones: the next hunk's removed line is not it.
    const grows = { oldStart: 3, oldCount: 1, newStart: 3, newCount: 3 };
    const next = { oldStart: 5, oldCount: 1, newStart: 7, newCount: 1 };
    const there = [marker('nolint:errcheck,gosec', 5)];
    expect(withoutNarrowed([marker('nolint:errcheck', 5)], there, [grows, next])).toEqual([
      marker('nolint:errcheck', 5),
    ]);
  });
});
