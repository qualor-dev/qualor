import { describe, expect, it } from 'vitest';
import { testParsers } from '../../test/parsers';
import type { GrammarId } from '../parse/grammars';
import { addedAtHead, mapBaseLine, removedAtBase } from './git';
import {
  diffMatters,
  lineScopes,
  markerChanges,
  places,
  type Covered,
  type MarkerChanges,
  type MarkerSide,
} from './marker-changes';
import { markersByLine, markersIn, type Marker } from './suppressions';
import type { Hunk } from './types';

const lines = (...rows: string[]): string => `${rows.join('\n')}\n`;

/** A file side: its text and its markers, read through `grammar`, or line by line as `path`. */
async function side(grammar: GrammarId | null, text: string, path = 'a.yml'): Promise<MarkerSide> {
  if (grammar === null) return { text, markers: markersByLine(path, text) };
  const parsers = await testParsers();
  const tree = parsers.parse(grammar, text);
  if (tree === null) throw new Error('parse timed out');
  try {
    return { text, markers: markersIn(grammar, tree.rootNode, text) };
  } finally {
    tree.delete();
  }
}

type Shown = Pick<Covered, 'line' | 'code'>;

/** Each marker of a source by its text, with the line it hides, or null when it hides more. */
async function scopes(
  grammar: GrammarId | null,
  text: string,
  path?: string,
): Promise<[string, Shown | null][]> {
  const read = await side(grammar, text, path);
  const covered = lineScopes(read);
  return read.markers.map((m): [string, Shown | null] => {
    const found = covered.get(m);
    return [m.text, found === undefined ? null : { line: found.line, code: found.code }];
  });
}

/** What `markerChanges` finds, each marker as its line and text. */
async function changes(grammar: GrammarId, before: string, after: string, hunks?: Hunk[]) {
  const found = markerChanges(await side(grammar, before), await side(grammar, after), hunks);
  const shown = (markers: readonly Marker[]) => markers.map((m) => `${m.line} ${m.text}`);
  return { added: shown(found.added), edited: shown(found.edited), moved: shown(found.moved) };
}

const nothing = { added: [], edited: [], moved: [] };

describe('the line a marker hides (Ruling PF47)', () => {
  it('a marker that hides its own line hides it with or without code', async () => {
    expect(
      await scopes(
        'python',
        lines(
          'TOKEN = "x"  # gitleaks:allow',
          'PATH = os.sep  # noqa: E501',
          'value = f()  #   NOSONAR   because',
          '# noqa',
          'x = 1  # type: ignore  # noqa',
        ),
      ),
    ).toEqual([
      ['gitleaks:allow', { line: 1, code: 'TOKEN = "x"' }],
      ['noqa: E501', { line: 2, code: 'PATH = os.sep' }],
      ['NOSONAR because', { line: 3, code: 'value = f()' }],
      ['noqa', { line: 4, code: '' }],
      ['type: ignore #', { line: 5, code: 'x = 1' }],
      ['noqa', { line: 5, code: 'x = 1' }],
    ]);
  });

  it('a nolint, a nosec or a type: ignore hides one line only after code on it', async () => {
    expect(
      await scopes(
        'go',
        lines(
          'package demo',
          '',
          '//nolint:errcheck',
          'func run() {',
          '\t_ = load() //nolint:errcheck',
          '\t// #nosec G104',
          '\t_ = save() // #nosec G104',
          '}',
        ),
      ),
    ).toEqual([
      ['nolint:errcheck', null],
      ['nolint:errcheck', { line: 5, code: '_ = load()' }],
      ['nosec G104', null],
      ['nosec G104', { line: 7, code: '_ = save()' }],
    ]);
    // At the top of a file, mypy reads `# type: ignore` for the whole file.
    expect(
      await scopes('python', lines('# type: ignore', 'import os', 'x = os.sep  # type: ignore')),
    ).toEqual([
      ['type: ignore', null],
      ['type: ignore', { line: 3, code: 'x = os.sep' }],
    ]);
    expect(
      await scopes('ruby', lines('# rubocop:disable Style/For', 'x = 1 # rubocop:todo Style/For')),
    ).toEqual([
      ['rubocop:disable Style/For', null],
      ['rubocop:todo Style/For', { line: 2, code: 'x = 1' }],
    ]);
  });

  it('a pragma: no cover hides one line only after a statement that opens no block', async () => {
    expect(
      await scopes(
        'python',
        lines(
          'if DEBUG:  # pragma: no cover',
          '    run()',
          'x = load()  # pragma: no cover',
          '@cached  # pragma: no cover',
          'def f(): pass',
        ),
      ),
    ).toEqual([
      ['pragma: no cover', null],
      ['pragma: no cover', { line: 3, code: 'x = load()' }],
      ['pragma: no cover', null],
    ]);
  });

  it('a next-line marker hides the next line that holds code, after its comment ends', async () => {
    expect(
      await scopes(
        'typescript',
        lines(
          '// eslint-disable-next-line no-console',
          '',
          '// a note',
          'console.log(a);',
          'run(); // @ts-ignore',
          'load(b);',
          '/* eslint-disable-next-line no-alert --',
          '   the dialog is the point */',
          'alert(c);',
          '/* @ts-expect-error',
          '*/',
          'save(d);',
        ),
      ),
    ).toEqual([
      ['eslint-disable-next-line no-console', { line: 4, code: 'console.log(a);' }],
      ['@ts-ignore', { line: 6, code: 'load(b);' }],
      [
        'eslint-disable-next-line no-alert -- the dialog is the point',
        { line: 9, code: 'alert(c);' },
      ],
      ['@ts-expect-error', { line: 12, code: 'save(d);' }],
    ]);
  });

  it('the markers of other tools that hide one line', async () => {
    const found = await scopes(
      null,
      lines(
        'f(); // NOLINT(bugprone-x)',
        'g(); // NOPMD',
        'a { color: #fff; } /* stylelint-disable-line color-no-hex */',
        '$x = f(); // @phpstan-ignore-line',
        'let x = 1 // swiftlint:disable:this force_cast',
        '// NOLINTNEXTLINE(bugprone-x)',
        'h();',
        '/* stylelint-disable-next-line color-no-hex */',
        'b { color: #000; }',
        '// @phpstan-ignore-next-line',
        '$y = g();',
        '// swiftlint:disable:next force_cast',
        'let y = 2',
        'i(); // nosemgrep: rule-a',
        '// ast-grep-ignore',
        'j();',
        '// cppcheck-suppress nullPointer',
        'k();',
        '$z = h(); // @phpstan-ignore argument.type',
        'm(); // rubocop:disable Style/For',
      ),
      'src/a.cc',
    );
    expect(found).toEqual([
      ['NOLINT(bugprone-x)', { line: 1, code: 'f();' }],
      ['NOPMD', { line: 2, code: 'g();' }],
      ['stylelint-disable-line color-no-hex', { line: 3, code: 'a { color: #fff; }' }],
      ['@phpstan-ignore-line', { line: 4, code: '$x = f();' }],
      ['swiftlint:disable:this force_cast', { line: 5, code: 'let x = 1' }],
      ['NOLINTNEXTLINE(bugprone-x)', { line: 7, code: 'h();' }],
      ['stylelint-disable-next-line color-no-hex', { line: 9, code: 'b { color: #000; }' }],
      ['@phpstan-ignore-next-line', { line: 11, code: '$y = g();' }],
      ['swiftlint:disable:next force_cast', { line: 13, code: 'let y = 2' }],
      ['nosemgrep: rule-a', { line: 14, code: 'i();' }],
      ['ast-grep-ignore', { line: 16, code: 'j();' }],
      ['cppcheck-suppress nullPointer', { line: 18, code: 'k();' }],
      ['@phpstan-ignore argument.type', { line: 19, code: '$z = h();' }],
      ['rubocop:disable Style/For', { line: 20, code: 'm();' }],
    ]);
  });

  it('a marker that hides a block, a range or the file hides more than one line', async () => {
    expect(
      await scopes(
        'typescript',
        lines(
          '/* eslint-disable no-console */',
          '// @ts-nocheck',
          '// NOLINTBEGIN',
          '/* istanbul ignore next */',
          'run();',
        ),
      ),
    ).toEqual([
      ['eslint-disable no-console', null],
      ['@ts-nocheck', null],
      ['NOLINTBEGIN', null],
      ['istanbul ignore next', null],
    ]);
    expect(
      await scopes(
        null,
        lines(
          '# ruff: noqa: E501',
          '// swiftlint:disable:previous force_cast',
          '// cppcheck-suppress-file nullPointer',
          '//lint:ignore SA1019 why',
          '#trivy:ignore:demo-check',
        ),
        'src/a.cc',
      ),
    ).toEqual([
      ['ruff: noqa: E501', null],
      ['swiftlint:disable:previous force_cast', null],
      ['cppcheck-suppress-file nullPointer', null],
      ['lint:ignore SA1019 why', null],
      ['trivy:ignore:demo-check', null],
    ]);
  });

  it("a line's code leaves out the comment's opener, its closer and the words before a marker", async () => {
    expect(
      await scopes(
        null,
        lines(
          '<p>{{ token }}</p> <!-- NOSONAR -->',
          'SELECT secret FROM keys -- NOSONAR',
          '/** @ts-ignore */',
          'load(a);',
          'x = 1  # see the docs # nosec',
          '# see the docs # nosec',
        ),
        'src/a.unknown',
      ),
    ).toEqual([
      ['NOSONAR', { line: 1, code: '<p>{{ token }}</p>' }],
      ['NOSONAR', { line: 2, code: 'SELECT secret FROM keys' }],
      ['@ts-ignore', { line: 4, code: 'load(a);' }],
      ['nosec', { line: 5, code: 'x = 1 # see the docs' }],
      ['nosec', null],
    ]);
    // A marker on a line that starts inside a block comment has no place (Ruling PF44): no code
    // comes before it, and its comment ends at the first closer.
    expect(
      await scopes(
        null,
        lines(
          '/* note:',
          '   stylelint-disable-next-line color-no-hex */',
          'a { color: #fff; }',
          '/* note:',
          '   nosemgrep: rule-a */',
          'b { color: #000; }',
        ),
        'a.scss',
      ),
    ).toEqual([
      ['stylelint-disable-next-line color-no-hex', { line: 3, code: 'a { color: #fff; }' }],
      ['nosemgrep: rule-a', { line: 6, code: 'b { color: #000; }' }],
    ]);
  });

  it('a marker read line by line hides its line without the comment opener', async () => {
    expect(
      await scopes(
        null,
        lines('steps:', '  - run: make lint # nosec', '  # nosec', 'token: abc # gitleaks:allow'),
        '.github/workflows/ci.yml',
      ),
    ).toEqual([
      ['nosec', { line: 2, code: '- run: make lint' }],
      ['nosec', null],
      ['gitleaks:allow', { line: 4, code: 'token: abc' }],
    ]);
  });
});

describe('what a change does to a marker that hides one line (Ruling PF47)', () => {
  it('a line shifted by edits elsewhere is neither edited nor moved; one whose blanks changed inside is edited (Ruling V48)', async () => {
    const before = lines(
      'import os',
      'PATH = os.sep  # noqa: E501',
      'TOKEN = "x"  # gitleaks:allow',
    );
    const after = lines(
      'import os',
      '',
      'import sys',
      'PATH  =  os.sep    # noqa: E501',
      'TOKEN = "x"  # gitleaks:allow',
    );
    const hunks = [{ oldStart: 2, oldCount: 1, newStart: 2, newCount: 3 }];
    expect(await changes('python', before, after, hunks)).toEqual({
      ...nothing,
      edited: ['4 noqa: E501'],
    });
    // Without hunks no place is known: the edited line reads as a move, so the pass asks for them.
    expect(await changes('python', before, after)).toEqual({ ...nothing, moved: ['4 noqa: E501'] });
  });

  const pyRow = (before: string, after: string) =>
    ({ grammar: 'python', before, after, marker: 'noqa' }) as const;
  const tsRow = (before: string, after: string) =>
    ({ grammar: 'typescript', before, after, marker: 'eslint-disable-line' }) as const;
  const formatted = [
    pyRow('x=1  # noqa', 'x = 1  # noqa'),
    pyRow('f(a,b)  # noqa', 'f(a, b)  # noqa'),
    pyRow('y = g( a )  # noqa', 'y = g(a)  # noqa'),
    pyRow('x = 1  # noqa', 'x =   1  # noqa'),
    pyRow("foo()  # it's fine  # noqa", "foo( )  # it's fine  # noqa"),
    pyRow('s = "ab cd"  # noqa', 's = "abcd"  # noqa'),
    pyRow('import ab  # noqa', 'importab  # noqa'),
    pyRow('x = not é  # noqa', 'x = noté  # noqa'),
    pyRow('x = not _a  # noqa', 'x = not_a  # noqa'),
    pyRow('x = not 1  # noqa', 'x = not1  # noqa'),
    tsRow('const o = {a:1}; // eslint-disable-line', 'const o = { a: 1 }; // eslint-disable-line'),
    tsRow('if (x){ run(); } // eslint-disable-line', 'if (x) { run(); } // eslint-disable-line'),
    tsRow('run(); // eslint-disable-line', '    run(); // eslint-disable-line'),
  ];

  it.each(formatted)(
    "a formatter's edit of blanks inside a line is edited: $before to $after (Rulings V43, V48)",
    async ({ grammar, before, after, marker }) => {
      const one = [{ oldStart: 1, oldCount: 1, newStart: 1, newCount: 1 }];
      expect(await changes(grammar, lines(before), lines(after), one)).toEqual({
        ...nothing,
        edited: [`1 ${marker}`],
      });
    },
  );

  const lineOne = [{ oldStart: 1, oldCount: 1, newStart: 1, newCount: 1 }];
  const lineTwo = [{ oldStart: 2, oldCount: 1, newStart: 2, newCount: 1 }];
  const next = (code: string) => lines('// eslint-disable-next-line no-undef', code);
  const dedent = (top: readonly string[], indent: string) =>
    lines(...top, 'if ready:', '    prepare()', `${indent}run(cmd)  # nosec`);
  // A combining mark, built from its code point.
  const mark = String.fromCodePoint(0x301);
  const blanksThatChangeCode: {
    name: string;
    grammar: GrammarId;
    before: string;
    after: string;
    hunks: Hunk[];
    edited: string;
  }[] = [
    {
      name: 'a blank put in a string',
      grammar: 'python',
      before: lines('os.system("rm -rf /tmp")  # nosec'),
      after: lines('os.system("rm -rf / tmp")  # nosec'),
      hunks: lineOne,
      edited: '1 nosec',
    },
    {
      name: 'a blank in a string after an escaped quote',
      grammar: 'python',
      before: lines('s = "a \\" b"  # noqa'),
      after: lines('s = "a \\"  b"  # noqa'),
      hunks: lineOne,
      edited: '1 noqa',
    },
    {
      name: 'a blank in a comment after an apostrophe',
      grammar: 'python',
      before: lines("foo()  # it's fine  # noqa"),
      after: lines("foo()  # it's  fine  # noqa"),
      hunks: lineOne,
      edited: '1 noqa',
    },
    {
      name: 'a blank taken out between a combining mark and a letter',
      grammar: 'python',
      before: lines(`x = e${mark} or b  # noqa`),
      after: lines(`x = e${mark}or b  # noqa`),
      hunks: lineOne,
      edited: '1 noqa',
    },
    {
      name: 'a blank taken out between / and *',
      grammar: 'typescript',
      before: next('x = y / *p;'),
      after: next('x = y /*p;'),
      hunks: lineTwo,
      edited: '1 eslint-disable-next-line no-undef',
    },
    {
      name: 'a blank taken out between - and -',
      grammar: 'typescript',
      before: next('x = a - -b;'),
      after: next('x = a --b;'),
      hunks: lineTwo,
      edited: '1 eslint-disable-next-line no-undef',
    },
    {
      name: 'a Python line dedented out of its block',
      grammar: 'python',
      before: dedent([], '    '),
      after: dedent([], ''),
      hunks: [{ oldStart: 3, oldCount: 1, newStart: 3, newCount: 1 }],
      edited: '3 nosec',
    },
    {
      name: 'a Python line dedented out of its block below inserted lines',
      grammar: 'python',
      before: dedent([], '    '),
      after: dedent(['import os', 'import sys'], ''),
      hunks: [
        { oldStart: 0, oldCount: 0, newStart: 1, newCount: 2 },
        { oldStart: 3, oldCount: 1, newStart: 5, newCount: 1 },
      ],
      edited: '5 nosec',
    },
  ];

  it.each(blanksThatChangeCode)(
    '$name is edited (Rulings V47, V48)',
    async ({ grammar, before, after, hunks, edited }) => {
      expect(await changes(grammar, before, after, hunks)).toEqual({
        ...nothing,
        edited: [edited],
      });
    },
  );

  it('an indented Python line shifted by lines inserted above is neither edited nor moved (Rulings V47, V48)', async () => {
    const inserted = [{ oldStart: 0, oldCount: 0, newStart: 1, newCount: 2 }];
    expect(
      await changes(
        'python',
        dedent([], '    '),
        dedent(['import os', 'import sys'], '    '),
        inserted,
      ),
    ).toEqual(nothing);
  });

  it('blanks changed at the end of the covered line, or before a trailing marker, are neither edited nor moved (Ruling V48)', async () => {
    const trailing = [
      ['python', lines('foo() # noqa'), lines('foo()  # noqa'), lineOne],
      ['python', lines('foo()    # noqa'), lines('foo()# noqa'), lineOne],
      [
        'typescript',
        lines('run(); // eslint-disable-line'),
        lines('run();\t  // eslint-disable-line'),
        lineOne,
      ],
      ['typescript', next('x = 1;'), next('x = 1;   '), lineTwo],
      ['typescript', next('x = 1;\t '), next('x = 1;'), lineTwo],
      ['python', lines('# nosemgrep', 'run(cmd)'), lines('# nosemgrep', 'run(cmd)  '), lineTwo],
    ] as const;
    for (const [grammar, before, after, hunks] of trailing) {
      expect(await changes(grammar, before, after, hunks)).toEqual(nothing);
      expect(await changes(grammar, before, after)).toEqual(nothing);
    }
  });

  it('the code as compared is the code as written, without the blanks at its end (Ruling V48)', async () => {
    const compared = async (path: string, ...rows: string[]) => {
      const read = await side(null, lines(...rows), path);
      const covered = lineScopes(read);
      return read.markers.map((m) => covered.get(m)?.compared);
    };
    expect(
      await compared(
        'a.py',
        'if ready:',
        '    run( "a  b" ,  x - -y )  # noqa',
        '\tz = not  _1 # noqa',
        "say(it 's  # noqa",
      ),
    ).toEqual(['    run( "a  b" ,  x - -y )', '\tz = not  _1', "say(it 's"]);
    expect(
      await compared(
        'a.ts',
        '    x = a / *b;  // NOSONAR',
        '// eslint-disable-next-line no-undef',
        '  s = `a  b` + "c \\" d"; \t ',
      ),
    ).toEqual(['    x = a / *b;', '  s = `a  b` + "c \\" d";']);
  });

  it('a marker whose line stops opening a block, so that it hides that line, is edited (Ruling V44)', async () => {
    const before = lines('if x:  # pragma: no cover', '    run()');
    const after = lines('y = 1  # pragma: no cover', 'run()');
    const hunk = [{ oldStart: 1, oldCount: 2, newStart: 1, newCount: 2 }];
    expect(await changes('python', before, after, hunk)).toEqual({
      ...nothing,
      edited: ['1 pragma: no cover'],
    });
  });

  it('a next-line marker on an unchanged line is edited with the line it hides, however far edits above shift it', async () => {
    const file = (top: readonly string[], call: string) =>
      lines(...top, '// eslint-disable-next-line no-console', call);
    const consts = ['const a = 1;', 'const b = 2;'];
    const inserted = [
      { oldStart: 0, oldCount: 0, newStart: 1, newCount: 2 },
      { oldStart: 2, oldCount: 1, newStart: 4, newCount: 1 },
    ];
    expect(
      await changes(
        'typescript',
        file([], 'console.log(a);'),
        file(consts, 'console.log(b);'),
        inserted,
      ),
    ).toEqual({ ...nothing, edited: ['3 eslint-disable-next-line no-console'] });
    const deleted = [
      { oldStart: 1, oldCount: 2, newStart: 0, newCount: 0 },
      { oldStart: 4, oldCount: 1, newStart: 2, newCount: 1 },
    ];
    expect(
      await changes(
        'typescript',
        file(consts, 'console.log(a);'),
        file([], 'console.log(b);'),
        deleted,
      ),
    ).toEqual({ ...nothing, edited: ['1 eslint-disable-next-line no-console'] });
  });

  it('a marker kept on a line whose code the change edits is edited', async () => {
    const file = (value: string) => lines('import os', `TOKEN = "${value}"  # gitleaks:allow`);
    const hunk = [{ oldStart: 2, oldCount: 1, newStart: 2, newCount: 1 }];
    expect(await changes('python', file('a'), file('b'), hunk)).toEqual({
      ...nothing,
      edited: ['2 gitleaks:allow'],
    });
    // Without the diff no place is known: the marker hides other code, so it is moved.
    expect(await changes('python', file('a'), file('b'))).toEqual({
      ...nothing,
      moved: ['2 gitleaks:allow'],
    });
  });

  it('a marker that leaves its line and hides other code elsewhere in the file is moved', async () => {
    const before = lines('A = "a"  # gitleaks:allow', 'B = "b"', 'C = "c"');
    const after = lines('A = "a"', 'B = "b"', 'C = "c"  # gitleaks:allow');
    const hunks = [
      { oldStart: 1, oldCount: 1, newStart: 1, newCount: 1 },
      { oldStart: 3, oldCount: 1, newStart: 3, newCount: 1 },
    ];
    expect(await changes('python', before, after, hunks)).toEqual({
      ...nothing,
      moved: ['3 gitleaks:allow'],
    });
  });

  it('a next-line marker over code inserted below it, or narrowed over edited code, is edited', async () => {
    const inserted = [{ oldStart: 1, oldCount: 0, newStart: 2, newCount: 1 }];
    expect(
      await changes(
        'typescript',
        lines('// @ts-ignore', 'load(a);'),
        lines('// @ts-ignore', 'save(a);', 'load(a);'),
        inserted,
      ),
    ).toEqual({ ...nothing, edited: ['1 @ts-ignore'] });
    const fn = (rules: string, call: string) =>
      lines(
        'export function run(): void {',
        `  // eslint-disable-next-line ${rules}`,
        `  ${call}`,
        '}',
      );
    const both = [{ oldStart: 2, oldCount: 2, newStart: 2, newCount: 2 }];
    expect(
      await changes(
        'typescript',
        fn('no-console, no-alert', 'console.log(a);'),
        fn('no-console', 'console.log(b);'),
        both,
      ),
    ).toEqual({ ...nothing, edited: ['2 eslint-disable-next-line no-console'] });
    // Narrowed over the same code, it hides nothing new (Ruling PF29).
    const one = [{ oldStart: 2, oldCount: 1, newStart: 2, newCount: 1 }];
    expect(
      await changes(
        'typescript',
        fn('no-console, no-alert', 'console.log(a);'),
        fn('no-console', 'console.log(a);'),
        one,
      ),
    ).toEqual(nothing);
  });

  it('copies in one block of changed lines pair in line order; the copy left over is added', async () => {
    const before = lines('a = 1  # noqa', 'b = 2  # noqa');
    const after = lines('a = 10  # noqa', 'b = 20  # noqa', 'c = 30  # noqa');
    const hunk = [{ oldStart: 1, oldCount: 2, newStart: 1, newCount: 3 }];
    expect(await changes('python', before, after, hunk)).toEqual({
      added: ['3 noqa'],
      edited: ['1 noqa', '2 noqa'],
      moved: [],
    });
  });

  it('a marker that hides more than one line is compared by its text alone', async () => {
    const go = (top: string, body: string) =>
      lines('package demo', '', top, 'func run() {', `\t${body}`, '}');
    const body = [{ oldStart: 5, oldCount: 1, newStart: 5, newCount: 1 }];
    expect(
      await changes(
        'go',
        go('//nolint:errcheck', '_ = load()'),
        go('//nolint:errcheck', '_ = save()'),
        body,
      ),
    ).toEqual(nothing);
    // Moved from the end of a code line to a line of its own, it reaches more: a limit.
    const inline = lines('package demo', '', 'func run() {', '\t_ = load() //nolint:errcheck', '}');
    const own = lines(
      'package demo',
      '',
      'func run() {',
      '\t//nolint:errcheck',
      '\t_ = load()',
      '}',
    );
    const split = [{ oldStart: 4, oldCount: 1, newStart: 4, newCount: 2 }];
    expect(await changes('go', inline, own, split)).toEqual(nothing);
  });
});

describe('places in a diff (Ruling V44)', () => {
  it('a base and a head line share a place when one hunk holds both, or neither changed and the base line lands on the head line', () => {
    const lists: Hunk[][] = [
      [],
      [{ oldStart: 0, oldCount: 0, newStart: 1, newCount: 2 }],
      [{ oldStart: 3, oldCount: 2, newStart: 2, newCount: 0 }],
      [
        { oldStart: 2, oldCount: 1, newStart: 2, newCount: 3 },
        { oldStart: 5, oldCount: 0, newStart: 8, newCount: 1 },
        { oldStart: 7, oldCount: 2, newStart: 9, newCount: 0 },
        { oldStart: 12, oldCount: 1, newStart: 13, newCount: 1 },
      ],
    ];
    const wrong: string[] = [];
    for (const [i, hunks] of lists.entries()) {
      const where = places(hunks);
      for (let line = 1; line <= 16; line++) {
        if (where.removed(line) !== removedAtBase(hunks, line)) wrong.push(`${i} removed ${line}`);
        if (where.added(line) !== addedAtHead(hunks, line)) wrong.push(`${i} added ${line}`);
      }
      for (let base = 1; base <= 16; base++) {
        // The reference: one hunk holds both lines, or neither changed and the base line lands there.
        const hunk = hunks.find((h) => base >= h.oldStart && base < h.oldStart + h.oldCount);
        for (let head = 1; head <= 16; head++) {
          const same =
            hunk === undefined
              ? !addedAtHead(hunks, head) && mapBaseLine(hunks, base) === head
              : head >= hunk.newStart && head < hunk.newStart + hunk.newCount;
          if ((where.base(base) === where.head(head)) !== same) wrong.push(`${i} ${base} ${head}`);
        }
      }
    }
    expect(wrong).toEqual([]);
  });
});

describe('whether the diff of a file matters (Rulings PF20, PF29, PF47)', () => {
  const marker = (text: string, line: number): Marker => ({
    text,
    line,
    kind: 'comment',
    hides: 'findings',
  });
  const found = (o: Partial<MarkerChanges>): MarkerChanges => ({
    added: [],
    edited: [],
    moved: [],
    lost: [],
    ...o,
  });

  it('it matters for a moved marker, and for an added one beside its text or a lost marker', () => {
    const base = [marker('noqa', 1)];
    expect(diffMatters(found({ moved: [marker('noqa', 4)] }), base)).toBe(true);
    expect(diffMatters(found({ added: [marker('noqa', 4)] }), base)).toBe(true);
    expect(
      diffMatters(found({ added: [marker('NOSONAR', 4)], lost: [marker('nosec', 2)] }), base),
    ).toBe(true);
    expect(diffMatters(found({ added: [marker('NOSONAR', 4)] }), base)).toBe(false);
    expect(diffMatters(found({ lost: [marker('noqa', 1)] }), base)).toBe(false);
  });
});
