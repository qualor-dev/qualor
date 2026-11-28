import { describe, expect, it } from 'vitest';
import {
  applyLines,
  FIX_SCHEME,
  fixEdit,
  isCodeActionAt,
  locateFix,
  shortExplanation,
  type LineEdit,
} from './fix';

const BLOCK = ['  if (x) {', '    run();', '  }'];

describe('locateFix', () => {
  it('finds a block at its own line', () => {
    const lines = ['function f() {', ...BLOCK, '}'];
    expect(locateFix(lines, BLOCK, 1)).toBe(1);
  });

  it('finds a block moved 7 lines down', () => {
    const lines = ['function f() {', ...Array.from({ length: 7 }, (_, i) => `  // ${i}`), ...BLOCK];
    expect(locateFix(lines, BLOCK, 1)).toBe(8);
  });

  it('picks the occurrence nearest to nearLine, the earlier on a tie', () => {
    const lines = ['a {', '}', 'b {', '}', 'c {', 'd {', 'e {', '}'];
    // `}` at 1, 3 and 7.
    expect(locateFix(lines, ['}'], 0)).toBe(1);
    expect(locateFix(lines, ['}'], 3)).toBe(3);
    expect(locateFix(lines, ['}'], 6)).toBe(7);
    expect(locateFix(lines, ['}'], 100)).toBe(7);
    // Ties: 2 is one line from 1 and from 3, 5 two lines from 3 and from 7.
    expect(locateFix(lines, ['}'], 2)).toBe(1);
    expect(locateFix(lines, ['}'], 5)).toBe(3);
  });

  it("ignores a trailing \\r on the document's lines", () => {
    const lines = ['function f() {\r', ...BLOCK.map((l) => `${l}\r`), '}'];
    expect(locateFix(lines, BLOCK, 0)).toBe(1);
  });

  it('gives null for a block with one changed character', () => {
    const lines = ['function f() {', '  if (x) {', '    run():', '  }', '}'];
    expect(locateFix(lines, BLOCK, 1)).toBeNull();
  });

  it('gives null for empty lines, and for a block longer than the lines', () => {
    expect(locateFix([], BLOCK, 0)).toBeNull();
    expect(locateFix(BLOCK.slice(0, 2), BLOCK, 0)).toBeNull();
  });
});

describe('applyLines', () => {
  it('keeps \\r\\n in CRLF text', () => {
    expect(applyLines('a\r\nb\r\nc\r\n', 1, 1, ['B1', 'B2'], '\r\n')).toBe(
      'a\r\nB1\r\nB2\r\nc\r\n',
    );
  });

  it('keeps the absence or presence of the final newline when it replaces the last line', () => {
    expect(applyLines('a\nb', 1, 1, ['B'], '\n')).toBe('a\nB');
    expect(applyLines('a\nb\n', 1, 1, ['B'], '\n')).toBe('a\nB\n');
    expect(applyLines('a\r\nb\r\n', 0, 2, ['X'], '\r\n')).toBe('X\r\n');
  });

  it('removes the lines when the replacement is empty', () => {
    expect(applyLines('a\nb\nc\n', 1, 1, [], '\n')).toBe('a\nc\n');
    expect(applyLines('a\nb', 1, 1, [], '\n')).toBe('a');
  });
});

/** Applies an edit the way the editor does: the range's text becomes edit.text. */
function edited(text: string, edit: LineEdit): string {
  const lines = text.split(/\r?\n/);
  const offset = (p: { line: number; character: number }): number => {
    let at = 0;
    for (let i = 0; i < p.line; i++)
      at += (lines[i] ?? '').length + (text.includes('\r\n') ? 2 : 1);
    return at + p.character;
  };
  return text.slice(0, offset(edit.start)) + edit.text + text.slice(offset(edit.end));
}

describe('fixEdit', () => {
  const cases: Array<[string, number, number, string[], '\n' | '\r\n']> = [
    ['a\nb\nc\n', 1, 1, ['B1', 'B2'], '\n'],
    ['a\r\nb\r\nc\r\n', 0, 2, ['X'], '\r\n'],
    ['a\nb', 1, 1, ['B'], '\n'],
    ['a\nb\n', 1, 1, ['B'], '\n'],
    ['a\nb\nc\n', 1, 1, [], '\n'],
    ['a\nb\n', 1, 1, [], '\n'],
    ['a\nb', 1, 1, [], '\n'],
    ['a\r\nb', 1, 1, [], '\r\n'],
    ['a', 0, 1, [], '\n'],
    ['a\n', 0, 1, [], '\n'],
  ];

  it('changes the text as applyLines does, touching only the replaced lines', () => {
    for (const [text, start, count, replacement, eol] of cases) {
      const lines = text.split(/\r?\n/);
      const edit = fixEdit(lines, start, count, replacement, eol);
      expect(edited(text, edit), JSON.stringify([text, start, replacement])).toBe(
        applyLines(text, start, count, replacement, eol),
      );
    }
  });

  it('replaces from the start of the first line to the end of the last, line breaks kept', () => {
    expect(fixEdit(['a', 'bb', 'ccc', ''], 1, 2, ['X', 'Y'], '\r\n')).toEqual({
      start: { line: 1, character: 0 },
      end: { line: 2, character: 3 },
      text: 'X\r\nY',
    });
  });
});

describe('shortExplanation', () => {
  it('keeps an explanation of at most 300 characters, its spaces collapsed', () => {
    expect(shortExplanation('Use  an\nf-string. ')).toBe('Use an f-string.');
    const exact = `${'word '.repeat(59)}word`; // 299 characters
    expect(shortExplanation(exact)).toBe(exact);
  });

  it('cuts a longer one at a word boundary, with …', () => {
    const text = `${'abcd '.repeat(59)}abcdefghij more`; // the 60th word crosses 300
    const short = shortExplanation(text);
    expect(short).toBe(`${'abcd '.repeat(59).trimEnd()}…`);
    expect(short.length).toBeLessThanOrEqual(301);
    const boundary = `${'abcd '.repeat(59)}abcde next`; // the 300th character ends a word
    expect(shortExplanation(boundary)).toBe(`${'abcd '.repeat(59)}abcde…`);
  });

  it('cuts a single word longer than 300 characters at 300', () => {
    expect(shortExplanation('x'.repeat(400))).toBe(`${'x'.repeat(300)}…`);
  });
});

describe('isCodeActionAt', () => {
  it('accepts a document URI and a 0-based line', () => {
    expect(isCodeActionAt({ uri: 'file:///w/app.py', line: 0 })).toBe(true);
    expect(isCodeActionAt({ uri: 'file:///w/app.py', line: 41 })).toBe(true);
  });

  it('refuses anything else', () => {
    for (const value of [
      undefined,
      null,
      'file:///w/app.py',
      [],
      { uri: 'file:///w/app.py' },
      { line: 1 },
      { uri: 1, line: 1 },
      { uri: 'file:///w/app.py', line: -1 },
      { uri: 'file:///w/app.py', line: 1.5 },
      { uri: 'file:///w/app.py', line: Number.NaN },
      { uri: 'file:///w/app.py', line: '1' },
    ]) {
      expect(isCodeActionAt(value), JSON.stringify(value)).toBe(false);
    }
  });
});

it('names the preview scheme qualor-fix', () => {
  expect(FIX_SCHEME).toBe('qualor-fix');
});
