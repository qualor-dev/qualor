import { describe, expect, it } from 'vitest';
import { lexTestFile } from './lex';

/** The code's own words, with each run of whitespace as one space. */
const words = (code: string): string => code.split(/\s+/u).filter(Boolean).join(' ');

describe('lexTestFile', () => {
  it.each<[string, string, string, string[], string]>([
    ['JS', 'a.test.ts', "it('a // b', f) // it('c')", ['a // b'], 'it( , f)'],
    [
      'Python',
      'test_a.py',
      ['"""doc \'x\'"""', "# it('y')", 'def test_z(): pass'].join('\n'),
      ["doc 'x'"],
      'def test_z(): pass',
    ],
    [
      'Rust',
      'a.rs',
      "fn f<'a>(s: &'a str) -> char { 'x' }",
      [],
      "fn f<'a>(s: &'a str) -> char { }",
    ],
    ['C# verbatim', 'A.cs', '@"C:\\dir\\"\n"shows x"', ['C:\\dir\\', 'shows x'], '@'],
    [
      'PHP',
      'A.php',
      '#[Test] public function exportsCsv() {} # function fake() {}',
      [],
      '#[Test] public function exportsCsv() {}',
    ],
    [
      'Go raw string',
      'a_test.go',
      '`func TestFake(t *testing.T)`',
      ['func TestFake(t *testing.T)'],
      '',
    ],
    [
      'Kotlin name',
      'A.kt',
      'fun `shows the export button`()',
      ['shows the export button'],
      'fun ()',
    ],
  ])('reads literals, comments and code: %s', (_, path, text, literals, code) => {
    const lexed = lexTestFile(path, text);
    expect(lexed.literals.map((l) => l.content)).toEqual(literals);
    expect(words(lexed.code)).toBe(code);
    expect(lexed.code).toHaveLength(text.length);
    for (const l of lexed.literals) expect(text.slice(l.start, l.end)).toBe(l.content);
  });

  it('keeps line breaks in the code', () => {
    const text = "/* a\nb */\nit('x\\\ny', f)";
    const lexed = lexTestFile('a.js', text);
    expect([...lexed.code].filter((c) => c === '\n')).toHaveLength(2 + 1);
    expect(lexed.literals.map((l) => l.content)).toEqual(['x\\\ny']);
  });

  it('reads an unknown extension and a file without one like JS', () => {
    for (const path of ['a.xyz', 'Makefile', 'a.constructor', 'a.__proto__', 'a.toString']) {
      expect(lexTestFile(path, "x('a') // 'b'").literals.map((l) => l.content)).toEqual(['a']);
    }
  });
});
