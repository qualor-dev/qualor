import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { MaskedText } from '../review/masked-files';
import type { FileFacts } from './facts';
import { MAX_EXCERPT_LINE_CHARS, MAX_EXCERPT_LINES, storedRowSchema } from './stored';
import type { TraceClaim } from './trace';
import { coverageOf, verifyClaims, type FileCoverage, type VerifyInput } from './verify';

const sha = (text: string): string =>
  createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');
const lineCountOf = (text: string): number => text.split('\n').length;

const CODE = Array.from({ length: 20 }, (_, i) => `code ${i + 1}`).join('\n');
const TEST = "describe('x', () => {\n  it('exports   as csv', () => {});\n});";

const FULL: FileCoverage = { covered: [[10, 12]], uncovered: [], branches: [] };

function claim(over: Partial<TraceClaim> = {}): TraceClaim {
  return {
    id: 'r1',
    status: 'tested',
    code: [{ path: 'src/a.ts', startLine: 10, endLine: 12 }],
    tests: [{ path: 'src/a.test.ts', name: 'exports as csv' }],
    reason: null,
    answered: true,
    ...over,
  };
}

function input(over: Partial<VerifyInput> = {}, coverage: FileCoverage | null = FULL): VerifyInput {
  const texts: Record<string, string> = { 'src/a.ts': CODE, 'src/a.test.ts': TEST };
  const facts = new Map<string, FileFacts>([
    ['src/a.ts', { kind: 'main', sha256: sha(CODE), coverage }],
    ['src/a.test.ts', { kind: 'test', sha256: sha(TEST), coverage: null }],
  ]);
  return {
    claims: [claim()],
    snapshotText: (path) => {
      const stored = texts[path];
      return Promise.resolve(
        stored === undefined
          ? null
          : { stored, masked: MaskedText.of(stored, lineCountOf(stored)) },
      );
    },
    changedLines: () => null,
    excluded: () => false,
    facts,
    coverageKnown: true,
    ...over,
  };
}

async function one(over: Partial<VerifyInput> = {}, coverage: FileCoverage | null = FULL) {
  const [row] = await verifyClaims(input(over, coverage));
  expect(row).toBeDefined();
  storedRowSchema.parse(row);
  return row!;
}

/** The line where verification finds the test `name` in a test file of `text`, or null. */
async function namedTestLine(
  text: string,
  name: string,
  testPath = 'src/a.test.ts',
): Promise<number | null> {
  const base = input();
  const facts = new Map(base.facts).set(testPath, {
    kind: 'test',
    sha256: sha(text),
    coverage: null,
  });
  const row = await one({
    claims: [claim({ tests: [{ path: testPath, name }] })],
    facts,
    snapshotText: (path) =>
      path === testPath
        ? Promise.resolve({ stored: text, masked: MaskedText.of(text, lineCountOf(text)) })
        : base.snapshotText(path),
  });
  return row.tests[0]?.line ?? null;
}

const JS_TEST = [
  "import { total } from './cart';",
  '',
  "describe('cart', () => {",
  "  it('returns 404 when the cart is missing', () => {",
  '    expect(total([])).toBe(0);',
  '  });',
  "  it('test', () => {});",
  "  it('Describe', () => {});",
  "  it('abc', () => {});",
  "  it('it\\'s fine', () => {});",
  '});',
].join('\n');
const PY_TEST = [
  'import pytest',
  'from cart import total',
  '',
  'class TestCart:',
  '    def setup(self):',
  '        self.items = []',
  '',
  '    def test_returns_404_twice(self):',
  '        assert total([]) == 0',
  '',
  '    def test_returns_404(self):',
  '        assert total([]) == 0',
  '',
  '    def add(self):',
  '        pass',
].join('\n');
const GO_TEST = [
  'package cart',
  '',
  'import "testing"',
  '',
  'func TestReturns404(t *testing.T) {',
  '\tif Total(nil) != 0 {',
  '\t\tt.Fail()',
  '\t}',
  '}',
  '',
  'func (s *CartSuite) TestAddsEveryItem() {}',
].join('\n');
const JAVA_TEST = [
  'class CartTest {',
  '  @Test',
  '  void returns404() {',
  '    assertEquals(0, Cart.total(List.of()));',
  '  }',
  '}',
].join('\n');
const CSHARP_TEST = [
  'public class CartTests',
  '{',
  '    [Fact]',
  '    public void Returns404()',
  '    {',
  '        Assert.Equal(0, Cart.Total([]));',
  '    }',
  '',
  '    [Fact]',
  '    public async Task AddsEveryItem()',
  '    {',
  '        await Task.Yield();',
  '    }',
  '}',
].join('\n');
const KOTLIN_TEST = [
  'class CartTest {',
  '    @Test',
  '    fun `returns 404 when the cart is missing`() {',
  '        assertEquals(0, total(emptyList()))',
  '    }',
  '}',
].join('\n');
const GTEST_TEST = [
  '#include <gtest/gtest.h>',
  '',
  'TEST(CartTest, Returns404) {',
  '  EXPECT_EQ(Total({}), 0);',
  '}',
  '',
  'TEST_F(CartFixture, AddsEveryItem) {}',
].join('\n');
const RUBY_TEST = [
  'RSpec.describe Cart do',
  "  it 'returns 404 when the cart is missing' do",
  '    expect(Cart.total([])).to eq(0)',
  '  end',
  'end',
].join('\n');

describe('coverageOf', () => {
  it('lists cited uncovered lines and does not list unmeasured ones', () => {
    const result = coverageOf([10, 14], {
      covered: [[10, 11]],
      uncovered: [[12, 12]],
      branches: [],
    });
    expect(result).toEqual({ coverage: 'partly', uncovered: [[12, 12]] });
  });
  it('is unknown without coverage or without measured lines', () => {
    expect(coverageOf([1, 3], null).coverage).toBe('unknown');
    expect(coverageOf([1, 3], { covered: [[7, 8]], uncovered: [], branches: [] }).coverage).toBe(
      'unknown',
    );
  });
});

describe('verifyClaims', () => {
  it('a tested claim with a real test and covered lines stays tested', async () => {
    const row = await one();
    expect(row.status).toBe('tested');
    expect(row.notes).toEqual([]);
    expect(row.tests).toEqual([{ path: 'src/a.test.ts', name: 'exports as csv', line: 2 }]);
    expect(row.code[0]).toMatchObject({ coverage: 'covered', uncovered: [], inChange: false });
    expect(row.code[0]?.excerpt).toEqual({
      startLine: 10,
      lines: ['code 10', 'code 11', 'code 12'],
    });
  });

  it('a tested claim whose test name is not in the test file becomes done_no_test with test_not_found', async () => {
    const row = await one({
      claims: [claim({ tests: [{ path: 'src/a.test.ts', name: 'Exports As CSV' }] })],
    });
    expect(row.status).toBe('done_no_test');
    expect(row.notes).toEqual(['test_not_found']);
    expect(row.claim.status).toBe('tested');
  });

  it('a tested claim whose test file is not a test in branch_files becomes done_no_test', async () => {
    const facts = new Map(input().facts);
    facts.set('src/a.test.ts', { kind: 'main', sha256: sha(TEST), coverage: null });
    const row = await one({ facts });
    expect(row.status).toBe('done_no_test');
    expect(row.notes).toEqual(['test_not_found']);
  });

  it('a test file missing from the snapshot gives test_not_readable', async () => {
    const base = input();
    const row = await one({
      snapshotText: (path) =>
        path === 'src/a.test.ts' ? Promise.resolve(null) : base.snapshotText(path),
    });
    expect(row.status).toBe('done_no_test');
    expect(row.notes).toEqual(['test_not_readable']);
  });

  it('a throw line not covered makes the row done_no_test with the uncovered line listed', async () => {
    const row = await one({}, { covered: [[10, 11]], uncovered: [[12, 12]], branches: [] });
    expect(row.status).toBe('done_no_test');
    expect(row.notes).toEqual(['lines_not_covered']);
    expect(row.code[0]).toMatchObject({ coverage: 'partly', uncovered: [[12, 12]] });
  });

  it('an uncovered condition on a covered line makes coverage partly', async () => {
    const row = await one({}, { covered: [[10, 12]], uncovered: [], branches: [[11, 2, 1]] });
    expect(row.code[0]?.coverage).toBe('partly');
    expect(row.status).toBe('done_no_test');
  });

  it('a scanned file that differs from the head file gives coverage unknown', async () => {
    const crlf = input();
    const facts = new Map(crlf.facts);
    facts.set('src/a.ts', {
      kind: 'main',
      sha256: sha(CODE.replaceAll('\n', '\r\n')),
      coverage: FULL,
    });
    const row = await one({ facts });
    expect(row.code[0]?.coverage).toBe('unknown');
    expect(row.status).toBe('tested');
    expect(row.notes).toEqual(['coverage_unknown']);
  });

  it('citations outside the snapshot or past the file end are dropped and the row becomes not_found', async () => {
    const row = await one({
      claims: [
        claim({
          code: [
            { path: 'src/missing.ts', startLine: 1, endLine: 2 },
            { path: 'src/a.ts', startLine: 18, endLine: 25 },
          ],
        }),
      ],
    });
    expect(row.code).toEqual([]);
    expect(row.status).toBe('not_found');
    expect(row.notes).toEqual(['code_not_found']);
  });

  it('an excerpt keeps the first 20 lines of a citation, each cut at 500 characters', async () => {
    const minified = [
      'x'.repeat(2_000),
      '\u{1F600}'.repeat(600),
      ...Array.from({ length: 38 }, (_, i) => `code ${i + 3}`),
    ].join('\n');
    const base = input();
    const row = await one({
      claims: [claim({ code: [{ path: 'src/a.ts', startLine: 1, endLine: 40 }] })],
      snapshotText: (path) =>
        path === 'src/a.ts'
          ? Promise.resolve({
              stored: minified,
              masked: MaskedText.of(minified, lineCountOf(minified)),
            })
          : base.snapshotText(path),
    });
    expect(row.code[0]).toMatchObject({ startLine: 1, endLine: 40 });
    const lines = row.code[0]?.excerpt?.lines ?? [];
    expect(lines).toHaveLength(MAX_EXCERPT_LINES);
    expect(lines[0]).toBe(`${'x'.repeat(MAX_EXCERPT_LINE_CHARS - 1)}…`);
    expect(lines[1]).toBe(`${'\u{1F600}'.repeat(MAX_EXCERPT_LINE_CHARS - 1)}…`);
    expect(lines.slice(2)).toEqual(Array.from({ length: 18 }, (_, i) => `code ${i + 3}`));
  });

  it('a citation of a path the AI settings exclude is dropped: the model cannot have read it', async () => {
    const row = await one({ excluded: (path) => path === 'src/a.ts' });
    expect(row.code).toEqual([]);
    expect(row.status).toBe('not_found');
    expect(row.notes).toEqual(['code_not_found']);
    // The others are kept.
    const kept = await one({ excluded: (path) => path === 'src/other.ts' });
    expect(kept.code).toHaveLength(1);
    expect(kept.status).toBe('tested');
  });

  it('inChange follows the changed lines', async () => {
    const hit = await one({ changedLines: () => new Set([11]) });
    expect(hit.code[0]?.inChange).toBe(true);
    const miss = await one({ changedLines: () => new Set([3]) });
    expect(miss.code[0]?.inChange).toBe(false);
    const none = await one({ changedLines: () => null });
    expect(none.code[0]?.inChange).toBe(false);
  });

  it('without coverage data every tested row carries coverage_unknown', async () => {
    const row = await one({ coverageKnown: false });
    expect(row.status).toBe('tested');
    expect(row.notes).toEqual(['coverage_unknown']);
    expect(row.code[0]?.coverage).toBe('unknown');
  });

  it('keeps not_found and cant_check, and notes an unanswered claim', async () => {
    const rows = await verifyClaims(
      input({
        claims: [
          claim({ id: 'r1', status: 'not_found', tests: [] }),
          claim({ id: 'r2', status: 'cant_check', answered: false, code: [], tests: [] }),
        ],
      }),
    );
    expect(rows.map((r) => r.status)).toEqual(['not_found', 'cant_check']);
    expect(rows[0]?.notes).toEqual([]);
    expect(rows[0]?.code).toHaveLength(1);
    expect(rows[1]?.notes).toEqual(['not_answered']);
  });

  it('a done_no_test claim with no kept code becomes not_found', async () => {
    const row = await one({ claims: [claim({ status: 'done_no_test', code: [], tests: [] })] });
    expect(row.status).toBe('not_found');
    expect(row.notes).toEqual(['code_not_found']);
  });
});

describe('a named test (R8, K48)', () => {
  it.each<[string, string, string, number, string]>([
    ['a JS/TS test', JS_TEST, 'returns 404 when the cart is missing', 4, 'src/cart.test.ts'],
    ['a Python test function', PY_TEST, 'test_returns_404', 11, 'tests/test_cart.py'],
    ['a Go test function', GO_TEST, 'TestReturns404', 5, 'cart/cart_test.go'],
    ['a Go suite method', GO_TEST, 'TestAddsEveryItem', 11, 'cart/cart_test.go'],
    ['a Java test method', JAVA_TEST, 'returns404', 3, 'src/CartTest.java'],
    ['a C# test method', CSHARP_TEST, 'Returns404', 4, 'tests/CartTests.cs'],
    ['an async C# test method', CSHARP_TEST, 'AddsEveryItem', 10, 'tests/CartTests.cs'],
    [
      'a Kotlin backtick name',
      KOTLIN_TEST,
      'returns 404 when the cart is missing',
      3,
      'src/CartTest.kt',
    ],
    ['a GoogleTest test', GTEST_TEST, 'Returns404', 3, 'tests/cart_test.cpp'],
    ['a GoogleTest fixture test', GTEST_TEST, 'AddsEveryItem', 7, 'tests/cart_test.cpp'],
    ['a Ruby example', RUBY_TEST, 'returns 404 when the cart is missing', 2, 'spec/cart_spec.rb'],
  ])('%s is found, on its line', async (_, text, name, line, file) => {
    expect(await namedTestLine(text, name, file)).toBe(line);
  });

  it.each<[string, string, string, string]>([
    ['a framework keyword', JS_TEST, 'test', 'src/cart.test.ts'],
    ['a call of the framework', JS_TEST, 'it(', 'src/cart.test.ts'],
    ['an assertion', JS_TEST, 'expect', 'src/cart.test.ts'],
    ['the function under test, called', JS_TEST, 'total', 'src/cart.test.ts'],
    ['a part of a test name', JS_TEST, 'returns 404', 'src/cart.test.ts'],
    ['a keyword as a whole string, in another case', JS_TEST, 'Describe', 'src/cart.test.ts'],
    ['a name under 4 characters', JS_TEST, 'abc', 'src/cart.test.ts'],
    ['the text after an escaped quote', JS_TEST, 's fine', 'src/cart.test.ts'],
    ['a framework method, declared', PY_TEST, 'setup', 'tests/test_cart.py'],
    ['a declared name under 4 characters', PY_TEST, 'add', 'tests/test_cart.py'],
    ['a test class', PY_TEST, 'TestCart', 'tests/test_cart.py'],
    ['an imported package', GO_TEST, 'testing', 'cart/cart_test.go'],
    ['the function under test, in Go', GO_TEST, 'Total', 'cart/cart_test.go'],
    ['a called method', CSHARP_TEST, 'Yield', 'tests/CartTests.cs'],
    ['a GoogleTest suite', GTEST_TEST, 'CartTest', 'tests/cart_test.cpp'],
    ['an RSpec assertion', RUBY_TEST, 'expect', 'spec/cart_spec.rb'],
  ])('%s is not a named test', async (_, text, name, file) => {
    expect(await namedTestLine(text, name, file)).toBeNull();
  });
});

describe('a named test reads literals, comments and code (K53)', () => {
  it('the text between two literals is not a test name', async () => {
    expect(await namedTestLine(JS_TEST, '; describe(')).toBeNull();
    expect(await namedTestLine(JS_TEST, ', () => { it(')).toBeNull();
    expect(await namedTestLine(JS_TEST, 'returns 404 when the cart is missing')).toBe(4);
    expect(await namedTestLine(JS_TEST, 'cart')).toBe(3);
  });

  it('a function named in a comment after a declaration keyword is not a test', async () => {
    const js = ['// Tests for the function exportCsv', '/* def exportCsv */'].join('\n');
    expect(await namedTestLine(js, 'exportCsv')).toBeNull();
    const py = ['# def test_fake', 'def test_real(): pass'].join('\n');
    expect(await namedTestLine(py, 'test_fake', 'tests/test_a.py')).toBeNull();
    expect(await namedTestLine(py, 'test_real', 'tests/test_a.py')).toBe(2);
  });

  it('a declaration inside a string is not a test', async () => {
    expect(await namedTestLine("const s = 'function exportCsv';", 'exportCsv')).toBeNull();
  });

  it('a literal name with an escaped quote is found as written and unescaped', async () => {
    const text = ['const a = 1;', String.raw`it('can\'t read the header', f);`].join('\n');
    expect(await namedTestLine(text, "can't read the header")).toBe(2);
    expect(await namedTestLine(text, String.raw`can\'t read the header`)).toBe(2);
  });

  it('a Rust lifetime or a char quote keeps the literals after it in place', async () => {
    const rust = ["fn parse<'a>(s: &'a str) {}", '#[test]', 'fn parses_header() {}'].join('\n');
    expect(await namedTestLine(rust, 'parses_header', 'src/a_test.rs')).toBe(3);
    const java = ["char q = '\"';", '@DisplayName("shows the header")', 'void shows() {}'].join(
      '\n',
    );
    expect(await namedTestLine(java, 'shows the header', 'src/ATest.java')).toBe(2);
  });
});
