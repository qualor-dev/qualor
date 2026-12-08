import { describe, expect, it } from 'vitest';
import { testParsers } from '../../../test/parsers';
import { useTempDirs, writeTree } from '../../../test/tmp';
import type { GrammarId } from '../../parse/grammars';
import { readWorkingText } from '../git';
import { extractTests, TEST_GRAMMARS, type TestUnit } from './index';

const tempDir = useTempDirs();

async function tests(source: string, grammar: GrammarId = 'typescript'): Promise<TestUnit[]> {
  const parsers = await testParsers();
  const tree = parsers.parse(grammar, source);
  if (tree === null) throw new Error('parse timed out');
  try {
    const found = extractTests(grammar, tree.rootNode, source);
    if (found === null) throw new Error('no patterns');
    return found;
  } finally {
    tree.delete();
  }
}

describe('extractTests for JavaScript and TypeScript', () => {
  it('finds nested tests with full names, lines and assertion counts', async () => {
    const found = await tests(
      [
        "describe('export', () => {",
        "  it('rejects an empty file name', () => {",
        '    expect(a).toBe(1);',
        '    expect(b).toBe(2);',
        '  });',
        '});',
      ].join('\n'),
    );
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({
      name: 'export › rejects an empty file name',
      leaf: 'rejects an empty file name',
      line: 2,
      endLine: 5,
      skip: null,
      assertions: 2,
    });
    expect(found[0]?.body).toEqual(['expect(a).toBe(1);', 'expect(b).toBe(2);']);
  });

  it('reports the line of the test call, 1-based', async () => {
    const found = await tests("it('a', () => { expect(1).toBe(1); });");
    expect(found.map((t) => [t.line, t.endLine])).toEqual([[1, 1]]);
  });

  it('a body has no enclosing braces, whatever its form', async () => {
    const found = await tests(
      [
        "it('one line', () => { expect(a).toBe(1); });",
        "it('expression', () => expect(a).toBe(1));",
        "it('multi', function () {\n  a();\n\n  b();\n});",
      ].join('\n'),
    );
    expect(found.map((t) => t.body)).toEqual([
      ['expect(a).toBe(1);'],
      ['expect(a).toBe(1)'],
      ['a();', 'b();'],
    ]);
  });

  it('a callback reference is a test with no body, a missing callback is not', async () => {
    const found = await tests(
      [
        "it('checks x', checkX);",
        "test.each(rows)('x %s', check);",
        "it.skip('y', checkY);",
        "it('x');",
      ].join('\n'),
    );
    expect(found.map((t) => [t.name, t.assertions, t.body, t.skip])).toEqual([
      ['checks x', 0, [], null],
      ['x %s', 0, [], null],
      ['y', 0, [], 'it.skip'],
    ]);
    expect(found[0]).toMatchObject({ line: 1, endLine: 1 });
  });

  it('it.skip, xit and describe.skip switch tests off with their markers', async () => {
    const found = await tests(
      [
        "it.skip('a', () => {});",
        "xit('b', () => {});",
        "xtest('c', () => {});",
        "describe.skip('s', () => { it('d', () => {}); describe('t', () => { test('e', () => {}); }); });",
        "xdescribe('x', () => { it('f', () => {}); });",
        "it('g', () => {});",
      ].join('\n'),
    );
    expect(found.map((t) => [t.name, t.skip])).toEqual([
      ['a', 'it.skip'],
      ['b', 'xit'],
      ['c', 'xtest'],
      ['s › d', 'describe.skip'],
      ['s › t › e', 'describe.skip'],
      ['x › f', 'xdescribe'],
      ['g', null],
    ]);
  });

  it('a file with it.only switches every other test off with .only', async () => {
    const found = await tests(
      [
        "it('a', () => {});",
        "it.only('b', () => {});",
        "describe.only('s', () => { it('c', () => {}); });",
        "fit('d', () => {});",
        "it.skip('e', () => {});",
        "describe('t', () => { it('f', () => {}); });",
      ].join('\n'),
    );
    expect(found.map((t) => [t.name, t.skip])).toEqual([
      ['a', '.only'],
      ['b', null],
      ['s › c', null],
      ['d', null],
      ['e', 'it.skip'],
      ['t › f', '.only'],
    ]);
  });

  it('test.each and template titles keep their written title', async () => {
    const found = await tests(
      [
        "test.each([[1, 2]])('adds %i', (a, b) => { expect(a + b).toBe(3); });",
        'it(`plain template`, () => {});',
        'it(`with ${name}`, () => {});',
        'it(title, () => {});',
        "describe.each`\n  a | b\n`('suite $a', () => { it.concurrent('inner', async () => {}); });",
      ].join('\n'),
    );
    expect(found.map((t) => t.name)).toEqual([
      'adds %i',
      'plain template',
      '`with ${name}`',
      'title',
      'suite $a › inner',
    ]);
    expect(found[0]?.assertions).toBe(1);
  });

  it('a .todo callee with a callback switches tests off; with the title alone it is no test (Ruling V30)', async () => {
    const found = await tests(
      [
        "it.todo('later');",
        "test.todo('also');",
        "describe.todo('planned');",
        "it.todo('a', () => { expect(1).toBe(1); });",
        "test.todo('b', checkB);",
        "describe.todo('s', () => { it('c', () => {}); describe('t', () => { test('d', () => {}); }); });",
        "it('real', () => {});",
      ].join('\n'),
    );
    expect(found.map((t) => [t.name, t.skip])).toEqual([
      ['a', 'it.todo'],
      ['b', 'test.todo'],
      ['s › c', 'describe.todo'],
      ['s › t › d', 'describe.todo'],
      ['real', null],
    ]);
    expect(found[0]).toMatchObject({ assertions: 1, body: ['expect(1).toBe(1);'] });
  });

  it('a test name inside a string or a comment is not a test', async () => {
    const found = await tests(
      [
        'const s = "it(\'fake\', () => {})";',
        "// it('commented', () => {});",
        "/* describe('block', () => { it('x', () => {}); }); */",
        "it('real', () => {});",
      ].join('\n'),
    );
    expect(found.map((t) => t.name)).toEqual(['real']);
  });

  it('counts assertions in the test body only, once per assertion, hooks excluded', async () => {
    const found = await tests(
      [
        "describe('s', () => {",
        '  beforeEach(() => { expect(setup).toBe(1); });',
        "  it('a', async () => {",
        '    expect(x).toBe(1);',
        '    expect(y).not.toBe(2);',
        '    await expect(p).rejects.toThrow();',
        '    expect.soft(z).toBe(3);',
        '    expect.assertions(4);',
        '    assert.equal(a, b);',
        '    assert(ok);',
        '    sinon.assert.calledOnce(spy);',
        '    items.forEach((i) => { expect(i).toBeTruthy(); });',
        '  });',
        "  it('b', () => { other.expect(1); });",
        '});',
      ].join('\n'),
    );
    expect(found.map((t) => t.assertions)).toEqual([8, 0]);
  });

  it('matcher factories are not assertions', async () => {
    const found = await tests(
      [
        "it('a', () => { expect(x).toEqual(expect.objectContaining({ a: 1 })); });",
        "it('b', () => { const m = expect.any(Number); });",
        "it('c', () => { expect.unreachable(); });",
        "it('d', () => { expect.poll(() => x).toBe(1); expect.element(e).toBeVisible(); });",
      ].join('\n'),
    );
    expect(found.map((t) => t.assertions)).toEqual([1, 0, 1, 2]);
  });

  it('conditional skips and skip calls switch tests off', async () => {
    const found = await tests(
      [
        "it.skipIf(isWindows)('a', fn);",
        "describe.runIf(cond)('s', () => { it('b', fn); });",
        "it('c', function () { this.skip(); });",
        "test('d', (t) => { t.skip(); });",
        "test('e', (t) => { if (a) t.skip(); });",
        "test('f', (t) => { other.skip(); });",
        "it('g', () => { this.skip(); });",
        "test('h', (t) => { t.skip('why'); });",
        "it('i', function () { this.skip('reason'); });",
      ].join('\n'),
    );
    expect(found.map((t) => [t.name, t.skip])).toEqual([
      ['a', 'it.skipIf'],
      ['s › b', 'describe.runIf'],
      ['c', 'this.skip()'],
      ['d', 't.skip()'],
      ['e', null],
      ['f', null],
      ['g', null],
      ['h', 't.skip()'],
      ['i', 'this.skip()'],
    ]);
  });

  it('skip or todo in an options object before the callback switches a test off (Ruling P50)', async () => {
    const found = await tests(
      [
        "test('a', { skip: true }, () => {});",
        "test('b', { todo: 'later' }, () => {});",
        "test('c', { skip: process.env.CI, timeout: 5 }, (t) => {});",
        "it('d', { 'skip': 1 }, fn);",
        "test('e', { skip }, () => {});",
        "describe('s', { skip: 'flaky' }, () => { it('f', () => {}); });",
        "test('g', { timeout: 10 }, () => {});",
      ].join('\n'),
    );
    expect(found.map((t) => [t.name, t.skip])).toEqual([
      ['a', '{ skip: true }'],
      ['b', "{ todo: 'later' }"],
      ['c', '{ skip: process.env.CI }'],
      ['d', "{ 'skip': 1 }"],
      ['e', '{ skip }'],
      ['s › f', "{ skip: 'flaky' }"],
      ['g', null],
    ]);
  });

  it.each([
    ['false', '{ skip: false }'],
    ['0', '{ skip: 0 }'],
    ["''", "{ todo: '' }"],
    ['undefined', '{ todo: undefined }'],
    ['null', '{ skip: null }'],
  ])('an option that is literally %s leaves the test on', async (_label, options) => {
    const found = await tests(`test('a', ${options}, () => {});`);
    expect(found.map((t) => t.skip)).toEqual([null]);
  });

  it('only: true in an options object counts as .only', async () => {
    const found = await tests(
      [
        "it('a', () => {});",
        "it('b', { only: true }, () => {});",
        "it('c', { only: false }, () => {});",
      ].join('\n'),
    );
    expect(found.map((t) => [t.name, t.skip])).toEqual([
      ['a', '.only'],
      ['b', null],
      ['c', '.only'],
    ]);
  });

  it('it.fails and test.failing switch tests off, as xfail does', async () => {
    const found = await tests(
      [
        "it.fails('a', () => { expect(1).toBe(2); });",
        "test.failing('b', () => {});",
        "describe('s', () => { it.concurrent.fails('c', fn); });",
      ].join('\n'),
    );
    expect(found.map((t) => [t.name, t.skip])).toEqual([
      ['a', 'it.fails'],
      ['b', 'test.failing'],
      ['s › c', 'it.fails'],
    ]);
  });

  it('works for javascript and tsx grammars', async () => {
    expect(await tests("it('a', function () { assert.ok(1); });", 'javascript')).toHaveLength(1);
    expect(await tests("it('a', () => { expect(<div />).toBeTruthy(); });", 'tsx')).toHaveLength(1);
  });

  it('keeps lines and bodies right after non-ASCII text', async () => {
    const found = await tests(
      "const s = 'ä€😀';\nit('ünï', () => {\n  expect('ä').toBe('ä');\n});",
    );
    expect(found[0]).toMatchObject({ name: 'ünï', line: 2, endLine: 4 });
    expect(found[0]?.body).toEqual(["expect('ä').toBe('ä');"]);
  });

  it('CRLF and a BOM give the same tests as LF', async () => {
    const source = "describe('s', () => {\n  it('a', () => {\n    expect(1).toBe(1);\n  });\n});\n";
    const root = tempDir();
    writeTree(root, {
      'lf.test.ts': source,
      'crlf.test.ts': source.replace(/\n/g, '\r\n'),
      'bom.test.ts': `\uFEFF${source.replace(/\n/g, '\r\n')}`,
    });
    const read = (name: string): string => {
      const file = readWorkingText(root, name);
      if (!('text' in file)) throw new Error(`skipped: ${file.skip}`);
      return file.text;
    };
    const lf = await tests(read('lf.test.ts'));
    expect(lf).toHaveLength(1);
    expect(await tests(read('crlf.test.ts'))).toEqual(lf);
    expect(await tests(read('bom.test.ts'))).toEqual(lf);
  });

  it('a grammar without patterns gives null', async () => {
    const parsers = await testParsers();
    const tree = parsers.parse('ruby', 'x = 1\n');
    try {
      expect(tree).not.toBeNull();
      expect(extractTests('ruby', tree!.rootNode, 'x = 1\n')).toBeNull();
    } finally {
      tree?.delete();
    }
  });

  it('TEST_GRAMMARS holds exactly the grammars with patterns', () => {
    expect([...TEST_GRAMMARS].sort()).toEqual([
      'csharp',
      'go',
      'java',
      'javascript',
      'kotlin',
      'python',
      'tsx',
      'typescript',
    ]);
  });
});
