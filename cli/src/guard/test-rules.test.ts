import type { Hunk } from './types';
import { describe, expect, it } from 'vitest';
import { guardIdentity } from './findings';
import {
  RENAME_SIMILARITY,
  SIMILARITY_MAX_COMPARISONS,
  testFindings,
  TITLE_SIMILARITY,
  type TestFileChange,
  type TestSide,
} from './test-rules';
import type { TestUnit } from './tests';
import { bodyTokens } from './tests/helpers';

let nextLine = 1;
function unit(name: string, over: Partial<TestUnit> = {}): TestUnit {
  const line = over.line ?? (nextLine += 10);
  return {
    name,
    leaf: name.split(' › ').at(-1) ?? name,
    line,
    endLine: line + 5,
    skip: null,
    assertions: 1,
    body: [`run('${name}');`, 'expect(x).toBe(1);'],
    ...over,
  };
}
const side = (path: string, tests: TestUnit[]): TestSide => ({ path, tests, skipped: null });
function modified(path: string, base: TestUnit[], head: TestUnit[]): TestFileChange {
  return {
    change: { status: 'M', path, from: null },
    base: side(path, base),
    head: side(path, head),
    language: 'typescript',
    grammar: 'typescript',
  };
}
const OPTS = (paths: string[], hunks: [string, Hunk[]][] = []) => ({
  knownPaths: new Set(paths),
  hunks: new Map(hunks),
});

describe('test rules', () => {
  it('a removed test gives one finding with its name, line and identity', () => {
    const f = modified(
      'src/a.spec.ts',
      [unit('A', { line: 10 }), unit('B', { line: 20 })],
      [unit('A', { line: 10 })],
    );
    const { findings, warnings } = testFindings([f], OPTS(['src/a.spec.ts']));
    expect(warnings).toEqual([]);
    expect(findings).toHaveLength(1);
    const [x] = findings;
    expect(x).toMatchObject({
      engineId: 'guard',
      ruleId: 'test-removed',
      message: 'This change removes the test “B”.',
      location: { path: 'src/a.spec.ts', startLine: 20 },
    });
    expect(x?.lineHash).toBe(guardIdentity('test-removed', 'src/a.spec.ts', ['B']));
  });

  it('the line of a removed test is mapped through the hunks and the first one is used', () => {
    const f = modified(
      'a.spec.ts',
      [unit('A', { line: 10 }), unit('B', { line: 30 }), unit('C', { line: 40 })],
      [unit('A', { line: 10 })],
    );
    const hunks: Hunk[] = [{ oldStart: 30, oldCount: 20, newStart: 29, newCount: 0 }];
    const { findings } = testFindings([f], OPTS(['a.spec.ts'], [['a.spec.ts', hunks]]));
    expect(findings[0]?.message).toBe('This change removes the tests “B” and “C”.');
    expect(findings[0]?.location?.startLine).toBe(29);
  });

  it('two tests of the same name, one removed, give one finding', () => {
    const f = modified(
      'a.spec.ts',
      [unit('dup', { line: 5 }), unit('dup', { line: 15 })],
      [unit('dup', { line: 5 })],
    );
    const { findings } = testFindings([f], OPTS(['a.spec.ts']));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toBe('This change removes the test “dup”.');
    expect(findings[0]?.lineHash).toBe(guardIdentity('test-removed', 'a.spec.ts', ['dup']));
  });

  it('a test moved to another changed test file is not removed', () => {
    const a = modified('a.spec.ts', [unit('A'), unit('B')], [unit('A')]);
    const b: TestFileChange = {
      change: { status: 'A', path: 'b.spec.ts', from: null },
      base: null,
      head: side('b.spec.ts', [unit('B')]),
      language: 'typescript',
      grammar: 'typescript',
    };
    const { findings } = testFindings([a, b], OPTS(['a.spec.ts', 'b.spec.ts']));
    expect(findings).toEqual([]);
  });

  it('a renamed and edited test file reports nothing', () => {
    const base = [unit('A', { line: 3 }), unit('B', { line: 13 })];
    const head = [
      unit('A', { line: 3 }),
      unit('B', { line: 13, body: ["run('B');", 'expect(y).toBe(2);'] }),
    ];
    const f: TestFileChange = {
      change: { status: 'R', path: 'new.spec.ts', from: 'old.spec.ts' },
      base: side('old.spec.ts', base),
      head: side('new.spec.ts', head),
      language: 'typescript',
      grammar: 'typescript',
    };
    const { findings } = testFindings([f], OPTS(['new.spec.ts']));
    expect(findings).toEqual([]);
  });

  it('a test renamed with its body kept is paired by similarity, and a body under the threshold is reported', () => {
    expect(RENAME_SIMILARITY).toBe(0.7);
    // The titles share no word, so only the bodies can pair the tests.
    const body = ['a();', 'b();', 'c();', 'd();', 'expect(a).toBe(1);'];
    const kept = modified(
      'a.spec.ts',
      [unit('loads the cache', { body })],
      [unit('writes a report', { body })],
    );
    expect(testFindings([kept], OPTS(['a.spec.ts'])).findings).toEqual([]);
    const changed = modified(
      'a.spec.ts',
      [unit('loads the cache', { body })],
      [unit('writes a report', { body: ['x();', 'y();', 'z();', 'w();', 'expect(a).toBe(1);'] })],
    );
    const { findings } = testFindings([changed], OPTS(['a.spec.ts']));
    expect(findings.map((f) => f.message)).toEqual([
      'This change removes the test “loads the cache”.',
    ]);
  });

  it('two empty bodies are never similar', () => {
    const f = modified(
      'a.spec.ts',
      [unit('old', { body: [], assertions: 0 })],
      [unit('new', { body: [], assertions: 0 })],
    );
    expect(testFindings([f], OPTS(['a.spec.ts'])).findings).toHaveLength(1);
  });

  it('a test switched off gives test-skipped; a new test added already skipped gives nothing', () => {
    const f = modified(
      'a.spec.ts',
      [unit('A', { line: 5 }), unit('B', { line: 15 }), unit('C', { line: 25 })],
      [
        unit('A', { line: 5, skip: 'it.skip' }),
        unit('B', { line: 15 }),
        unit('C', { line: 25, skip: '@Disabled' }),
        unit('D', { line: 35, skip: 'it.skip' }),
      ],
    );
    const { findings } = testFindings([f], OPTS(['a.spec.ts']));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      ruleId: 'test-skipped',
      message: 'This change switches off the tests “A” and “C” (`it.skip`, `@Disabled`).',
      location: { path: 'a.spec.ts', startLine: 5 },
    });
    const one = modified('a.spec.ts', [unit('A')], [unit('A', { skip: 'it.skip' })]);
    expect(testFindings([one], OPTS(['a.spec.ts'])).findings[0]?.message).toBe(
      'This change switches off the test “A” (`it.skip`).',
    );
  });

  it('a moved test switched off in its new file gives test-skipped there', () => {
    const a = modified('a.spec.ts', [unit('A'), unit('B')], [unit('A')]);
    const b = modified('b.spec.ts', [], [unit('B', { line: 9, skip: 'it.skip' })]);
    const { findings } = testFindings([a, b], OPTS(['a.spec.ts', 'b.spec.ts']));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      ruleId: 'test-skipped',
      location: { path: 'b.spec.ts', startLine: 9 },
    });
  });

  it('assertions: 5 before, 3 after gives the message and names the test whose count fell; a split into a new test gives nothing', () => {
    const f = modified(
      'a.spec.ts',
      [unit('A', { line: 5, assertions: 3 }), unit('B', { line: 15, assertions: 2 })],
      [unit('A', { line: 5, assertions: 1 }), unit('B', { line: 15, assertions: 2 })],
    );
    const { findings } = testFindings([f], OPTS(['a.spec.ts']));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      ruleId: 'assertions-removed',
      message: 'This change removes 2 assertions from this test file (5 before, 3 after).',
      location: { path: 'a.spec.ts', startLine: 5 },
    });
    expect(findings[0]?.lineHash).toBe(guardIdentity('assertions-removed', 'a.spec.ts', ['A']));
    const one = modified(
      'a.spec.ts',
      [unit('A', { assertions: 2 })],
      [unit('A', { assertions: 1 })],
    );
    expect(testFindings([one], OPTS(['a.spec.ts'])).findings[0]?.message).toBe(
      'This change removes 1 assertion from this test file (2 before, 1 after).',
    );
    const split = modified(
      'a.spec.ts',
      [unit('A', { assertions: 4 })],
      [unit('A', { assertions: 2 }), unit('A2', { assertions: 2 })],
    );
    expect(testFindings([split], OPTS(['a.spec.ts'])).findings).toEqual([]);
  });

  it('a deleted test file gives a finding without a location, naming the file and counting its tests', () => {
    const del = (tests: TestUnit[] | null): TestFileChange => ({
      change: { status: 'D', path: 'src/a.spec.ts', from: null },
      base: side('src/a.spec.ts', tests as TestUnit[]),
      head: null,
      language: 'typescript',
      grammar: 'typescript',
    });
    const many = testFindings(
      [del([unit('A'), unit('B'), unit('C'), unit('D')])],
      OPTS(['src/a.spec.ts']),
    ).findings;
    expect(many).toHaveLength(1);
    expect(many[0]?.message).toBe(
      'This change deletes the test file `src/a.spec.ts` with its 4 tests.',
    );
    expect(many[0]?.location).toBeNull();
    expect(many[0]?.lineHash).toBe(
      guardIdentity('test-removed', 'src/a.spec.ts', ['A', 'B', 'C', 'D']),
    );
    expect(testFindings([del([unit('A')])], OPTS([])).findings[0]?.message).toBe(
      'This change deletes the test file `src/a.spec.ts` with its test “A”.',
    );
    const rb: TestFileChange = {
      change: { status: 'D', path: 'src/a.rb', from: null },
      base: { path: 'src/a.rb', tests: null, skipped: null },
      head: null,
      language: 'ruby',
      grammar: 'ruby',
    };
    const plain = testFindings([rb], OPTS([])).findings[0];
    expect(plain?.message).toBe('This change deletes the test file `src/a.rb`.');
    expect(plain?.lineHash).toBe(guardIdentity('test-removed', 'src/a.rb', []));
  });

  it('a deleted test file whose tests all moved gives nothing, and one that half moved names the rest', () => {
    const del: TestFileChange = {
      change: { status: 'D', path: 'a.spec.ts', from: null },
      base: side('a.spec.ts', [unit('A'), unit('B')]),
      head: null,
      language: 'typescript',
      grammar: 'typescript',
    };
    const all = modified('b.spec.ts', [], [unit('A'), unit('B')]);
    expect(testFindings([del, all], OPTS(['b.spec.ts'])).findings).toEqual([]);
    const half = modified('b.spec.ts', [], [unit('A')]);
    const { findings } = testFindings([del, half], OPTS(['b.spec.ts']));
    expect(findings.map((f) => [f.message, f.location])).toEqual([
      ['This change deletes the test file `a.spec.ts`, removing the test “B”.', null],
    ]);
  });

  it('a deleted .snap or JSON file under __tests__ gives nothing', () => {
    const snap: TestFileChange = {
      change: { status: 'D', path: '__tests__/a.snap', from: null },
      base: null,
      head: null,
      language: null,
      grammar: null,
    };
    const css: TestFileChange = {
      change: { status: 'D', path: 'tests/a.css', from: null },
      base: null,
      head: null,
      language: 'css',
      grammar: 'css',
    };
    expect(testFindings([snap, css], OPTS([]))).toEqual({ findings: [], warnings: [] });
  });

  it('a head file with parse errors gives no test finding and a warning', () => {
    const f: TestFileChange = {
      change: { status: 'M', path: 'a.spec.ts', from: null },
      base: side('a.spec.ts', [unit('A')]),
      head: { path: 'a.spec.ts', tests: null, skipped: 'parse_error' },
      language: 'typescript',
      grammar: 'typescript',
    };
    const { findings, warnings } = testFindings([f], OPTS(['a.spec.ts']));
    expect(findings).toEqual([]);
    expect(warnings).toEqual([
      {
        code: 'GUARD_PARSE_ERROR',
        message: 'test protection skipped a.spec.ts: it has syntax errors',
        count: 1,
      },
    ]);
  });

  it('a parse that timed out gives no test finding and a warning that says so', () => {
    const f: TestFileChange = {
      change: { status: 'M', path: 'a.spec.ts', from: null },
      base: side('a.spec.ts', [unit('A')]),
      head: { path: 'a.spec.ts', tests: null, skipped: 'parse_timeout' },
      language: 'typescript',
      grammar: 'typescript',
    };
    expect(testFindings([f], OPTS(['a.spec.ts']))).toEqual({
      findings: [],
      warnings: [
        {
          code: 'GUARD_PARSE_ERROR',
          message: 'test protection skipped a.spec.ts: it took too long to parse',
          count: 1,
        },
      ],
    });
  });

  it('a base side that was too large gives neither finding nor warning', () => {
    const f: TestFileChange = {
      change: { status: 'M', path: 'a.spec.ts', from: null },
      base: { path: 'a.spec.ts', tests: null, skipped: 'too_large' },
      head: side('a.spec.ts', [unit('A')]),
      language: 'typescript',
      grammar: 'typescript',
    };
    expect(testFindings([f], OPTS(['a.spec.ts']))).toEqual({ findings: [], warnings: [] });
  });

  it('the same facts give the same identity and one more removed test gives a new one', () => {
    const run = (head: TestUnit[]) =>
      testFindings(
        [
          modified(
            'a.spec.ts',
            [unit('A', { line: 5 }), unit('B', { line: 15 }), unit('C', { line: 25 })],
            head,
          ),
        ],
        OPTS(['a.spec.ts']),
      ).findings[0]?.lineHash;
    const one = run([unit('A', { line: 5 }), unit('B', { line: 15 })]);
    expect(run([unit('A', { line: 7 }), unit('B', { line: 17 })])).toBe(one);
    expect(run([unit('A', { line: 5 })])).not.toBe(one);
  });

  it('600 removed and 600 added tests skip the body and title steps', () => {
    expect(SIMILARITY_MAX_COMPARISONS).toBe(250_000);
    const body = ['a();', 'b();', 'expect(a).toBe(1);'];
    const base = Array.from({ length: 600 }, (_, i) => unit(`old ${i}`, { line: i + 1, body }));
    const head = Array.from({ length: 600 }, (_, i) => unit(`new ${i}`, { line: i + 1, body }));
    const { findings } = testFindings([modified('a.spec.ts', base, head)], OPTS(['a.spec.ts']));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toBe(
      'This change removes the tests “old 0”, “old 1”, “old 2” and 597 more.',
    );
  });

  it('a test moved to another changed file with a different body pairs by full name', () => {
    const a = modified('a.spec.ts', [unit('A'), unit('B', { body: ['one();'] })], [unit('A')]);
    const b = modified('b.spec.ts', [], [unit('B', { body: ['two();', 'three();'] })]);
    expect(testFindings([a, b], OPTS(['a.spec.ts', 'b.spec.ts'])).findings).toEqual([]);
  });

  it('a test moved into another suite with a different body pairs by leaf', () => {
    const f = modified(
      'a.spec.ts',
      [unit('old › B', { leaf: 'B', body: ['one();'] })],
      [unit('new › B', { leaf: 'B', body: ['two();', 'three();'] })],
    );
    expect(testFindings([f], OPTS(['a.spec.ts'])).findings).toEqual([]);
  });

  it('findings without a location name the file', () => {
    const none = OPTS([]);
    const removed = modified(
      'p.spec.ts',
      [unit('A'), unit('B'), unit('C'), unit('D'), unit('E')],
      [],
    );
    expect(testFindings([removed], none).findings[0]?.message).toBe(
      'This change removes the tests “A”, “B”, “C” and 2 more from `p.spec.ts`.',
    );
    const one = modified('p.spec.ts', [unit('A')], []);
    expect(testFindings([one], none).findings[0]?.message).toBe(
      'This change removes the test “A” from `p.spec.ts`.',
    );
    const off = modified(
      'p.spec.ts',
      [unit('A'), unit('B'), unit('C')],
      [
        unit('A', { skip: 'it.skip' }),
        unit('B', { skip: '@Disabled' }),
        unit('C', { skip: 'it.skip' }),
      ],
    );
    expect(testFindings([off], none).findings[0]?.message).toBe(
      'This change switches off the tests “A”, “B” and “C” in `p.spec.ts` (`it.skip`, `@Disabled`).',
    );
    const off1 = modified('p.spec.ts', [unit('A')], [unit('A', { skip: 'it.skip' })]);
    expect(testFindings([off1], none).findings[0]?.message).toBe(
      'This change switches off the test “A” in `p.spec.ts` (`it.skip`).',
    );
    const weak = modified(
      'p.spec.ts',
      [unit('A', { assertions: 5 })],
      [unit('A', { assertions: 3 })],
    );
    expect(testFindings([weak], none).findings[0]?.message).toBe(
      'This change removes 2 assertions from the test file `p.spec.ts` (5 before, 3 after).',
    );
    const del: TestFileChange = {
      change: { status: 'D', path: 'a.spec.ts', from: null },
      base: side('a.spec.ts', [unit('A'), unit('B'), unit('C'), unit('D'), unit('E')]),
      head: null,
      language: 'typescript',
      grammar: 'typescript',
    };
    const kept = modified('b.spec.ts', [], [unit('A')]);
    expect(testFindings([del, kept], OPTS(['b.spec.ts'])).findings[0]?.message).toBe(
      'This change deletes the test file `a.spec.ts`, removing the tests “B”, “C”, “D” and 1 more.',
    );
  });

  it('assertions moved into a new skipped test give assertions-removed', () => {
    const f = modified(
      'a.spec.ts',
      [unit('A', { assertions: 4 })],
      [unit('A', { assertions: 1 }), unit('N', { assertions: 3, skip: 'it.skip' })],
    );
    expect(testFindings([f], OPTS(['a.spec.ts'])).findings.map((x) => x.ruleId)).toEqual([
      'assertions-removed',
    ]);
  });

  it('a deleted helper without tests gives nothing, a deleted .rb test file still does', () => {
    const helper: TestFileChange = {
      change: { status: 'D', path: '__tests__/util.ts', from: null },
      base: side('__tests__/util.ts', []),
      head: null,
      language: 'typescript',
      grammar: 'typescript',
    };
    expect(testFindings([helper], OPTS([])).findings).toEqual([]);
  });
});

describe('renamed tests whose titles or bodies were edited (Ruling PF20)', () => {
  const messages = (files: TestFileChange[], paths: string[]): string[] =>
    testFindings(files, OPTS(paths)).findings.map((f) => f.message);

  it('a renamed test with every line of its body edited is paired by its tokens', () => {
    const f = modified(
      'a.spec.ts',
      [
        unit('orders › reads an order', {
          body: [
            "const order = await loadOrder(db, 'o-7');",
            'expect(order.total).toBe(120);',
            "expect(order.items).toEqual(['pen', 'ink']);",
            'expect(order.paid).toBe(false);',
          ],
        }),
      ],
      [
        unit('orders › fetches what was bought', {
          body: [
            "const order = await loadOrder(db, 'o-7', { fresh: true });",
            "expect(order.total, 'total').toBe(120);",
            "expect(order.items, 'items').toEqual(['pen', 'ink']);",
            "expect(order.paid, 'paid').toBe(false);",
          ],
        }),
      ],
    );
    expect(messages([f], ['a.spec.ts'])).toEqual([]);
  });

  it('a renamed test whose body is one string, edited inside it and switched off, is paired by its lines (M5)', () => {
    // The body's tokens are `snapshot` and the string, so an edit inside the string halves them.
    const body = (total: string) => [
      'snapshot(`',
      'Invoice 7',
      `Total: ${total}`,
      'Paid: no',
      'Due: in 30 days',
      '`)',
    ];
    const f = modified(
      'a.spec.ts',
      [unit('invoice › renders the summary', { body: body('120') })],
      [unit('invoice › prints totals', { body: body('125'), skip: 'it.skip' })],
    );
    expect(messages([f], ['a.spec.ts'])).toEqual([
      'This change switches off the test “invoice › prints totals” (`it.skip`).',
    ]);
    // Two unrelated tests, each one string, do not pair.
    const other = modified(
      'a.spec.ts',
      [unit('invoice › renders the summary', { body: body('120') })],
      [
        unit('mail › sends a reminder', {
          body: ['send(`', 'Dear customer,', 'your invoice is due.', 'Regards', '`)'],
          skip: 'it.skip',
        }),
      ],
    );
    expect(messages([other], ['a.spec.ts'])).toEqual([
      'This change removes the test “invoice › renders the summary”.',
    ]);
  });

  it('a renamed test with its one-line body edited is paired by its tokens', () => {
    const f = modified(
      'a.spec.ts',
      [unit('sums the prices', { body: ['expect(total([3, 4])).toBe(7);'] })],
      [unit('adds up a basket', { body: ['expect(total([3, 4], euro)).toBe(7);'] })],
    );
    expect(messages([f], ['a.spec.ts'])).toEqual([]);
  });

  it('a test moved into another changed test file with a reworded title and an edited body is paired by its tokens', () => {
    const body = (fn: string) => [
      `expect(${fn}('a//', '/')).toBe('a');`,
      `expect(${fn}('///', '/')).toBe('');`,
      `expect(${fn}('', '/')).toBe('');`,
    ];
    const from = modified(
      'src/strip.spec.ts',
      [unit('strip › cuts the slashes at the end', { body: body('strip') })],
      [],
    );
    const to = modified(
      'src/text.spec.ts',
      [],
      [unit('text › trims a run of one character from the end', { body: body('trimEnd') })],
    );
    expect(messages([from, to], ['src/strip.spec.ts', 'src/text.spec.ts'])).toEqual([]);
  });

  it('a test whose title is reworded in place and whose body is rewritten is paired by its title', () => {
    const f = modified(
      'a.spec.ts',
      [
        unit('projects › archives a project, which its owner can restore', {
          body: [
            'const page = render(ProjectsPage);',
            "page.press('Archive');",
            "expect(page.banner).toBe('Archived');",
          ],
        }),
      ],
      [
        unit('projects › archives a project from its settings, which its owner can restore later', {
          body: [
            'const project = await seedProject();',
            'await settingsOf(project).archive();',
            'expect(await restorable(project.id)).toBe(true);',
          ],
        }),
      ],
    );
    expect(messages([f], ['a.spec.ts'])).toEqual([]);
    expect(TITLE_SIMILARITY).toBe(0.5);
  });

  it('a test replaced in the same place by an unrelated test is still removed', () => {
    const f = modified(
      'a.spec.ts',
      [
        unit('cart › applies a discount code', {
          body: [
            'const cart = withItems(2);',
            "cart.apply('SPRING');",
            'expect(cart.total).toBe(90);',
          ],
        }),
      ],
      [
        unit('cart › lists the shipping options', {
          body: ["const options = await shippingFor('FI');", "expect(options).toContain('post');"],
        }),
      ],
    );
    expect(messages([f], ['a.spec.ts'])).toEqual([
      'This change removes the test “cart › applies a discount code”.',
    ]);
  });

  it('a test rewritten into a trivial one under a new title is still removed', () => {
    const f = modified(
      'a.spec.ts',
      [
        unit('cart › applies a discount code', {
          assertions: 3,
          body: [
            'const cart = withItems(2);',
            "cart.apply('SPRING');",
            'expect(cart.total).toBe(90);',
            'expect(cart.discount).toBe(10);',
            "expect(cart.code).toBe('SPRING');",
          ],
        }),
      ],
      [unit('cart › works', { body: ['expect(true).toBe(true);'] })],
    );
    expect(messages([f], ['a.spec.ts'])).toEqual([
      'This change removes the test “cart › applies a discount code”.',
    ]);
  });

  it('a reworded title pairs only in the same file and the same describe block', () => {
    const base = unit('cart › applies a discount code', { body: ["apply('SPRING');"] });
    const elsewhere = modified(
      'a.spec.ts',
      [base],
      [unit('checkout › applies a discount code twice', { body: ['twice();'] })],
    );
    expect(messages([elsewhere], ['a.spec.ts'])).toEqual([
      'This change removes the test “cart › applies a discount code”.',
    ]);
    const from = modified('a.spec.ts', [base], []);
    const to = modified(
      'b.spec.ts',
      [],
      [unit('cart › applies the discount code again', { body: ['again();'] })],
    );
    expect(messages([from, to], ['a.spec.ts', 'b.spec.ts'])).toEqual([
      'This change removes the test “cart › applies a discount code”.',
    ]);
  });

  it('pairs the best title score first, and a tie by head line, then base line', () => {
    const body = (word: string) => [`${word}();`];
    const best = modified(
      'a.spec.ts',
      [
        unit('reads the config', { line: 5, body: body('one') }),
        unit('reads the config file', { line: 15, body: body('two') }),
      ],
      [unit('reads the config file from disk', { line: 5, body: body('three') })],
    );
    expect(messages([best], ['a.spec.ts'])).toEqual([
      'This change removes the test “reads the config”.',
    ]);
    // Both heads score 0.8: the one on the earlier line takes the base, so its skip is reported.
    const tie = modified(
      'a.spec.ts',
      [unit('checks the value', { line: 5, body: body('one') })],
      [
        unit('checks a value again', { line: 20, body: body('two') }),
        unit('checks the value twice', { line: 10, body: body('three'), skip: 'it.skip' }),
      ],
    );
    expect(messages([tie], ['a.spec.ts'])).toEqual([
      'This change switches off the test “checks the value twice” (`it.skip`).',
    ]);
    // Both bases score 0.8 with the one head: the base on the earlier line takes it.
    const bases = modified(
      'a.spec.ts',
      [
        unit('checks the value', { line: 20, body: body('one') }),
        unit('checks a value', { line: 10, body: body('two') }),
      ],
      [unit('checks the value twice', { line: 10, body: body('three') })],
    );
    expect(messages([bases], ['a.spec.ts'])).toEqual([
      'This change removes the test “checks the value”.',
    ]);
  });

  it('a body token is a name, a keyword, a number or a string; punctuation, blanks and comments are dropped', () => {
    expect(
      bodyTokens(
        [
          'const n = sum(1.5, 0x1F) // the total',
          '/* a block',
          'comment */ expect(`a ${n}`).toBe("x // y");',
        ],
        'typescript',
      ),
    ).toEqual(['const', 'n', 'sum', '1.5', '0x1F', 'expect', '`a ${n}`', 'toBe', '"x // y"']);
    // Python comments start at `#`; `//` divides.
    expect(bodyTokens(['assert a // 2 == 1  # floor', "s = '#'"], 'python')).toEqual([
      'assert',
      'a',
      '2',
      '1',
      's',
      "'#'",
    ]);
  });
});
