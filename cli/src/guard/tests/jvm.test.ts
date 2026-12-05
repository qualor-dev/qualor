import { describe, expect, it } from 'vitest';
import { testParsers } from '../../../test/parsers';
import { extractTests, type TestUnit } from './index';

async function tests(grammar: 'java' | 'kotlin', source: string): Promise<TestUnit[]> {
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

const java = (...lines: string[]): Promise<TestUnit[]> => tests('java', lines.join('\n'));
const kotlin = (...lines: string[]): Promise<TestUnit[]> => tests('kotlin', lines.join('\n'));

describe('extractTests for Java', () => {
  it('Java: JUnit 5 and TestNG tests with names, @Disabled and enabled = false', async () => {
    const found = await java(
      'package a;',
      'class A {',
      '  @Test void plain() { assertEquals(1, 1); }',
      '  @ParameterizedTest @ValueSource(ints = 1) void param(int x) {}',
      '  @RepeatedTest(3) void repeated() {}',
      '  @TestFactory Stream<DynamicTest> factory() { return null; }',
      '  @TestTemplate void template() {}',
      '  @Disabled("why") @Test void off() {}',
      '  @DisabledOnOs(OS.WINDOWS)',
      '  @Test',
      '  void offOs() {}',
      '  @org.junit.Ignore @Test public void ignored() {}',
      '  @Test(enabled = false) public void testng() {}',
      '  @Test(enabled=true) public void on() {}',
      '  void helper() {}',
      '  @BeforeEach void setUp() { assertNotNull(x); }',
      '  static class Inner {',
      '    @Test void deep() {}',
      '  }',
      '}',
      '@Disabled',
      'class Off {',
      '  @Test void a() {}',
      '  @Test(enabled = false) void b() {}',
      '  class Nested { @Test void c() {} }',
      '}',
    );
    expect(found.map((t) => [t.name, t.leaf, t.line, t.skip])).toEqual([
      ['A.plain', 'plain', 3, null],
      ['A.param', 'param', 4, null],
      ['A.repeated', 'repeated', 5, null],
      ['A.factory', 'factory', 6, null],
      ['A.template', 'template', 7, null],
      ['A.off', 'off', 8, '@Disabled'],
      ['A.offOs', 'offOs', 11, '@DisabledOnOs'],
      ['A.ignored', 'ignored', 12, '@org.junit.Ignore'],
      ['A.testng', 'testng', 13, '@Test(enabled = false)'],
      ['A.on', 'on', 14, null],
      ['A.Inner.deep', 'deep', 18, null],
      ['Off.a', 'a', 23, '@Disabled'],
      ['Off.b', 'b', 24, '@Test(enabled = false)'],
      ['Off.Nested.c', 'c', 25, '@Disabled'],
    ]);
    expect(found[0]).toMatchObject({ endLine: 3, assertions: 1, body: ['assertEquals(1, 1);'] });
  });

  it('Java: assertThat chains count once per assertThat call', async () => {
    const found = await java(
      'class A {',
      '  @Test void a() {',
      '    assertThat(x).isEqualTo(y).isNotNull();',
      '    Assertions.assertThrows(E.class, () -> { fail("x"); });',
      '    verify(m).call();',
      '    list.forEach(i -> assertTrue(i > 0));',
      '    helper.check();',
      '  }',
      '  @Test void none() { x.run(); }',
      '}',
    );
    expect(found.map((t) => t.assertions)).toEqual([5, 0]);
    expect(found[0]?.body[0]).toBe('assertThat(x).isEqualTo(y).isNotNull();');
    expect(found[0]?.endLine).toBe(8);
  });
});

describe('extractTests for Kotlin', () => {
  it('Kotlin: backticked names and @Ignore', async () => {
    const found = await kotlin(
      'package a',
      'class A {',
      '  @Test fun `my test`() { assertEquals(1, 2); x shouldBe y }',
      '  @Test @Ignore("later") fun c() {}',
      '  @Test fun d() = runTest {',
      '    x.shouldBe(1)',
      '  }',
      '  @kotlin.test.Ignore @Test fun b() = assertFails { f() }',
      '  fun helper() {}',
      '  class In {',
      '    @Test fun e() { fail("x") }',
      '  }',
      '  @ParameterizedTest fun f(a: Int) { verify(m).x() }',
      '}',
      '@Disabled',
      'class Off {',
      '  @Test fun g() {}',
      '  @Test @Ignore fun h() {}',
      '}',
      'object Obj {',
      '  @Test fun i() {}',
      '}',
    );
    expect(found.map((t) => [t.name, t.leaf, t.line, t.skip, t.assertions])).toEqual([
      ['A.my test', 'my test', 3, null, 2],
      ['A.c', 'c', 4, '@Ignore', 0],
      ['A.d', 'd', 5, null, 1],
      ['A.b', 'b', 8, '@kotlin.test.Ignore', 1],
      ['A.In.e', 'e', 11, null, 1],
      ['A.f', 'f', 13, null, 1],
      ['Off.g', 'g', 17, '@Disabled', 0],
      ['Off.h', 'h', 18, '@Ignore', 0],
      ['Obj.i', 'i', 21, null, 0],
    ]);
    expect(found[3]?.body).toEqual(['assertFails { f() }']);
    expect(found[2]).toMatchObject({ endLine: 7, body: ['runTest {', 'x.shouldBe(1)', '}'] });
    expect(found[0]?.body).toEqual(['assertEquals(1, 2); x shouldBe y']);
  });
});
