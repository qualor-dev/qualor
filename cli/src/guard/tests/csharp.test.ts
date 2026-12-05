import { describe, expect, it } from 'vitest';
import { testParsers } from '../../../test/parsers';
import { extractTests, type TestUnit } from './index';

async function tests(...lines: string[]): Promise<TestUnit[]> {
  const source = lines.join('\n');
  const parsers = await testParsers();
  const tree = parsers.parse('csharp', source);
  if (tree === null) throw new Error('parse timed out');
  try {
    const found = extractTests('csharp', tree.rootNode, source);
    if (found === null) throw new Error('no patterns');
    return found;
  } finally {
    tree.delete();
  }
}

describe('extractTests for C#', () => {
  it('C#: xUnit Fact with Skip, NUnit Ignore and Explicit, MSTest TestMethod', async () => {
    const found = await tests(
      'namespace N {',
      '  public class A {',
      '    [Fact] public void Plain() {}',
      '    [Fact(Skip = "later")] public void Skipped() {}',
      '    [Theory(Skip="a")] public void ThSkipped() {}',
      '    [Theory, InlineData(1)] public void Th(int x) {}',
      '    [Test, Explicit] public void Expl() {}',
      '    [TestCase(1)]',
      '    [Ignore("r")] public void Ign() {}',
      '    [TestCaseSource("x")] public void Src() {}',
      '    [TestMethod] public void Ms() {}',
      '    [DataTestMethod] public void Dm() {}',
      '    [TestMethod, Ignore] public void MsIgnore() {}',
      '    [Ignore] public void NotATest() {}',
      '    public void Helper() {}',
      '    [SetUp] public void SetUp() { Assert.NotNull(x); }',
      '    public class Inner { [Fact] void Deep() {} }',
      '  }',
      '  [Ignore]',
      '  public class Off {',
      '    [Test] public void A() {}',
      '    [Test, Explicit] public void B() {}',
      '    class Nested { [Fact] void C() {} }',
      '  }',
      '}',
      'namespace FS;',
      'class B { [Fact] void Q() {} }',
    );
    expect(found.map((t) => [t.name, t.leaf, t.line, t.skip])).toEqual([
      ['A.Plain', 'Plain', 3, null],
      ['A.Skipped', 'Skipped', 4, '[Fact(Skip = …)]'],
      ['A.ThSkipped', 'ThSkipped', 5, '[Theory(Skip = …)]'],
      ['A.Th', 'Th', 6, null],
      ['A.Expl', 'Expl', 7, '[Explicit]'],
      ['A.Ign', 'Ign', 9, '[Ignore]'],
      ['A.Src', 'Src', 10, null],
      ['A.Ms', 'Ms', 11, null],
      ['A.Dm', 'Dm', 12, null],
      ['A.MsIgnore', 'MsIgnore', 13, '[Ignore]'],
      ['A.Inner.Deep', 'Deep', 17, null],
      ['Off.A', 'A', 21, '[Ignore]'],
      ['Off.B', 'B', 22, '[Explicit]'],
      ['Off.Nested.C', 'C', 23, '[Ignore]'],
      ['B.Q', 'Q', 27, null],
    ]);
  });

  it('C#: Assert members, Should() and Verify() are counted', async () => {
    const found = await tests(
      'class A {',
      '  [Fact] public void M() {',
      '    Assert.Equal(1, 2);',
      '    Xunit.Assert.Throws<E>(() => f());',
      '    CollectionAssert.AreEqual(a, b);',
      '    StringAssert.Contains(a, b);',
      '    Assume.That(ok);',
      '    x.Should().Be(1).And.NotBeNull();',
      '    mock.Verify(y => y.Z());',
      '    Assert.That(1, Is.EqualTo(1));',
      '    items.ForEach(i => Assert.True(i > 0));',
      '    Other.Equal(1, 2);',
      '  }',
      '  [Fact] public void Arrow() => Assert.True(true);',
      '  [Fact] public void None() { helper.Run(); }',
      '}',
    );
    expect(found.map((t) => t.assertions)).toEqual([9, 1, 0]);
    expect(found[1]).toMatchObject({ endLine: 14, body: ['Assert.True(true)'] });
    expect(found[0]?.endLine).toBe(13);
  });
});
