import { describe, expect, it } from 'vitest';
import { testParsers } from '../../../test/parsers';
import { extractTests, type TestUnit } from './index';

async function tests(source: string): Promise<TestUnit[]> {
  const parsers = await testParsers();
  const tree = parsers.parse('go', source);
  if (tree === null) throw new Error('parse timed out');
  try {
    const found = extractTests('go', tree.rootNode, source);
    if (found === null) throw new Error('no patterns');
    return found;
  } finally {
    tree.delete();
  }
}

describe('extractTests for Go', () => {
  it('TestXxx functions with their subtests assertions counted in the test', async () => {
    const found = await tests(
      [
        'package x',
        '',
        'func helper(t *testing.T) {}',
        'func Testing(t *testing.T) {}',
        'func Test(t *testing.T) {',
        '\tt.Error("a")',
        '}',
        'func TestAdd(t *testing.T) {',
        '\tassert.Equal(t, 1, 1)',
        '\trequire.NoError(t, err)',
        '\tt.Run("sub", func(t *testing.T) {',
        '\t\tt.Fatalf("x")',
        '\t\tassert.True(t, true)',
        '\t})',
        '\tt.Log("not counted")',
        '}',
        'func Test_lower(t *testing.T) { t.Fail() }',
        'func Testlower(t *testing.T) { t.Fail() }',
        'func (s *Suite) TestMethod(t *testing.T) { t.Fail() }',
      ].join('\n'),
    );
    expect(found.map((t) => [t.name, t.line, t.endLine, t.assertions, t.skip])).toEqual([
      ['Test', 5, 7, 1, null],
      ['TestAdd', 8, 16, 4, null],
      ['Test_lower', 17, 17, 1, null],
    ]);
    expect(found[1]?.body).toEqual([
      'assert.Equal(t, 1, 1)',
      'require.NoError(t, err)',
      't.Run("sub", func(t *testing.T) {',
      't.Fatalf("x")',
      'assert.True(t, true)',
      '})',
      't.Log("not counted")',
    ]);
  });

  it('t.Skip as a direct statement switches the test off and inside an if does not', async () => {
    const found = await tests(
      [
        'package x',
        '',
        'func TestA(t *testing.T) {',
        '\tt.Skip("no")',
        '}',
        'func TestB(t *testing.T) {',
        '\tif runtime.GOOS == "windows" {',
        '\t\tt.Skip("win")',
        '\t}',
        '}',
        'func TestC(x *testing.T) {',
        '\tx.Skipf("no %d", 1)',
        '}',
        'func TestD(t *testing.T) {',
        '\tt.SkipNow()',
        '}',
        'func TestE(t *testing.T) {',
        '\tt.Run("s", func(t *testing.T) {',
        '\t\tt.Skip()',
        '\t})',
        '}',
        'func TestF(t *testing.T) {',
        '\tother.Skip()',
        '}',
      ].join('\n'),
    );
    expect(found.map((t) => [t.name, t.skip])).toEqual([
      ['TestA', 't.Skip()'],
      ['TestB', null],
      ['TestC', 'x.Skipf()'],
      ['TestD', 't.SkipNow()'],
      ['TestE', null],
      ['TestF', null],
    ]);
  });
});
