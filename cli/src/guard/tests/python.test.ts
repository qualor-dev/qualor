import { describe, expect, it } from 'vitest';
import { testParsers } from '../../../test/parsers';
import { extractTests, type TestUnit } from './index';

async function tests(source: string): Promise<TestUnit[]> {
  const parsers = await testParsers();
  const tree = parsers.parse('python', source);
  if (tree === null) throw new Error('parse timed out');
  try {
    const found = extractTests('python', tree.rootNode, source);
    if (found === null) throw new Error('no patterns');
    return found;
  } finally {
    tree.delete();
  }
}

describe('extractTests for Python', () => {
  it('module tests, class tests and nested classes get pytest-style names', async () => {
    const found = await tests(
      [
        'def helper():',
        '    pass',
        '',
        'def test_top():',
        '    assert 1',
        '',
        'async def test_async():',
        '    assert 2',
        '',
        'class TestA:',
        '    def test_x(self):',
        '        assert 3',
        '    def check(self):',
        '        pass',
        '    class TestB:',
        '        def test_y(self):',
        '            assert 4',
        '',
        'class Plain:',
        '    def test_not(self):',
        '        assert 5',
        '',
        'class Case(unittest.TestCase):',
        '    def test_u(self):',
        '        self.assertTrue(1)',
        '',
        'class Case2(base.MyTestCase):',
        '    def test_v(self):',
        '        pass',
        '',
        'class Outer:',
        '    class TestInner:',
        '        def test_z(self):',
        '            pass',
      ].join('\n'),
    );
    expect(found.map((t) => [t.name, t.leaf, t.line, t.endLine])).toEqual([
      ['test_top', 'test_top', 4, 5],
      ['test_async', 'test_async', 7, 8],
      ['TestA::test_x', 'test_x', 11, 12],
      ['TestA::TestB::test_y', 'test_y', 16, 17],
      ['Case::test_u', 'test_u', 24, 25],
      ['Case2::test_v', 'test_v', 28, 29],
      ['Outer::TestInner::test_z', 'test_z', 33, 34],
    ]);
    expect(found[0]?.body).toEqual(['assert 1']);
  });

  it('skip, skipif, xfail and a class decorator switch tests off', async () => {
    const found = await tests(
      [
        'import pytest',
        'from pytest import mark',
        'pytestmark = pytest.mark.skipif(True, reason="x")',
        '',
        '@pytest.mark.skip(reason="later")',
        'def test_a():',
        '    pass',
        '',
        '@pytest.mark.xfail',
        'def test_b():',
        '    pass',
        '',
        '@mark.skip',
        'def test_c():',
        '    pass',
        '',
        '@unittest.expectedFailure',
        'def test_d():',
        '    pass',
        '',
        '@skip("x")',
        'def test_e():',
        '    pass',
        '',
        '@pytest.mark.parametrize("a", [1])',
        'def test_f(a):',
        '    pass',
        '',
        '@unittest.skip("c")',
        'class TestG:',
        '    def test_h(self):',
        '        pass',
      ].join('\n'),
    );
    expect(found.map((t) => [t.name, t.skip, t.line])).toEqual([
      ['test_a', 'pytest.mark.skip', 6],
      ['test_b', 'pytest.mark.xfail', 10],
      ['test_c', 'mark.skip', 14],
      ['test_d', 'unittest.expectedFailure', 18],
      ['test_e', 'skip', 22],
      ['test_f', 'pytest.mark.skipif', 26],
      ['TestG::test_h', 'unittest.skip', 31],
    ]);
  });

  it('a module-level pytestmark gives its mark as the marker', async () => {
    const found = await tests(
      ['pytestmark = [pytest.mark.skip]', '', 'def test_a():', '    pass'].join('\n'),
    );
    expect(found[0]?.skip).toBe('pytest.mark.skip');
    const none = await tests(
      ['pytestmark = pytest.mark.slow', '', 'def test_a():', '    pass'].join('\n'),
    );
    expect(none[0]?.skip).toBeNull();
  });

  it('an unconditional pytest.skip() switches the test off and one inside an if does not', async () => {
    const found = await tests(
      [
        'def test_a():',
        '    pytest.skip("no")',
        '    assert 1',
        '',
        'def test_b():',
        '    if sys.platform == "win32":',
        '        pytest.skip("win")',
        '    assert 1',
        '',
        'class TestC(unittest.TestCase):',
        '    def test_c(self):',
        '        self.skipTest("no")',
        '',
        '    def test_d(self):',
        '        with open("f"):',
        '            self.skipTest("no")',
        '',
        'def test_e():',
        '    def inner():',
        '        pytest.skip()',
        '    inner()',
      ].join('\n'),
    );
    expect(found.map((t) => [t.name, t.skip])).toEqual([
      ['test_a', 'pytest.skip()'],
      ['test_b', null],
      ['TestC::test_c', 'self.skipTest()'],
      ['TestC::test_d', null],
      ['test_e', null],
    ]);
  });

  it('assert statements, self.assert* calls and pytest.raises are counted', async () => {
    const found = await tests(
      [
        'def test_a():',
        '    assert x == 1',
        '    assert y, "msg"',
        '    with pytest.raises(ValueError):',
        '        f()',
        '    with pytest.warns(UserWarning):',
        '        g()',
        '    np.testing.assert_allclose(a, b)',
        '    self.assertEqual(1, 1)',
        '    helper(1)',
        '    other.raises(1)',
        '',
        'def test_b():',
        '    pass',
      ].join('\n'),
    );
    expect(found.map((t) => t.assertions)).toEqual([6, 0]);
  });
});
