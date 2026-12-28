import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadParsers, type GrammarId, type Parsers } from '../parse/grammars';
import { collectImports, type ImportRef } from './imports';

let parsers: Parsers;
beforeAll(async () => {
  parsers = await loadParsers();
});
afterAll(() => parsers.delete());

function importsOf(grammar: GrammarId, text: string): ImportRef[] {
  const tree = parsers.parse(grammar, text);
  if (tree === null) throw new Error('parse timeout');
  try {
    return collectImports(tree.rootNode, grammar);
  } finally {
    tree.delete();
  }
}

const short = (refs: readonly ImportRef[]) => refs.map((r) => [r.line, r.specifier]);

describe('collectImports', () => {
  it.each(['typescript', 'tsx'] as const)('reads every form of a %s import', (grammar) => {
    const text = [
      "import a, { b } from './a.js';",
      "import type { T } from '@acme/x';",
      "import './side';",
      'export * from "../c";',
      "export { d } from './d';",
      "import q = require('./q');",
      "const e = await import('./e');",
      "const f = require('./f');",
      'void import(`./h`);',
      "let t: import('./ty').T;",
    ].join('\n');
    expect(short(importsOf(grammar, text))).toEqual([
      [1, './a.js'],
      [2, '@acme/x'],
      [3, './side'],
      [4, '../c'],
      [5, './d'],
      [6, './q'],
      [7, './e'],
      [8, './f'],
      [9, './h'],
      [10, './ty'],
    ]);
  });

  it('reads JavaScript imports, also inside functions', () => {
    const text = "function load() {\n  return require('./lazy');\n}\nimport x from './x';\n";
    expect(short(importsOf('javascript', text))).toEqual([
      [2, './lazy'],
      [4, './x'],
    ]);
  });

  it('reads past the comments that bundlers take for settings', () => {
    const text = [
      "import(/* webpackChunkName: 'db' */ './a');",
      "import(\n  /* @vite-ignore */\n  './b'\n);",
      "require(/* c */ './c');",
      "import('./d' /* c */);",
    ].join('\n');
    expect(importsOf('typescript', text).map((r) => r.specifier)).toEqual([
      './a',
      './b',
      './c',
      './d',
    ]);
  });

  it('leaves out imports whose target is computed, and other calls', () => {
    const text = [
      'await import(name);',
      'await import(`./pages/${name}`);',
      "require('./a' + ext);",
      "obj.require('./b');",
      "load('./c');",
      'require();',
      'export const z = 1;',
    ].join('\n');
    expect(importsOf('typescript', text)).toEqual([]);
  });

  it('places a multi-line import on the line of its target', () => {
    const [ref] = importsOf('typescript', "import {\n  a,\n  b,\n} from './infra/db';\n");
    expect(ref).toEqual({
      specifier: './infra/db',
      statement: 0,
      line: 4,
      column: 8,
      endLine: 4,
      endColumn: 20,
    });
  });

  it('reads Python imports, one reference for each imported name', () => {
    const text = [
      'import a.b.c, d as e',
      'from ..infra.db import conn as c, other',
      'from . import x',
      'from a import *',
      'from a.b import (',
      '    c,',
      '    d,',
      ')',
      'from __future__ import annotations',
      'def f():',
      '    import late',
    ].join('\n');
    expect(importsOf('python', text).map((r) => [r.line, r.specifier, r.name])).toEqual([
      [1, 'a.b.c', undefined],
      [1, 'd', undefined],
      [2, '..infra.db', 'conn'],
      [2, '..infra.db', 'other'],
      [3, '.', 'x'],
      [4, 'a', undefined],
      [6, 'a.b', 'c'],
      [7, 'a.b', 'd'],
      [11, 'late', undefined],
    ]);
  });

  it('gives the names of one statement the same statement', () => {
    const refs = importsOf('python', 'from a import b, c\nfrom a import d\n');
    expect(refs[0]?.statement).toBe(refs[1]?.statement);
    expect(refs[2]?.statement).not.toBe(refs[0]?.statement);
  });

  it('reads Java imports', () => {
    const text = [
      'package com.acme.domain;',
      'import com.acme.infra.Db;',
      'import static com.acme.infra.Db.open;',
      'import com.acme.infra.*;',
      'import static com.acme.infra.Db.*;',
      'class A {}',
    ].join('\n');
    expect(short(importsOf('java', text))).toEqual([
      [2, 'com.acme.infra.Db'],
      [3, 'com.acme.infra.Db.open'],
      [4, 'com.acme.infra.*'],
      [5, 'com.acme.infra.Db.*'],
    ]);
  });

  it('reads C# using directives, not using statements', () => {
    const text = [
      'global using Acme.G;',
      'using Acme.Infra;',
      'using static Acme.Infra.Db;',
      'using Db = Acme.Infra.Db;',
      'using L = System.Collections.Generic.List<int>;',
      'using global::Acme.Root;',
      'namespace Acme.Domain {',
      '  using Acme.Inner;',
      '  class A { void M() { using (var x = y) {} using var z = q; } }',
      '}',
    ].join('\n');
    expect(short(importsOf('csharp', text))).toEqual([
      [1, 'Acme.G'],
      [2, 'Acme.Infra'],
      [3, 'Acme.Infra.Db'],
      [4, 'Acme.Infra.Db'],
      [5, 'System.Collections.Generic.List'],
      [6, 'Acme.Root'],
      [8, 'Acme.Inner'],
    ]);
  });

  it('says in which C# namespace a using directive is', () => {
    const scopes = (text: string) => importsOf('csharp', text).map((r) => [r.specifier, r.scope]);
    expect(
      scopes(
        'using A;\nnamespace Acme {\n  using B;\n  namespace Domain.Orders {\n    using C;\n  }\n}\n',
      ),
    ).toEqual([
      ['A', undefined],
      ['B', 'Acme'],
      ['C', 'Acme.Domain.Orders'],
    ]);
    expect(scopes('using A;\nnamespace Acme.Domain;\nusing B;\nclass C {}\n')).toEqual([
      ['A', undefined],
      ['B', 'Acme.Domain'],
    ]);
  });

  it('says which C# using directives can name a type', () => {
    const text =
      'using A;\nusing static A.B;\nusing C = A.B;\nglobal using D;\nglobal using static A.B;\n';
    expect(importsOf('csharp', text).map((r) => r.mayBeType === true)).toEqual([
      false,
      true,
      true,
      false,
      true,
    ]);
  });

  it('reads Go imports', () => {
    const text =
      'package domain\nimport "fmt"\nimport (\n  db "github.com/acme/app/infra"\n  _ `github.com/acme/app/x`\n)\n';
    expect(short(importsOf('go', text))).toEqual([
      [2, 'fmt'],
      [4, 'github.com/acme/app/infra'],
      [5, 'github.com/acme/app/x'],
    ]);
  });

  it('returns nothing for a language without support, and for broken code it cannot read', () => {
    expect(importsOf('ruby', "require './a'\n")).toEqual([]);
    expect(importsOf('typescript', "import { a from './a")).toEqual([]);
  });

  it('reads the imports of a file deeper than the call stack', () => {
    const deep = `${'('.repeat(20_000)}1${')'.repeat(20_000)}`;
    expect(short(importsOf('javascript', `const f = require('./f');\nconst x = ${deep};`))).toEqual(
      [[1, './f']],
    );
  });
});
