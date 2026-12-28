import { parseConfig } from '@qualor/shared';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { budgetMs } from '../../test/perf';
import { silentLogger } from '../log';
import { loadParsers, type GrammarId, type Parsers } from '../parse/grammars';
import { declaredTypes } from './declared';
import { collectImports, type ImportRef } from './imports';
import { runArchitecturePass } from './pass';
import { createResolver } from './resolve';
import { createSourceTree, type SourceTree } from './tree';

/** A scan reads repositories nobody vouches for: no file of one may keep the check busy. */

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

const place = { statement: 0, line: 1, column: 1, endLine: 1, endColumn: 2 };
const refTo = (specifier: string, statement = 0): ImportRef => ({
  specifier,
  ...place,
  statement,
});

/** A repository that counts how often a resolver asks for a path. */
function counting(files: Record<string, string>): { tree: SourceTree; asked: () => number } {
  let asked = 0;
  const tree = createSourceTree(Object.keys(files), (path) => files[path]);
  const has = (path: string) => {
    asked += 1;
    return tree.has(path);
  };
  return { tree: { ...tree, has }, asked: () => asked };
}

describe('names', () => {
  it.each([
    ['typescript', (name: string) => `import a from './${name}';`],
    ['python', (name: string) => `import ${name}`],
    ['java', (name: string) => `import ${name}.B;`],
    ['csharp', (name: string) => `using ${name};`],
    ['go', (name: string) => `package a\nimport "${name}"`],
  ] as const)('leaves out a %s import that is longer than any name', (grammar, write) => {
    expect(importsOf(grammar, write('a'.repeat(900)))).toHaveLength(1);
    expect(importsOf(grammar, write('a'.repeat(1001)))).toEqual([]);
  });

  it('leaves out a using directive in a namespace of that length', () => {
    const inside = (name: string) => `namespace ${name} { using B; }`;
    expect(importsOf('csharp', inside('a'.repeat(900)))).toHaveLength(1);
    expect(importsOf('csharp', inside('a'.repeat(1001)))).toEqual([]);
    expect(importsOf('csharp', `namespace ${'a'.repeat(1001)};\nusing B;`)).toEqual([]);
  });

  it('reads using directives in namespaces that lie in one another without end', () => {
    const depth = 3000;
    const refs = importsOf('csharp', 'namespace a { using b; '.repeat(depth) + '}'.repeat(depth));
    expect(refs[2]).toMatchObject({ specifier: 'b', scope: 'a.a.a' });
    expect(refs.length).toBeLessThanOrEqual(500);
  });

  it('knows the types of nested namespaces, and gives up on names without end', () => {
    expect(
      declaredTypes('namespace A { namespace B { class C {} } class D {} }', 'namespace'),
    ).toEqual(
      new Map([
        ['A.B', new Set(['C'])],
        ['A', new Set(['D'])],
      ]),
    );
    const found = declaredTypes('namespace a { class b {} '.repeat(40_000), 'namespace');
    expect(found.get('a.a')).toEqual(new Set(['b']));
    expect(found.size).toBeLessThanOrEqual(500);
    expect(declaredTypes(`namespace ${'a'.repeat(1001)}; class B {}`, 'namespace')).toEqual(
      new Map(),
    );
  });

  it('reads types in blocks that lie in one another without end', () => {
    const text = `namespace A { ${'{'.repeat(200_000)}${'class b {} '.repeat(40_000)}`;
    expect(declaredTypes(text, 'namespace')).toEqual(new Map([['A', new Set(['b'])]]));
  });
});

describe('package.json and tsconfig.json', () => {
  it('tries only the first targets of exports', () => {
    const targets = Array.from({ length: 5000 }, (_, i) => `./dist/${i}/*.js`);
    const { tree, asked } = counting({
      'src/a.ts': '',
      'package.json': '{ "workspaces": ["db"] }',
      'db/package.json': JSON.stringify({ name: 'db', exports: { './*': targets } }),
    });
    const resolve = createResolver(tree);
    expect(resolve('src/a.ts', 'typescript', refTo('db/x'))).toEqual(['db/package.json']);
    expect(asked()).toBeLessThan(3000);
  });

  it('does not write out a target of exports or paths that is longer than any path', () => {
    const stars = '*'.repeat(900_000);
    const { tree } = counting({
      'src/a.ts': '',
      'package.json': '{ "workspaces": ["db"] }',
      'db/package.json': JSON.stringify({ name: 'db', exports: { './*': stars } }),
      'tsconfig.json': JSON.stringify({ compilerOptions: { paths: { '@/*': [stars] } } }),
    });
    const resolve = createResolver(tree);
    const sub = 'x'.repeat(900);
    expect(resolve('src/a.ts', 'typescript', refTo(`db/${sub}`))).toEqual(['db/package.json']);
    expect(resolve('src/a.ts', 'typescript', refTo('@/x'))).toEqual([]);
  });

  it('tries only the first targets of paths', () => {
    const targets = Array.from({ length: 5000 }, (_, i) => `./src/${i}/*`);
    const { tree, asked } = counting({
      'src/a.ts': '',
      'tsconfig.json': JSON.stringify({ compilerOptions: { paths: { '@/*': targets } } }),
    });
    createResolver(tree)('src/a.ts', 'typescript', refTo('@/x'));
    expect(asked()).toBeLessThan(3000);
  });

  it.each([
    ['slashes', `${'/'.repeat(150_000)}a`, 'a'],
    ['repeated groups', '(a+)+b', 'a'.repeat(28)],
    ['braces', `${'{a,aa}'.repeat(24)}b`, 'a'.repeat(40)],
    ['wildcards', `${'*a'.repeat(12)}b`, 'a'.repeat(40)],
  ])('matches workspaces patterns with %s at once', (_, pattern, folder) => {
    const files = {
      'src/a.ts': '',
      'package.json': JSON.stringify({ workspaces: [pattern, 'packages/*'] }),
      [`${folder}/package.json`]: '{ "name": "far" }',
      'packages/db/package.json': '{ "name": "db" }',
    };
    const resolve = createResolver(counting(files).tree);
    const started = performance.now();
    expect(resolve('src/a.ts', 'typescript', refTo('far'))).toEqual([]);
    expect(resolve('src/a.ts', 'typescript', refTo('db'))).toEqual(['packages/db/package.json']);
    expect(performance.now() - started).toBeLessThan(budgetMs(500));
  });
});

describe('the time limit', () => {
  const { architecture } = parseConfig({
    version: 1,
    architecture: { layers: { app: 'src/app/**', infra: 'src/infra/**' }, rules: { app: [] } },
  });
  const statusOf = (imports: ImportRef[], files: Record<string, string>, checks: number) => {
    if (architecture === undefined) throw new Error('no architecture');
    let left = checks;
    return runArchitecturePass({
      architecture,
      files: [{ path: 'src/app/a.ts', grammar: 'typescript', imports }],
      tree: counting({ 'src/app/a.ts': '', ...files }).tree,
      isTest: () => false,
      expired: () => {
        left -= 1;
        return left < 0;
      },
      log: silentLogger,
    }).status;
  };

  it('ends the check between two imports of one file', () => {
    // Libraries, which are not looked up in the repository.
    const imports = Array.from({ length: 20 }, (_, i) => refTo(`node:${i}`, i));
    expect(statusOf(imports, {}, 100)).toBe('ok');
    expect(statusOf(imports, {}, 10)).toBe('timeout');
  });

  it('ends the check while it looks for the workspace packages', () => {
    const packages = Object.fromEntries(
      Array.from({ length: 300 }, (_, i) => [`p/${i}/package.json`, `{ "name": "p${i}" }`]),
    );
    const files = { ...packages, 'package.json': '{ "workspaces": ["p/*"] }' };
    // Each package.json is looked up and read once; matching their folders is a step of its own.
    expect(statusOf([refTo('p299')], files, 5000)).toBe('ok');
    expect(statusOf([refTo('p299')], files, 750)).toBe('timeout');
  });

  it('ends the check while it looks for the file of one import', () => {
    expect(statusOf([refTo('./b')], {}, 100)).toBe('ok');
    expect(statusOf([refTo('./b')], {}, 10)).toBe('timeout');
  });
});
