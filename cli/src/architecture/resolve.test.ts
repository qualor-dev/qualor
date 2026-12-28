import { describe, expect, it } from 'vitest';
import type { GrammarId } from '../parse/grammars';
import type { ImportRef } from './imports';
import { createResolver } from './resolve';
import { createSourceTree } from './tree';

/** A resolver over files given as path → text. */
function resolverOf(files: Record<string, string>) {
  const tree = createSourceTree(Object.keys(files), (path) => files[path]);
  const resolve = createResolver(tree);
  return (from: string, grammar: GrammarId, specifier: string, name?: string) => {
    const place = { statement: 0, line: 1, column: 1, endLine: 1, endColumn: 2 };
    const ref: ImportRef = { specifier, ...(name !== undefined && { name }), ...place };
    return [...resolve(from, grammar, ref)].sort();
  };
}

const empty = (...paths: string[]) => Object.fromEntries(paths.map((p) => [p, '']));

describe('JavaScript and TypeScript', () => {
  const files = empty(
    'src/app/main.ts',
    'src/infra/db.ts',
    'src/infra/view.tsx',
    'src/infra/index.ts',
    'src/infra/old.js',
    'src/infra/data.json',
    'src/infra/types.d.ts',
    'src/infra/v1.2.ts',
  );
  const resolve = resolverOf(files);
  const from = 'src/app/main.ts';

  it.each([
    ['../infra/db', 'src/infra/db.ts'],
    ['../infra/db.js', 'src/infra/db.ts'],
    ['../infra/view.jsx', 'src/infra/view.tsx'],
    ['../infra/view', 'src/infra/view.tsx'],
    ['../infra/old.js', 'src/infra/old.js'],
    ['../infra/data.json', 'src/infra/data.json'],
    ['../infra/data.json?raw', 'src/infra/data.json'],
    ['../infra/types', 'src/infra/types.d.ts'],
    ['../infra/v1.2', 'src/infra/v1.2.ts'],
    ['../infra', 'src/infra/index.ts'],
    ['../infra/', 'src/infra/index.ts'],
  ])('resolves the relative import %s', (specifier, target) => {
    expect(resolve(from, 'typescript', specifier)).toEqual([target]);
  });

  it('gives the path as written for a relative import of a file that is not there', () => {
    // Generated or left out of git: the folder still says which layer it is in.
    expect(resolve(from, 'typescript', '../infra/generated/client')).toEqual([
      'src/infra/generated/client',
    ]);
  });

  it('leaves out packages, built-in modules, URLs and paths outside the repository', () => {
    for (const specifier of [
      'react',
      '@acme/ui',
      'node:fs',
      'https://esm.sh/a',
      '/abs',
      '#internal',
      '../../../other/x',
      '',
    ]) {
      expect(resolve(from, 'typescript', specifier), specifier).toEqual([]);
    }
  });

  it('reads the paths of the nearest tsconfig.json, with comments and trailing commas', () => {
    const at = resolverOf({
      ...files,
      'tsconfig.json': `{
        // aliases
        "compilerOptions": { "paths": { "@infra/*": ["./src/infra/*"], "@db": ["./src/infra/db.ts"], }, },
      }`,
    });
    expect(at(from, 'typescript', '@infra/view')).toEqual(['src/infra/view.tsx']);
    expect(at(from, 'typescript', '@infra/gone')).toEqual(['src/infra/gone']);
    expect(at(from, 'typescript', '@db')).toEqual(['src/infra/db.ts']);
    expect(at(from, 'typescript', '@dbx')).toEqual([]);
  });

  it('takes the longest matching pattern, and the first target that exists', () => {
    const at = resolverOf({
      ...files,
      'tsconfig.json': JSON.stringify({
        compilerOptions: {
          baseUrl: 'src',
          paths: { '@/*': ['app/*'], '@/infra/*': ['generated/*', 'infra/*'] },
        },
      }),
    });
    expect(at(from, 'typescript', '@/infra/db')).toEqual(['src/infra/db.ts']);
    expect(at(from, 'typescript', '@/main')).toEqual(['src/app/main.ts']);
  });

  it('resolves against baseUrl, only what exists', () => {
    const at = resolverOf({
      ...files,
      'tsconfig.json': '{ "compilerOptions": { "baseUrl": "./src" } }',
    });
    expect(at(from, 'typescript', 'infra/db')).toEqual(['src/infra/db.ts']);
    expect(at(from, 'typescript', 'react')).toEqual([]);
  });

  it('follows extends, where paths count from the file that declares them', () => {
    const at = resolverOf({
      ...empty('packages/web/src/a.ts', 'packages/db/src/index.ts', 'packages/web/src/b.ts'),
      'tsconfig.base.json': '{ "compilerOptions": { "paths": { "db": ["packages/db/src"] } } }',
      'packages/web/tsconfig.json': '{ "extends": ["../../tsconfig.base"] }',
    });
    expect(at('packages/web/src/a.ts', 'typescript', 'db')).toEqual(['packages/db/src/index.ts']);
  });

  it('follows references, as in the tsconfig.json that Vite writes', () => {
    const at = resolverOf({
      ...files,
      'tsconfig.json': '{ "files": [], "references": [{ "path": "./tsconfig.app.json" }] }',
      'tsconfig.app.json': '{ "compilerOptions": { "paths": { "@/*": ["./src/*"] } } }',
    });
    expect(at(from, 'tsx', '@/infra/db')).toEqual(['src/infra/db.ts']);
  });

  it('reads jsconfig.json', () => {
    const at = resolverOf({
      ...files,
      'jsconfig.json': '{ "compilerOptions": { "paths": { "~/*": ["./src/*"] } } }',
    });
    expect(at(from, 'javascript', '~/infra/old')).toEqual(['src/infra/old.js']);
  });

  it('survives a broken tsconfig.json and configurations that extend each other', () => {
    const broken = resolverOf({ ...files, 'tsconfig.json': '{ "compilerOptions": ' });
    expect(broken(from, 'typescript', '@/x')).toEqual([]);
    const cycle = resolverOf({
      ...files,
      'tsconfig.json': '{ "extends": "./b.json" }',
      'b.json': '{ "extends": "./tsconfig.json" }',
    });
    expect(cycle(from, 'typescript', '@/x')).toEqual([]);
    const odd = resolverOf({
      ...files,
      'tsconfig.json':
        '{ "compilerOptions": { "paths": { "@/*": "src/*", "x": [1] }, "baseUrl": 3 } }',
    });
    expect(odd(from, 'typescript', '@/x')).toEqual([]);
  });

  it('reads each configuration once, however often others extend it', () => {
    // Every file extends all the others: following each chain would take 12! steps.
    const names = Array.from({ length: 12 }, (_, i) => `c${i}.json`);
    const configs = Object.fromEntries(
      names.map((name) => [
        name,
        JSON.stringify({ extends: names.filter((n) => n !== name).map((n) => `./${n}`) }),
      ]),
    );
    const texts: Record<string, string> = {
      ...files,
      ...configs,
      'tsconfig.json': JSON.stringify({ extends: names.map((n) => `./${n}`) }),
    };
    let reads = 0;
    const resolve = createResolver(
      createSourceTree(Object.keys(texts), (path) => {
        reads += 1;
        return texts[path];
      }),
    );
    const ref = { specifier: '@/x', statement: 0, line: 1, column: 1, endLine: 1, endColumn: 2 };
    expect(resolve(from, 'typescript', ref)).toEqual([]);
    expect(reads).toBeLessThan(40);
  });

  it('takes paths from the last file of extends that has them', () => {
    const at = resolverOf({
      ...files,
      'a.json': '{ "compilerOptions": { "paths": { "@/*": ["./src/infra/*"] } } }',
      'b.json': '{ "compilerOptions": { "strict": true } }',
      'tsconfig.json': '{ "extends": ["./a.json", "./b.json"] }',
    });
    expect(at(from, 'typescript', '@/db')).toEqual(['src/infra/db.ts']);
  });

  it('finds the packages of the repository by their name', () => {
    const at = resolverOf({
      ...empty('apps/web/src/a.ts', 'packages/db/src/index.ts', 'packages/db/src/sql.ts'),
      'packages/db/package.json': '{ "name": "@acme/db" }',
      'packages/ui/package.json':
        '{ "name": "ui", "exports": { "./x": { "import": "./lib/x.ts" } } }',
      'packages/ui/lib/x.ts': '',
      'packages/bad/package.json': '{',
    });
    const a = 'apps/web/src/a.ts';
    expect(at(a, 'typescript', '@acme/db')).toEqual(['packages/db/src/index.ts']);
    expect(at(a, 'typescript', '@acme/db/sql')).toEqual(['packages/db/src/sql.ts']);
    expect(at(a, 'typescript', 'ui/x')).toEqual(['packages/ui/lib/x.ts']);
    // Built output is not in git: the package's own file stands for it.
    expect(at(a, 'typescript', 'ui')).toEqual(['packages/ui/package.json']);
    expect(at(a, 'typescript', 'ui-kit')).toEqual([]);
  });
});

describe('Python', () => {
  const resolve = resolverOf(
    empty(
      'src/shop/__init__.py',
      'src/shop/domain/__init__.py',
      'src/shop/domain/order.py',
      'src/shop/infra/__init__.py',
      'src/shop/infra/db.py',
      'src/shop/infra/sql/query.py',
      'tools/run.py',
    ),
  );
  const from = 'src/shop/domain/order.py';

  it.each([
    ['..infra.db', 'connect', 'src/shop/infra/db.py'],
    ['..infra', 'db', 'src/shop/infra/db.py'],
    ['..', 'infra', 'src/shop/infra/__init__.py'],
    ['..infra', 'Something', 'src/shop/infra/__init__.py'],
    ['.', 'order', 'src/shop/domain/order.py'],
    ['shop.infra.db', undefined, 'src/shop/infra/db.py'],
    ['shop.infra', 'db', 'src/shop/infra/db.py'],
    ['shop.infra', undefined, 'src/shop/infra/__init__.py'],
    ['shop.infra.sql', 'query', 'src/shop/infra/sql/query.py'],
  ])('resolves %s import %s', (specifier, name, target) => {
    expect(resolve(from, 'python', specifier, name)).toEqual([target]);
  });

  it('leaves out packages that are not in the repository', () => {
    expect(resolve(from, 'python', 'os')).toEqual([]);
    expect(resolve(from, 'python', 'sqlalchemy.orm', 'Session')).toEqual([]);
    expect(resolve(from, 'python', '.....far', 'x')).toEqual([]);
  });

  it('does not take a folder without modules of that name for a library', () => {
    const at = resolverOf(empty('app/main.py', 'kafka/setup_topics.py', 'kafka/docker/x.py'));
    expect(at('app/main.py', 'python', 'kafka')).toEqual([]);
    expect(at('app/main.py', 'python', 'kafka', 'KafkaConsumer')).toEqual([]);
    expect(at('app/main.py', 'python', 'kafka', 'setup_topics')).toEqual(['kafka/setup_topics.py']);
  });

  it('does not take a module beside the importing one for an absolute import', () => {
    // `import order` in a package means a top-level module, not a sibling.
    expect(resolve('src/shop/infra/db.py', 'python', 'db')).toEqual([]);
  });

  it('finds a folder above the file and the src folder beside it', () => {
    expect(resolve('tools/run.py', 'python', 'shop.infra.db')).toEqual(['src/shop/infra/db.py']);
  });

  it('finds the packages of other projects in the repository', () => {
    const at = resolverOf(
      empty(
        'libs/core/pyproject.toml',
        'libs/core/src/core/__init__.py',
        'libs/core/src/core/db.py',
        'apps/api/pyproject.toml',
        'apps/api/api/main.py',
      ),
    );
    expect(at('apps/api/api/main.py', 'python', 'core.db')).toEqual(['libs/core/src/core/db.py']);
  });
});

describe('Java', () => {
  const resolve = resolverOf({
    ...empty(
      'core/src/main/java/com/acme/domain/Order.java',
      'core/src/main/java/com/acme/infra/Db.java',
      'core/src/main/java/com/acme/App.java',
    ),
    'core/src/main/java/com/acme/infra/Pool.java': 'public class Pool {}\nfinal class Helper {}\n',
    'core/src/main/kotlin/com/acme/infra/Kt.kt': 'data class Row(val id: Int)\nobject Registry\n',
  });
  const from = 'core/src/main/java/com/acme/domain/Order.java';
  const db = 'core/src/main/java/com/acme/infra/Db.java';
  const pool = 'core/src/main/java/com/acme/infra/Pool.java';
  const kt = 'core/src/main/kotlin/com/acme/infra/Kt.kt';

  it.each([
    ['com.acme.infra.Db', [db]],
    ['com.acme.infra.Db.Nested', [db]],
    ['com.acme.infra.Db.open', [db]],
    ['com.acme.infra.Db.*', [db]],
    ['com.acme.infra.*', [db, pool, kt]],
    // A type in a file with another name, also in Kotlin.
    ['com.acme.infra.Helper', [pool]],
    ['com.acme.infra.Helper.create', [pool]],
    ['com.acme.infra.Row', [kt]],
    ['com.acme.infra.Registry', [kt]],
    // A library with a package of the same name: the type is not here.
    ['com.acme.infra.Session', []],
    ['java.util.List', []],
    ['com.acme.shared.Money', []],
    ['com.acme.shared.*', []],
  ])('resolves %s', (specifier, targets) => {
    expect(resolve(from, 'java', specifier)).toEqual(targets);
  });

  it('gives every file with the name, as modules can repeat one', () => {
    const at = resolverOf(empty('a/com/x/Db.java', 'b/com/x/Db.java', 'c/other/com/x/ADb.java'));
    expect(at('a/com/x/Db.java', 'java', 'com.x.Db')).toEqual([
      'a/com/x/Db.java',
      'b/com/x/Db.java',
    ]);
  });
});

describe('C#', () => {
  const resolve = resolverOf({
    'src/Domain/Order.cs': 'using Acme.Infra;\nnamespace Acme.Domain;\nclass Order {}\n',
    'src/Infra/Db.cs': '\uFEFFnamespace Acme.Infra\n{\n  public static class Db {}\n}\n',
    'src/Infra/Pool.cs':
      'using System;\r\nnamespace Acme.Infra;\r\npublic record struct Pool(int N);\r\n',
    // .NET projects put their own extension methods into the platform's namespaces.
    'src/Infra/Extensions.cs':
      'namespace Microsoft.Extensions.DependencyInjection;\npublic static class InfraExtensions {}\n',
    'src/App.cs': '// namespace Acme.Fake;\nnamespace Acme;\nclass App {}\n',
  });
  const from = 'src/Domain/Order.cs';

  it.each([
    ['Acme.Infra', ['src/Infra/Db.cs', 'src/Infra/Pool.cs']],
    ['Acme.Infra.Db', ['src/Infra/Db.cs']],
    ['Acme.Infra.Pool', ['src/Infra/Pool.cs']],
    ['Acme.Infra.Db.Nested', ['src/Infra/Db.cs']],
    ['Acme', ['src/App.cs']],
    ['Acme.Fake', []],
    // Another package of the same company: `Acme` is here, `Acme.Shared` is not.
    ['Acme.Shared', []],
    ['System.Collections.Generic.List', []],
    ['Microsoft.Extensions.DependencyInjection', []],
    ['Microsoft.Extensions.DependencyInjection.InfraExtensions', ['src/Infra/Extensions.cs']],
  ])('resolves %s', (specifier, targets) => {
    expect(resolve(from, 'csharp', specifier)).toEqual(targets);
  });
});

describe('Go', () => {
  const resolve = resolverOf({
    'go.mod': '// comment\nmodule github.com/acme/app // main\n\ngo 1.24\n',
    'tools/go.mod': 'module "github.com/acme/app/tools"\n',
    ...empty(
      'domain/order.go',
      'infra/db.go',
      'infra/pool.go',
      'infra/db_test.go',
      'infra/sql/q.go',
      'tools/gen/gen.go',
      'main.go',
    ),
  });

  it.each([
    ['github.com/acme/app/infra', ['infra/db.go', 'infra/pool.go']],
    ['github.com/acme/app/infra/sql', ['infra/sql/q.go']],
    ['github.com/acme/app', ['main.go']],
    ['github.com/acme/app/tools/gen', ['tools/gen/gen.go']],
    ['github.com/acme/application', []],
    ['github.com/acme/app/none', []],
    ['fmt', []],
  ])('resolves %s', (specifier, targets) => {
    expect(resolve('domain/order.go', 'go', specifier)).toEqual(targets);
  });
});

it('reads a go.mod of blank lines in linear time', () => {
  const at = resolverOf({ 'go.mod': '\n'.repeat(1_000_000), 'a.go': '' });
  const started = performance.now();
  expect(at('a.go', 'go', 'github.com/acme/app')).toEqual([]);
  expect(performance.now() - started).toBeLessThan(2_000);
});

it('resolves nothing for a language without support', () => {
  expect(resolverOf(empty('a.rb', 'b.rb'))('a.rb', 'ruby', './b')).toEqual([]);
});
