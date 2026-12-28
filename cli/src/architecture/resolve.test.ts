import { describe, expect, it } from 'vitest';
import { budgetMs } from '../../test/perf';
import type { GrammarId } from '../parse/grammars';
import type { ImportRef } from './imports';
import { createResolver } from './resolve';
import { createSourceTree } from './tree';

/** A resolver over files given as path → text. */
function resolverOf(files: Record<string, string>) {
  const tree = createSourceTree(Object.keys(files), (path) => files[path]);
  const resolve = createResolver(tree);
  return (from: string, grammar: GrammarId, specifier: string, name?: string, scope?: string) => {
    const place = { statement: 0, line: 1, column: 1, endLine: 1, endColumn: 2 };
    const ref: ImportRef = {
      specifier,
      ...(name !== undefined && { name }),
      ...(scope !== undefined && { scope }),
      ...(grammar === 'csharp' && { mayBeType: true }),
      ...place,
    };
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
      'package.json': '{ "name": "shop" }',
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

  it('names the folder of a generated file only when the name cannot be a library', () => {
    const tsconfig =
      '{ "compilerOptions": { "paths": { "@/*": ["src/*"], "@infra/*": ["src/infra/*"] } } }';
    const alone = resolverOf({ ...files, 'tsconfig.json': tsconfig });
    // `@/` is no name of a package; `@infra/gone` can be one, and nothing says it is not.
    expect(alone(from, 'typescript', '@/infra/gone')).toEqual(['src/infra/gone']);
    expect(alone(from, 'typescript', '@infra/gone')).toEqual([]);
  });

  it('counts paths from the baseUrl that is in force, and ${configDir} from the last file', () => {
    const web = empty('apps/web/src/a.ts', 'apps/web/src/lib/db.ts', 'apps/web/code/lib/db.ts');
    const inherited = resolverOf({
      ...web,
      'tsconfig.base.json': '{ "compilerOptions": { "paths": { "@/*": ["lib/*"] } } }',
      'apps/web/tsconfig.json':
        '{ "extends": "../../tsconfig.base.json", "compilerOptions": { "baseUrl": "./src" } }',
    });
    expect(inherited('apps/web/src/a.ts', 'typescript', '@/db')).toEqual([
      'apps/web/src/lib/db.ts',
    ]);
    const shared = resolverOf({
      ...web,
      'tsconfig.base.json':
        '{ "compilerOptions": { "paths": { "@/*": ["${configDir}/code/*"] }, "baseUrl": "${configDir}/src" } }',
      'apps/web/tsconfig.json': '{ "extends": "../../tsconfig.base.json" }',
    });
    expect(shared('apps/web/src/a.ts', 'typescript', '@/lib/db')).toEqual([
      'apps/web/code/lib/db.ts',
    ]);
    expect(shared('apps/web/src/a.ts', 'typescript', 'lib/db')).toEqual(['apps/web/src/lib/db.ts']);
  });

  it('extends the configuration of a workspace package', () => {
    const at = resolverOf({
      ...empty('apps/web/src/a.ts', 'apps/web/src/db.ts'),
      'pnpm-workspace.yaml': 'packages: ["tooling/*"]',
      'tooling/ts/package.json': '{ "name": "@repo/tsconfig" }',
      'tooling/ts/base.json':
        '{ "compilerOptions": { "paths": { "~/*": ["${configDir}/src/*"] } } }',
      'apps/web/tsconfig.json': '{ "extends": "@repo/tsconfig/base.json" }',
    });
    expect(at('apps/web/src/a.ts', 'typescript', '~/db')).toEqual(['apps/web/src/db.ts']);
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
      'package.json': '{ "workspaces": ["packages/*"] }',
      'packages/db/package.json': '{ "name": "@acme/db" }',
      'packages/ui/package.json':
        '{ "name": "ui", "exports": { "./x": { "import": "./lib/x.ts" }, "./*": "./parts/*.tsx" } }',
      'packages/ui/lib/x.ts': '',
      'packages/ui/parts/button.tsx': '',
      'packages/deep/package.json': `{ "name": "deep", "exports": ${'{"a":'.repeat(50_000)}1${'}'.repeat(50_000)} }`,
      'packages/bad/package.json': '{',
    });
    const a = 'apps/web/src/a.ts';
    expect(at(a, 'typescript', '@acme/db')).toEqual(['packages/db/src/index.ts']);
    expect(at(a, 'typescript', '@acme/db/sql')).toEqual(['packages/db/src/sql.ts']);
    expect(at(a, 'typescript', 'ui/x')).toEqual(['packages/ui/lib/x.ts']);
    expect(at(a, 'typescript', 'ui/button')).toEqual(['packages/ui/parts/button.tsx']);
    expect(at(a, 'typescript', 'deep')).toEqual(['packages/deep/package.json']);
    // Built output is not in git: the package's own file stands for it.
    expect(at(a, 'typescript', 'ui')).toEqual(['packages/ui/package.json']);
    expect(at(a, 'typescript', 'ui-kit')).toEqual([]);
  });
});

describe('packages of the repository', () => {
  const a = 'apps/web/src/a.ts';

  it('finds the entry that main and its relatives name', () => {
    const entry = (manifest: string, ...files: string[]) =>
      resolverOf({
        ...empty(a, ...files),
        'package.json': '{ "workspaces": ["packages/*"] }',
        'packages/db/package.json': `{ "name": "db", ${manifest} }`,
      })(a, 'typescript', 'db');
    expect(entry('"main": "./core/start.ts"', 'packages/db/core/start.ts')).toEqual([
      'packages/db/core/start.ts',
    ]);
    expect(entry('"main": "dist/a.js", "types": "types/a"', 'packages/db/types/a.d.ts')).toEqual([
      'packages/db/types/a.d.ts',
    ]);
    // The built file is not in git: the sources are looked up in the usual folders.
    expect(entry('"exports": "./dist/index.js"', 'packages/db/lib/index.ts')).toEqual([
      'packages/db/lib/index.ts',
    ]);
    expect(entry('"main": 5', 'packages/db/index.ts')).toEqual(['packages/db/index.ts']);
  });

  it('finds a package that is listed as workspace:, whatever tool names the folders', () => {
    const at = resolverOf({
      ...empty(a, 'libs/db/src/index.ts', 'libs/ui/src/index.ts'),
      'rush.json': '{}',
      'apps/web/package.json':
        '{ "dependencies": { "@acme/db": "workspace:*", "ui": "workspace:@acme/ui@^1", "x": "workspace:*" } }',
      'libs/db/package.json': '{ "name": "@acme/db" }',
      'libs/ui/package.json': '{ "name": "@acme/ui" }',
      'one/package.json': '{ "name": "x" }',
      'two/package.json': '{ "name": "x" }',
    });
    expect(at(a, 'typescript', '@acme/db')).toEqual(['libs/db/src/index.ts']);
    expect(at(a, 'typescript', 'ui')).toEqual(['libs/ui/src/index.ts']);
    expect(at(a, 'typescript', '@acme/ui')).toEqual([]); // it is not listed under that name
    expect(at(a, 'typescript', 'x')).toEqual([]); // two folders, and nothing says which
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

  it('starts from a folder that is a package and yet where the application runs', () => {
    const at = resolverOf(
      empty(
        'backend/__init__.py',
        'backend/requirements.txt',
        'backend/domain/order.py',
        'backend/infra/db.py',
        'web/src/__init__.py',
        'web/src/redis.py',
        'web/src/domain/__init__.py',
        'web/src/domain/order.py',
        'web/src/infra/__init__.py',
        'web/src/infra/db.py',
      ),
    );
    expect(at('backend/domain/order.py', 'python', 'infra.db')).toEqual(['backend/infra/db.py']);
    expect(at('web/src/domain/order.py', 'python', 'infra.db')).toEqual(['web/src/infra/db.py']);
    expect(at('web/src/domain/order.py', 'python', 'redis')).toEqual([]);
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
    'core/src/main/java/com/acme/domain/Order.java': 'package com.acme.domain;\n',
    'core/src/main/java/com/acme/infra/Db.java':
      '/* package com.acme.fake; */\npackage com.acme.infra;\npublic class Db {}\n',
    'core/src/main/java/com/acme/App.java': 'package com.acme;\nclass App {}\n',
    'core/src/main/java/com/acme/infra/Pool.java':
      'package com.acme.infra;\npublic class Pool {}\nfinal class Helper {}\n// class Ghost {}\n',
    'core/src/main/kotlin/com/acme/infra/Kt.kt':
      'package com.acme.infra\n\ndata class Row(val id: Int)\nobject Registry\n',
    // Kotlin leaves the common root out of the folders, as its style guide advises.
    'core/src/main/kotlin/cache/store.kt': 'package com.acme.cache\n\nfun open() {}\nclass Lru\n',
  });
  const from = 'core/src/main/java/com/acme/domain/Order.java';
  const db = 'core/src/main/java/com/acme/infra/Db.java';
  const pool = 'core/src/main/java/com/acme/infra/Pool.java';
  const kt = 'core/src/main/kotlin/com/acme/infra/Kt.kt';
  const store = 'core/src/main/kotlin/cache/store.kt';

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
    ['com.acme.infra.Ghost', []],
    ['com.acme.cache.Lru', [store]],
    ['com.acme.cache.*', [store]],
    // The class that Kotlin makes of a file's functions.
    ['com.acme.cache.StoreKt.open', [store]],
    // A library with a package of the same name: the type is not here.
    ['com.acme.infra.Session', []],
    ['java.util.List', []],
    ['com.acme.shared.Money', []],
    ['com.acme.shared.*', []],
  ])('resolves %s', (specifier, targets) => {
    expect(resolve(from, 'java', specifier)).toEqual(targets);
  });

  it('gives every file with the name, as modules can repeat one', () => {
    const text = 'package com.x;\n';
    const at = resolverOf({
      'a/com/x/Db.java': text,
      'b/com/x/Db.java': text,
      'c/other/com/x/ADb.java': text,
    });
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
    'src/Forms/Nested.cs':
      'namespace Acme { namespace Nested { class A { string s = "}"; char c = \'}\'; } class B {} } }\n',
    'src/Forms/Commented.cs':
      "#region it's here\n/* c */ namespace Acme.Commented // why\n{\n  class C {}\n}\n#endregion\n",
    'src/Forms/Text.cs':
      'namespace Acme.Text;\nclass T { string a = @"\\"; string b = """ namespace X; { """; }\nclass U {}\n',
  });
  const from = 'src/Domain/Order.cs';

  it.each([
    ['Acme.Infra', ['src/Infra/Db.cs', 'src/Infra/Pool.cs']],
    ['Acme.Infra.Db', ['src/Infra/Db.cs']],
    ['Acme.Infra.Pool', ['src/Infra/Pool.cs']],
    ['Acme.Infra.Db.Nested', ['src/Infra/Db.cs']],
    ['Acme', ['src/App.cs']],
    ['Acme.Fake', []],
    ['Acme.Nested', ['src/Forms/Nested.cs']],
    ['Acme.Nested.B', ['src/Forms/Nested.cs']],
    ['Acme.B', []],
    ['Acme.Commented', ['src/Forms/Commented.cs']],
    ['Acme.Text.U', ['src/Forms/Text.cs']],
    ['X', []],
    // Another package of the same company: `Acme` is here, `Acme.Shared` is not.
    ['Acme.Shared', []],
    ['System.Collections.Generic.List', []],
    ['Microsoft.Extensions.DependencyInjection', []],
    ['Microsoft.Extensions.DependencyInjection.InfraExtensions', ['src/Infra/Extensions.cs']],
  ])('resolves %s', (specifier, targets) => {
    expect(resolve(from, 'csharp', specifier)).toEqual(targets);
  });
});

it('finds a C# namespace from the one the using is in', () => {
  const at = resolverOf({
    'a.cs': 'namespace Acme.Domain { using Infra; }',
    'b.cs': 'namespace Acme.Infra { class Db {} }',
  });
  expect(at('a.cs', 'csharp', 'Infra')).toEqual([]);
  expect(at('a.cs', 'csharp', 'Infra', undefined, 'Acme.Domain')).toEqual(['b.cs']);
});

it('reads each C# and Java file once, whoever imports from it', () => {
  const texts: Record<string, string> = {};
  for (let i = 0; i < 50; i++) {
    texts[`src/common/C${i}.cs`] = `namespace Acme.Common;\nclass C${i} {}\n`;
    texts[`src/common/J${i}.java`] = `package common;\nclass J${i} {}\n`;
  }
  let reads = 0;
  const resolve = createResolver(
    createSourceTree(Object.keys(texts), (path) => {
      reads += 1;
      return texts[path];
    }),
  );
  const place = { statement: 0, line: 1, column: 1, endLine: 1, endColumn: 2 };
  for (let folder = 0; folder < 20; folder++) {
    for (const name of ['Logging', 'Http']) {
      resolve(`src/${folder}/a.cs`, 'csharp', { specifier: `Acme.Common.${name}`, ...place });
      resolve(`src/${folder}/A.java`, 'java', { specifier: `common.${name}`, ...place });
    }
  }
  expect(reads).toBe(100);
});

it('reads hostile C# in linear time', () => {
  for (const part of ['/*', '"""', '@"', '"\\', "'", '{', 'namespace ', 'delegate ', '#']) {
    const at = resolverOf({ 'a.cs': part.repeat(Math.floor(900_000 / part.length)), 'b.cs': '' });
    const started = performance.now();
    expect(at('b.cs', 'csharp', 'Acme')).toEqual([]);
    expect(performance.now() - started, part).toBeLessThan(budgetMs(2_000));
  }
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
    // Generated code is not in git: the folder still says which layer it is in.
    ['github.com/acme/app/infra/pb', ['infra/pb/generated.go']],
    ['fmt', []],
  ])('resolves %s', (specifier, targets) => {
    expect(resolve('domain/order.go', 'go', specifier)).toEqual(targets);
  });
});

it('reads a go.mod of blank lines in linear time', () => {
  const at = resolverOf({ 'go.mod': '\n'.repeat(1_000_000), 'a.go': '' });
  const started = performance.now();
  expect(at('a.go', 'go', 'github.com/acme/app')).toEqual([]);
  expect(performance.now() - started).toBeLessThan(budgetMs(2_000));
});

it('resolves nothing for a language without support', () => {
  expect(resolverOf(empty('a.rb', 'b.rb'))('a.rb', 'ruby', './b')).toEqual([]);
});
