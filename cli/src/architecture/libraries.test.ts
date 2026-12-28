import { describe, expect, it } from 'vitest';
import type { GrammarId } from '../parse/grammars';
import type { ImportRef } from './imports';
import { createResolver } from './resolve';
import { createSourceTree } from './tree';

/**
 * A library, or the platform, is never a layer of the project, even when the repository has a
 * file, a folder or a package of the same name. Each case is an ordinary project layout.
 */
function resolverOf(files: Record<string, string>) {
  const resolve = createResolver(createSourceTree(Object.keys(files), (path) => files[path]));
  return (from: string, grammar: GrammarId, specifier: string, more: Partial<ImportRef> = {}) => {
    const place = { statement: 0, line: 1, column: 1, endLine: 1, endColumn: 2 };
    return [...resolve(from, grammar, { specifier, ...more, ...place })].sort();
  };
}

const empty = (...paths: string[]) => Object.fromEntries(paths.map((p) => [p, '']));

describe('JavaScript and TypeScript libraries', () => {
  it('takes the names of Node.js modules for Node.js', () => {
    const at = resolverOf({
      ...empty('src/domain/a.ts', 'src/events/index.ts', 'src/util/types.ts', 'src/path.ts'),
      'tsconfig.json': '{ "compilerOptions": { "baseUrl": "./src" } }',
      'package.json': '{ "workspaces": ["packages/*"] }',
      'packages/stream/package.json': '{ "name": "stream" }',
    });
    for (const name of ['events', 'path', 'stream', 'util/types', 'fs/promises']) {
      expect(at('src/domain/a.ts', 'typescript', name), name).toEqual([]);
    }
    // Not a module of Node.js: the folder is the project's.
    expect(at('src/domain/a.ts', 'typescript', 'events/index')).toEqual(['src/events/index.ts']);
  });

  it('takes a dependency of package.json for the library, not for a file under baseUrl', () => {
    const files = {
      ...empty('config/index.js', 'packages/api/src/a.ts'),
      'tsconfig.json': '{ "compilerOptions": { "baseUrl": "." } }',
    };
    const from = 'packages/api/src/a.ts';
    const listed = resolverOf({
      ...files,
      'package.json': '{ "dependencies": { "config": "^4" } }',
    });
    expect(listed(from, 'typescript', 'config')).toEqual([]);
    const unlisted = resolverOf({ ...files, 'package.json': '{ "name": "shop" }' });
    expect(unlisted(from, 'typescript', 'config')).toEqual(['config/index.js']);
  });

  it('keeps to the nearest tsconfig.json, as TypeScript does', () => {
    const at = resolverOf({
      ...empty('config/index.js', 'packages/api/src/a.ts'),
      'tsconfig.json': '{ "compilerOptions": { "baseUrl": "." } }',
      'packages/api/tsconfig.json': '{ "compilerOptions": { "strict": true } }',
    });
    expect(at('packages/api/src/a.ts', 'typescript', 'config')).toEqual([]);
  });

  it('does not lend the aliases of one referenced project to another', () => {
    const at = resolverOf({
      ...empty('packages/a/src/x.ts', 'packages/b/src/x.ts', 'packages/b/src/config.ts'),
      'tsconfig.json':
        '{ "files": [], "references": [{ "path": "./packages/a" }, { "path": "./packages/b" }] }',
      'packages/a/tsconfig.json': '{}',
      'packages/b/tsconfig.json': '{ "compilerOptions": { "baseUrl": "./src" } }',
    });
    expect(at('packages/a/src/x.ts', 'typescript', 'config')).toEqual([]);
    expect(at('packages/b/src/x.ts', 'typescript', 'config')).toEqual(['packages/b/src/config.ts']);
  });

  it('gives a file the referenced configuration that includes it', () => {
    const at = resolverOf({
      ...empty('app/a.ts', 'tools/a.ts', 'app/lib/db.ts', 'tools/lib/db.ts'),
      'tsconfig.json':
        '{ "files": [], "references": [{ "path": "tsconfig.app.json" }, { "path": "tsconfig.tools.json" }] }',
      'tsconfig.app.json':
        '{ "include": ["app/**/*.ts"], "compilerOptions": { "paths": { "@/*": ["./app/*"] } } }',
      'tsconfig.tools.json':
        '{ "include": ["./tools"], "compilerOptions": { "paths": { "@/*": ["./tools/*"] } } }',
    });
    expect(at('app/a.ts', 'typescript', '@/lib/db')).toEqual(['app/lib/db.ts']);
    expect(at('tools/a.ts', 'typescript', '@/lib/db')).toEqual(['tools/lib/db.ts']);
  });

  it('takes a scoped package outside the repository for a library, also under an alias', () => {
    const files = {
      ...empty('src/a.ts', 'libs/db/src/index.ts'),
      'tsconfig.json': '{ "compilerOptions": { "paths": { "@acme/*": ["libs/*/src"] } } }',
    };
    for (const manifest of [undefined, '{ "dependencies": { "@acme/design-system": "^1" } }']) {
      const at = resolverOf({ ...files, ...(manifest && { 'package.json': manifest }) });
      expect(at('src/a.ts', 'typescript', '@acme/db')).toEqual(['libs/db/src/index.ts']);
      expect(at('src/a.ts', 'typescript', '@acme/design-system')).toEqual([]);
    }
  });

  it('reads only the package.json files of the workspaces', () => {
    const files = {
      ...empty('src/a.ts', 'packages/db/src/index.ts', 'tools/link/index.js'),
      'package.json':
        '{ "workspaces": ["./packages/*", "!packages/old"], "dependencies": { "redis": "^4", "linked": "file:./tools/link" } }',
      'infra/redis/package.json': '{ "name": "redis" }',
      'packages/old/package.json': '{ "name": "old" }',
      'packages/db/package.json': '{ "name": "@acme/db" }',
      'tools/link/package.json': '{ "name": "something-else" }',
    };
    const at = resolverOf(files);
    expect(at('src/a.ts', 'typescript', 'redis')).toEqual([]);
    expect(at('src/a.ts', 'typescript', 'old')).toEqual([]);
    expect(at('src/a.ts', 'typescript', '@acme/db')).toEqual(['packages/db/src/index.ts']);
    expect(at('src/a.ts', 'typescript', 'linked')).toEqual(['tools/link/index.js']);
  });

  it('reads the workspaces of pnpm and of the object form of package.json', () => {
    const files = {
      ...empty('src/a.ts', 'packages/db/src/index.ts'),
      'packages/db/package.json': '{ "name": "@acme/db" }',
    };
    const db = ['packages/db/src/index.ts'];
    const pnpm = resolverOf({ ...files, 'pnpm-workspace.yaml': "packages:\n  - 'packages/**'\n" });
    expect(pnpm('src/a.ts', 'typescript', '@acme/db')).toEqual(db);
    const yarn = resolverOf({
      ...files,
      'package.json': '{ "workspaces": { "packages": ["packages/db/"] } }',
    });
    expect(yarn('src/a.ts', 'typescript', '@acme/db')).toEqual(db);
    const broken = resolverOf({
      ...files,
      'pnpm-workspace.yaml': 'packages: [',
      'package.json': '3',
    });
    expect(broken('src/a.ts', 'typescript', '@acme/db')).toEqual([]);
  });
});

describe('Python libraries', () => {
  const at = resolverOf(
    empty(
      'services/a/pyproject.toml',
      'services/a/a/__init__.py',
      'services/a/a/main.py',
      'services/b/pyproject.toml',
      'services/b/logging.py',
      'services/b/celery.py',
      'services/b/config.py',
      'services/b/tests/__init__.py',
      'services/b/shared/__init__.py',
      'services/b/shared/db.py',
    ),
  );
  const from = 'services/a/a/main.py';

  it('takes the names of the standard library for the standard library', () => {
    const own = resolverOf(empty('app/main.py', 'logging/__init__.py', 'types.py'));
    expect(own('app/main.py', 'python', 'logging')).toEqual([]);
    expect(own('app/main.py', 'python', 'logging', { name: 'handlers' })).toEqual([]);
    expect(own('app/main.py', 'python', 'types', { name: 'SimpleNamespace' })).toEqual([]);
    expect(at(from, 'python', 'logging')).toEqual([]);
  });

  it('takes from another project of the repository only its packages', () => {
    expect(at(from, 'python', 'celery', { name: 'Celery' })).toEqual([]);
    expect(at(from, 'python', 'config', { name: 'settings' })).toEqual([]);
    expect(at(from, 'python', 'tests')).toEqual([]);
    expect(at(from, 'python', 'shared', { name: 'db' })).toEqual(['services/b/shared/db.py']);
  });
});

describe('Java libraries', () => {
  it('takes java.* for the platform when the source folder is called java', () => {
    const at = resolverOf({
      'src/main/java/util/Date.java': 'package util;\npublic class Date {}\n',
      'src/main/java/model/Player.java': 'package model;\nimport java.util.*;\n',
    });
    const from = 'src/main/java/model/Player.java';
    expect(at(from, 'java', 'java.util.*')).toEqual([]);
    expect(at(from, 'java', 'java.util.Date')).toEqual([]);
    expect(at(from, 'java', 'util.Date')).toEqual(['src/main/java/util/Date.java']);
  });

  it('believes the package line, not the folders', () => {
    const at = resolverOf({
      'src/org/json/Json.java': 'package com.acme.json;\npublic class Json {}\n',
      'src/A.java': '',
    });
    expect(at('src/A.java', 'java', 'org.json.Json')).toEqual([]);
    expect(at('src/A.java', 'java', 'org.json.*')).toEqual([]);
  });
});

describe('C# libraries', () => {
  const sources = {
    'src/Domain/Order.cs': 'namespace Acme.Domain;\nclass Order {}\n',
    'src/Infra/SerilogExtensions.cs':
      'namespace Serilog;\npublic static class SerilogExtensions {}\n',
    'src/Infra/Db.cs': 'namespace Acme.Infra;\npublic class Db {}\n',
    'src/Infra/Root.cs': 'namespace Acme;\npublic class Root {}\n',
  };
  const from = 'src/Domain/Order.cs';

  it.each([
    ['src/Infra/Acme.Infra.csproj', '<PackageReference Include="Serilog" Version="4" />'],
    ['src/Infra/Acme.Infra.csproj', "<PackageReference Version='4' Include='Serilog.AspNetCore'/>"],
    ['Directory.Packages.props', '<PackageVersion Include="serilog" Version="4.0.0" />'],
    ['src/Infra/packages.config', '<package id="Serilog" version="4.0.0" />'],
  ])('takes the namespace of a package in %s for the library', (path, text) => {
    const at = resolverOf({ ...sources, [path]: `<Project>\n${text}\n</Project>` });
    expect(at(from, 'csharp', 'Serilog')).toEqual([]);
    expect(at(from, 'csharp', 'Acme.Infra')).toEqual(['src/Infra/Db.cs']);
  });

  it('keeps the namespaces of the project when a package shares their first name', () => {
    const at = resolverOf({
      ...sources,
      'src/Infra/Acme.Infra.csproj': '<PackageReference Include="Acme.Common" Version="1" />',
      'src/Core/Core.csproj': '<RootNamespace>Acme.Common.Core</RootNamespace>',
      'src/Core/C.cs': 'namespace Acme.Common.Core;\nclass C {}\n',
    });
    expect(at(from, 'csharp', 'Acme')).toEqual(['src/Infra/Root.cs']);
    expect(at(from, 'csharp', 'Acme.Infra')).toEqual(['src/Infra/Db.cs']);
    expect(at(from, 'csharp', 'Acme.Common.Core')).toEqual(['src/Core/C.cs']);
  });
});
