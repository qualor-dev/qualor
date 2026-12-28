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

  it('takes a name under an alias for a library when any package.json lists it', () => {
    const at = resolverOf({
      ...empty('libs/ui/src/a.ts', 'libs/db/src/index.ts'),
      'tsconfig.json': '{ "compilerOptions": { "paths": { "@acme/*": ["libs/*/src"] } } }',
      'package.json': '{ "name": "shop" }',
      'apps/web/package.json': '{ "dependencies": { "@acme/tokens": "^1" } }',
    });
    expect(at('libs/ui/src/a.ts', 'typescript', '@acme/tokens')).toEqual([]);
    // Listed nowhere: a library that is not in git, and its folder names the layer.
    expect(at('libs/ui/src/a.ts', 'typescript', '@acme/client')).toEqual(['libs/client/src']);
  });

  it('takes a workspace package only for a version it can have', () => {
    const at = (written: string, manifest: string) =>
      resolverOf({
        ...empty('packages/cli/src/a.ts', 'packages/cli/fixtures/express/index.js'),
        'pnpm-workspace.yaml': "packages: ['packages/**']",
        'packages/cli/package.json': `{ "dependencies": { "express": "${written}" } }`,
        'packages/cli/fixtures/express/package.json': manifest,
      })('packages/cli/src/a.ts', 'typescript', 'express');
    const fixture = ['packages/cli/fixtures/express/index.js'];
    expect(at('^4.18.0', '{ "name": "express" }')).toEqual([]);
    expect(at('^4.18.0', '{ "name": "express", "version": "1.0.0" }')).toEqual([]);
    expect(at('4', '{ "name": "express", "version": "4.1.0" }')).toEqual(fixture);
    expect(at('*', '{ "name": "express" }')).toEqual(fixture);
    expect(at('workspace:^1', '{ "name": "express" }')).toEqual(fixture);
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

describe('several Python projects', () => {
  it('leaves a package of the project to the project, also when a module is not in git', () => {
    for (const inits of [['services/a/app/__init__.py', 'services/a/app/models/readme.md'], []]) {
      const at = resolverOf(
        empty(
          ...inits,
          'services/a/pyproject.toml',
          'services/a/app/main.py',
          'services/b/pyproject.toml',
          'services/b/app/__init__.py',
          'services/b/app/_version.py',
          'services/b/app/models/__init__.py',
          'services/b/app/settings/__init__.py',
          'services/b/app/settings/local.py',
        ),
      );
      const from = 'services/a/app/main.py';
      expect(at(from, 'python', 'app._version', { name: 'version' })).toEqual([]);
      expect(at(from, 'python', 'app.settings.local', { name: 'DEBUG' })).toEqual([]);
      expect(at(from, 'python', 'app.models')).toEqual([]);
    }
  });

  it('gives every project that has the module, as the import does not say which', () => {
    const at = resolverOf(
      empty(
        'services/a/pyproject.toml',
        'services/a/app/__init__.py',
        'services/a/app/models.py',
        'services/b/pyproject.toml',
        'services/b/app/__init__.py',
        'services/b/app/models.py',
        'services/c/pyproject.toml',
        'services/c/app/__init__.py',
        'tools/run.py',
      ),
    );
    expect(at('tools/run.py', 'python', 'app.models', { name: 'User' })).toEqual([
      'services/a/app/models.py',
      'services/b/app/models.py',
    ]);
  });

  it('finds a package below a namespace that several projects share', () => {
    const at = resolverOf(
      empty(
        'libs/a/pyproject.toml',
        'libs/a/src/acme/a/__init__.py',
        'libs/a/src/acme/a/x.py',
        'libs/b/pyproject.toml',
        'libs/b/src/acme/b/__init__.py',
        'libs/b/src/acme/b/db.py',
        'libs/b/src/acme/loose.py',
      ),
    );
    const from = 'libs/a/src/acme/a/x.py';
    const db = ['libs/b/src/acme/b/db.py'];
    expect(at(from, 'python', 'acme.b.db', { name: 'conn' })).toEqual(db);
    expect(at(from, 'python', 'acme.b', { name: 'db' })).toEqual(db);
    // No package: it may be meant for its own project alone.
    expect(at(from, 'python', 'acme.loose')).toEqual([]);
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

describe('Go libraries', () => {
  it('takes a module that go.mod requires for a library, also below the own module path', () => {
    const at = resolverOf({
      ...empty('app/a.go', 'lib/README.md', 'lib/db/db.go'),
      'go.mod':
        'module acme.dev\n\nrequire acme.dev/lib v1.2.0\nrequire (\n\tacme.dev/pb/v2 v2.0.0 // indirect\n)\n',
    });
    expect(at('app/a.go', 'go', 'acme.dev/lib')).toEqual([]);
    expect(at('app/a.go', 'go', 'acme.dev/lib/db')).toEqual([]);
    expect(at('app/a.go', 'go', 'acme.dev/pb/v2/x')).toEqual([]);
    expect(at('app/a.go', 'go', 'acme.dev/library')).toEqual(['library/generated.go']);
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

  /** One project, with the packages it names, and extension methods in the namespace of another. */
  const extending = (project: string, packages: string, space: string) =>
    resolverOf({
      'src/Domain/Domain.csproj': '<Project />',
      'src/Domain/Order.cs': 'namespace Acme.Domain;\nclass Order {}\n',
      [`src/Infra/${project}.csproj`]: packages
        .split(' ')
        .map((id) => `<PackageReference Include="${id}" Version="1" />`)
        .join('\n'),
      'src/Infra/Db.cs': `namespace Acme.${project.replace(/^Acme\./, '')};\nclass Db {}\n`,
      'src/Infra/Extensions.cs': `namespace ${space};\nstatic class Extensions {}\n`,
    });

  it.each([
    [
      'Infra',
      'OpenTelemetry.Extensions.Hosting OpenTelemetry.Instrumentation.X',
      'OpenTelemetry.Trace',
    ],
    ['Infra', 'Microsoft.Extensions.Http.Polly', 'Polly'],
    ['Acme.Infra', 'Grpc.AspNetCore', 'Grpc.Core'],
    ['Acme.Infra.Owin', 'Microsoft.Owin', 'Owin'],
    // The reference is in a file this check does not read.
    ['Infra', 'Other', 'Serilog'],
  ])('takes a namespace that is not the declaring project %s with %s for a library', (...c) => {
    const at = extending(...c);
    expect(at(from, 'csharp', c[2])).toEqual([]);
    expect(at(from, 'csharp', `Acme.${c[0].replace(/^Acme\./, '')}`)).toEqual(['src/Infra/Db.cs']);
  });

  it('takes the root namespace of a library for the library in a project that extends it', () => {
    const at = resolverOf({
      'src/Sinks/Serilog.Enrichers.Acme.csproj': '<PackageReference Include="Serilog" />',
      'src/Sinks/Extensions.cs': 'namespace Serilog;\nstatic class Extensions {}\n',
      'src/Sinks/Enricher.cs': 'namespace Serilog.Enrichers.Acme;\nclass Enricher {}\n',
    });
    expect(at(from, 'csharp', 'Serilog')).toEqual([]);
    expect(at(from, 'csharp', 'Serilog.Enrichers.Acme')).toEqual(['src/Sinks/Enricher.cs']);
  });

  it.each(['Acme.Infra.Contracts', 'Acme', 'Acme.Infra'])(
    'keeps the namespace of a project when it references the package %s',
    (id) => {
      const at = extending('Infra', id, 'Acme.Infra.Extra');
      expect(at(from, 'csharp', 'Acme.Infra')).toEqual(['src/Infra/Db.cs']);
      expect(at(from, 'csharp', 'Acme.Infra.Extra')).toEqual(['src/Infra/Extensions.cs']);
    },
  );

  it('keeps the namespaces of a project that is called something else', () => {
    const at = resolverOf({
      'src/Site/web app.csproj': '<Project />',
      'src/Site/A.cs': 'namespace Contoso.Site;\nclass A {}\n',
      'src/Site/B.cs': 'namespace Contoso.Site.Pages;\nclass B {}\n',
      'src/Site/Policies.cs': 'namespace Polly;\nstatic class Policies {}\n',
      'src/Core/Core.csproj': '<Project />',
      'src/Core/C.cs': 'namespace Fabrikam.Core;\nclass C {}\n',
    });
    expect(at(from, 'csharp', 'Contoso.Site')).toEqual(['src/Site/A.cs']);
    expect(at(from, 'csharp', 'Contoso.Site.Pages')).toEqual(['src/Site/B.cs']);
    expect(at(from, 'csharp', 'Polly')).toEqual([]);
  });

  it('takes the namespace of generated gRPC code for the project that generates it', () => {
    const at = resolverOf({
      ...sources,
      'src/Infra/Protos/basket.proto':
        'syntax = "proto3";\noption csharp_namespace = "Acme.Infra.Grpc";\npackage basket;\n',
      'src/Infra/BasketService.cs': 'namespace Acme.Infra.Grpc;\nclass BasketService {}\n',
    });
    expect(at(from, 'csharp', 'Acme.Infra.Grpc')).toEqual([]);
    expect(at(from, 'csharp', 'Acme.Infra')).toEqual(['src/Infra/Db.cs']);
  });

  it('takes a plain using for a namespace, never for a type', () => {
    const at = resolverOf({
      ...sources,
      'src/Infra/Dapper.cs': 'namespace Acme;\nclass Dapper {}\n',
    });
    const scope = 'Acme.Domain';
    expect(at(from, 'csharp', 'Dapper', { scope })).toEqual([]);
    expect(at(from, 'csharp', 'Dapper', { scope, mayBeType: true })).toEqual([
      'src/Infra/Dapper.cs',
    ]);
  });

  it('does not read a variable called package as a Java package', () => {
    const at = resolverOf({
      'src/Infra/Loop.cs':
        'namespace Acme.Infra;\nclass First { void M() { foreach (var package in packages) {} } }\nclass Second {}\n',
    });
    expect(at(from, 'csharp', 'Acme.Infra.Second', { mayBeType: true })).toEqual([
      'src/Infra/Loop.cs',
    ]);
  });
});
