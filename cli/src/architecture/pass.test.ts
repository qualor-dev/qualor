import { describe, expect, it } from 'vitest';
import { parseConfig, type ArchitectureConfig } from '@qualor/shared';
import { silentLogger } from '../log';
import type { GrammarId } from '../parse/grammars';
import type { ImportRef } from './imports';
import { runArchitecturePass, type ImportingFile } from './pass';
import { createSourceTree } from './tree';

const config = (architecture: unknown): ArchitectureConfig => {
  const section = parseConfig({ version: 1, architecture }).architecture;
  if (section === undefined) throw new Error('no architecture');
  return section;
};

const LAYERS = config({
  layers: { domain: 'src/domain/**', app: 'src/app/**', infra: 'src/infra/**' },
  rules: { domain: [], app: ['domain'] },
});

const at = (specifier: string, line = 1, statement = line - 1, name?: string): ImportRef => ({
  specifier,
  ...(name !== undefined && { name }),
  statement,
  line,
  column: 19,
  endLine: line,
  endColumn: 30,
});

interface Case {
  architecture?: ArchitectureConfig;
  files: Record<string, ImportRef[]>;
  others?: string[];
  grammar?: GrammarId;
  read?: (path: string) => string | undefined;
  expired?: () => boolean;
}

/** The text of a Java file in `<layer>/com/x/`; the other files need none. */
const packageLine = (path: string) =>
  path.endsWith('.java')
    ? `package ${path.replace(/^.*?(?=com\/)|\/[^/]*$/g, '').replaceAll('/', '.')};`
    : '';

function run(c: Case) {
  const { architecture = LAYERS, files, others = [], grammar = 'typescript' } = c;
  const importing: ImportingFile[] = Object.entries(files).map(([path, imports]) => ({
    path,
    grammar,
    imports,
  }));
  return runArchitecturePass({
    architecture,
    files: importing,
    tree: createSourceTree([...Object.keys(files), ...others], c.read ?? packageLine),
    isTest: (path) => /(?:^|\/)tests?\//.test(path),
    expired: c.expired ?? (() => false),
    log: silentLogger,
  });
}

interface Result {
  message: { text: string };
  locations: {
    physicalLocation: { artifactLocation: { uri: string }; region: Record<string, number> };
  }[];
}

function results(c: Case): Result[] {
  const capture = run(c);
  expect(capture).toMatchObject({ engineId: 'architecture', kind: 'builtin', status: 'ok' });
  return (capture.sarif as { runs: { results: Result[] }[] }).runs[0]?.results ?? [];
}

const messages = (c: Case) => results(c).map((r) => r.message.text);

describe('runArchitecturePass', () => {
  it('reports an import from a layer the rule does not name, at the import', () => {
    const found = results({
      files: { 'src/app/a b.ts': [at('../infra/db', 3)] },
      others: ['src/infra/db.ts'],
    });
    expect(found).toEqual([
      expect.objectContaining({
        ruleId: 'forbidden-dependency',
        level: 'warning',
        message: {
          text: 'Layer `app` imports `../infra/db` from layer `infra`. `qualor.yml` lets `app` depend only on `domain`.',
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: 'src/app/a%20b.ts' },
              region: { startLine: 3, startColumn: 19, endLine: 3, endColumn: 30 },
            },
          },
        ],
      }),
    ]);
  });

  it('says so when a layer may depend on no other', () => {
    expect(
      messages({ files: { 'src/domain/o.ts': [at('../app/a')] }, others: ['src/app/a.ts'] }),
    ).toEqual([
      'Layer `domain` imports `../app/a` from layer `app`. `qualor.yml` lets `domain` depend on no other layer.',
    ]);
  });

  it('allows its own layer, the layers of the rule, files in no layer and libraries', () => {
    expect(
      messages({
        files: {
          'src/app/a.ts': [at('./b'), at('../domain/o', 2), at('../util', 3), at('zod', 4)],
        },
        others: ['src/app/b.ts', 'src/domain/o.ts', 'src/util.ts', 'src/infra/db.ts'],
      }),
    ).toEqual([]);
  });

  it('checks neither a layer without a rule nor a file in no layer', () => {
    expect(
      messages({
        files: { 'src/infra/db.ts': [at('../app/a')], 'src/main.ts': [at('./infra/db')] },
        others: ['src/app/a.ts'],
      }),
    ).toEqual([]);
  });

  it('puts a file into the first layer that matches it', () => {
    const architecture = config({
      layers: { ports: 'src/domain/ports/**', domain: 'src/domain/**', infra: 'src/infra/**' },
      rules: { ports: [], domain: [], infra: ['ports'] },
    });
    expect(
      messages({
        architecture,
        files: { 'src/infra/db.ts': [at('../domain/ports/db'), at('../domain/order', 2)] },
        others: ['src/domain/ports/db.ts', 'src/domain/order.ts'],
      }),
    ).toEqual([expect.stringContaining('`../domain/order` from layer `domain`')]);
  });

  it('reports a package only when every file of it is in a layer that is not allowed', () => {
    const files = { 'src/app/A.java': [at('com.x.*')] };
    const run2 = (others: string[]) => messages({ files, others, grammar: 'java' });
    expect(run2(['src/infra/com/x/A.java', 'src/domain/com/x/B.java'])).toEqual([]);
    expect(run2(['src/infra/com/x/A.java', 'lib/com/x/B.java'])).toEqual([]);
    expect(run2(['src/infra/com/x/A.java', 'src/infra/com/x/B.java'])).toHaveLength(1);
  });

  it('does not count the tests of a package, which lie in the same package', () => {
    const files = { 'src/app/A.java': [at('com.x.*')] };
    const others = ['src/infra/com/x/A.java', 'src/test/java/com/x/ATest.java'];
    expect(messages({ files, others, grammar: 'java' })).toHaveLength(1);
  });

  it('names every layer a package lies in', () => {
    const architecture = config({
      layers: { app: 'src/app/**', web: 'src/web/**', infra: 'src/infra/**' },
      rules: { app: [] },
    });
    expect(
      messages({
        architecture,
        files: { 'src/app/A.java': [at('com.x.*')] },
        others: ['src/infra/com/x/A.java', 'src/web/com/x/B.java'],
        grammar: 'java',
      }),
    ).toEqual([expect.stringContaining('from layers `infra` and `web`')]);
  });

  it('reports one import statement once for each layer', () => {
    const files = {
      'src/app/a.py': [
        at('src.infra', 1, 0, 'db'),
        at('src.infra', 1, 0, 'cache'),
        at('src.infra', 2, 1, 'db'),
      ],
    };
    const others = ['src/infra/db.py', 'src/infra/cache.py'];
    expect(results({ files, others, grammar: 'python' })).toHaveLength(2);
  });

  it('gives an engine without findings when there are no rules', () => {
    const architecture = config({ layers: { app: 'src/app/**' } });
    expect(messages({ architecture, files: { 'src/app/a.ts': [at('../x')] } })).toEqual([]);
  });

  it('warns about a layer that matches no file', () => {
    const architecture = config({ layers: { app: 'src/app/**', infra: 'src/infa/**' } });
    const capture = run({
      architecture,
      files: { 'src/app/a.ts': [] },
      others: ['src/infra/d.ts'],
    });
    expect(capture.warnings).toEqual([
      {
        code: 'ARCHITECTURE_LAYER_EMPTY',
        message:
          'architecture: no file is in the layer `infra` of qualor.yml: its globs match none (a folder is written as `src/app/**`), or the layers before it take them all',
        count: 1,
      },
    ]);
  });

  it('warns about a layer whose files all belong to the layers before it', () => {
    const architecture = config({
      layers: { all: 'src/**', domain: 'src/domain/**' },
      rules: { domain: [] },
    });
    const capture = run({ architecture, files: { 'src/domain/a.ts': [] } });
    expect(capture.warnings).toEqual([
      expect.objectContaining({ message: expect.stringContaining('the layer `domain`') }),
    ]);
  });

  it('stops as an engine that timed out when its time is up, also inside a resolver', () => {
    const late = {
      engineId: 'architecture',
      status: 'timeout',
      reason: 'the time limit was reached',
    };
    const files = { 'src/app/a.cs': [at('Acme.Infra')] };
    expect(run({ files, grammar: 'csharp', expired: () => true })).toMatchObject(late);
    let reads = 0;
    const read = () => {
      reads += 1;
      return 'namespace Acme.Infra;';
    };
    const others = Array.from({ length: 50 }, (_, i) => `src/infra/${i}.cs`);
    const expired = () => reads >= 10;
    expect(run({ files, others, grammar: 'csharp', read, expired })).toMatchObject(late);
    expect(reads).toBe(10);
  });

  it('fails with the reason when a repository has too much to check', () => {
    const workspaces = Array.from({ length: 2001 }, (_, i) => `p${i}`);
    const capture = run({
      files: { 'src/app/a.ts': [at('db')] },
      others: ['fixtures/package.json'],
      read: () => JSON.stringify({ workspaces }),
    });
    expect(capture).toMatchObject({
      status: 'failed',
      reason: 'the package.json files list more than 2000 workspaces patterns',
    });
  });

  it('matches files in hidden folders', () => {
    const architecture = config({
      layers: { ci: '.ci/**', app: 'src/**' },
      rules: { app: [] },
    });
    expect(
      messages({ architecture, files: { 'src/a.ts': [at('../.ci/x')] }, others: ['.ci/x.ts'] }),
    ).toHaveLength(1);
  });

  it('fails the engine, and does not throw, when something in it does', () => {
    const capture = run({
      files: { 'src/app/a.cs': [at('Acme.Infra')] },
      grammar: 'csharp',
      read: () => {
        throw new Error('boom');
      },
    });
    expect(capture).toMatchObject({
      engineId: 'architecture',
      status: 'failed',
      required: true,
      reason: 'the architecture rules could not be checked',
    });
    expect(capture.sarif).toBeUndefined();
  });
});
