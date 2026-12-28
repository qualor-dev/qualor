import { readFileSync } from 'node:fs';
import path from 'node:path';
import { gunzipSync } from 'node:zlib';
import { reportSchema, type Report } from '@qualor/shared';
import { describe, expect, it } from 'vitest';
import { commitAll, gitSync, initRepo, SCAN_TEST_ENV } from '../../test/git';
import { captureIO } from '../../test/io';
import { useTempDirs, writeTree } from '../../test/tmp';
import { parseCommandLine, type CheckFlags } from '../args';
import { runCheck } from '../check/run';
import type { CheckResult, ResolvedEngines } from '../check/types';
import { createLogger, silentLogger } from '../log';
import { runScan } from '../scan/run';

const tmp = useTempDirs();

const CONFIG = `version: 1
architecture:
  layers:
    domain: src/domain/**
    app: src/app/**
    infra: src/infra/**
  rules:
    domain: []
    app: [domain]
`;

function repository(files: Record<string, string>): string {
  const root = path.join(tmp(), 'repo');
  writeTree(root, files);
  initRepo(root);
  commitAll(root, 'first');
  return root;
}

async function scan(root: string, lines: string[] = [], exitCode = 0): Promise<Report> {
  const command = parseCommandLine([
    'scan',
    '--dry-run',
    '--output',
    'out/r.json.gz',
    '--project-key',
    'acme/shop',
  ]);
  if (command.name !== 'scan') throw new Error('not a scan');
  const c = captureIO({ cwd: root, env: SCAN_TEST_ENV });
  const log = createLogger('info', (text) => lines.push(text));
  expect(await runScan(command.flags, c.io, log, { analyzers: [] })).toBe(exitCode);
  const file = path.join(root, 'out/r.json.gz');
  return reportSchema.parse(JSON.parse(gunzipSync(readFileSync(file)).toString('utf8')));
}

const findingsOf = (report: Report) =>
  report.findings
    .filter((f) => f.engineId === 'architecture')
    .map((f) => [f.location?.path, f.location?.startLine, f.message]);

const engineOf = (report: Report) => report.engines.find((e) => e.id === 'architecture');

describe('the architecture rules in a scan', () => {
  it('reports the forbidden imports of every supported language, and nothing in tests', async () => {
    const root = repository({
      'qualor.yml': CONFIG,
      'tsconfig.json': '{ "compilerOptions": { "paths": { "@/*": ["./src/*"] } } }',
      'src/infra/db.ts': "import '../app/main';\nexport const db = 1;\n",
      'src/app/main.ts': "import { o } from '../domain/order';\nimport { db } from '@/infra/db';\n",
      'src/app/main.test.ts': "import { db } from '../infra/db';\n",
      'src/domain/order.ts': "export { db } from '../infra/db.js';\nexport const o = 1;\n",
      'src/infra/pool.py': 'pool = 1\n',
      'src/app/jobs.py': 'import os\nfrom ..infra import pool\n',
      'src/infra/java/com/acme/infra/Db.java': 'package com.acme.infra;\npublic class Db {}\n',
      'src/app/java/com/acme/app/App.java':
        'package com.acme.app;\n\nimport com.acme.infra.Db;\n\nclass App {}\n',
      'src/infra/Db.cs': 'namespace Acme.Infra;\npublic class Db {}\n',
      'src/app/App.cs': 'using System;\nusing Acme.Infra;\nnamespace Acme.App;\nclass App {}\n',
      'go.mod': 'module acme.dev/shop\n',
      'src/infra/db/db.go': 'package db\n',
      'src/app/app.go': 'package app\n\nimport "acme.dev/shop/src/infra/db"\n',
    });
    const report = await scan(root);
    expect(engineOf(report)).toMatchObject({ kind: 'builtin', status: 'ok', reason: null });
    expect(engineOf(report)?.rules).toEqual([
      expect.objectContaining({
        id: 'forbidden-dependency',
        quality: 'maintainability',
        defaultSeverity: 'medium',
        kind: 'issue',
      }),
    ]);
    const only = '`qualor.yml` lets `app` depend only on `domain`.';
    expect(findingsOf(report)).toEqual([
      ['src/app/App.cs', 2, `Layer \`app\` imports \`Acme.Infra\` from layer \`infra\`. ${only}`],
      [
        'src/app/app.go',
        3,
        `Layer \`app\` imports \`acme.dev/shop/src/infra/db\` from layer \`infra\`. ${only}`,
      ],
      [
        'src/app/java/com/acme/app/App.java',
        3,
        `Layer \`app\` imports \`com.acme.infra.Db\` from layer \`infra\`. ${only}`,
      ],
      ['src/app/jobs.py', 2, `Layer \`app\` imports \`..infra\` from layer \`infra\`. ${only}`],
      ['src/app/main.ts', 2, `Layer \`app\` imports \`@/infra/db\` from layer \`infra\`. ${only}`],
      [
        'src/domain/order.ts',
        1,
        'Layer `domain` imports `../infra/db.js` from layer `infra`. `qualor.yml` lets `domain` depend on no other layer.',
      ],
    ]);
    const finding = report.findings.find((f) => f.location?.path === 'src/app/main.ts');
    expect(finding).toMatchObject({ severity: 'medium', ruleId: 'forbidden-dependency' });
    expect(finding?.lineHash).toMatch(/^[0-9a-f]{32}$/);
  });

  it('sees files that the scan leaves out as targets', async () => {
    const root = repository({
      'qualor.yml': `${CONFIG}sources:\n  include: [src/app/**]\n`,
      'packages/x/package.json': '{ "name": "x" }',
      'tsconfig.json': '{ "compilerOptions": { "paths": { "db": ["./src/infra/db.ts"] } } }',
      'src/infra/db.ts': 'export const db = 1;\n',
      'src/app/main.ts': "import { db } from 'db';\n",
    });
    expect(findingsOf(await scan(root))).toHaveLength(1);
  });

  it('has no architecture engine without the section', async () => {
    const root = repository({ 'qualor.yml': 'version: 1\n', 'src/a.ts': "import './b';\n" });
    expect(engineOf(await scan(root))).toBeUndefined();
  });

  it('keeps the engine, without issues, when the section has no rules', async () => {
    const root = repository({
      'qualor.yml': 'version: 1\narchitecture:\n  layers:\n    app: src/**\n',
      'src/a.ts': "import '../b';\n",
    });
    const report = await scan(root);
    expect(engineOf(report)).toMatchObject({ status: 'ok' });
    expect(findingsOf(report)).toEqual([]);
  });

  it('fails the scan, with its report, when the rules could not be checked', async () => {
    // A change could otherwise switch the rules off with a file nobody looks at.
    const workspaces = Array.from({ length: 2001 }, (_, i) => `p${i}`);
    const root = repository({
      'qualor.yml': CONFIG,
      'src/domain/a.ts': "import 'db';\nimport '../infra/db';\n",
      'src/infra/db.ts': '',
      'fixtures/package.json': JSON.stringify({ workspaces }),
    });
    const lines: string[] = [];
    const report = await scan(root, lines, 3);
    const reason = 'the package.json files list more than 2000 workspaces patterns';
    expect(engineOf(report)).toMatchObject({ status: 'failed', reason });
    expect(lines.join('')).toContain(`architecture: ${reason}`);
    expect(lines.join('')).toContain('required analyzers failed: architecture');
  });

  it('warns about a layer without files', async () => {
    const root = repository({ 'qualor.yml': CONFIG, 'src/app/a.ts': 'export {};\n' });
    const lines: string[] = [];
    const report = await scan(root, lines);
    expect(lines.join('')).toMatch(/^architecture: \d+\.\d s, 0 findings$/m);
    expect(lines.join('')).toContain('warn: architecture: no file is in the layers `domain` or');
    expect(report.warnings).toContainEqual(
      expect.objectContaining({
        code: 'ARCHITECTURE_LAYER_EMPTY',
        message: expect.stringContaining('layers `domain` or `infra`'),
      }),
    );
  });
});

const NO_ENGINES: ResolvedEngines = {
  layout: 'path',
  source: 'path',
  opengrep: null,
  astGrep: null,
  gitleaks: null,
  ruff: null,
  sonarjsWorker: null,
  pmdDir: null,
  pmdBin: null,
  goRunner: null,
  staticcheck: null,
  rulesDir: null,
  node: process.execPath,
  warnings: [],
};

async function check(root: string, over: Partial<CheckFlags> = {}) {
  const flags: CheckFlags = {
    format: 'json',
    minSeverity: 'info',
    allLines: false,
    noGuard: true,
    maxRetries: 2,
    offline: true,
    requireServer: false,
    files: [],
    ...over,
  };
  const c = captureIO({ cwd: root, env: SCAN_TEST_ENV });
  const code = await runCheck(flags, c.io, silentLogger, {
    analyzers: [],
    discoverEngines: async () => NO_ENGINES,
  });
  const output = c.stdout();
  if (flags.format !== 'json') return { code, output, found: [] };
  const result = JSON.parse(output) as Pick<CheckResult, 'blocking' | 'warnings'>;
  const found = [...result.blocking, ...result.warnings].map((f) => [
    f.ruleKey,
    f.location?.path,
    f.location?.startLine,
  ]);
  return { code, output, found };
}

describe('the architecture rules in qualor check', () => {
  const files = {
    'qualor.yml': CONFIG,
    'src/infra/db.ts': 'export const db = 1;\n',
    'src/app/old.ts': "import { db } from '../infra/db';\nexport const old = db;\n",
    'src/app/main.ts': 'export const main = 1;\n',
  };

  it('blocks a new forbidden import and leaves the old ones alone', async () => {
    const root = repository(files);
    writeTree(root, {
      'src/app/main.ts': "import { db } from '../infra/db';\nexport const main = db;\n",
      'src/app/old.ts': "import { db } from '../infra/db';\nexport const old = db + 1;\n",
    });
    const { code, found } = await check(root);
    expect(found).toEqual([['architecture:forbidden-dependency', 'src/app/main.ts', 1]]);
    expect(code).not.toBe(0);
  });

  it('tells the agent to move the code, not to change the rules', async () => {
    const root = repository(files);
    writeTree(root, { 'src/app/main.ts': "import { db } from '../infra/db';\n" });
    const { output } = await check(root, { format: 'text' });
    expect(output).toContain('Layer `app` imports `../infra/db` from layer `infra`');
    expect(output).toContain('Move the code to the layer it belongs to');
    expect(output).toContain('https://qualor.dev/docs/architecture-rules');
  });

  it('resolves to a file that is not in git yet', async () => {
    const root = repository({
      ...files,
      'go.mod': 'module acme.dev/shop\n',
      'src/domain/d.go': 'package domain\n',
    });
    writeTree(root, {
      'src/infra/db/db.go': 'package db\n',
      'src/domain/d.go': 'package domain\n\nimport _ "acme.dev/shop/src/infra/db"\n',
    });
    const { found } = await check(root);
    expect(found).toEqual([['architecture:forbidden-dependency', 'src/domain/d.go', 3]]);
  });

  it('passes when the change keeps to the rules', async () => {
    const root = repository(files);
    writeTree(root, { 'src/infra/db.ts': "import '../app/main';\nexport const db = 2;\n" });
    gitSync(root, 'add', '-A');
    expect(await check(root)).toMatchObject({ code: 0, found: [] });
  });
});
