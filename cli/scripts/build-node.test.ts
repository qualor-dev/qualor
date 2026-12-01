import { spawnSync } from 'node:child_process';
import {
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { gunzipSync } from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { builtinAnalyzers } from '../src/analyzers/registry';
import { VERSION } from '../src/index';
import { GRAMMARS } from '../src/parse/grammars';
import { commitAll, initRepo, SCAN_TEST_ENV } from '../test/git';
import { useTempDirs, writeTree } from '../test/tmp';
import { buildNodeCli, CLI_DIR, wasmFiles } from './build-node';
import { drive, verdict } from './lsp-smoke';

/**
 * The Node build, run as the VS Code extension runs it (`<node> qualor.mjs …`). It is built into a
 * temporary directory outside the repository, so a dependency missing from the bundle is not found
 * in some node_modules either.
 */
describe('the Node build of the CLI (build-node.ts)', () => {
  const temp = useTempDirs();
  let out = '';
  let bundle = '';

  beforeAll(async () => {
    out = realpathSync.native(mkdtempSync(path.join(os.tmpdir(), 'qualor-node-cli-')));
    ({ bundle } = await buildNodeCli(path.join(out, 'dist-node')));
  }, 120_000);

  afterAll(() => {
    if (out !== '') rmSync(out, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });

  const run = (args: readonly string[], cwd: string) =>
    spawnSync(process.execPath, [bundle, ...args], {
      cwd,
      env: SCAN_TEST_ENV,
      encoding: 'utf8',
      timeout: 60_000,
    });

  it('holds the bundle, its map and each WASM file under the name entry.node.ts registers', () => {
    const files = wasmFiles();
    expect(files).toHaveLength(GRAMMARS.length + 1);
    expect(readdirSync(path.dirname(bundle)).sort()).toEqual([
      'qualor.mjs',
      'qualor.mjs.map',
      'wasm',
    ]);
    expect(readdirSync(path.join(path.dirname(bundle), 'wasm')).sort()).toEqual(
      files.map((f) => f.name).sort(),
    );
    const entry = readFileSync(path.join(CLI_DIR, 'src', 'entry.node.ts'), 'utf8');
    for (const f of files) expect(entry).toContain(`  ${f.asset}: wasm('${f.name}'),\n`);
  });

  it('prints the version and loads the runtime and every grammar from wasm/', () => {
    const r = run(['--version'], out);
    expect(r.status, r.stderr).toBe(0);
    const [first, second] = r.stdout.split('\n');
    expect(first).toBe(`qualor ${VERSION} (${process.platform}-${process.arch})`);
    const abi = GRAMMARS.map((g) => `${g} \\(ABI 1[3-5]\\)`).join(', ');
    expect(second).toMatch(new RegExp(`^grammars: ${abi}$`));
  });

  it('parses a file: a dry-run scan reports the metrics of a Python function', () => {
    const repo = temp('qualor-node-cli-repo-');
    const off = builtinAnalyzers()
      .map((a) => `  ${a.id}: { enabled: false }\n`)
      .join('');
    writeTree(repo, {
      'app.py': 'def add(a, b):\n    return a + b\n',
      'qualor.yml': `version: 1\nproject:\n  key: smoke/node\nanalyzers:\n${off}`,
    });
    initRepo(repo);
    commitAll(repo, 'smoke');
    const report = path.join(temp('qualor-node-cli-report-'), 'report.json.gz');
    const r = run(['scan', '--dry-run', '--output', report], repo);
    expect(r.status, r.stderr).toBe(0);
    const parsed = JSON.parse(gunzipSync(readFileSync(report)).toString('utf8')) as {
      files: { path: string; language: string; metrics?: Record<string, number> }[];
    };
    expect(parsed.files.find((f) => f.path === 'app.py')).toMatchObject({
      language: 'python',
      metrics: { ncloc: 2, functions: 1, statements: 1, complexity: 1 },
    });
  });

  it('serves the LSP on stdio with nothing but protocol frames on stdout', async () => {
    const workspace = temp('qualor-node-cli-lsp-');
    writeFileSync(path.join(workspace, 'smoke.py'), 'import os\n');
    const result = await drive(
      process.execPath,
      [bundle],
      out,
      workspace,
      path.join(temp('qualor-node-cli-log-'), 'lsp.log'),
    );
    expect(verdict(result)).toBeNull();
  });
});
