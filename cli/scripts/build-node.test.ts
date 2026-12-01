import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { gzipSync } from 'node:zlib';
import type { Metafile } from 'esbuild';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { builtinAnalyzers } from '../src/analyzers/registry';
import { VERSION } from '../src/index';
import { GRAMMARS } from '../src/parse/grammars';
import { useTempDirs } from '../test/tmp';
import { buildNodeCli, CLI_DIR, wasmFiles } from './build-node';
import { drive, verdict } from './lsp-drive';
import { metricsVerdict, scanSmoke, SMOKE_ANALYZERS } from './scan-smoke';

const env = { ...process.env, QUALOR_TELEMETRY: 'false' };

/**
 * The Node build, run as the VS Code extension runs it (`<node> qualor.mjs …`), here on this Node;
 * the extension's cli.itest.ts runs the same checks on the editor's runtime. It is built into a
 * temporary directory outside the repository, so a dependency missing from the bundle is not found
 * in some node_modules either.
 */
describe('the Node build of the CLI (build-node.ts)', () => {
  const temp = useTempDirs();
  let out = '';
  let bundle = '';
  let metafile: Metafile | undefined;

  beforeAll(async () => {
    out = realpathSync.native(mkdtempSync(path.join(os.tmpdir(), 'qualor-node-cli-')));
    ({ bundle, metafile } = await buildNodeCli(path.join(out, 'dist-node')));
  }, 120_000);

  afterAll(() => {
    if (out !== '') rmSync(out, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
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

  it("returns the bundle's metafile and writes nothing else into the output folder", () => {
    const inputs = Object.keys(metafile?.inputs ?? {});
    expect(inputs.some((i) => i.endsWith('src/entry.node.ts'))).toBe(true);
    expect(inputs.some((i) => i.includes('node_modules/'))).toBe(true);
    expect(readdirSync(path.dirname(bundle)).sort()).toEqual([
      'qualor.mjs',
      'qualor.mjs.map',
      'wasm',
    ]);
  });

  it('prints the version and loads the runtime and every grammar from wasm/', () => {
    const r = spawnSync(process.execPath, [bundle, '--version'], {
      cwd: out,
      env,
      encoding: 'utf8',
      timeout: 60_000,
    });
    expect(r.status, r.stderr).toBe(0);
    const [first, second] = r.stdout.split('\n');
    expect(first).toBe(`qualor ${VERSION} (${process.platform}-${process.arch})`);
    const abi = GRAMMARS.map((g) => `${g} \\(ABI 1[3-5]\\)`).join(', ');
    expect(second).toMatch(new RegExp(`^grammars: ${abi}$`));
  });

  it('parses a file: a dry-run scan reports the metrics of a Python function', () => {
    const dir = temp('qualor-node-cli-scan-');
    expect(scanSmoke({ command: process.execPath, prefix: [bundle], dir, env })).toBeNull();
  });

  it('serves the LSP on stdio with nothing but protocol frames on stdout', async () => {
    const dir = temp('qualor-node-cli-lsp-');
    expect(
      verdict(await drive({ command: process.execPath, prefix: [bundle], dir, env })),
    ).toBeNull();
  });
});

describe('scan-smoke.ts', () => {
  it('switches off every built-in analyzer', () => {
    expect([...SMOKE_ANALYZERS]).toEqual(builtinAnalyzers().map((a) => a.id));
  });

  it('accepts only app.py as Python with its metrics', () => {
    const report = (files: unknown[]) => gzipSync(JSON.stringify({ files }));
    const metrics = { ncloc: 2, functions: 1, statements: 1, complexity: 1 };
    expect(metricsVerdict(report([{ path: 'app.py', language: 'python', metrics }]))).toBeNull();
    expect(metricsVerdict(report([]))).toBe('the report has no app.py');
    expect(
      metricsVerdict(report([{ path: 'app.py', language: 'python', metrics: { ncloc: 2 } }])),
    ).toMatch(/^app\.py is .*, expected python with/);
  });
});
