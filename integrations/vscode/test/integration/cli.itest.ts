/// <reference types="mocha" />
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { drive, verdict } from '../../../../cli/scripts/lsp-drive';
import { scanSmoke } from '../../../../cli/scripts/scan-smoke';
import { extension } from './support';

/**
 * The CLI the built extension carries (scripts/build.ts: cli/qualor.mjs and cli/wasm/), started as
 * serverCommand starts it: this editor's own executable with ELECTRON_RUN_AS_NODE, so on the
 * oldest Node the extension supports (engines.vscode; 1.91 is Electron 29, Node 20.9), not the Node
 * of the unit tests. The other suites run the stub LSP instead.
 */
describe('the bundled JavaScript CLI', () => {
  const env = { ...process.env, ELECTRON_RUN_AS_NODE: '1', QUALOR_TELEMETRY: 'false' };
  const bundle = (): string => path.join(extension().extensionPath, 'cli', 'qualor.mjs');
  let dir = '';
  let n = 0;
  const fresh = (): string => {
    n += 1;
    const sub = path.join(dir, String(n));
    mkdirSync(sub);
    return sub;
  };

  before(() => {
    dir = mkdtempSync(path.join(os.tmpdir(), 'qualor-vscode-cli-'));
  });

  after(() => {
    if (dir !== '') rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });

  it("runs on the editor's runtime and loads every grammar from cli/wasm/", () => {
    const r = spawnSync(process.execPath, [bundle(), '--version'], {
      env,
      encoding: 'utf8',
      timeout: 60_000,
    });
    assert.equal(r.status, 0, `${String(r.error ?? '')}${r.stderr}`);
    const version = (extension().packageJSON as { version: string }).version;
    const [first, second] = r.stdout.split('\n');
    assert.equal(first, `qualor ${version} (${process.platform}-${process.arch})`);
    assert.match(second ?? '', /^grammars: typescript \(ABI 1[3-5]\), .*, cpp \(ABI 1[3-5]\)$/);
  });

  it("parses a file on the editor's runtime: a dry-run scan reports a function's metrics", () => {
    assert.equal(
      scanSmoke({ command: process.execPath, prefix: [bundle()], dir: fresh(), env }),
      null,
    );
  });

  it("serves the LSP on the editor's runtime with nothing but protocol frames on stdout", async () => {
    const run = await drive({ command: process.execPath, prefix: [bundle()], dir: fresh(), env });
    assert.equal(verdict(run), null);
  });
});
