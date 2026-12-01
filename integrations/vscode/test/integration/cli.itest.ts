/// <reference types="mocha" />
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { extension } from './support';

/**
 * The CLI the built extension carries (scripts/build.ts: cli/qualor.mjs and cli/wasm/), started as
 * serverCommand starts it: this editor's own executable with ELECTRON_RUN_AS_NODE. The other suites
 * run the stub LSP instead, so only this one shows the bundle runs on the editor's Node.
 */
describe('the bundled JavaScript CLI', () => {
  it("runs on the editor's runtime and loads every grammar from cli/wasm/", () => {
    const ext = extension();
    const bundle = path.join(ext.extensionPath, 'cli', 'qualor.mjs');
    const r = spawnSync(process.execPath, [bundle, '--version'], {
      env: { ...process.env, ELECTRON_RUN_AS_NODE: '1', QUALOR_TELEMETRY: 'false' },
      encoding: 'utf8',
      timeout: 60_000,
    });
    assert.equal(r.status, 0, `${String(r.error ?? '')}${r.stderr}`);
    const version = (ext.packageJSON as { version: string }).version;
    const [first, second] = r.stdout.split('\n');
    assert.equal(first, `qualor ${version} (${process.platform}-${process.arch})`);
    assert.match(second ?? '', /^grammars: typescript \(ABI 1[3-5]\), .*, cpp \(ABI 1[3-5]\)$/);
  });
});
