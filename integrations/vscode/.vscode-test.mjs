import { cpSync, mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from '@vscode/test-cli';

/**
 * The integration tests run the built extension (dist-ext/) in a real VS Code, on a fresh copy of
 * test/fixtures/workspace and a fresh user-data folder. The extension starts the stub LSP
 * (dist/test/stub-lsp.js), which records what it receives in <user-data>/stub.jsonl. Both folders
 * are removed after a passing run and kept after a failing one.
 */
const here = path.dirname(fileURLToPath(import.meta.url));
const workspace = mkdtempSync(path.join(os.tmpdir(), 'qualor-vscode-workspace-'));
cpSync(path.join(here, 'test', 'fixtures', 'workspace'), workspace, { recursive: true });
const userData = mkdtempSync(path.join(os.tmpdir(), 'qualor-vscode-user-'));

process.on('exit', (code) => {
  if (code !== 0) {
    process.stderr.write(`Kept for inspection: ${workspace} and ${userData}\n`);
    return;
  }
  for (const dir of [workspace, userData]) {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // a file VS Code still holds; the folder stays in the temp directory
    }
  }
});

export default defineConfig({
  files: 'dist/test/**/*.itest.js',
  version: process.env.QUALOR_VSCODE_VERSION ?? '1.91.1',
  extensionDevelopmentPath: './dist-ext',
  workspaceFolder: workspace,
  launchArgs: [
    '--disable-extensions',
    '--disable-workspace-trust',
    '--password-store=basic',
    // The Qualor channel at level Trace: vscode-languageclient writes the LSP trace only then,
    // and the auth suite checks that the trace holds no token. One argument: VS Code 1.91 exits
    // at once (code -1) when the value is passed as a second one.
    '--log=qualor.qualor-vscode:trace',
    '--user-data-dir',
    userData,
  ],
  env: {
    QUALOR_VSCODE_TEST_LSP: path.join(here, 'dist', 'test', 'stub-lsp.js'),
    // Not QUALOR_-prefixed: the LSP's environment has every QUALOR_ variable removed (E14).
    STUB_LSP_RECORD: path.join(userData, 'stub.jsonl'),
  },
  mocha: { ui: 'bdd', timeout: 30_000 },
});
