'use strict';

/**
 * The editor smoke's test module (tools/vscode/editor-smoke.ts runs it in VS Code, beside the
 * installed VSIX): a platform kind shows the gitleaks finding of src/config.ts; the universal
 * kind activates and shows no Qualor diagnostic, since it has no engines.
 */
// eslint-disable-next-line @typescript-eslint/no-require-imports -- a CommonJS module for the editor
const vscode = require('vscode');

const CODE = 'gitleaks:generic-api-key';
const POLL_MS = 1000;
const WAIT_MS = 180_000;
const UNIVERSAL_WAIT_MS = 15_000;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const codeOf = (d) => {
  const code = typeof d.code === 'object' && d.code !== null ? d.code.value : d.code;
  return code === undefined ? '' : String(code);
};

const describe = (diagnostics) =>
  diagnostics.map((d) => `${d.source ?? '?'} ${codeOf(d)}@${d.range.start.line}`).join(', ');

async function run() {
  const id = process.env.QUALOR_SMOKE_EXTENSION;
  const kind = process.env.QUALOR_SMOKE_KIND;
  const extension = vscode.extensions.getExtension(id);
  if (!extension) throw new Error(`${id} is not installed`);
  await extension.activate();
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (!folder) throw new Error('the smoke has no workspace folder');
  const uri = vscode.Uri.joinPath(folder.uri, 'src', 'config.ts');
  await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(uri));

  if (kind === 'universal') {
    await sleep(UNIVERSAL_WAIT_MS);
    const qualor = vscode.languages.getDiagnostics(uri).filter((d) => d.source === 'Qualor');
    if (!extension.isActive) throw new Error(`${id} is not active`);
    if (qualor.length > 0) {
      throw new Error(`the universal kind shows Qualor diagnostics: ${describe(qualor)}`);
    }
    return;
  }

  const deadline = Date.now() + WAIT_MS;
  let seen;
  for (;;) {
    seen = vscode.languages.getDiagnostics(uri);
    if (seen.some((d) => d.source === 'Qualor' && codeOf(d) === CODE && d.range.start.line === 1)) {
      return;
    }
    if (Date.now() > deadline) break;
    await sleep(POLL_MS);
  }
  throw new Error(`no ${CODE} diagnostic at line 1 of src/config.ts; saw [${describe(seen)}]`);
}

module.exports = { run };
