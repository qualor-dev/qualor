import { spawnSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { REPO_ROOT } from '../deploy/stack';
import { currentVersion } from '../release/version';
import { VSIX_KINDS, VSCODE_EXTENSION_ID, vscodeVsixName, type VsixKind } from './targets';

/**
 * Smoke test of a built VSIX in a real VS Code (the runtime floor, 1.91.1, with its Node 20.9): the
 * VSIX is installed with the editor's own CLI into a temporary extensions folder, and a small test
 * extension (editor-smoke-suite/) checks that a platform kind shows a diagnostic and that the
 * universal kind, which has no engines, activates with local analysis off. The editor runs on
 * its own temporary user-data and extensions folders, never on the developer's profile.
 */

export const EDITOR_SMOKE_VSCODE = '1.91.1';

interface TestElectron {
  downloadAndUnzipVSCode(o: { version: string; cachePath: string }): Promise<string>;
  resolveCliArgsFromVSCodeExecutablePath(
    executable: string,
    o?: { reuseMachineInstall?: boolean },
  ): string[];
  runTests(o: {
    vscodeExecutablePath: string;
    extensionDevelopmentPath: string;
    extensionTestsPath: string;
    launchArgs: string[];
    extensionTestsEnv: Record<string, string>;
  }): Promise<number>;
}

const INTEGRATION = path.join(REPO_ROOT, 'integrations', 'vscode');
const SUITE = path.join(REPO_ROOT, 'tools', 'vscode', 'editor-smoke-suite');

function lspLogs(root: string): string[] {
  const found: string[] = [];
  const walk = (dir: string, inside: boolean): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(file, inside || entry.name.includes(VSCODE_EXTENSION_ID));
      else if (inside && entry.name === 'lsp.log') found.push(file);
    }
  };
  if (existsSync(root)) walk(root, false);
  return found;
}

const tail = (text: string): string => text.split('\n').filter(Boolean).slice(-20).join('\n');

/** The universal VSIX has no engines: its log says local analysis is off and why. */
function universalLogProblem(userData: string): string | null {
  const logs = lspLogs(path.join(userData, 'logs'));
  const texts = logs.map((f) => readFileSync(f, 'utf8'));
  if (
    texts.some(
      (t) =>
        t.includes('local analysis is off (') &&
        t.includes('is empty or cannot be read, which counts as not given'),
    )
  ) {
    return null;
  }
  return `no lsp.log under ${path.join(userData, 'logs')} says local analysis is off; last lines:\n${
    texts.length === 0 ? '(no lsp.log)' : tail(texts[texts.length - 1] ?? '')
  }`;
}

export async function editorSmoke(o: { vsix: string; kind: VsixKind }): Promise<void> {
  const electron = createRequire(path.join(INTEGRATION, 'package.json'))(
    '@vscode/test-electron',
  ) as TestElectron;
  const version = process.env['QUALOR_VSCODE_VERSION'] ?? EDITOR_SMOKE_VSCODE;
  const executable = await electron.downloadAndUnzipVSCode({
    version,
    cachePath: path.join(INTEGRATION, '.vscode-test'),
  });
  mkdirSync(path.join(REPO_ROOT, '.tmp'), { recursive: true });
  const tmp = mkdtempSync(path.join(REPO_ROOT, '.tmp', 'editor-smoke-'));
  const extensions = path.join(tmp, 'ext');
  const userData = path.join(tmp, 'user');
  const workspace = path.join(tmp, 'ws');
  let passed = false;
  try {
    const [cli = '', ...cliArgs] = electron.resolveCliArgsFromVSCodeExecutablePath(executable, {
      reuseMachineInstall: true,
    });
    const shell = process.platform === 'win32'; // the CLI is a .cmd file there
    const install = spawnSync(
      shell ? `"${cli}"` : cli,
      [
        ...cliArgs,
        '--install-extension',
        path.resolve(o.vsix),
        '--extensions-dir',
        extensions,
        '--user-data-dir',
        userData,
      ],
      { shell, encoding: 'utf8', windowsHide: true, timeout: 300_000 },
    );
    if (install.status !== 0) {
      throw new Error(
        `installing ${path.basename(o.vsix)} failed (exit ${String(install.status)}):\n${install.stdout}${install.stderr}`,
      );
    }
    process.stdout.write(`installed ${path.basename(o.vsix)} into VS Code ${version}\n`);
    cpSync(path.join(REPO_ROOT, 'fixtures', 'mixed-secrets'), workspace, { recursive: true });
    await electron.runTests({
      vscodeExecutablePath: executable,
      extensionDevelopmentPath: SUITE,
      extensionTestsPath: path.join(SUITE, 'index.cjs'),
      launchArgs: [
        workspace,
        '--extensions-dir',
        extensions,
        '--user-data-dir',
        userData,
        '--disable-workspace-trust',
        '--password-store=basic',
      ],
      extensionTestsEnv: {
        QUALOR_SMOKE_KIND: o.kind,
        QUALOR_SMOKE_EXTENSION: VSCODE_EXTENSION_ID,
      },
    });
    if (o.kind === 'universal') {
      const problem = universalLogProblem(userData);
      if (problem !== null) throw new Error(problem);
    }
    passed = true;
  } finally {
    if (passed) {
      try {
        rmSync(tmp, { recursive: true, force: true });
      } catch {
        // a file VS Code still holds; the folder stays under .tmp
      }
    } else {
      process.stderr.write(`Kept for inspection: ${tmp}\n`);
    }
  }
}

const USAGE = 'usage: pnpm vscode:editor-smoke <dir> <kind>';

if (/[\\/]vscode[\\/]editor-smoke\.ts$/.test(process.argv[1] ?? '')) {
  (async () => {
    const [dir, kindArg, ...rest] = process.argv.slice(2).filter((a) => a !== '--');
    const kind = VSIX_KINDS.find((k): k is VsixKind => k === kindArg);
    if (dir === undefined || kind === undefined || rest.length > 0) throw new Error(USAGE);
    const vsix = path.resolve(dir, vscodeVsixName(currentVersion(), kind));
    await editorSmoke({ vsix, kind });
    process.stdout.write('smoke passed\n');
  })().catch((error: unknown) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  });
}
