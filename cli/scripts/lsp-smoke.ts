import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { drive, verdict, type Run } from './lsp-drive';
import { bun, BUN_VERSION, CLI_DIR, NO_AUTOLOAD } from './targets';

/**
 * `pnpm --filter @qualor/cli smoke:lsp`: compiles `src/entry.bun.ts` with the flags of every
 * shipped binary into a temporary directory (never cli/dist) as `qualor`, starts
 * `qualor lsp --stdio --log-file <tmp>` with no engines (the universal VSIX case) and drives
 * initialize -> initialized -> didOpen of a .py file -> textDocument/diagnostic -> shutdown -> exit
 * (lsp-drive.ts). It requires empty diagnostics, exit code 0 within 10 s and a stdout that holds
 * nothing but `Content-Length` frames (design §7.8: stdout is the protocol; in Bun the console
 * methods are native, so only this run shows that the server's console routing holds there).
 */

async function lspSmoke(): Promise<number> {
  const found = String(bun(['--version'], { encoding: 'utf8' }).stdout ?? '').trim();
  if (found !== BUN_VERSION) {
    console.error(`bun ${BUN_VERSION} is required for the lsp smoke, found "${found}"`);
    return 1;
  }
  const dir = mkdtempSync(path.join(os.tmpdir(), 'qualor-lsp-smoke-'));
  try {
    const exe = process.platform === 'win32' ? '.exe' : '';
    const out = path.join(dir, `qualor${exe}`);
    const entry = path.join(CLI_DIR, 'src', 'entry.bun.ts');
    const r = bun(['build', '--compile', ...NO_AUTOLOAD, entry, '--outfile', out], {
      cwd: CLI_DIR,
      stdio: 'inherit',
    });
    if (r.status !== 0) throw new Error(`bun build failed (exit ${r.status ?? 1})`);
    let run: Run;
    try {
      run = await drive({ command: out, dir });
    } catch (e) {
      console.error(`✗ lsp smoke: ${e instanceof Error ? e.message : String(e)}`);
      return 1;
    }
    const failure = verdict(run);
    if (failure !== null) {
      console.error(`✗ lsp smoke: ${failure}`);
      return 1;
    }
    console.log(
      `✓ lsp smoke: exit 0 (${process.platform === 'win32' ? 'windows' : process.platform}-${process.arch})`,
    );
    return 0;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

if (process.argv[1]?.endsWith('lsp-smoke.ts')) process.exitCode = await lspSmoke();
