import { rmSync } from 'node:fs';
import path from 'node:path';
import { build, type BuildOptions } from 'esbuild';

/**
 * Builds what the integration tests run into dist/test/: each test/integration/*.itest.ts as
 * dist/test/<name>.itest.js, with `vscode` and `mocha` left to the extension host, and the stub LSP
 * (test/stub-lsp/server.ts) as dist/test/stub-lsp.js with its dependencies bundled in.
 */
const root = path.resolve(__dirname, '..');
const out = path.join(root, 'dist', 'test');

const common: BuildOptions = {
  absWorkingDir: root,
  bundle: true,
  platform: 'node',
  target: 'node20',
  format: 'cjs',
  logLevel: 'warning',
};

async function main(): Promise<void> {
  rmSync(out, { recursive: true, force: true });
  await build({
    ...common,
    entryPoints: ['test/integration/*.itest.ts'],
    outbase: 'test/integration',
    outdir: out,
    external: ['vscode', 'mocha'],
  });
  await build({
    ...common,
    entryPoints: ['test/stub-lsp/server.ts'],
    outfile: path.join(out, 'stub-lsp.js'),
  });
  process.stdout.write('built dist/test\n');
}

main().catch((err: unknown) => {
  process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
  process.exitCode = 1;
});
