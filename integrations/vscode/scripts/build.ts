import {
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { build } from 'esbuild';
import { buildNodeCli } from '../../../cli/scripts/build-node';
import { stagedManifest } from './stage';

/**
 * Builds the extension into dist-ext/: dist/extension.js (src/extension.ts with every dependency
 * bundled in, only `vscode` left external, minified) and its dist/extension.js.map; cli/ with
 * Qualor's CLI as JavaScript (cli/scripts/build-node.ts: qualor.mjs, its map and wasm/), which the
 * extension runs with the editor's own runtime; the staged package.json, the licence and, when they
 * exist, media/ and README.md. dist-ext/ is what `vsce package` is pointed at.
 */
const root = path.resolve(__dirname, '..');
const out = path.join(root, 'dist-ext');
const metafile = path.join(root, 'dist', 'extension.metafile.json');
const cliMetafile = path.join(root, 'dist', 'cli.metafile.json');

async function main(): Promise<void> {
  rmSync(out, { recursive: true, force: true });
  rmSync(metafile, { force: true });
  rmSync(cliMetafile, { force: true });
  const result = await build({
    absWorkingDir: root,
    entryPoints: ['src/extension.ts'],
    outfile: path.join(out, 'dist', 'extension.js'),
    bundle: true,
    platform: 'node',
    target: 'node20',
    format: 'cjs',
    external: ['vscode'],
    metafile: true,
    // Minified to stay well under the 1 MiB budget (AGENTS.md rule 7); the map keeps stacks readable.
    minify: true,
    sourcemap: true,
    logLevel: 'warning',
  });
  mkdirSync(path.dirname(metafile), { recursive: true });
  writeFileSync(metafile, JSON.stringify(result.metafile));
  const cli = await buildNodeCli();
  writeFileSync(cliMetafile, JSON.stringify(cli.metafile));
  const { bundle } = cli;
  cpSync(path.dirname(bundle), path.join(out, 'cli'), { recursive: true });
  const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')) as Record<
    string,
    unknown
  >;
  writeFileSync(
    path.join(out, 'package.json'),
    `${JSON.stringify(stagedManifest(pkg), null, 2)}\n`,
  );
  copyFileSync(path.join(root, '..', '..', 'LICENSE'), path.join(out, 'LICENSE'));
  if (existsSync(path.join(root, 'media'))) {
    cpSync(path.join(root, 'media'), path.join(out, 'media'), { recursive: true });
  }
  if (existsSync(path.join(root, 'README.md'))) {
    copyFileSync(path.join(root, 'README.md'), path.join(out, 'README.md'));
  }
  process.stdout.write('built dist-ext\n');
}

main().catch((err: unknown) => {
  process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
  process.exitCode = 1;
});
