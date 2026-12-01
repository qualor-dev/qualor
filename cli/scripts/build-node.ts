import { copyFileSync, mkdirSync, rmSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, type Metafile } from 'esbuild';
import { GRAMMARS, wasmPath, type WasmAsset } from '../src/parse/grammars';

/**
 * `pnpm --filter @qualor/cli build:node`: the CLI as JavaScript for Node 20 and newer, which the
 * VS Code extension runs with the editor's own runtime (`ELECTRON_RUN_AS_NODE=1`) instead of a
 * compiled binary that Windows application control may block. Writes dist-node/: qualor.mjs
 * (src/entry.node.ts with every dependency bundled in), its qualor.mjs.map, and wasm/ with the
 * tree-sitter runtime and every grammar, each under its own file name, the name entry.node.ts
 * registers. The scanner image and the release binaries stay `bun build --compile` (build.ts).
 */
export const CLI_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const DIST_NODE = path.join(CLI_DIR, 'dist-node');

/**
 * `require`, `__filename` and `__dirname` for the CommonJS code bundled into the ES module. The
 * imports are renamed so they cannot collide with the bundle's own imports of the same names.
 */
const BANNER = [
  "import { createRequire as __qualorCreateRequire } from 'node:module';",
  "import { dirname as __qualorDirname } from 'node:path';",
  "import { fileURLToPath as __qualorFileURLToPath } from 'node:url';",
  'const require = __qualorCreateRequire(import.meta.url);',
  'const __filename = __qualorFileURLToPath(import.meta.url);',
  'const __dirname = __qualorDirname(__filename);',
].join('\n');

export interface WasmFile {
  asset: WasmAsset;
  /** The file the source tree loads (an npm package's, or cli/grammars/ for a vendored one). */
  source: string;
  /** Its name in dist-node/wasm/. */
  name: string;
}

/** The runtime and every grammar, each under its source's file name (all distinct). */
export function wasmFiles(): WasmFile[] {
  const assets: WasmAsset[] = ['core', ...GRAMMARS];
  const files = assets.map((asset) => {
    const source = wasmPath(asset);
    return { asset, source, name: path.basename(source) };
  });
  const names = new Set(files.map((f) => f.name));
  if (names.size !== files.length) throw new Error('two WASM assets share a file name');
  return files;
}

/**
 * Builds the bundle and copies the WASM files into `outDir` (emptied first). The esbuild metafile
 * comes back instead of being written, so `outDir` holds only the bundle, its map and wasm/.
 */
export async function buildNodeCli(
  outDir: string = DIST_NODE,
): Promise<{ bundle: string; metafile: Metafile }> {
  rmSync(outDir, { recursive: true, force: true });
  const bundle = path.join(outDir, 'qualor.mjs');
  const result = await build({
    absWorkingDir: CLI_DIR,
    entryPoints: [path.join(CLI_DIR, 'src', 'entry.node.ts')],
    outfile: bundle,
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node20',
    sourcemap: true,
    metafile: true,
    banner: { js: BANNER },
    logLevel: 'warning',
  });
  const wasmDir = path.join(outDir, 'wasm');
  mkdirSync(wasmDir, { recursive: true });
  for (const file of wasmFiles()) copyFileSync(file.source, path.join(wasmDir, file.name));
  return { bundle, metafile: result.metafile };
}

if (process.argv[1]?.endsWith('build-node.ts')) {
  buildNodeCli().then(
    ({ bundle }) => {
      process.stdout.write(`built ${path.relative(process.cwd(), bundle)}\n`);
    },
    (err: unknown) => {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    },
  );
}
