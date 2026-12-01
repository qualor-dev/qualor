// Entry point of the Node build (scripts/build-node.ts bundles it as dist-node/qualor.mjs), which
// the VS Code extension runs with the editor's own runtime. The WASM files lie in wasm/ next to the
// bundle, under the names below: build-node.ts copies each asset's file there under its own name.
import { fileURLToPath } from 'node:url';
import { processIO } from './io';
import { main } from './main';
import { registerEmbeddedAssets } from './parse/grammars';

const wasm = (file: string): string => fileURLToPath(new URL(`./wasm/${file}`, import.meta.url));

registerEmbeddedAssets({
  core: wasm('web-tree-sitter.wasm'),
  typescript: wasm('tree-sitter-typescript.wasm'),
  tsx: wasm('tree-sitter-tsx.wasm'),
  javascript: wasm('tree-sitter-javascript.wasm'),
  java: wasm('tree-sitter-java.wasm'),
  csharp: wasm('tree-sitter-c_sharp.wasm'),
  python: wasm('tree-sitter-python.wasm'),
  html: wasm('tree-sitter-html.wasm'),
  css: wasm('tree-sitter-css.wasm'),
  kotlin: wasm('tree-sitter-kotlin.wasm'),
  swift: wasm('tree-sitter-swift.wasm'),
  php: wasm('tree-sitter-php.wasm'),
  ruby: wasm('tree-sitter-ruby.wasm'),
  go: wasm('tree-sitter-go.wasm'),
  c: wasm('tree-sitter-c.wasm'),
  cpp: wasm('tree-sitter-cpp.wasm'),
});
process.exitCode = await main(process.argv.slice(2), processIO());
