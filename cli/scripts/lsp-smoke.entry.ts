// Entry point of the LSP smoke binary (`pnpm --filter @qualor/cli smoke:lsp`) and of the bundle
// size measurement: the LSP connection on stdio, with an initialize handler that offers nothing.
import { createLspConnection } from '../src/lsp/connection';

const { connection, exited, dispose } = createLspConnection({
  input: process.stdin,
  output: process.stdout,
});
connection.onInitialize(() => ({ capabilities: {} }));
connection.listen();
process.exitCode = await exited;
// dispose() releases stdin, so the process ends by itself, without process.exit.
dispose();
