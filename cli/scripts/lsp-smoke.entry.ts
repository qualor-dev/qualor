// Entry point of the LSP smoke binary (`pnpm --filter @qualor/cli smoke:lsp`) and of the bundle
// size measurement: the LSP connection on stdio, with an initialize handler that offers nothing.
import { createLspConnection } from '../src/lsp/connection';

const { connection, exited } = createLspConnection({
  input: process.stdin,
  output: process.stdout,
});
connection.onInitialize(() => ({ capabilities: {} }));
connection.listen();
process.exitCode = await exited;
// Nothing else may keep the event loop alive: the process ends by itself, without process.exit.
connection.dispose();
process.stdin.destroy();
