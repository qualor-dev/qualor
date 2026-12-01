import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Writable } from 'node:stream';
import { pathToFileURL } from 'node:url';
import {
  createProtocolConnection,
  DidOpenTextDocumentNotification,
  DocumentDiagnosticRequest,
  ExitNotification,
  InitializedNotification,
  InitializeRequest,
  ShutdownRequest,
  StreamMessageReader,
  StreamMessageWriter,
  type DocumentDiagnosticReport,
} from 'vscode-languageserver-protocol/node';
import { VERSION } from '../src/index';
import { bun, BUN_VERSION, CLI_DIR, NO_AUTOLOAD } from './targets';

/**
 * `pnpm --filter @qualor/cli smoke:lsp`: compiles `src/entry.bun.ts` with the flags of every
 * shipped binary into a temporary directory (never cli/dist) as `qualor`, starts
 * `qualor lsp --stdio --log-file <tmp>` with no engines (the universal VSIX case) and drives
 * initialize -> initialized -> didOpen of a .py file -> textDocument/diagnostic -> shutdown -> exit.
 * It requires empty diagnostics, exit code 0 within 10 s and a stdout that holds nothing but
 * `Content-Length` frames (design §7.8: stdout is the protocol; in Bun the console methods are
 * native, so only this run shows that the server's console routing holds there).
 */

const TIMEOUT_MS = 10_000;

/** Null when `stdout` is a sequence of well-formed `Content-Length` frames, else the reason. */
export function framingVerdict(stdout: Buffer): string | null {
  let at = 0;
  let frames = 0;
  while (at < stdout.length) {
    const headerEnd = stdout.indexOf('\r\n\r\n', at, 'latin1');
    if (headerEnd < 0) return `stray bytes at ${at} (no header terminator)`;
    const header = stdout.subarray(at, headerEnd).toString('latin1');
    const m = /^Content-Length: (\d+)(\r\nContent-Type: [^\r\n]*)?$/i.exec(header);
    if (!m) return `stray bytes at ${at}: ${JSON.stringify(header.slice(0, 60))}`;
    at = headerEnd + 4 + Number(m[1]);
    if (at > stdout.length) return 'a frame is cut short';
    frames += 1;
  }
  return frames > 0 ? null : 'the server wrote nothing';
}

export interface Run {
  code: number | null;
  stdout: Buffer;
  serverName: string | undefined;
  serverVersion: string | undefined;
  diagnostics: DocumentDiagnosticReport;
}

/**
 * One conversation with `<command> <prefix…> lsp --stdio --log-file <logFile>`: the compiled
 * binary has no prefix, the Node build is `node qualor.mjs` (build-node.test.ts).
 */
export async function drive(
  command: string,
  prefix: readonly string[],
  cwd: string,
  workspace: string,
  logFile: string,
): Promise<Run> {
  const child = spawn(command, [...prefix, 'lsp', '--stdio', '--log-file', logFile], {
    cwd,
    stdio: ['pipe', 'pipe', 'inherit'],
  });
  const chunks: Buffer[] = [];
  child.stdout.on('data', (c: Buffer) => chunks.push(c));
  const exit = new Promise<number | null>((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (code) => resolve(code));
  });
  const input: Writable = child.stdin;
  input.on('error', () => undefined);
  const client = createProtocolConnection(
    new StreamMessageReader(child.stdout),
    new StreamMessageWriter(input),
  );
  client.listen();
  const folder = pathToFileURL(workspace).href;
  const file = pathToFileURL(path.join(workspace, 'smoke.py')).href;
  let timer: NodeJS.Timeout | undefined;
  const timedOut = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new Error(`no exit within ${TIMEOUT_MS / 1000} s`)),
      TIMEOUT_MS,
    );
  });
  const conversation = async (): Promise<Run> => {
    const init = await client.sendRequest(InitializeRequest.type, {
      processId: process.pid,
      rootUri: folder,
      workspaceFolders: [{ uri: folder, name: 'smoke' }],
      capabilities: { textDocument: { diagnostic: { dynamicRegistration: false } } },
      initializationOptions: {
        clientName: 'qualor-smoke',
        clientVersion: '0.0.0',
        uriScheme: 'file',
      },
    });
    await client.sendNotification(InitializedNotification.type, {});
    await client.sendNotification(DidOpenTextDocumentNotification.type, {
      textDocument: { uri: file, languageId: 'python', version: 1, text: 'import os\n' },
    });
    const diagnostics = await client.sendRequest(DocumentDiagnosticRequest.type, {
      textDocument: { uri: file },
    });
    await client.sendRequest(ShutdownRequest.type);
    await client.sendNotification(ExitNotification.type);
    const code = await exit;
    return {
      code,
      stdout: Buffer.concat(chunks),
      serverName: init.serverInfo?.name,
      serverVersion: init.serverInfo?.version,
      diagnostics,
    };
  };
  try {
    return await Promise.race([conversation(), timedOut]);
  } finally {
    clearTimeout(timer);
    client.dispose();
    child.kill();
  }
}

/** Null when the run is what the smoke requires, else why not. */
export function verdict(run: Run): string | null {
  if (run.code !== 0) return `the server exited ${String(run.code)}, expected 0`;
  if (run.serverName !== 'qualor' || run.serverVersion !== VERSION) {
    return `serverInfo is ${run.serverName ?? '?'} ${run.serverVersion ?? '?'}, expected qualor ${VERSION}`;
  }
  if (run.diagnostics.kind !== 'full' || run.diagnostics.items.length !== 0) {
    return `the diagnostics are ${JSON.stringify(run.diagnostics)}, expected a full report with no items`;
  }
  const framing = framingVerdict(run.stdout);
  return framing === null ? null : `stdout is not pure LSP framing: ${framing}`;
}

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
    const workspace = path.join(dir, 'workspace');
    mkdirSync(workspace);
    writeFileSync(path.join(workspace, 'smoke.py'), 'import os\n');
    let run: Run;
    try {
      run = await drive(out, [], dir, workspace, path.join(dir, 'lsp.log'));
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
