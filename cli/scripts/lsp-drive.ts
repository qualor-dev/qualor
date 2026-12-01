import { spawn } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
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

/**
 * One LSP conversation with a built CLI and what the smoke requires of it: initialize ->
 * initialized -> didOpen of a .py file -> textDocument/diagnostic -> shutdown -> exit, with no
 * engines (the universal VSIX case). lsp-smoke.ts drives the compiled binary, build-node.test.ts
 * the Node build on this Node, and the VS Code extension's cli.itest.ts the Node build on the
 * editor's runtime. No top-level await and no import.meta, so that CommonJS test bundle can hold it.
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

export interface DriveOptions {
  /** The program to start. */
  command: string;
  /** The arguments before `lsp`: none for the binary, the bundle for the Node build. */
  prefix?: readonly string[];
  /** An empty directory: the run's working directory, with workspace/smoke.py and lsp.log in it. */
  dir: string;
  /** The process environment; this process's own by default. */
  env?: NodeJS.ProcessEnv;
}

/** One conversation with `<command> <prefix…> lsp --stdio --log-file <dir>/lsp.log`. */
export async function drive(o: DriveOptions): Promise<Run> {
  const workspace = path.join(o.dir, 'workspace');
  mkdirSync(workspace, { recursive: true });
  writeFileSync(path.join(workspace, 'smoke.py'), 'import os\n');
  const logFile = path.join(o.dir, 'lsp.log');
  const child = spawn(o.command, [...(o.prefix ?? []), 'lsp', '--stdio', '--log-file', logFile], {
    cwd: o.dir,
    env: o.env ?? process.env,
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
