import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Writable } from 'node:stream';
import {
  createProtocolConnection,
  ExitNotification,
  InitializedNotification,
  InitializeRequest,
  ShutdownRequest,
  StreamMessageReader,
  StreamMessageWriter,
} from 'vscode-languageserver-protocol/node';
import { bun, BUN_VERSION, CLI_DIR, NO_AUTOLOAD } from './targets';

/**
 * `pnpm --filter @qualor/cli smoke:lsp`: compiles `lsp-smoke.entry.ts` with the flags of every
 * shipped binary into a temporary directory (never cli/dist), drives initialize -> initialized ->
 * shutdown -> exit over its stdio and requires exit code 0 within 10 s and a stdout that holds
 * nothing but `Content-Length` frames (design §7.8: stdout is the protocol, nothing else).
 */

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

async function drive(binary: string): Promise<{ code: number | null; stdout: Buffer }> {
  const child = spawn(binary, [], { stdio: ['pipe', 'pipe', 'inherit'] });
  const chunks: Buffer[] = [];
  child.stdout.on('data', (c: Buffer) => chunks.push(c));
  const exit = new Promise<number | null>((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (code) => resolve(code));
  });
  const timer = setTimeout(() => child.kill(), 10_000);
  const input: Writable = child.stdin;
  const client = createProtocolConnection(
    new StreamMessageReader(child.stdout),
    new StreamMessageWriter(input),
  );
  client.listen();
  try {
    await client.sendRequest(InitializeRequest.type, {
      processId: process.pid,
      rootUri: null,
      capabilities: {},
    });
    await client.sendNotification(InitializedNotification.type, {});
    await client.sendRequest(ShutdownRequest.type);
    await client.sendNotification(ExitNotification.type);
    const code = await exit;
    return { code, stdout: Buffer.concat(chunks) };
  } finally {
    clearTimeout(timer);
    client.dispose();
    child.kill();
  }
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
    const out = path.join(dir, `lsp-smoke${exe}`);
    const entry = path.join(CLI_DIR, 'scripts', 'lsp-smoke.entry.ts');
    const r = bun(['build', '--compile', ...NO_AUTOLOAD, entry, '--outfile', out], {
      cwd: CLI_DIR,
      stdio: 'inherit',
    });
    if (r.status !== 0) throw new Error(`bun build failed (exit ${r.status ?? 1})`);
    const { code, stdout } = await drive(out);
    if (code !== 0) {
      console.error(`✗ lsp smoke: the server exited ${String(code)}, expected 0`);
      return 1;
    }
    const framing = framingVerdict(stdout);
    if (framing !== null) {
      console.error(`✗ lsp smoke: stdout is not pure LSP framing: ${framing}`);
      return 1;
    }
    console.log(`✓ lsp smoke: exit 0 (${process.platform}-${process.arch})`);
    return 0;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

if (process.argv[1]?.endsWith('lsp-smoke.ts')) process.exitCode = await lspSmoke();
