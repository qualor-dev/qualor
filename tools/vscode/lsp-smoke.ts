import { spawn } from 'node:child_process';
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { findGo, findJava } from '../../cli/src/lsp/toolchains';
import { lspEnv } from '../../integrations/vscode/src/lsp/server-command';
import type { QualorSettings } from '../../integrations/vscode/src/protocol';
import { REPO_ROOT } from '../deploy/stack';
import { currentVersion, type Version } from '../release/version';
import { zipListing } from '../release/vsix';
import { VSIX_KINDS, vscodeVsixName, type VsixKind } from './targets';

/**
 * Smoke test of a built VSIX's JavaScript CLI: unpack the VSIX, run `qualor lsp` from it on this
 * Node with every local engine on, and pull one expected diagnostic per engine from a repository
 * fixture (the command CI runs: `pnpm vscode:smoke <dir> <kind>`).
 */

export interface SmokeCase {
  fixture: string;
  file: string;
  languageId: string;
  code: string;
  /** 0-based. */
  line: number;
  needs: 'java' | 'go' | null;
}

export const SMOKE_CASES: readonly SmokeCase[] = [
  {
    fixture: 'fixtures/mixed-secrets',
    file: 'src/config.ts',
    languageId: 'typescript',
    code: 'gitleaks:generic-api-key',
    line: 1,
    needs: null,
  },
  {
    fixture: 'fixtures/python-basic',
    file: 'app/store.py',
    languageId: 'python',
    code: 'ruff:F401',
    line: 2,
    needs: null,
  },
  {
    fixture: 'fixtures/qualor-security',
    file: 'js/orders.js',
    languageId: 'javascript',
    code: 'qualor:js/sql-injection',
    line: 8,
    needs: null,
  },
  {
    fixture: 'fixtures/qualor-quality',
    file: 'js/convert.js',
    languageId: 'javascript',
    code: 'qualor:js/map-parseint',
    line: 1,
    needs: null,
  },
  {
    fixture: 'fixtures/js-sonar',
    file: 'src/a.ts',
    languageId: 'typescript',
    code: 'sonarjs:S1871',
    line: 7,
    needs: null,
  },
  {
    fixture: 'fixtures/java-basic',
    file: 'src/main/java/com/acme/Calculator.java',
    languageId: 'java',
    code: 'pmd:EmptyCatchBlock',
    line: 8,
    needs: 'java',
  },
  {
    fixture: 'fixtures/go-basic',
    file: 'store/store.go',
    languageId: 'go',
    code: 'staticcheck:SA4000',
    line: 49,
    needs: 'go',
  },
  {
    fixture: 'fixtures/go-basic',
    file: 'store/store.go',
    languageId: 'go',
    code: 'govet:copylocks',
    line: 38,
    needs: 'go',
  },
];

/** No server; every local engine on; no security rules while typing. */
export const SMOKE_SETTINGS: QualorSettings = {
  serverUrl: null,
  projectKey: null,
  caFile: null,
  localAnalysis: {
    qualor: true,
    quality: true,
    sonarjs: true,
    gitleaks: true,
    ruff: true,
    pmd: true,
    staticcheck: true,
    govet: true,
  },
  securityRulesWhileTyping: false,
};

/** Unpacks `file` into `into` (emptied first) and returns `<into>/extension`; POSIX modes are applied. */
export function unpackVsix(file: string, into: string): string {
  rmSync(into, { recursive: true, force: true });
  mkdirSync(into, { recursive: true });
  const root = path.resolve(into);
  for (const entry of zipListing(readFileSync(file))) {
    if (entry.name.endsWith('/')) continue;
    const target = path.resolve(root, entry.name);
    if (!target.startsWith(root + path.sep)) throw new Error(`${entry.name} leaves ${into}`);
    mkdirSync(path.dirname(target), { recursive: true });
    writeFileSync(target, entry.data());
    if (process.platform !== 'win32' && entry.mode !== null) chmodSync(target, entry.mode);
  }
  return path.join(root, 'extension');
}

interface Diagnostic {
  code?: string | number | { value: string | number };
  source?: string;
  range: { start: { line: number } };
  data?: { origin?: string };
}
interface Connection {
  listen(): void;
  dispose(): void;
  sendRequest(method: string, params?: unknown): Promise<unknown>;
  sendNotification(method: string, params?: unknown): Promise<void>;
  onRequest(method: string, handler: (params: unknown) => unknown): void;
}
interface ProtocolModule {
  createProtocolConnection(reader: unknown, writer: unknown): Connection;
  StreamMessageReader: new (stream: NodeJS.ReadableStream) => unknown;
  StreamMessageWriter: new (stream: NodeJS.WritableStream) => unknown;
}

const protocol = (): ProtocolModule =>
  createRequire(path.join(REPO_ROOT, 'cli', 'package.json'))(
    'vscode-languageserver-protocol/node',
  ) as ProtocolModule;

const codeOf = (d: Diagnostic): string => {
  const code = typeof d.code === 'object' ? d.code.value : d.code;
  return code === undefined ? '' : String(code);
};

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

function logTail(file: string): string {
  try {
    return readFileSync(file, 'utf8').split('\n').filter(Boolean).slice(-20).join('\n');
  } catch {
    return '(no log)';
  }
}

async function converse(
  client: Connection,
  c: SmokeCase,
  o: { version: Version; timeoutMs: number; folder: string; uri: string; text: string },
  logFile: string,
  exit: Promise<number | null>,
): Promise<string[]> {
  const problems: string[] = [];
  const init = (await client.sendRequest('initialize', {
    processId: process.pid,
    rootUri: o.folder,
    workspaceFolders: [{ uri: o.folder, name: 'smoke' }],
    capabilities: {
      workspace: { configuration: true, workspaceFolders: true },
      window: { workDoneProgress: true },
      textDocument: { diagnostic: { dynamicRegistration: false } },
    },
    initializationOptions: {
      clientName: 'qualor-smoke',
      clientVersion: o.version.text,
      uriScheme: 'vscode',
    },
  })) as {
    serverInfo?: { name?: string; version?: string };
    capabilities?: {
      diagnosticProvider?: { interFileDependencies?: boolean; workspaceDiagnostics?: boolean };
    };
  };
  if (init.serverInfo?.name !== 'qualor' || init.serverInfo.version !== o.version.text) {
    problems.push(
      `${c.code}: serverInfo is ${init.serverInfo?.name ?? '?'} ${init.serverInfo?.version ?? '?'}, expected qualor ${o.version.text}`,
    );
  }
  const dp = init.capabilities?.diagnosticProvider;
  if (dp?.interFileDependencies !== false || dp.workspaceDiagnostics !== false) {
    problems.push(
      `${c.code}: diagnosticProvider is ${JSON.stringify(dp)}, expected interFileDependencies and workspaceDiagnostics false`,
    );
  }
  await client.sendNotification('initialized', {});
  const textDocument = { uri: o.uri, languageId: c.languageId, version: 1, text: o.text };
  await client.sendNotification('textDocument/didOpen', { textDocument });
  await client.sendNotification('textDocument/didSave', { textDocument: { uri: o.uri } });
  const seen = new Set<string>();
  const deadline = Date.now() + o.timeoutMs;
  let found = false;
  for (;;) {
    const report = (await client.sendRequest('textDocument/diagnostic', {
      textDocument: { uri: o.uri },
    })) as { items?: Diagnostic[] };
    for (const d of report.items ?? []) {
      seen.add(`${codeOf(d)}@${d.range.start.line}`);
      if (
        codeOf(d) === c.code &&
        d.range.start.line === c.line &&
        d.source === 'Qualor' &&
        d.data?.origin === 'local'
      ) {
        found = true;
      }
    }
    if (found || Date.now() > deadline) break;
    await sleep(2000);
  }
  if (!found) {
    problems.push(
      `${c.code}: no local Qualor diagnostic at line ${c.line} within ${o.timeoutMs / 1000} s; saw [${[...seen].join(', ')}]\n${logTail(logFile)}`,
    );
  }
  await client.sendRequest('shutdown');
  await client.sendNotification('exit');
  const code = await Promise.race([exit, sleep(10_000).then(() => 'timeout' as const)]);
  if (code === 'timeout') problems.push(`${c.code}: no exit within 10 s`);
  else if (code !== 0) problems.push(`${c.code}: the server exited ${String(code)}, expected 0`);
  return problems;
}

async function runCase(
  c: SmokeCase,
  o: { extensionDir: string; version: Version; timeoutMs: number },
): Promise<string[]> {
  const work = mkdtempSync(path.join(os.tmpdir(), 'qualor-lsp-smoke-'));
  const workspace = path.join(work, 'ws');
  const logFile = path.join(work, 'lsp.log');
  try {
    cpSync(path.join(REPO_ROOT, c.fixture), workspace, { recursive: true });
    const ext = path.resolve(o.extensionDir);
    const child = spawn(
      process.execPath,
      [
        path.join(ext, 'cli', 'qualor.mjs'),
        'lsp',
        '--stdio',
        '--engines-dir',
        path.resolve(ext, 'engines'),
        '--rules-dir',
        path.resolve(ext, 'rules'),
        '--node',
        path.resolve(process.execPath),
        '--log-file',
        path.resolve(logFile),
      ],
      { cwd: work, env: lspEnv(process.env), stdio: ['pipe', 'pipe', 'pipe'] },
    );
    let stderr = '';
    child.stderr.on('data', (d: Buffer) => (stderr += d.toString('utf8')));
    const exit = new Promise<number | null>((resolve, reject) => {
      child.once('error', reject);
      child.once('close', (code) => resolve(code));
    });
    child.stdin.on('error', () => undefined);
    const p = protocol();
    const client = p.createProtocolConnection(
      new p.StreamMessageReader(child.stdout),
      new p.StreamMessageWriter(child.stdin),
    );
    client.onRequest('workspace/configuration', (params) =>
      ((params as { items?: unknown[] }).items ?? []).map(() => SMOKE_SETTINGS),
    );
    client.onRequest('client/registerCapability', () => null);
    client.onRequest('window/workDoneProgress/create', () => null);
    client.listen();
    let problems: string[];
    try {
      problems = await converse(
        client,
        c,
        {
          version: o.version,
          timeoutMs: o.timeoutMs,
          folder: pathToFileURL(workspace).href,
          uri: pathToFileURL(path.join(workspace, c.file)).href,
          text: readFileSync(path.join(workspace, c.file), 'utf8'),
        },
        logFile,
        exit,
      );
    } catch (error) {
      problems = [
        `${c.code}: ${error instanceof Error ? error.message : String(error)}\n${logTail(logFile)}`,
      ];
    } finally {
      client.dispose();
      child.kill();
    }
    const log = existsSync(logFile) ? readFileSync(logFile, 'utf8') : '';
    if (log.includes('Bearer') || stderr.includes('Bearer')) {
      problems.push(`${c.code}: Bearer appears in the log or on stderr`);
    }
    return problems;
  } finally {
    try {
      rmSync(work, { recursive: true, force: true });
    } catch {
      // a file a stopped engine still holds; the folder stays in the temp directory
    }
  }
}

/** Why a case cannot run on this machine (the Java or Go it needs is not found), or null. */
function missingToolchain(c: SmokeCase): string | null {
  if (c.needs === null) return null;
  const toolchain = (c.needs === 'java' ? findJava : findGo)(process.env, []);
  return 'reason' in toolchain ? toolchain.reason : null;
}

/** Every problem of the CLI in `extensionDir`; prints each case's outcome. */
export async function lspSmoke(o: {
  extensionDir: string;
  version: Version;
  cases?: readonly SmokeCase[];
  timeoutMs?: number;
  requireToolchains?: boolean;
}): Promise<string[]> {
  const problems: string[] = [];
  for (const c of o.cases ?? SMOKE_CASES) {
    const missing = missingToolchain(c);
    if (missing !== null) {
      if (o.requireToolchains === true) problems.push(`${c.code}: ${missing}`);
      else process.stdout.write(`skipped ${c.code}: ${missing}\n`);
      continue;
    }
    const found = await runCase(c, {
      extensionDir: o.extensionDir,
      version: o.version,
      timeoutMs: o.timeoutMs ?? 180_000,
    });
    process.stdout.write(`${found.length === 0 ? 'ok' : 'FAILED'} ${c.code}\n`);
    problems.push(...found);
  }
  return problems;
}

const USAGE = 'usage: pnpm vscode:smoke <dir> <kind>';

if (/[\\/]vscode[\\/]lsp-smoke\.ts$/.test(process.argv[1] ?? '')) {
  (async () => {
    const [dir, kindArg, ...rest] = process.argv.slice(2).filter((a) => a !== '--');
    const kind = VSIX_KINDS.find((k): k is VsixKind => k === kindArg);
    if (dir === undefined || kind === undefined || rest.length > 0) throw new Error(USAGE);
    if (kind === 'universal') {
      throw new Error('the universal VSIX has no engines; run pnpm vscode:editor-smoke on it');
    }
    const version = currentVersion();
    const vsix = path.resolve(dir, vscodeVsixName(version, kind));
    const extensionDir = unpackVsix(vsix, path.join(REPO_ROOT, '.tmp', 'vscode', 'unpacked', kind));
    const problems = await lspSmoke({
      extensionDir,
      version,
      requireToolchains: process.env['QUALOR_SMOKE_REQUIRE_TOOLCHAINS'] === '1',
    });
    if (problems.length > 0) {
      process.stderr.write(`${problems.join('\n')}\n`);
      process.exitCode = 1;
    } else {
      process.stdout.write('smoke passed\n');
    }
  })().catch((error: unknown) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  });
}
