import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { startChildLsp, type ChildLsp } from '../../test/lsp-client';
import { useTempDirs } from '../../test/tmp';

const tmp = useTempDirs();
const started: ChildLsp[] = [];

afterEach(async () => {
  // A child a failed test left running is ended (exit without shutdown) and awaited.
  await Promise.all(started.splice(0).map((c) => c.endInput().catch(() => undefined)));
});

interface Frames {
  count: number;
  /** null when the bytes are consecutive Content-Length frames to the last byte, else why not. */
  problem: string | null;
}

/** Walks `bytes` as `Content-Length` frames. */
function frames(bytes: Buffer): Frames {
  let at = 0;
  let count = 0;
  while (at < bytes.length) {
    const headerEnd = bytes.indexOf('\r\n\r\n', at, 'latin1');
    if (headerEnd < 0) return { count, problem: `no header terminator after byte ${at}` };
    const header = bytes.subarray(at, headerEnd).toString('latin1');
    const m = /^Content-Length: (\d+)(\r\nContent-Type: [^\r\n]*)?$/i.exec(header);
    if (m === null) return { count, problem: `not a frame header at byte ${at}: ${header}` };
    at = headerEnd + 4 + Number(m[1]);
    if (at > bytes.length) return { count, problem: 'the last frame is cut short' };
    count++;
  }
  return { count, problem: null };
}

/** A child whose temporary directory (TMPDIR, TEMP, TMP) is `tmpDir`, started with empty dirs. */
async function child(
  tmpDir: string,
  o: { env?: Record<string, string | undefined>; given?: boolean } = {},
): Promise<ChildLsp> {
  const engines = path.join(tmp(), 'engines');
  const rules = path.join(tmp(), 'rules');
  mkdirSync(engines);
  mkdirSync(rules);
  const lsp = await startChildLsp({
    flags:
      o.given === false
        ? { enginesDir: null, rulesDir: null }
        : { enginesDir: engines, rulesDir: rules },
    env: { TMPDIR: tmpDir, TEMP: tmpDir, TMP: tmpDir, ...o.env },
  });
  started.push(lsp);
  return lsp;
}

const lspDirs = (dir: string): string[] =>
  readdirSync(dir).filter((n) => n.startsWith('qualor-lsp'));

describe('qualor lsp as a process', { timeout: 60_000 }, () => {
  it('writes nothing but LSP frames to stdout, even at QUALOR_LOG_LEVEL=debug', async () => {
    const tmpDir = tmp();
    const repo = tmp();
    const file = path.join(repo, 'a.py');
    writeFileSync(file, 'import os\n');
    const lsp = await child(tmpDir, { env: { QUALOR_LOG_LEVEL: 'debug' } });
    await lsp.initialize({ folders: [pathToFileURL(repo).href] });
    const uri = pathToFileURL(file).href;
    await lsp.open(uri, 'python', 'import os\n');
    await lsp.pull(uri);
    expect(await lsp.shutdownAndExit()).toBe(0);
    const out = frames(lsp.stdoutBytes());
    expect(out.problem).toBeNull();
    expect(out.count).toBeGreaterThan(3);
    // The debug logs went to the client, not to stdout.
    expect(lsp.logMessages.some((m) => m.type === 4)).toBe(true);
  });

  it('exits 0 after shutdown and exit within 5 s and leaves no qualor-lsp directory of its own', async () => {
    const tmpDir = tmp();
    const lsp = await child(tmpDir);
    await lsp.initialize({ folders: [] });
    await vi_waitFor(() => lspDirs(tmpDir).length === 1);
    const began = Date.now();
    await lsp.request('shutdown', undefined);
    await lsp.notify('exit', undefined);
    expect(await lsp.exited).toBe(0);
    expect(Date.now() - began).toBeLessThan(5_000);
    expect(lspDirs(tmpDir)).toEqual([]);
  });

  it('exits 1 when the client closes stdin without shutdown, and removes its work directory', async () => {
    const tmpDir = tmp();
    const lsp = await child(tmpDir);
    await lsp.initialize({ folders: [] });
    await vi_waitFor(() => lspDirs(tmpDir).length === 1);
    expect(await lsp.endInput()).toBe(1);
    expect(lspDirs(tmpDir)).toEqual([]);
  });

  it.each([
    ['an unknown flag', ['--nope'], { enginesDir: null, rulesDir: null }],
    ['a relative --engines-dir', [], { enginesDir: 'engines', rulesDir: null }],
  ])(
    'exits 2 on %s, with the usage on stderr and nothing on stdout',
    async (_name, extraArgs, flags) => {
      const lsp = await startChildLsp({ flags, extraArgs });
      started.push(lsp);
      expect(await lsp.exited).toBe(2);
      expect(lsp.stdoutBytes().length).toBe(0);
      expect(lsp.stderr()).toMatch(/Usage:|qualor lsp/);
    },
  );

  it('removes a stale work directory of a dead LSP when it starts', async () => {
    const tmpDir = tmp();
    // A pid that is certainly gone: a child that has exited.
    const dead = spawn(process.execPath, ['-e', '0'], { stdio: 'ignore' });
    await new Promise((resolve) => dead.once('close', resolve));
    const stale = path.join(tmpDir, 'qualor-lsp-x');
    mkdirSync(stale);
    writeFileSync(path.join(stale, 'owner.json'), JSON.stringify({ pid: dead.pid }));
    expect(existsSync(stale)).toBe(true);
    const lsp = await child(tmpDir);
    await lsp.initialize({ folders: [] });
    expect(existsSync(stale)).toBe(false);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it.each([
    ['empty engines and rules directories', true],
    ['neither --engines-dir nor --rules-dir', false],
  ])('serves empty diagnostics and logs the engines off once with %s', async (_name, given) => {
    const tmpDir = tmp();
    const repo = tmp();
    const file = path.join(repo, 'a.py');
    writeFileSync(file, 'import os\n');
    const lsp = await child(tmpDir, { given });
    await lsp.initialize({ folders: [pathToFileURL(repo).href] });
    const uri = pathToFileURL(file).href;
    await lsp.open(uri, 'python', 'import os\n');
    for (let version = 2; version < 5; version++) {
      await lsp.change(uri, version, `import os\n# ${version}\n`);
      expect(await lsp.pull(uri)).toMatchObject({ kind: 'full', items: [] });
    }
    expect(await lsp.shutdownAndExit()).toBe(0);
    const off = lsp.logMessages.filter((m) => m.message.includes('local analysis is off'));
    expect(off).toHaveLength(1);
    expect(frames(lsp.stdoutBytes()).problem).toBeNull();
  });
});

/** Polls `done` for up to 10 s. */
async function vi_waitFor(done: () => boolean): Promise<void> {
  const until = Date.now() + 10_000;
  while (!done()) {
    if (Date.now() > until) throw new Error('the condition did not hold within 10 s');
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}
