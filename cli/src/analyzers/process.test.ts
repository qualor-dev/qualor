import { existsSync, readFileSync, statSync } from 'node:fs';
import type * as ChildProcess from 'node:child_process';
import type * as Fs from 'node:fs';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { useTempDirs } from '../../test/tmp';
import { silentLogger } from '../log';
import { sanitizeAnalyzerEnv } from './env';
import {
  blockedByPolicy,
  blockedChildOutput,
  blockedReason,
  descendantsOf,
  isBlockedReason,
  killActiveProcesses,
  runProcess,
} from './process';

/** While `blocked.on`, spawn throws at once, as Windows does for a program Smart App Control refuses. */
const blocked = vi.hoisted(() => ({ on: false }));
/** The write streams the code under test opened, to see whether they were closed. */
const streams = vi.hoisted(() => [] as Fs.WriteStream[]);
vi.mock('node:fs', async (importOriginal) => {
  const actual = await importOriginal<typeof Fs>();
  return {
    ...actual,
    createWriteStream: ((...args: Parameters<typeof actual.createWriteStream>) => {
      const stream = actual.createWriteStream(...args);
      streams.push(stream);
      return stream;
    }) as typeof actual.createWriteStream,
  };
});
vi.mock('node:child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof ChildProcess>();
  return {
    ...actual,
    spawn: ((...args: Parameters<typeof actual.spawn>) => {
      if (blocked.on) {
        throw Object.assign(new Error('EUNKNOWN: unknown error, uv_spawn'), {
          code: 'EUNKNOWN',
          errno: -134,
        });
      }
      return actual.spawn(...args);
    }) as typeof actual.spawn,
  };
});

const tmp = useTempDirs();
const node = (code: string, timeoutMs = 10_000) => ({
  command: process.execPath,
  args: ['-e', code],
  cwd: process.cwd(),
  env: sanitizeAnalyzerEnv(process.env),
  timeoutMs,
});

describe('descendantsOf', () => {
  const row = (pid: number, parentPid: number, created = 100) => ({ pid, parentPid, created });

  it('follows a chain', () => {
    expect(descendantsOf([1], [row(1, 0), row(2, 1), row(3, 2), row(4, 3), row(9, 8)])).toEqual([
      2, 3, 4,
    ]);
  });

  it('finds siblings and their children, breadth first', () => {
    expect(descendantsOf([1], [row(1, 0), row(2, 1), row(3, 1), row(4, 2), row(5, 3)])).toEqual([
      2, 3, 4, 5,
    ]);
  });

  it('serves several roots and never returns a root', () => {
    expect(
      descendantsOf(
        [1, 10],
        [row(1, 0), row(10, 0), row(2, 1), row(11, 10), row(12, 11), row(1, 12)],
      ),
    ).toEqual([2, 11, 12]);
  });

  it('survives a cycle', () => {
    expect(descendantsOf([1], [row(1, 0), row(2, 1), row(3, 2), row(2, 3)])).toEqual([2, 3]);
  });

  it('ignores a pid that is its own parent', () => {
    expect(descendantsOf([1], [row(1, 0), row(2, 1), row(2, 2), row(5, 5)])).toEqual([2]);
  });

  it('does not find an orphan whose parent is gone', () => {
    expect(descendantsOf([1], [row(1, 0), row(2, 1), row(7, 99)])).toEqual([2]);
  });

  it('skips a stale process that only carries a root pid as its parent', () => {
    // 7 is older than root 1, so its parent pid 1 belonged to someone else; 8 hangs under 7.
    const table = [row(1, 0, 500), row(7, 1, 400), row(8, 7, 600), row(2, 1, 550)];
    expect(descendantsOf([1], table)).toEqual([2]);
  });

  it('counts a process created at the same time as its parent', () => {
    expect(descendantsOf([1], [row(1, 0, 500), row(2, 1, 500), row(3, 2, 500)])).toEqual([2, 3]);
  });

  it('skips a process whose creation time is unknown, and what hangs under it', () => {
    const table = [row(1, 0, 500), row(2, 1, Number.NaN), row(3, 2, 600), row(4, 1, 600)];
    expect(descendantsOf([1], table)).toEqual([4]);
  });

  it('finds nothing under a root missing from the snapshot', () => {
    expect(descendantsOf([1], [row(2, 1, 600)])).toEqual([]);
  });

  it('returns nothing for an unknown root', () => {
    expect(descendantsOf([42], [row(2, 1)])).toEqual([]);
  });
});

describe('runProcess', () => {
  it('returns the exit code and output tails', async () => {
    const r = await runProcess(
      node('process.stdout.write("out"); process.stderr.write("err"); process.exit(3)'),
      silentLogger,
    );
    expect(r).toMatchObject({ exitCode: 3, timedOut: false, stdout: 'out', stderr: 'err' });
  });

  it('passes exactly the given environment, never falling back to process.env', async () => {
    const r = await runProcess(
      {
        ...node('process.stdout.write(JSON.stringify(Object.keys(process.env)))'),
        env: { ONLY_VAR: '1' },
      },
      silentLogger,
    );
    // libuv always adds a fixed set of system variables to a Windows child's environment.
    const windowsDefaults = new Set(
      'HOMEDRIVE HOMEPATH LOGONSERVER PATH SYSTEMDRIVE SYSTEMROOT TEMP USERDOMAIN USERNAME USERPROFILE WINDIR'.split(
        ' ',
      ),
    );
    const keys = (JSON.parse(r.stdout) as string[]).filter(
      (k) => process.platform !== 'win32' || !windowsDefaults.has(k.toUpperCase()),
    );
    expect(keys).toEqual(['ONLY_VAR']);
  });

  it('keeps only the last 64 KiB of output', async () => {
    const r = await runProcess(
      node('process.stdout.write("x".repeat(200000) + "END")'),
      silentLogger,
    );
    expect(r.stdout).toHaveLength(64 * 1024);
    expect(r.stdout.endsWith('END')).toBe(true);
  });

  it('keeps up to outputLimitBytes of each stream when the spec asks, from a whole character', async () => {
    const r = await runProcess(
      {
        ...node(
          'process.stdout.write("é".repeat(150000) + "END"); process.stderr.write("x".repeat(70000))',
        ),
        outputLimitBytes: 100_001,
      },
      silentLogger,
    );
    expect(r.stdout).toBe(`${'é'.repeat(49_999)}END`);
    expect(r.stderr).toHaveLength(70_000);
  });

  it('flags output cut at the limit (T15e), exactly: at the limit is not cut, one byte over is', async () => {
    const at = await runProcess(
      { ...node('process.stdout.write("x".repeat(1000))'), outputLimitBytes: 1000 },
      silentLogger,
    );
    expect(at.truncated).toBe(false);
    const over = await runProcess(
      { ...node('process.stdout.write("x".repeat(1001))'), outputLimitBytes: 1000 },
      silentLogger,
    );
    expect(over.truncated).toBe(true);
    const errOver = await runProcess(
      { ...node('process.stderr.write("x".repeat(70000))') },
      silentLogger,
    );
    expect(errOver.truncated).toBe(true);
    const small = await runProcess(node('process.stdout.write("x")'), silentLogger);
    expect(small.truncated).toBe(false);
  });

  it('reports a command that cannot be started', async () => {
    const r = await runProcess(
      {
        command: path.join(tmp(), 'no-such-tool'),
        args: [],
        cwd: process.cwd(),
        env: {},
        timeoutMs: 5_000,
      },
      silentLogger,
    );
    expect(r.exitCode).toBeNull();
    expect(r.spawnError).toBeDefined();
  });

  it(
    'kills a hanging process and the children it started when the timeout expires',
    { timeout: 40_000 },
    async () => {
      const marker = path.join(tmp(), 'grandchild-survived');
      const started = path.join(tmp(), 'grandchild-started');
      // The grandchild announces itself, then would write the marker 15 s later. The timeout
      // (6 s) is far past the grandchild's start, which the test checks before the kill happens,
      // and the kill comes before the marker is due even when the sweep takes its whole 5 s.
      const grandchild = `require('fs').writeFileSync(${JSON.stringify(started)}, 'up'); setTimeout(() => require('fs').writeFileSync(${JSON.stringify(marker)}, 'alive'), 15000)`;
      const promise = runProcess(
        node(
          `require('child_process').spawn(process.execPath, ['-e', ${JSON.stringify(grandchild)}], { stdio: 'ignore' }); setInterval(() => {}, 1000)`,
          6_000,
        ),
        silentLogger,
      );
      const deadline = Date.now() + 5_000;
      while (!existsSync(started) && Date.now() < deadline) await sleep(20);
      expect(existsSync(started)).toBe(true); // before the timeout can fire
      const markerDue = Date.now() + 15_000;
      const r = await promise;
      expect(r.timedOut).toBe(true);
      // Look only once the marker would have been written, so a survivor cannot be missed.
      await sleep(Math.max(0, markerDue + 1_500 - Date.now()));
      expect(existsSync(marker)).toBe(false);
    },
  );

  it(
    'kills the process tree when the signal aborts, without a process-table sweep',
    { timeout: 40_000 },
    async () => {
      const marker = path.join(tmp(), 'grandchild-survived-abort');
      const started = path.join(tmp(), 'grandchild-started-abort');
      const grandchild = `require('fs').writeFileSync(${JSON.stringify(started)}, 'up'); setTimeout(() => require('fs').writeFileSync(${JSON.stringify(marker)}, 'alive'), 8000)`;
      const controller = new AbortController();
      const promise = runProcess(
        {
          ...node(
            `require('child_process').spawn(process.execPath, ['-e', ${JSON.stringify(grandchild)}], { stdio: 'ignore' }); setInterval(() => {}, 1000)`,
            30_000,
          ),
          signal: controller.signal,
        },
        silentLogger,
      );
      const deadline = Date.now() + 5_000;
      while (!existsSync(started) && Date.now() < deadline) await sleep(20);
      expect(existsSync(started)).toBe(true);
      const markerDue = Date.now() + 8_000;
      const aborted = performance.now();
      controller.abort();
      const r = await promise;
      expect(performance.now() - aborted).toBeLessThan(5_000);
      expect(r.cancelled).toBe(true);
      expect(r.timedOut).toBe(false);
      await sleep(Math.max(0, markerDue + 1_500 - Date.now()));
      expect(existsSync(marker)).toBe(false);
    },
  );

  it('starts no process for a signal that is already aborted', async () => {
    const marker = path.join(tmp(), 'never-started');
    const r = await runProcess(
      {
        ...node(`require('fs').writeFileSync(${JSON.stringify(marker)}, 'x')`),
        signal: AbortSignal.abort(),
      },
      silentLogger,
    );
    expect(r.cancelled).toBe(true);
    expect(r.exitCode).toBeNull();
    await sleep(300);
    expect(existsSync(marker)).toBe(false);
  });

  it(
    'killActiveProcesses kills every currently tracked process tree (fix-round finding 10)',
    { timeout: 60_000 },
    async () => {
      const marker = path.join(tmp(), 'grandchild-survived-2');
      const ready = path.join(tmp(), 'grandchild-pid');
      // The grandchild announces its pid once it runs, then would write the marker 5 s later.
      const grandchild = `require('fs').writeFileSync(${JSON.stringify(ready)}, String(process.pid)); setTimeout(() => require('fs').writeFileSync(${JSON.stringify(marker)}, 'alive'), 5000)`;
      const promise = runProcess(
        node(
          `require('child_process').spawn(process.execPath, ['-e', ${JSON.stringify(grandchild)}], { stdio: 'ignore' }); setInterval(() => {}, 1000)`,
          30_000,
        ),
        silentLogger,
      );
      // Under load a fixed delay may end before the grandchild exists (or while it is being
      // spawned), so wait until it has announced itself, up to a deadline.
      const deadline = Date.now() + 20_000;
      while (!existsSync(ready) && Date.now() < deadline) await sleep(20);
      expect(existsSync(ready)).toBe(true);
      const pid = Number(readFileSync(ready, 'utf8'));
      killActiveProcesses();
      const r = await promise;
      expect(r.timedOut).toBe(false); // killed directly, not by its own timeout
      // The grandchild must be gone: poll for it instead of sleeping past its timer, then the
      // marker can no longer appear.
      const alive = (): boolean => {
        try {
          process.kill(pid, 0);
          return true;
        } catch {
          return false;
        }
      };
      const gone = Date.now() + 10_000;
      while (alive() && Date.now() < gone) await sleep(50);
      expect(alive()).toBe(false);
      expect(existsSync(marker)).toBe(false);
    },
  );
});

describe('runProcess stdoutFile', () => {
  it('writes the whole of stdout to the file and keeps only the tail in the result', async () => {
    const file = path.join(tmp(), 'out.txt');
    const r = await runProcess(
      {
        ...node("process.stdout.write('a'.repeat(200 * 1024) + 'END')"),
        stdoutFile: file,
      },
      silentLogger,
    );
    expect(r.exitCode).toBe(0);
    expect(r.truncated).toBe(true);
    expect(r.stdout.length).toBe(64 * 1024);
    const written = readFileSync(file, 'utf8');
    expect(written.length).toBe(200 * 1024 + 3);
    expect(written.endsWith('aEND')).toBe(true);
    expect(r.stdoutFileIncomplete).toBeUndefined();
  });

  it('leaves an empty file when the process prints nothing', async () => {
    const file = path.join(tmp(), 'out.txt');
    await runProcess({ ...node('0'), stdoutFile: file }, silentLogger);
    expect(statSync(file).size).toBe(0);
  });

  it('stops one byte past the bound so a reader can tell an output over it', async () => {
    const file = path.join(tmp(), 'out.txt');
    const r = await runProcess(
      {
        ...node("process.stdout.write('a'.repeat(3000))"),
        stdoutFile: file,
        stdoutFileLimitBytes: 1000,
      },
      silentLogger,
    );
    expect(r.exitCode).toBe(0);
    expect(r.stdoutFileIncomplete).toBeUndefined();
    expect(statSync(file).size).toBe(1001);
  });

  it('marks the file incomplete at once when it cannot be written, even for large output', async () => {
    const file = path.join(tmp(), 'missing', 'out.txt');
    const big = "process.stdout.write('a'.repeat(4 * 1024 * 1024))";
    const r = await runProcess({ ...node(big, 4000), stdoutFile: file }, silentLogger);
    expect(r).toMatchObject({ exitCode: 0, timedOut: false, stdoutFileIncomplete: true });
    expect(r.durationMs).toBeLessThan(3500);
    const small = await runProcess(
      { ...node("process.stdout.write('a')"), stdoutFile: file },
      silentLogger,
    );
    expect(small).toMatchObject({ exitCode: 0, stdoutFileIncomplete: true });
  });

  it('marks the file incomplete when stdout had not ended after the exit grace period', async () => {
    const file = path.join(tmp(), 'out.txt');
    // A grandchild keeps the pipe open past the 1 s grace after its parent exits.
    const code =
      "require('node:child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 3000)'], { stdio: 'inherit', detached: true }).unref(); process.stdout.write('x')";
    const r = await runProcess({ ...node(code), stdoutFile: file }, silentLogger);
    expect(r).toMatchObject({ exitCode: 0, timedOut: false, stdoutFileIncomplete: true });
  });
});

describe('a program Windows blocks', () => {
  afterEach(() => {
    blocked.on = false;
    vi.useRealTimers();
  });

  it('a synchronous spawn throw resolves', async () => {
    blocked.on = true;
    await expect(runProcess(node('0'), silentLogger)).resolves.toMatchObject({
      exitCode: null,
      timedOut: false,
      spawnError: 'EUNKNOWN: unknown error, uv_spawn',
      spawnErrorCode: 'EUNKNOWN',
    });
  });

  it('closes the stdout file of a start that throws', async () => {
    blocked.on = true;
    streams.length = 0;
    const stdoutFile = path.join(tmp('qualor-blocked-out-'), 'out.txt');
    await expect(runProcess({ ...node('0'), stdoutFile }, silentLogger)).resolves.toMatchObject({
      spawnErrorCode: 'EUNKNOWN',
    });
    expect(streams).toHaveLength(1);
    await sleep(100);
    expect(streams[0]?.writableEnded).toBe(true);
    expect(streams[0]?.closed).toBe(true);
  });

  it('leaves no timer behind', async () => {
    vi.useFakeTimers();
    blocked.on = true;
    await runProcess(node('0'), silentLogger);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('blockedByPolicy needs Windows, an UNKNOWN code and an existing program', () => {
    const exe = 'C:\\x\\ast-grep.exe';
    expect(blockedByPolicy('UNKNOWN', exe, 'win32', () => true)).toBe(true);
    expect(blockedByPolicy('EUNKNOWN', exe, 'win32', () => true)).toBe(true);
    expect(blockedByPolicy('ENOENT', exe, 'win32', () => true)).toBe(false);
    expect(blockedByPolicy('UNKNOWN', exe, 'linux', () => true)).toBe(false);
    expect(blockedByPolicy('UNKNOWN', exe, 'win32', () => false)).toBe(false);
  });

  it('blockedChildOutput reads WinError 4551 on Windows only', () => {
    const stderr =
      'Traceback (most recent call last):\n  File "entrypoint.py", line 177\nOSError: [WinError 4551] An Application Control policy has blocked this file\n';
    expect(blockedChildOutput(stderr, 'win32')).toBe(true);
    expect(blockedChildOutput('An Application Control policy has blocked this file', 'win32')).toBe(
      true,
    );
    expect(blockedChildOutput(stderr, 'linux')).toBe(false);
    expect(blockedChildOutput('error: no such rule\n', 'win32')).toBe(false);
    expect(blockedChildOutput('', 'win32')).toBe(false);
  });

  it('names the program in blockedReason', () => {
    const reason = blockedReason('C:\\e\\ast-grep.exe');
    expect(reason).toBe(
      'Windows blocked ast-grep.exe (Smart App Control or an application control policy)',
    );
    expect(isBlockedReason(reason)).toBe(true);
    expect(isBlockedReason('could not start')).toBe(false);
  });
});
