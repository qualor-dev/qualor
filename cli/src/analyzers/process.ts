import { spawn, spawnSync, type ChildProcessByStdio } from 'node:child_process';
import type { Readable } from 'node:stream';
import { createWriteStream, existsSync, type WriteStream } from 'node:fs';
import path from 'node:path';
import type { Logger } from '../log';

export interface ProcessSpec {
  command: string;
  args: readonly string[];
  cwd: string;
  /**
   * The complete child environment. Required, so no caller can fall back to `process.env` (and
   * hand an analyzer the server token) by omission: build it with `sanitizeAnalyzerEnv`.
   */
  env: Readonly<Record<string, string>>;
  timeoutMs: number;
  /** How much of the end of each stream to keep (64 KiB unless given; ruling T12j). */
  outputLimitBytes?: number;
  /** Aborted: the process tree is killed with `killTreeAsync`; nothing is spawned if already aborted. */
  signal?: AbortSignal;
  /**
   * The file stdout is written to, whole up to `MAX_STDOUT_FILE_BYTES` plus one byte (so a reader
   * can tell an output over the bound from one that fits). The tail kept for logs is unchanged.
   */
  stdoutFile?: string;
  /** The bound of `stdoutFile` (default `MAX_STDOUT_FILE_BYTES`); for tests of the bound. */
  stdoutFileLimitBytes?: number;
}

export interface ProcessResult {
  exitCode: number | null;
  timedOut: boolean;
  /** The `signal` aborted (before or during the run). */
  cancelled?: boolean;
  durationMs: number;
  /** The end of each stream: the last 64 KiB unless `outputLimitBytes` says (config.md §6). */
  stdout: string;
  stderr: string;
  /** Whether either stream was longer than its limit, so its text is only the end (T15e). */
  truncated?: boolean;
  /**
   * `stdoutFile` is short: a write to it failed, or stdout had not ended when the result was taken
   * (a grandchild held the pipe, or the process was killed). The file must not be trusted.
   */
  stdoutFileIncomplete?: boolean;
  spawnError?: string;
  /** The underlying `NodeJS.ErrnoException.code`, e.g. `'ENOENT'` (fix-round-2 finding 5). */
  spawnErrorCode?: string;
}

const TAIL_BYTES = 64 * 1024;

/** The most a SARIF file or a `stdoutFile` may hold (ruling C10): larger JSON risks V8's string limit. */
export const MAX_STDOUT_FILE_BYTES = 256 * 1024 * 1024;

/** The last `limit` bytes of a stream, kept as it comes, decoded from a whole character. */
class Tail {
  private chunks: Buffer[] = [];
  private size = 0;
  /** Every byte seen, to tell a stream that was cut from one that just fits. */
  private total = 0;
  constructor(private readonly limit: number) {}

  add(chunk: Buffer): void {
    this.chunks.push(chunk);
    this.size += chunk.length;
    this.total += chunk.length;
    if (this.size > this.limit * 2) this.trim();
  }

  private trim(): void {
    const all = Buffer.concat(this.chunks);
    const kept = all.subarray(Math.max(0, all.length - this.limit));
    this.chunks = [kept];
    this.size = kept.length;
  }

  get cut(): boolean {
    return this.total > this.limit;
  }

  text(): string {
    this.trim();
    const bytes = this.chunks[0] ?? Buffer.alloc(0);
    let start = 0;
    // A continuation byte (10xxxxxx) at the cut is the inside of a character.
    if (this.size === this.limit) {
      while (start < bytes.length && ((bytes[start] ?? 0) & 0xc0) === 0x80) start++;
    }
    return bytes.subarray(start).toString('utf8');
  }
}
/** After 'exit', wait this long for the pipes to close (a grandchild may still hold them). */
const CLOSE_GRACE_MS = 1_000;

/** Fix-round finding 8: an absolute path, not a bare command resolved through PATH. */
function taskkillPath(): string {
  return path.join(process.env['SystemRoot'] ?? 'C:\\Windows', 'System32', 'taskkill.exe');
}

export interface ProcessRow {
  pid: number;
  parentPid: number;
  /** Creation time in ms; NaN when it could not be read. */
  created: number;
}

/**
 * Every process below the given roots in a process table, breadth first. The roots themselves are
 * not returned. A pid met twice (a cycle, a pid reused as its own parent) is visited once.
 * `ParentProcessId` is not updated when a parent exits, so it can name a pid that a root got
 * later: a process counts only when it was created no earlier than its parent, and one whose
 * time (or its parent's) is unknown does not count.
 */
export function descendantsOf(roots: readonly number[], table: readonly ProcessRow[]): number[] {
  const children = new Map<number, number[]>();
  const created = new Map<number, number>();
  for (const row of table) {
    created.set(row.pid, row.created);
    if (row.pid === row.parentPid) continue;
    const list = children.get(row.parentPid);
    if (list === undefined) children.set(row.parentPid, [row.pid]);
    else list.push(row.pid);
  }
  const seen = new Set<number>(roots);
  const found: number[] = [];
  const queue = [...roots];
  // The iterator also visits the children pushed while it runs: a breadth-first walk.
  for (const parent of queue) {
    const parentCreated = created.get(parent) ?? Number.NaN;
    for (const child of children.get(parent) ?? []) {
      if (seen.has(child)) continue;
      const childCreated = created.get(child) ?? Number.NaN;
      const afterParent = childCreated >= parentCreated; // false for NaN too
      if (!afterParent) continue;
      seen.add(child);
      found.push(child);
      queue.push(child);
    }
  }
  return found;
}

const SWEEP_TIMEOUT_MS = 5_000;
const KILL_BATCH = 50;

/** Windows PowerShell 5.1 ships with Windows; `wmic` does not on current releases. */
function powershellPath(): string {
  return path.join(
    process.env['SystemRoot'] ?? 'C:\\Windows',
    'System32',
    'WindowsPowerShell',
    'v1.0',
    'powershell.exe',
  );
}

/**
 * The pids below the roots, read from one process-table snapshot. `taskkill /T` misses a child
 * that was started after its snapshot or whose parent has gone, so the descendants are found
 * first. Any failure (no PowerShell, a policy, a timeout) gives an empty list.
 */
function sweepDescendants(roots: readonly number[]): number[] {
  try {
    const r = spawnSync(
      powershellPath(),
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        'Get-CimInstance Win32_Process | ForEach-Object { "$($_.ProcessId) $($_.ParentProcessId) $(if ($_.CreationDate) { ([DateTimeOffset]$_.CreationDate).ToUnixTimeMilliseconds() })" }',
      ],
      {
        encoding: 'utf8',
        timeout: SWEEP_TIMEOUT_MS,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'ignore'],
      },
    );
    if (r.status !== 0 || typeof r.stdout !== 'string') return [];
    const table: ProcessRow[] = [];
    for (const line of r.stdout.split(/\r?\n/)) {
      const m = /^(\d+) (\d+)(?: (\d+))?$/.exec(line.trim());
      if (m !== null)
        table.push({
          pid: Number(m[1]),
          parentPid: Number(m[2]),
          created: m[3] === undefined ? Number.NaN : Number(m[3]),
        });
    }
    return descendantsOf(roots, table);
  } catch {
    return [];
  }
}

function killWindowsTrees(roots: readonly number[]): void {
  const taskkill = taskkillPath();
  // A pid reused between the snapshot and the kill is not covered; the window is milliseconds.
  const options = { stdio: 'ignore', windowsHide: true } as const;
  // Descendants first, by pid found under the roots; then today's tree kill for the roots.
  const descendants = sweepDescendants(roots);
  for (let i = 0; i < descendants.length; i += KILL_BATCH) {
    const args = descendants.slice(i, i + KILL_BATCH).flatMap((pid) => ['/pid', String(pid)]);
    spawnSync(taskkill, [...args, '/F'], options);
  }
  for (const pid of roots) spawnSync(taskkill, ['/pid', String(pid), '/T', '/F'], options);
}

function killPosixTree(pid: number): void {
  try {
    process.kill(-pid, 'SIGKILL'); // the child leads its own process group (detached: true)
  } catch {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // already gone
    }
  }
}

/** Kills several processes and everything they started (one process-table sweep on Windows). */
export function killTrees(pids: readonly number[]): void {
  if (pids.length === 0) return;
  if (process.platform === 'win32') killWindowsTrees(pids);
  else for (const pid of pids) killPosixTree(pid);
}

/**
 * Kills a process and everything it started without blocking the event loop: `taskkill /T /F`
 * spawned asynchronously on Windows (no process-table sweep), the process group elsewhere.
 * Resolves once the kill command has finished; never rejects.
 */
export function killTreeAsync(pid: number | undefined): Promise<void> {
  if (pid === undefined) return Promise.resolve();
  if (process.platform !== 'win32') {
    killPosixTree(pid);
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    try {
      const k = spawn(taskkillPath(), ['/pid', String(pid), '/T', '/F'], {
        stdio: 'ignore',
        windowsHide: true,
      });
      k.on('error', () => resolve());
      k.on('close', () => resolve());
    } catch {
      resolve();
    }
  });
}

/** Kills a process and everything it started (Review Focus 5). */
export function killTree(pid: number | undefined): void {
  if (pid !== undefined) killTrees([pid]);
}

/**
 * Fix-round finding 10: every currently-spawned analyzer process, tracked so `runner.ts`'s
 * SIGINT/SIGTERM handler (installed only for the duration of `runAnalyzers`, fix-round-2 finding
 * 3) can kill each whole tree before the CLI exits. Analyzer children are spawned detached (their
 * own process group) specifically so `killTree` can reach the whole tree, which also means a
 * signal delivered to the CLI's own process group does not reach them on its own — without this,
 * Ctrl+C would leave an orphaned analyzer subtree running.
 */
const activePids = new Set<number>();

/** Kills every currently tracked analyzer process tree. */
export function killActiveProcesses(): void {
  killTrees([...activePids]);
}

/**
 * A stdout file: writes stop once one byte more than the bound is in, which is all a reader needs
 * to tell a too large output from one that fits. After a write error nothing more is written and
 * nothing waits for it (a failed stream never drains); `failed` tells the caller the file is short.
 */
class StdoutFile {
  private readonly stream: WriteStream;
  private written = 0;
  private onDrain: (() => void) | null = null;
  failed = false;
  constructor(
    file: string,
    private readonly limit: number,
  ) {
    this.stream = createWriteStream(file);
    this.stream.on('error', () => {
      this.failed = true;
      this.drained();
    });
    this.stream.on('drain', () => this.drained());
  }

  /** Whether the caller may keep sending (false: wait for `whenDrained`). */
  write(chunk: Buffer): boolean {
    if (this.failed) return true;
    const room = this.limit + 1 - this.written;
    if (room <= 0) return true;
    const part = chunk.length > room ? chunk.subarray(0, room) : chunk;
    this.written += part.length;
    return this.stream.write(part);
  }

  whenDrained(fn: () => void): void {
    this.onDrain = fn;
  }

  private drained(): void {
    const fn = this.onDrain;
    this.onDrain = null;
    fn?.();
  }

  /** Flushes and closes; `fn` runs once, also after an error. */
  end(fn: () => void): void {
    if (this.failed) fn();
    else {
      // The callback gets the error of a write still in flight before 'error' is emitted.
      this.stream.end((err?: Error | null) => {
        if (err) this.failed = true;
        fn();
      });
    }
  }
}

/** The reason an engine program that Windows refuses to start is skipped for. */
export function blockedReason(command: string): string {
  return `Windows blocked ${path.win32.basename(command)} (Smart App Control or an application control policy)`;
}

export function isBlockedReason(reason: string): boolean {
  return reason.startsWith('Windows blocked ');
}

/**
 * The output of a launcher that started but whose own program Windows refused: OpenGrep's
 * opengrep.exe unpacks its core and starts it, and Python reports the refusal as WinError 4551.
 */
export function blockedChildOutput(
  stderr: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  return (
    platform === 'win32' &&
    (stderr.includes('[WinError 4551]') ||
      stderr.includes('An Application Control policy has blocked this file'))
  );
}

/**
 * A spawn failure that means Windows (Smart App Control or an application control policy) refused
 * an existing program: libuv reports it as UNKNOWN (Node) or EUNKNOWN (Bun), not as ENOENT.
 */
export function blockedByPolicy(
  code: string | undefined,
  command: string,
  platform: NodeJS.Platform,
  exists: (p: string) => boolean = existsSync,
): boolean {
  return platform === 'win32' && (code === 'UNKNOWN' || code === 'EUNKNOWN') && exists(command);
}

export function runProcess(spec: ProcessSpec, log: Logger): Promise<ProcessResult> {
  return new Promise((resolve) => {
    const started = performance.now();
    if (spec.signal?.aborted === true) {
      resolve({
        exitCode: null,
        timedOut: false,
        cancelled: true,
        durationMs: 0,
        stdout: '',
        stderr: '',
      });
      return;
    }
    const stdout = new Tail(spec.outputLimitBytes ?? TAIL_BYTES);
    const stderr = new Tail(spec.outputLimitBytes ?? TAIL_BYTES);
    let timedOut = false;
    let cancelled = false;
    let settled = false;
    let exitCode: number | null = null;
    const file =
      spec.stdoutFile === undefined
        ? null
        : new StdoutFile(spec.stdoutFile, spec.stdoutFileLimitBytes ?? MAX_STDOUT_FILE_BYTES);
    let child: ChildProcessByStdio<null, Readable, Readable>;
    try {
      child = spawn(spec.command, [...spec.args], {
        cwd: spec.cwd,
        env: spec.env,
        shell: false,
        windowsHide: true,
        detached: process.platform !== 'win32',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      // Windows can refuse a program (Smart App Control) by throwing at once, with no 'error' event.
      const e = err as NodeJS.ErrnoException;
      log.debug(`${spec.command} did not start: ${e.message}`);
      const result: ProcessResult = {
        exitCode: null,
        timedOut: false,
        durationMs: performance.now() - started,
        stdout: '',
        stderr: '',
        truncated: false,
        spawnError: e.message,
        ...(typeof e.code === 'string' && { spawnErrorCode: e.code }),
      };
      // The stdout file was opened before the spawn: close it, or its handle leaks.
      if (file === null) resolve(result);
      else file.end(() => resolve(result));
      return;
    }
    if (child.pid !== undefined) activePids.add(child.pid);
    const finish = (extra: Partial<ProcessResult> = {}) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      spec.signal?.removeEventListener('abort', onAbort);
      if (child.pid !== undefined) activePids.delete(child.pid);
      const durationMs = performance.now() - started;
      log.debug(`${spec.command} exited ${exitCode ?? 'null'} after ${Math.round(durationMs)} ms`);
      const err = stderr.text();
      if (err !== '') log.debug(err);
      // Read before the file is closed: a stream that ended is complete, one cut short is not.
      const ended = child.stdout.readableEnded;
      const result: ProcessResult = {
        exitCode,
        timedOut,
        ...(cancelled && { cancelled }),
        durationMs,
        stdout: stdout.text(),
        stderr: err,
        truncated: stdout.cut || stderr.cut,
        ...extra,
      };
      // The file is complete before the caller reads it.
      if (file === null) resolve(result);
      else {
        file.end(() =>
          resolve(file.failed || !ended ? { ...result, stdoutFileIncomplete: true } : result),
        );
      }
    };
    const timer = setTimeout(() => {
      timedOut = true;
      killTree(child.pid);
    }, spec.timeoutMs);
    const onAbort = () => {
      cancelled = true;
      void killTreeAsync(child.pid);
    };
    spec.signal?.addEventListener('abort', onAbort, { once: true });
    child.stdout.on('data', (chunk: Buffer) => {
      stdout.add(chunk);
      if (file !== null && !file.write(chunk)) {
        child.stdout.pause();
        file.whenDrained(() => child.stdout.resume());
      }
    });
    child.stderr.on('data', (chunk: Buffer) => stderr.add(chunk));
    child.on('error', (err: NodeJS.ErrnoException) =>
      finish({
        spawnError: err.message,
        ...(err.code !== undefined && { spawnErrorCode: err.code }),
      }),
    );
    child.on('exit', (code) => {
      exitCode = code;
      setTimeout(() => {
        child.stdout.destroy();
        child.stderr.destroy();
        finish();
      }, CLOSE_GRACE_MS).unref();
    });
    child.on('close', (code) => {
      exitCode = code;
      finish();
    });
  });
}
