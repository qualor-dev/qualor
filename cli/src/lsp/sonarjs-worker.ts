import { spawn, type ChildProcess } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import type { Logger } from '../log';
import { confineAnalyzerEnv, sanitizeAnalyzerEnv } from '../analyzers/env';
import { killTreeAsync } from '../analyzers/process';
import { SONARJS_VERSION } from '../analyzers/sonarjs';
import type { Analyzer, AnalyzerContext, Preparation } from '../analyzers/types';

/** Reported once a worker has exited three times within five minutes, until the LSP restarts. */
export const SONARJS_STOPPING = 'the sonarjs worker keeps stopping';
export const SONARJS_REQUEST_TIMEOUT_MS = 60_000;

const READY_TIMEOUT_MS = 30_000;
const BACKOFF_MS: readonly number[] = [1_000, 5_000];
const CRASH_WINDOW_MS = 5 * 60_000;
const MAX_CRASHES = 3;
/** The longest answer line the client accepts (one SARIF result list for one file). */
const MAX_LINE_BYTES = 16 * 1024 * 1024;

/** tools/analyzers/sonarjs/worker.mjs: one request per stdin line. */
export interface WorkerRequest {
  id: number;
  /** The workspace folder. */
  root: string;
  /** The file's real absolute path inside `root`. */
  filePath: string;
  /** The buffer to lint in place of the disk text. */
  text: string;
  typeChecking: boolean;
}

/** One answer per stdout line, after the `{"ready":true,"sonarjs":"…"}` line. */
export type WorkerAnswer =
  | { id: number; ok: true; typed: boolean; results: unknown[]; rules: unknown[] }
  | { id: number; ok: false; error: 'path-refused' | 'too-large' | 'lint-failed' };

export type WorkerOutcome = WorkerAnswer | { stopped: string };

export interface SonarjsWorkerOptions {
  node: string;
  script: string;
  env: Readonly<Record<string, string | undefined>>;
  log: Logger;
  /** The LSP's current workspace folder roots: the worker's search paths are confined away from all of them. */
  roots: () => readonly string[];
  /** Test injections. */
  requestTimeoutMs?: number;
  readyTimeoutMs?: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

interface Pending {
  id: number;
  settle: (outcome: WorkerOutcome) => void;
}

interface Live {
  child: ChildProcess;
  chunks: Buffer[];
  bytes: number;
  ready: boolean;
  onReady?: () => void;
  pending?: Pending;
  done: Promise<void>;
  /** The client decided to kill it: nothing it says is accepted any more. */
  killed: boolean;
  /** The process could not be spawned (no pid). */
  spawnFailed: boolean;
  exited: boolean;
}

const abortedOutcome = (): WorkerOutcome => ({ stopped: 'cancelled' });

function childEnv(
  base: Readonly<Record<string, string | undefined>>,
  requestRoot: string,
  roots: readonly string[],
): Record<string, string> {
  const others = [...new Set(roots)].filter((r) => r !== requestRoot);
  const confined = confineAnalyzerEnv(sanitizeAnalyzerEnv(base), requestRoot, others);
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(confined)) {
    const name = process.platform === 'win32' ? key.toUpperCase() : key;
    if (name !== 'NODE_OPTIONS' && name !== 'NODE_PATH') env[key] = value;
  }
  env['ELECTRON_RUN_AS_NODE'] = '1';
  return env;
}

/** The warm sonarjs worker process of `qualor lsp`: started on the first request, one request at a time. */
export class SonarjsWorker {
  private live: Live | undefined;
  /** The most recent worker, also while it is being killed: a new one starts after it has exited. */
  private last: Live | undefined;
  private tail: Promise<unknown> = Promise.resolve();
  private crashes: number[] = [];
  private gaveUp = false;
  /** Roots whose typed lint stopped the worker: linted without type information from then on. */
  private readonly untyped = new Set<string>();
  private disposed = false;
  private nextId = 1;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(private readonly o: SonarjsWorkerOptions) {
    this.now = o.now ?? Date.now;
    this.sleep = o.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  }

  lint(req: Omit<WorkerRequest, 'id'>, signal?: AbortSignal): Promise<WorkerOutcome> {
    const exchange = this.tail.then(() => this.exchange(req, signal));
    this.tail = exchange.catch(() => undefined);
    // The caller sees an abort at once; the exchange keeps its place in the queue until the
    // worker has answered (its answer is then dropped).
    if (signal === undefined) return exchange;
    return new Promise<WorkerOutcome>((resolve, reject) => {
      const onAbort = () => resolve(abortedOutcome());
      if (signal.aborted) onAbort();
      else signal.addEventListener('abort', onAbort, { once: true });
      exchange.then(resolve, reject).finally(() => signal.removeEventListener('abort', onAbort));
    });
  }

  async dispose(): Promise<void> {
    this.disposed = true;
    const live = this.live ?? this.last;
    this.live = undefined;
    if (live === undefined) return;
    live.pending?.settle({ stopped: 'the sonarjs worker was shut down' });
    if (!live.exited) {
      live.killed = true;
      await killTreeAsync(live.child.pid);
    }
    await live.done;
  }

  private async exchange(
    req: Omit<WorkerRequest, 'id'>,
    signal: AbortSignal | undefined,
  ): Promise<WorkerOutcome> {
    if (signal?.aborted) return abortedOutcome();
    if (this.disposed) return { stopped: 'the sonarjs worker was shut down' };
    if (this.gaveUp) return { stopped: SONARJS_STOPPING };
    if (this.live === undefined) {
      const notStarted = await this.startWorker(req.root, signal);
      if (notStarted !== null) return notStarted;
    }
    const live = this.live;
    if (live === undefined)
      return { stopped: this.gaveUp ? SONARJS_STOPPING : 'the sonarjs worker stopped' };
    const sent = this.untyped.has(req.root) ? { ...req, typeChecking: false } : req;
    const outcome = await this.send(live, { ...sent, id: this.nextId++ });
    if ('stopped' in outcome && sent.typeChecking && !this.disposed) this.dropTypes(req.root);
    return outcome;
  }

  /** Starts a worker after the backoff; null when it is up, else the outcome that ends the exchange. */
  private async startWorker(
    root: string,
    signal: AbortSignal | undefined,
  ): Promise<WorkerOutcome | null> {
    await this.last?.done; // a killed worker has exited before the next one starts
    await this.backoff();
    if (signal?.aborted) return abortedOutcome();
    if (this.disposed) return { stopped: 'the sonarjs worker was shut down' };
    const started = await this.start(root);
    if (started !== null) return started;
    return signal?.aborted ? abortedOutcome() : null;
  }

  /** A typed lint killed or lost the worker: the folder is checked untyped from now on. */
  private dropTypes(root: string): void {
    if (this.untyped.has(root)) return;
    this.untyped.add(root);
    this.o.log.warn(
      `the sonarjs worker stopped while checking ${root} with type information; the editor checks that folder without type information until the language server restarts (analyzers.sonarjs.typeChecking: false in qualor.yml turns it off for good)`,
    );
  }

  private async backoff(): Promise<void> {
    const t = this.now();
    this.crashes = this.crashes.filter((c) => t - c < CRASH_WINDOW_MS);
    const last = this.crashes.at(-1);
    if (last === undefined) return;
    const wait = (BACKOFF_MS[this.crashes.length - 1] ?? 5_000) - (t - last);
    if (wait > 0) await this.sleep(wait);
  }

  /** Spawns the worker and waits for `ready`; null when it is up, else the stopped outcome. */
  private async start(requestRoot: string): Promise<WorkerOutcome | null> {
    const { o } = this;
    const env = childEnv(o.env, requestRoot, o.roots());
    let child: ChildProcess;
    try {
      child = spawn(o.node, ['--max-old-space-size=4096', o.script], {
        cwd: path.dirname(o.script),
        env,
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
        detached: process.platform !== 'win32',
      });
    } catch (err) {
      o.log.debug(`sonarjs worker: spawn failed: ${String(err)}`);
      this.recordCrash();
      return { stopped: 'the sonarjs worker could not start' };
    }
    let markExited!: () => void;
    const live: Live = {
      child,
      chunks: [],
      bytes: 0,
      ready: false,
      exited: false,
      killed: false,
      spawnFailed: false,
      done: new Promise<void>((r) => (markExited = r)),
    };
    this.live = live;
    this.last = live;
    child.stderr?.on('data', (d: Buffer) =>
      o.log.debug(`sonarjs worker: ${d.toString().trimEnd()}`),
    );
    child.stdin?.on('error', () => undefined);
    child.stdout?.on('data', (d: Buffer) => this.onData(live, d));
    // 'close', not 'exit': a failed spawn emits only 'error' and 'close', and stdout is drained by then.
    const finish = () => {
      if (live.exited) return;
      live.exited = true;
      markExited();
      if (this.live === live) {
        this.live = undefined;
        if (!this.disposed) this.recordCrash();
      }
      live.pending?.settle({ stopped: 'the sonarjs worker stopped' });
      live.onReady?.();
    };
    child.on('error', (err) => {
      o.log.debug(`sonarjs worker: ${String(err)}`);
      if (child.pid === undefined) {
        live.spawnFailed = true;
        finish();
      }
    });
    child.on('close', finish);
    const timeoutMs = o.readyTimeoutMs ?? READY_TIMEOUT_MS;
    let timer: NodeJS.Timeout | undefined;
    await new Promise<void>((resolve) => {
      if (live.ready || live.exited) return resolve();
      live.onReady = resolve;
      timer = setTimeout(resolve, timeoutMs);
    });
    clearTimeout(timer);
    if (live.ready) return null;
    if (!live.exited) this.kill(live);
    await live.done;
    if (this.gaveUp) return { stopped: SONARJS_STOPPING };
    return {
      stopped: live.spawnFailed
        ? 'the sonarjs worker could not start'
        : 'the sonarjs worker did not start',
    };
  }

  private send(live: Live, req: WorkerRequest): Promise<WorkerOutcome> {
    return new Promise<WorkerOutcome>((resolve) => {
      const timer = setTimeout(() => {
        this.kill(live);
        done({ stopped: 'the sonarjs worker did not answer within 60 s' });
      }, this.o.requestTimeoutMs ?? SONARJS_REQUEST_TIMEOUT_MS);
      const done = (outcome: WorkerOutcome) => {
        clearTimeout(timer);
        if (live.pending?.id === req.id) live.pending = undefined;
        resolve(outcome);
      };
      live.pending = { id: req.id, settle: done };
      live.child.stdin?.write(`${JSON.stringify(req)}\n`, (err) => {
        if (err) done({ stopped: 'the sonarjs worker stopped' });
      });
    });
  }

  /** Kills a worker the client no longer trusts; its exit is recorded as a crash. */
  private kill(live: Live): void {
    if (live.exited || live.killed) return;
    live.killed = true;
    // Detached at once, so the next request starts a new worker instead of reusing this one.
    if (this.live === live) {
      this.live = undefined;
      if (!this.disposed) this.recordCrash();
    }
    void killTreeAsync(live.child.pid);
  }

  private recordCrash(): void {
    const t = this.now();
    this.crashes = [...this.crashes.filter((c) => t - c < CRASH_WINDOW_MS), t];
    if (this.crashes.length >= MAX_CRASHES) this.gaveUp = true;
  }

  private onData(live: Live, data: Buffer): void {
    if (live.killed) return;
    let rest = data;
    for (;;) {
      const nl = rest.indexOf(0x0a);
      if (nl === -1) {
        live.chunks.push(rest);
        live.bytes += rest.length;
        if (live.bytes > MAX_LINE_BYTES) {
          this.o.log.debug('sonarjs worker: an answer line over 16 MiB');
          live.chunks = [];
          live.bytes = 0;
          this.kill(live);
        }
        return;
      }
      live.chunks.push(rest.subarray(0, nl));
      const line = Buffer.concat(live.chunks).toString('utf8').trim();
      live.chunks = [];
      live.bytes = 0;
      rest = rest.subarray(nl + 1);
      if (!this.onLine(live, line)) return;
    }
  }

  /** False once the line made the client kill the worker. */
  private onLine(live: Live, line: string): boolean {
    if (line === '') return true;
    let value: unknown;
    try {
      value = JSON.parse(line);
    } catch {
      this.o.log.debug('sonarjs worker: a stdout line that is not JSON');
      this.kill(live);
      return false;
    }
    const obj = value as Record<string, unknown> | null;
    if (obj === null || typeof obj !== 'object') {
      this.kill(live);
      return false;
    }
    if (!live.ready) {
      if (obj['ready'] === true) {
        live.ready = true;
        live.onReady?.();
        return true;
      }
      this.kill(live);
      return false;
    }
    if (live.killed) return false;
    if (live.pending !== undefined && obj['id'] === live.pending.id) {
      live.pending.settle(obj as unknown as WorkerAnswer);
    }
    return true;
  }
}

const SKIP_TEXTS = {
  'path-refused': 'sonarjs does not check this file',
  'too-large': 'the file is larger than 1 MiB, which the editor does not analyse',
  'lint-failed': 'sonarjs could not check this file',
} as const;

/**
 * An Analyzer with id 'sonarjs' whose prepare lints the run's one in-scope JS/TS file through
 * `worker`. `qualor lsp` analyses a private mirror of the buffer, so the worker is told the real
 * workspace file (`target`) and given the mirror's bytes as the text.
 */
export function createWarmSonarjsAnalyzer(
  worker: SonarjsWorker,
  target: { root: string; relPath: string },
  signal?: AbortSignal,
): Analyzer {
  async function prepare(ctx: AnalyzerContext): Promise<Preparation> {
    const file = ctx.files.find(
      (f) =>
        f.path === target.relPath && (f.language === 'javascript' || f.language === 'typescript'),
    );
    if (file === undefined) return { skip: 'no JavaScript or TypeScript file in scope' };
    signal?.throwIfAborted();
    const answer = await worker.lint(
      {
        root: target.root,
        filePath: path.join(target.root, ...target.relPath.split('/')),
        text: readFileSync(file.absPath, 'utf8'),
        typeChecking: ctx.config.analyzers.sonarjs.typeChecking !== false,
      },
      signal,
    );
    signal?.throwIfAborted();
    if ('stopped' in answer) return { unavailable: answer.stopped };
    if (!answer.ok) return { skip: SKIP_TEXTS[answer.error] ?? SKIP_TEXTS['lint-failed'] };
    return {
      collected: {
        sarif: {
          version: '2.1.0',
          $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
          runs: [
            {
              tool: {
                driver: {
                  name: 'eslint-plugin-sonarjs',
                  version: SONARJS_VERSION,
                  informationUri: 'https://github.com/SonarSource/SonarJS',
                  rules: answer.rules,
                },
              },
              results: answer.results,
            },
          ],
        },
        version: SONARJS_VERSION,
      },
    };
  }
  return {
    id: 'sonarjs',
    languages: ['typescript', 'javascript'],
    ruleLanguages: ['typescript', 'javascript'],
    prepare,
  };
}
