import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { AnalyzerContext } from '../analyzers/types';
import { createLogger, silentLogger } from '../log';
import {
  createWarmSonarjsAnalyzer,
  SONARJS_STOPPING,
  SonarjsWorker,
  type WorkerOutcome,
} from './sonarjs-worker';

const T = 20_000;
interface Timed {
  start: number;
  end: number;
  text: string;
}
let dir: string;
const workers: SonarjsWorker[] = [];

beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), 'qualor-sonarjs-worker-'));
});

afterEach(async () => {
  await Promise.all(workers.splice(0).map((w) => w.dispose()));
  rmSync(dir, { recursive: true, force: true });
});

/** A fake worker script: `body` runs with `send(obj)`, `onRequest(fn)` and the marker path `MARK`. */
function fake(body: string, readyDelayMs = 0): string {
  const script = path.join(dir, `fake-${Math.random().toString(36).slice(2)}.mjs`);
  const mark = JSON.stringify(path.join(dir, 'marks.log'));
  writeFileSync(
    script,
    `import { appendFileSync } from 'node:fs';
import readline from 'node:readline';
const MARK = ${mark};
const mark = (t) => appendFileSync(MARK, t + '\\n');
const send = (o) => process.stdout.write(JSON.stringify(o) + '\\n');
const ok = (id, extra = {}) => ({ id, ok: true, typed: false, results: [], rules: [], ...extra });
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
mark('start ' + process.pid);
await wait(${readyDelayMs});
send({ ready: true, sonarjs: '2.0.4' });
const rl = readline.createInterface({ input: process.stdin });
const onRequest = async (fn) => { for await (const line of rl) await fn(JSON.parse(line)); };
${body}
`,
  );
  return script;
}

function client(
  script: string,
  extra: Partial<ConstructorParameters<typeof SonarjsWorker>[0]> = {},
): SonarjsWorker {
  const w = new SonarjsWorker({
    node: process.execPath,
    script,
    env: { ...process.env },
    log: silentLogger,
    roots: () => [dir],
    ...extra,
  });
  workers.push(w);
  return w;
}

const REQ = {
  get root() {
    return dir;
  },
  get filePath() {
    return path.join(dir, 'a.js');
  },
  text: 'x',
  typeChecking: false,
};
const marks = () =>
  existsSync(path.join(dir, 'marks.log'))
    ? readFileSync(path.join(dir, 'marks.log'), 'utf8').split('\n').filter(Boolean)
    : [];

describe('SonarjsWorker', () => {
  it('starts lazily and waits for ready', { timeout: T }, async () => {
    const w = client(fake(`await onRequest((r) => send(ok(r.id)));`, 300));
    expect(marks()).toEqual([]);
    const t0 = Date.now();
    const a = await w.lint(REQ);
    expect(a).toMatchObject({ ok: true });
    expect(Date.now() - t0).toBeGreaterThanOrEqual(250);
    await w.lint(REQ);
    expect(marks().filter((m) => m.startsWith('start'))).toHaveLength(1);
  });

  it('queues requests one at a time', { timeout: T }, async () => {
    const w = client(
      fake(`await onRequest(async (r) => {
  const start = Date.now(); await wait(150);
  send(ok(r.id, { results: [{ start, end: Date.now(), text: r.text }] }));
});`),
    );
    const [a, b] = (await Promise.all([
      w.lint({ ...REQ, text: 'a' }),
      w.lint({ ...REQ, text: 'b' }),
    ])) as [Extract<WorkerOutcome, { ok: true }>, Extract<WorkerOutcome, { ok: true }>];
    const ra = a.results[0] as Timed;
    const rb = b.results[0] as Timed;
    expect([ra.text, rb.text]).toEqual(['a', 'b']);
    expect(rb.start).toBeGreaterThanOrEqual(ra.end);
  });

  it('drops the answer of an aborted request', { timeout: T }, async () => {
    const w = client(
      fake(`await onRequest(async (r) => {
  await wait(300);
  send(ok(r.id, { results: [{ text: r.text }] }));
});`),
    );
    const ac = new AbortController();
    const first = w.lint({ ...REQ, text: 'first' }, ac.signal);
    const second = w.lint({ ...REQ, text: 'second' });
    setTimeout(() => ac.abort(), 100);
    expect(await first).toEqual({ stopped: 'cancelled' });
    expect(await second).toMatchObject({ ok: true, results: [{ text: 'second' }] });
  });

  it('never sends an aborted queued request', { timeout: T }, async () => {
    const w = client(
      fake(
        `await onRequest(async (r) => { mark('got ' + r.text); await wait(200); send(ok(r.id)); });`,
      ),
    );
    const ac = new AbortController();
    const first = w.lint({ ...REQ, text: 'first' });
    const queued = w.lint({ ...REQ, text: 'queued' }, ac.signal);
    ac.abort();
    expect(await queued).toEqual({ stopped: 'cancelled' });
    await first;
    await w.lint({ ...REQ, text: 'last' });
    expect(marks().filter((m) => m.startsWith('got'))).toEqual(['got first', 'got last']);
  });

  it('kills a worker that does not answer within the deadline', { timeout: T }, async () => {
    const w = client(fake(`await onRequest(() => new Promise(() => {}));`), {
      requestTimeoutMs: 300,
    });
    expect(await w.lint(REQ)).toEqual({
      stopped: 'the sonarjs worker did not answer within 60 s',
    });
    const pid = Number(marks()[0]?.split(' ')[1]);
    const alive = () => {
      try {
        process.kill(pid, 0);
        return true;
      } catch {
        return false;
      }
    };
    for (let i = 0; i < 50 && alive(); i++) await new Promise((r) => setTimeout(r, 100));
    expect(alive()).toBe(false);
  });

  it('starts a new worker for the request after a deadline kill', { timeout: T }, async () => {
    const w = client(
      fake(`await onRequest(async (r) => {
  const starts = (await import('node:fs')).readFileSync(MARK, 'utf8').split('\\n').filter((l) => l.startsWith('start')).length;
  if (starts === 1) await new Promise(() => {});
  send(ok(r.id, { results: [{ pid: process.pid }] }));
});`),
      { requestTimeoutMs: 400, sleep: async () => undefined },
    );
    const t0 = Date.now();
    expect(await w.lint(REQ)).toEqual({ stopped: 'the sonarjs worker did not answer within 60 s' });
    expect(Date.now() - t0).toBeLessThan(2_000);
    const [b, c] = (await Promise.all([w.lint(REQ), w.lint(REQ)])) as [
      Extract<WorkerOutcome, { ok: true }>,
      Extract<WorkerOutcome, { ok: true }>,
    ];
    const pid = (b.results[0] as { pid: number }).pid;
    expect(pid).not.toBe(Number(marks()[0]?.split(' ')[1]));
    expect((c.results[0] as { pid: number }).pid).toBe(pid);
  });

  it('answers a node that cannot be spawned, and disposes', { timeout: T }, async () => {
    const w = client(fake('await onRequest((r) => send(ok(r.id)));'), {
      node: path.join(dir, 'no-such-node.exe'),
      readyTimeoutMs: 500,
      sleep: async () => undefined,
    });
    expect(await w.lint(REQ)).toEqual({ stopped: 'the sonarjs worker could not start' });
    expect(await w.lint(REQ)).toEqual({ stopped: 'the sonarjs worker could not start' });
    await w.dispose();
  });

  it('restarts with a backoff and gives up after three crashes', { timeout: T }, async () => {
    const w = (() => {
      let clock = 1_000_000;
      const sleeps: number[] = [];
      const worker = client(fake(`await onRequest(() => process.exit(3));`), {
        now: () => clock,
        sleep: async (ms) => {
          sleeps.push(ms);
          clock += ms;
        },
      });
      return { worker, sleeps };
    })();
    for (let i = 0; i < 3; i++) {
      const out = await w.worker.lint(REQ);
      expect(out).toEqual({ stopped: 'the sonarjs worker stopped' });
    }
    expect(w.sleeps).toEqual([1_000, 5_000]);
    expect(await w.worker.lint(REQ)).toEqual({ stopped: SONARJS_STOPPING });
    expect(marks().filter((m) => m.startsWith('start'))).toHaveLength(3);
  });

  it('checks a folder untyped after a typed lint stopped the worker', { timeout: T }, async () => {
    const lines: string[] = [];
    const other = path.join(dir, 'other');
    const w = client(
      fake(`await onRequest(async (r) => {
  if (r.typeChecking && r.root.endsWith('hang')) await new Promise(() => {});
  if (r.typeChecking && r.root === ${JSON.stringify(dir)}) process.exit(3);
  send(ok(r.id, { results: [{ typeChecking: r.typeChecking }] }));
});`),
      {
        log: createLogger('warn', (t) => lines.push(t)),
        requestTimeoutMs: 400,
        sleep: async () => undefined,
      },
    );
    const typed = (root: string) => ({ ...REQ, root, typeChecking: true });
    expect(await w.lint(typed(dir))).toEqual({ stopped: 'the sonarjs worker stopped' });
    expect(await w.lint(typed(dir))).toMatchObject({
      ok: true,
      results: [{ typeChecking: false }],
    });
    expect(await w.lint(typed(other))).toMatchObject({
      ok: true,
      results: [{ typeChecking: true }],
    });
    expect(await w.lint(typed(dir))).toMatchObject({ results: [{ typeChecking: false }] });
    const warned = lines.filter((l) => l.includes('with type information'));
    expect(warned).toHaveLength(1);
    expect(warned[0]).toContain(
      `the sonarjs worker stopped while checking ${dir} with type information; the editor checks that folder without type information until the language server restarts (analyzers.sonarjs.typeChecking: false in qualor.yml turns it off for good)`,
    );
  });

  it(
    'also drops type information after a deadline kill, once per folder',
    { timeout: T },
    async () => {
      const lines: string[] = [];
      const hang = path.join(dir, 'hang');
      const w = client(
        fake(`await onRequest(async (r) => {
  if (r.typeChecking && r.root.endsWith('hang')) await new Promise(() => {});
  send(ok(r.id, { results: [{ typeChecking: r.typeChecking }] }));
});`),
        {
          log: createLogger('warn', (t) => lines.push(t)),
          requestTimeoutMs: 300,
          sleep: async () => undefined,
        },
      );
      const req = { ...REQ, root: hang, typeChecking: true };
      expect(await w.lint(req)).toEqual({
        stopped: 'the sonarjs worker did not answer within 60 s',
      });
      expect(await w.lint(req)).toMatchObject({ ok: true, results: [{ typeChecking: false }] });
      expect(lines.filter((l) => l.includes('with type information'))).toHaveLength(1);
    },
  );

  it('kills the worker on an answer over 16 MiB', { timeout: T }, async () => {
    const w = client(
      fake(`await onRequest(async (r) => {
  const chunk = 'x'.repeat(1024 * 1024);
  process.stdout.write('{"id":' + r.id + ',"pad":"');
  for (let i = 0; i < 18; i++) process.stdout.write(chunk);
  process.stdout.write('"}\\n');
  await wait(60000);
});`),
    );
    expect(await w.lint(REQ)).toEqual({ stopped: 'the sonarjs worker stopped' });
  });

  it('kills the worker on a line that is not JSON', { timeout: T }, async () => {
    const w = client(
      fake(
        `await onRequest(async () => { process.stdout.write('garbage\\n'); await wait(60000); });`,
      ),
    );
    expect(await w.lint(REQ)).toEqual({ stopped: 'the sonarjs worker stopped' });
  });

  it(
    'runs the worker with ELECTRON_RUN_AS_NODE=1 and no secret variables',
    { timeout: T },
    async () => {
      const w = client(
        fake(`await onRequest((r) => send(ok(r.id, { results: Object.keys(process.env) })));`),
        {
          env: {
            ...process.env,
            QUALOR_TOKEN: 'secret',
            QUALOR_TOKEN_FILE: 'secret',
            QUALOR_API_SECRET: 'secret',
            NODE_OPTIONS: '--require ./evil.js',
            NODE_PATH: dir,
            KEEP_ME: '1',
          },
        },
      );
      const answer = (await w.lint(REQ)) as Extract<WorkerOutcome, { ok: true }>;
      const names = (answer.results as string[]).map((n) => n.toUpperCase());
      for (const gone of [
        'QUALOR_TOKEN',
        'QUALOR_TOKEN_FILE',
        'QUALOR_API_SECRET',
        'NODE_OPTIONS',
        'NODE_PATH',
      ])
        expect(names).not.toContain(gone);
      expect(names).toContain('KEEP_ME');
      expect(names).toContain('ELECTRON_RUN_AS_NODE');
    },
  );
});

describe('createWarmSonarjsAnalyzer', () => {
  const answer: WorkerOutcome = {
    id: 1,
    ok: true,
    typed: true,
    results: [{ ruleId: 'sonarjs:S1' }],
    rules: [{ id: 'sonarjs:S1' }],
  };

  function setup(
    outcome: WorkerOutcome | (() => Promise<WorkerOutcome>),
    which: 'main' | 'test' | 'other' = 'main',
  ) {
    const abs = path.join(dir, 'mirror');
    mkdirSync(abs, { recursive: true });
    const file = path.join(abs, 'a.ts');
    writeFileSync(file, 'mirror bytes');
    const requests: unknown[] = [];
    const worker = {
      lint: async (req: unknown) => {
        requests.push(req);
        return typeof outcome === 'function' ? outcome() : outcome;
      },
    } as unknown as SonarjsWorker;
    const ctx = {
      root: abs,
      config: { analyzers: { sonarjs: { typeChecking: 'auto' } } },
      files: [
        {
          path: which === 'other' ? 'src/b.ts' : 'src/a.ts',
          absPath: file,
          language: 'typescript',
          kind: which === 'test' ? 'test' : 'main',
        },
      ],
    } as unknown as AnalyzerContext;
    return { worker, ctx, requests };
  }
  const target = { root: path.join(tmpdir(), 'ws'), relPath: 'src/a.ts' };

  it('returns a collected capture with the scan keys', async () => {
    const { worker, ctx, requests } = setup(answer);
    const t = { root: path.join(dir, 'ws'), relPath: 'src/a.ts' };
    const a = createWarmSonarjsAnalyzer(worker, t);
    expect(a).toMatchObject({
      id: 'sonarjs',
      languages: ['typescript', 'javascript'],
      ruleLanguages: ['typescript', 'javascript'],
    });
    const prep = await a.prepare(ctx);
    expect(requests).toEqual([
      {
        root: t.root,
        filePath: path.join(t.root, 'src', 'a.ts'),
        text: 'mirror bytes',
        typeChecking: true,
      },
    ]);
    expect(prep).toEqual({
      collected: {
        version: '2.0.4',
        sarif: {
          version: '2.1.0',
          $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
          runs: [
            {
              tool: {
                driver: {
                  name: 'eslint-plugin-sonarjs',
                  version: '2.0.4',
                  informationUri: 'https://github.com/SonarSource/SonarJS',
                  rules: [{ id: 'sonarjs:S1' }],
                },
              },
              results: [{ ruleId: 'sonarjs:S1' }],
            },
          ],
        },
      },
    });
  });

  it('sends typeChecking false when qualor.yml says false', async () => {
    const { worker, ctx, requests } = setup(answer);
    (ctx.config.analyzers.sonarjs as { typeChecking: unknown }).typeChecking = false;
    await createWarmSonarjsAnalyzer(worker, target).prepare(ctx);
    expect(requests[0]).toMatchObject({ typeChecking: false });
  });

  it('lints a test-kind file too, as the scan does', async () => {
    const { worker, ctx, requests } = setup(answer, 'test');
    expect(await createWarmSonarjsAnalyzer(worker, target).prepare(ctx)).toHaveProperty(
      'collected',
    );
    expect(requests).toHaveLength(1);
  });

  it('skips when the target file is not the one in scope', async () => {
    const { worker, ctx, requests } = setup(answer, 'other');
    expect(await createWarmSonarjsAnalyzer(worker, target).prepare(ctx)).toEqual({
      skip: 'no JavaScript or TypeScript file in scope',
    });
    expect(requests).toEqual([]);
  });

  it('maps worker errors to fixed skip texts', async () => {
    const texts = {
      'path-refused': 'sonarjs does not check this file',
      'too-large': 'the file is larger than 1 MiB, which the editor does not analyse',
      'lint-failed': 'sonarjs could not check this file',
    } as const;
    for (const [error, skip] of Object.entries(texts)) {
      const { worker, ctx } = setup({ id: 1, ok: false, error: error as keyof typeof texts });
      expect(await createWarmSonarjsAnalyzer(worker, target).prepare(ctx)).toEqual({ skip });
    }
  });

  it('turns a stopped answer into unavailable, not a throw', async () => {
    const { worker, ctx } = setup({ stopped: SONARJS_STOPPING });
    expect(await createWarmSonarjsAnalyzer(worker, target).prepare(ctx)).toEqual({
      unavailable: SONARJS_STOPPING,
    });
  });

  it('throws the abort reason once the run is aborted', async () => {
    const ac = new AbortController();
    const { worker, ctx } = setup(async () => {
      ac.abort(new Error('cancelled run'));
      return { stopped: 'cancelled' };
    });
    await expect(createWarmSonarjsAnalyzer(worker, target, ac.signal).prepare(ctx)).rejects.toThrow(
      'cancelled run',
    );
  });
});
