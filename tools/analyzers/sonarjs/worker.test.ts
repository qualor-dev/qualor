import { execFileSync, spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

/**
 * The warm sonarjs worker (plan 0.18-8, task 1). Like run.test.ts, the real-tool tests run where
 * the pass is installed: QUALOR_SONARJS_DIR when set, else /opt/qualor/sonarjs, else the source
 * directory; they are skipped where it is not, unless QUALOR_REQUIRE_ANALYZERS=1.
 */
const SOURCE = path.resolve('tools/analyzers/sonarjs');
const INSTALLED = '/opt/qualor/sonarjs';
const configured = process.env['QUALOR_SONARJS_DIR'];
const DIR = configured
  ? path.resolve(configured)
  : existsSync(path.join(INSTALLED, 'run.mjs'))
    ? INSTALLED
    : SOURCE;
const RUN = path.join(DIR, 'run.mjs');
const WORKER = path.join(DIR, 'worker.mjs');
const have =
  existsSync(WORKER) &&
  existsSync(path.join(DIR, 'node_modules/eslint-plugin-sonarjs/package.json')) &&
  existsSync(path.join(DIR, 'categories.json'));
const required = process.env['QUALOR_REQUIRE_ANALYZERS'] === '1';

interface Region {
  startLine: number;
  startColumn?: number;
  endLine?: number;
  endColumn?: number;
}
interface Finding {
  ruleId: string;
  locations: { physicalLocation: { region: Region } }[];
}
interface DriverRule {
  id: string;
  name: string;
  helpUri: string;
  properties?: Record<string, string>;
}
interface Answer {
  id: number;
  ok: boolean;
  typed?: boolean;
  error?: string;
  results?: Finding[];
  rules?: DriverRule[];
}
interface Request {
  root: string;
  filePath: string;
  text: string;
  typeChecking: boolean;
}

class Worker {
  readonly stderr: string[] = [];
  private readonly waiting: { resolve: (line: string) => void; reject: (e: Error) => void }[] = [];
  private exited = false;
  private readonly queued: string[] = [];
  private nextId = 1;
  private readonly child: ChildProcessWithoutNullStreams;

  constructor(nodeArgs: string[] = []) {
    this.child = spawn(process.execPath, [...nodeArgs, WORKER], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.child.stderr.setEncoding('utf8');
    this.child.stderr.on('data', (chunk: string) => this.stderr.push(chunk));
    this.child.on('exit', (code) => {
      this.exited = true;
      for (const waiter of this.waiting.splice(0))
        waiter.reject(
          new Error(`the worker exited with code ${code}: ${this.stderr.join('').slice(0, 300)}`),
        );
    });
    readline.createInterface({ input: this.child.stdout }).on('line', (line) => {
      const waiter = this.waiting.shift();
      if (waiter) waiter.resolve(line);
      else this.queued.push(line);
    });
  }
  get unread(): string[] {
    return this.queued;
  }
  line(): Promise<string> {
    const queued = this.queued.shift();
    if (queued !== undefined) return Promise.resolve(queued);
    if (this.exited) return Promise.reject(new Error('the worker has exited'));
    return new Promise((resolve, reject) => this.waiting.push({ resolve, reject }));
  }
  async ask(request: Request): Promise<Answer> {
    const id = this.nextId++;
    this.child.stdin.write(`${JSON.stringify({ id, ...request })}\n`);
    const answer = JSON.parse(await this.line()) as Answer;
    expect(answer.id).toBe(id);
    return answer;
  }
  stop(): void {
    this.child.kill();
  }
}

const workers: Worker[] = [];
function start(nodeArgs: string[] = []): Worker {
  const worker = new Worker(nodeArgs);
  workers.push(worker);
  return worker;
}
afterEach(() => {
  for (const worker of workers.splice(0)) worker.stop();
});

function repo(files: Record<string, string>): string {
  const root = mkdtempSync(path.join(os.tmpdir(), 'sonarjs-worker-'));
  for (const [f, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
    writeFileSync(path.join(root, f), text);
  }
  return root;
}
const buffer = (root: string, rel: string, text: string, typeChecking: boolean): Request => ({
  root,
  filePath: path.join(root, rel),
  text,
  typeChecking,
});

/** `rule:line:col:endLine:endCol` of every finding: what the scan and the worker must agree on. */
const keys = (results: Finding[]) =>
  results
    .map((r) => {
      const region = r.locations[0]!.physicalLocation.region;
      return `${r.ruleId}:${region.startLine}:${region.startColumn}:${region.endLine}:${region.endColumn}`;
    })
    .sort();
function scan(root: string, rel: string, typeChecking: boolean) {
  const list = path.join(root, '..', `${path.basename(root)}-${rel.replace(/\W/g, '_')}.json`);
  writeFileSync(list, JSON.stringify([path.join(root, rel)]));
  const out = list.replace(/\.json$/, '.sarif');
  execFileSync(
    process.execPath,
    [
      RUN,
      '--root',
      root,
      '--out',
      out,
      '--files',
      list,
      '--type-checking',
      typeChecking ? 'on' : 'off',
    ],
    { encoding: 'utf8' },
  );
  const log = JSON.parse(readFileSync(out, 'utf8')) as {
    runs: [{ results: Finding[]; tool: { driver: { rules: DriverRule[] } } }];
  };
  return log.runs[0];
}

// S1871 (no-duplicated-branches), no type information needed.
const BRANCHES = [
  'export function f(a, b) {',
  '  if (a) {',
  '    b.push(1);',
  '    b.push(2);',
  '  } else if (b) {',
  '    b.push(1);',
  '    b.push(2);',
  '  }',
  '}',
  '',
].join('\n');
// S2871 (no-alphabetical-sort), type-aware.
const SORT = 'export const sorted = [3, 1, 2].sort();\n';
const TSCONFIG = '{ "compilerOptions": { "strict": true }, "include": ["*.ts"] }';
const CLEAN = 'export const nums: number[] = [1, 2, 3];\n';
// S2870 (no-array-delete), type-aware.
const DELETES = 'export const nums: number[] = [1, 2, 3];\ndelete nums[0];\n';

describe.skipIf(!have && !required)('sonarjs worker', { timeout: 120_000 }, () => {
  it('is installed where QUALOR_REQUIRE_ANALYZERS=1 requires it', () => {
    if (required) expect(have, `the sonarjs pass is not installed in ${DIR}`).toBe(true);
  });

  it.runIf(have && DIR !== SOURCE)("runs this checkout's worker.mjs, not a stale install", () => {
    expect(readFileSync(WORKER, 'utf8')).toBe(
      readFileSync(path.join(SOURCE, 'worker.mjs'), 'utf8'),
    );
  });

  it('answers ready with the sonarjs version', async () => {
    const worker = start();
    expect(JSON.parse(await worker.line())).toEqual({ ready: true, sonarjs: '2.0.4' });
  });

  it('lints a buffer and matches run.mjs on the saved file', async () => {
    const worker = start();
    await worker.line();
    const root = repo({
      'a.js': BRANCHES,
      'b.ts': BRANCHES,
      'tsconfig.json': TSCONFIG,
      't.ts': SORT,
    });
    for (const [rel, typeChecking] of [
      ['a.js', false],
      ['b.ts', false],
      ['t.ts', true],
    ] as const) {
      const text = readFileSync(path.join(root, rel), 'utf8');
      const answer = await worker.ask(buffer(root, rel, text, typeChecking));
      expect(answer.ok).toBe(true);
      expect(answer.typed).toBe(typeChecking);
      const direct = scan(root, rel, typeChecking);
      expect(keys(answer.results!)).toEqual(keys(direct.results));
      expect(answer.results!.length).toBeGreaterThan(0);
      expect(answer.rules).toEqual(direct.tool.driver.rules);
      expect(answer.rules![0]!.helpUri).toContain('sonarcloud.io');
    }
  });

  it('uses the buffer text, not the disk text, with type information', async () => {
    const worker = start();
    await worker.line();
    const root = repo({ 'tsconfig.json': TSCONFIG, 'a.ts': CLEAN });
    const clean = await worker.ask(buffer(root, 'a.ts', CLEAN, true));
    expect(clean).toMatchObject({ ok: true, typed: true });
    expect(clean.results).toEqual([]);
    const edited = await worker.ask(buffer(root, 'a.ts', DELETES, true));
    expect(edited.typed).toBe(true);
    expect(edited.results!.map((r) => r.ruleId)).toContain('S2870');
    // The next buffer is linted from its own text again.
    const again = await worker.ask(buffer(root, 'a.ts', CLEAN, true));
    expect(again.results).toEqual([]);
  });

  it('discovers nested tsconfig.json in monorepos and matches run.mjs', async () => {
    const worker = start();
    await worker.line();
    const slowRegex = 'export const re = /^(a|b)(?::\\s*(.*))?$/;\n';
    const root = repo({
      'tsconfig.json':
        '{ "files": [], "references": [{ "path": "./cli" }, { "path": "./server" }] }',
      'cli/tsconfig.json': '{ "compilerOptions": { "strict": true }, "include": ["src/**/*.ts"] }',
      'cli/src/a.ts': SORT + slowRegex,
      'server/tsconfig.json':
        '{ "compilerOptions": { "strict": true }, "include": ["src/**/*.ts"] }',
      'server/src/b.ts': DELETES,
    });
    for (const rel of ['cli/src/a.ts', 'server/src/b.ts'] as const) {
      const text = readFileSync(path.join(root, rel), 'utf8');
      const answer = await worker.ask(buffer(root, rel, text, true));
      expect(answer.ok).toBe(true);
      expect(answer.typed).toBe(true);
      const direct = scan(root, rel, true);
      expect(keys(answer.results!)).toEqual(keys(direct.results));
      expect(answer.results!.length).toBeGreaterThan(0);
    }
  });

  it('keeps stdout clean when something calls console.log', async () => {
    const dir = repo({
      'noise.mjs': "setTimeout(() => console.log('noise from a dependency'), 200);",
      'a.js': 'var x = 1;',
    });
    const worker = start(['--import', pathToFileURL(path.join(dir, 'noise.mjs')).href]);
    expect(JSON.parse(await worker.line())).toMatchObject({ ready: true });
    await new Promise((r) => setTimeout(r, 800));
    expect(await worker.ask(buffer(dir, 'a.js', 'var x = 1;', false))).toMatchObject({ ok: true });
    expect(worker.unread).toEqual([]);
    expect(worker.stderr.join('')).toContain('noise from a dependency');
  });

  describe('falls back to an untyped lint', () => {
    it('when the tsconfig.json does not parse', async () => {
      const worker = start();
      await worker.line();
      const text = SORT + BRANCHES;
      const root = repo({ 'tsconfig.json': '{ "compilerOptions": { "strict": ', 'a.ts': text });
      const answer = await worker.ask(buffer(root, 'a.ts', text, true));
      expect(answer.ok).toBe(true);
      expect(answer.typed).toBe(false);
      const ids = answer.results!.map((r) => r.ruleId);
      expect(ids).toContain('S1871');
      expect(ids).not.toContain('S2871');
    });

    it('when the file is outside the project the tsconfig.json describes', async () => {
      const worker = start();
      await worker.line();
      const root = repo({ 'tsconfig.json': TSCONFIG, 'tools/b.js': BRANCHES });
      const answer = await worker.ask(buffer(root, 'tools/b.js', BRANCHES, true));
      expect(answer.ok).toBe(true);
      expect(answer.typed).toBe(false);
      expect(answer.results!.map((r) => r.ruleId)).toContain('S1871');
    });

    it('when the folder has no tsconfig.json, or type checking is off', async () => {
      const worker = start();
      await worker.line();
      const root = repo({ 'a.ts': BRANCHES });
      expect((await worker.ask(buffer(root, 'a.ts', BRANCHES, true))).typed).toBe(false);
      const typedRoot = repo({ 'tsconfig.json': TSCONFIG, 'a.ts': SORT });
      const off = await worker.ask(buffer(typedRoot, 'a.ts', SORT, false));
      expect(off.typed).toBe(false);
      expect(off.results!.map((r) => r.ruleId)).not.toContain('S2871');
    });
  });

  it('refuses paths run.mjs would refuse', async () => {
    const worker = start();
    await worker.line();
    const outside = repo({ 'x.js': BRANCHES });
    const root = repo({
      'ok.js': BRANCHES,
      'node_modules/dep/index.js': BRANCHES,
      '.git/hooks/h.js': BRANCHES,
      'notes.txt': BRANCHES,
      'real/inner.js': BRANCHES,
    });
    const refusedPaths: string[] = [
      path.join(outside, 'x.js'),
      path.join(root, '..', path.basename(outside), 'x.js'),
      path.join(root, 'node_modules/dep/index.js'),
      path.join(root, '.git/hooks/h.js'),
      path.join(root, 'notes.txt'),
      path.join(root, 'missing.js'),
      path.join(root, 'real'),
      'ok.js',
    ];
    try {
      symlinkSync(path.join(root, 'ok.js'), path.join(root, 'link.js'), 'file');
      refusedPaths.push(path.join(root, 'link.js'));
    } catch {
      // Creating a file link needs a privilege some Windows hosts lack.
    }
    symlinkSync(path.join(root, 'real'), path.join(root, 'linked'), 'junction');
    refusedPaths.push(path.join(root, 'linked/inner.js'));
    for (const filePath of refusedPaths) {
      const answer = await worker.ask({ root, filePath, text: BRANCHES, typeChecking: false });
      expect(answer, filePath).toMatchObject({ ok: false, error: 'path-refused' });
    }
    expect((await worker.ask(buffer(root, 'ok.js', BRANCHES, false))).ok).toBe(true);
    for (const name of ['x.mjs', 'x.cts', 'x.jsx', 'x.tsx']) {
      writeFileSync(path.join(root, name), BRANCHES);
      expect((await worker.ask(buffer(root, name, BRANCHES, false))).ok, name).toBe(true);
    }
  });

  it('refuses a text over 1 MiB with too-large, and keeps serving', async () => {
    const worker = start();
    await worker.line();
    const root = repo({ 'a.js': BRANCHES });
    const exactly = `//${'x'.repeat(1024 * 1024 - 3)}\n`; // 1 MiB in bytes
    expect(Buffer.byteLength(exactly, 'utf8')).toBe(1024 * 1024);
    expect((await worker.ask(buffer(root, 'a.js', exactly, false))).ok).toBe(true);
    // Fewer characters than a MiB, more bytes in UTF-8.
    const wide = `//${'é'.repeat(600_000)}\n`;
    expect(wide.length).toBeLessThan(1024 * 1024);
    expect(await worker.ask(buffer(root, 'a.js', wide, false))).toMatchObject({
      ok: false,
      error: 'too-large',
    });
    expect((await worker.ask(buffer(root, 'a.js', BRANCHES, false))).ok).toBe(true);
  });

  it('answers a parse error as a result-less answer and keeps serving', async () => {
    const worker = start();
    await worker.line();
    const root = repo({ 'a.js': BRANCHES });
    const broken = await worker.ask(buffer(root, 'a.js', 'function (\n', false));
    expect(broken).toMatchObject({ ok: true, results: [] });
    expect((await worker.ask(buffer(root, 'a.js', BRANCHES, false))).ok).toBe(true);
  });

  it('writes only the ready line and one answer per request to stdout, debug text to stderr', async () => {
    const worker = start();
    expect(JSON.parse(await worker.line())).toHaveProperty('ready', true);
    const root = repo({ 'a.js': BRANCHES });
    await worker.ask(buffer(root, 'a.js', BRANCHES, false));
    await worker.ask(buffer(root, 'a.js', BRANCHES, false));
    // Nothing else was queued on stdout.
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(worker.unread).toEqual([]);
    expect(worker.stderr.join('')).toContain('sonarjs-worker:');
  });

  it('keeps at most two roots warm, evicting the least recently used', async () => {
    const worker = start();
    await worker.line();
    const [a, b, c] = [
      repo({ 'a.js': BRANCHES }),
      repo({ 'a.js': BRANCHES }),
      repo({ 'a.js': BRANCHES }),
    ];
    const stderr = () => worker.stderr.join('');
    const count = (needle: string) => stderr().split(needle).length - 1;
    await worker.ask(buffer(a, 'a.js', BRANCHES, false));
    await worker.ask(buffer(b, 'a.js', BRANCHES, false));
    await worker.ask(buffer(a, 'a.js', BRANCHES, false)); // a is warm and now the most recent
    expect(count('created untyped eslint')).toBe(2);
    expect(stderr()).not.toContain('evicted root');
    await worker.ask(buffer(c, 'a.js', BRANCHES, false)); // evicts b
    expect(stderr()).toContain(`evicted root ${b}`);
    expect(count('evicted root')).toBe(1);
    await worker.ask(buffer(a, 'a.js', BRANCHES, false)); // still warm
    expect(count('created untyped eslint')).toBe(3);
    await worker.ask(buffer(b, 'a.js', BRANCHES, false)); // b is built again, evicting c
    expect(count('created untyped eslint')).toBe(4);
    expect(stderr()).toContain(`evicted root ${c}`);
    expect(stderr()).not.toContain('cleared type information'); // no typed instance was held
  });

  it('clears the type information of an evicted typed root, and only then', async () => {
    const worker = start();
    await worker.line();
    const project = () => repo({ 'tsconfig.json': TSCONFIG, 'a.ts': CLEAN });
    const [a, b, c] = [project(), project(), project()];
    const cleared = () => worker.stderr.join('').split('cleared type information').length - 1;
    expect((await worker.ask(buffer(a, 'a.ts', CLEAN, true))).typed).toBe(true);
    await worker.ask(buffer(b, 'a.ts', CLEAN, true));
    expect(cleared()).toBe(0);
    await worker.ask(buffer(c, 'a.ts', CLEAN, true)); // evicts a, which held a typed instance
    expect(cleared()).toBe(1);
    // The surviving typed roots still lint with type information.
    expect(await worker.ask(buffer(b, 'a.ts', DELETES, true))).toMatchObject({ typed: true });
  });
});
