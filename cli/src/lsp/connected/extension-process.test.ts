import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { contextHash, lineHash, splitSourceLines } from '@qualor/shared';
import { startFakeQualor, type FakeQualor, type FakeQualorState } from '../../../test/fake-qualor';
import { fileUrl, gitSync, initRepo } from '../../../test/git';
import { useTestServers } from '../../../test/http';
import { startChildLsp, stopChild, type ChildLsp } from '../../../test/lsp-client';
import { useTempDirs } from '../../../test/tmp';
import type { QualorBinding } from './protocol';

// Assembled at run time, so the repository's own Gitleaks check finds no fake secret here.
const TOKEN = ['qlr_pat_', 'a'.repeat(32)].join('');
const PROJECT = '00000000-0000-7000-8000-000000000001';
const ORG = '00000000-0000-7000-8000-000000000002';
const MAIN = '00000000-0000-7000-8000-000000000004';
const ISSUE = '00000000-0000-7000-8000-0000000000a1';
const KEY = 'acme/x';
const REL = 'src/a.ts';
const SOURCE = ['const a = 1;', 'eval(x);', 'const b = 2;'].join('\n');
const LINES = splitSourceLines(SOURCE);

const serve = useTestServers();
const tmp = useTempDirs();
const started: ChildLsp[] = [];

afterEach(async () => {
  await Promise.all(started.splice(0).map((c) => stopChild(c)));
});

async function startServer(state: Partial<FakeQualorState> = {}): Promise<FakeQualor> {
  const fake = await startFakeQualor(serve, {
    projects: [
      {
        id: PROJECT,
        key: KEY,
        name: 'Acme X',
        organizationId: ORG,
        mainBranchName: 'main',
        permissions: ['ai.use'],
      },
    ],
    branches: [
      {
        id: MAIN,
        projectId: PROJECT,
        kind: 'branch',
        name: 'main',
        isMain: true,
        mrSourceBranch: null,
        lastAnalysisId: 'analysis-1',
        lastAnalyzedAt: '2026-11-20T10:00:00.000Z',
        lastScannerVersion: '0.18.0',
      },
    ],
    issues: [
      {
        id: ISSUE,
        branchId: MAIN,
        ruleKey: 'eslint:no-eval',
        engine: 'eslint',
        cwe: [95],
        severity: 'high',
        status: 'open',
        message: 'eval is evil',
        path: REL,
        startLine: 2,
        startColumn: 1,
        endLine: 2,
        endColumn: 8,
        fingerprint: 'fp-1',
        lineHash: lineHash(LINES, 2, 2),
        contextHash: contextHash(LINES, 2, 2),
      },
    ],
    ...state,
  });
  fake.token = TOKEN;
  return fake;
}

/** A real git repository on `main` with the source file, as the real `gitProbe` reads it. */
function makeRepo(): { dir: string; uri: string; file: string } {
  const dir = tmp('qualor-ext-proc-');
  initRepo(dir);
  mkdirSync(path.join(dir, 'src'));
  writeFileSync(path.join(dir, REL), SOURCE);
  gitSync(dir, 'remote', 'add', 'origin', 'https://git.example.com/acme/x.git');
  return { dir, uri: fileUrl(dir), file: fileUrl(path.join(dir, REL)) };
}

async function bindingUntil(
  lsp: ChildLsp,
  done: (b: QualorBinding) => boolean,
): Promise<QualorBinding> {
  const seen: QualorBinding[] = [];
  for (;;) {
    const b = (await lsp.nextNotification('qualor/binding')) as QualorBinding;
    seen.push(b);
    if (done(b)) {
      expect(seen.filter((x) => x.state === 'local')).toEqual([]);
      return b;
    }
  }
}

async function child(logFile: string): Promise<ChildLsp> {
  const lsp = await startChildLsp({
    flags: { enginesDir: null, rulesDir: null, logFile },
    env: { QUALOR_LOG_LEVEL: 'debug' },
  });
  started.push(lsp);
  return lsp;
}

describe('qualor lsp, connected mode, as a process', { timeout: 60_000 }, () => {
  it('runs connected mode from the qualor lsp command, and keeps the token out of the log file and stderr', async () => {
    const fake = await startServer();
    const repo = makeRepo();
    const logFile = path.join(tmp(), 'lsp.log');
    const lsp = await child(logFile);
    await lsp.initialize({
      folders: [repo.uri],
      settings: { serverUrl: fake.url, projectKey: KEY },
    });
    await lsp.notify('qualor/setToken', { serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    expect(await bindingUntil(lsp, (b) => b.state === 'connected')).toMatchObject({
      state: 'connected',
      project: { key: KEY },
      branch: { name: 'main', source: 'branch' },
    });
    await lsp.open(repo.file, 'typescript', SOURCE);
    const [d] = await lsp.pullUntil(repo.file, (ds) => ds.length > 0);
    expect(d!.data).toMatchObject({ origin: 'server', issueId: ISSUE });
    expect(
      await lsp.request('qualor/transition', {
        folderUri: repo.uri,
        issueId: ISSUE,
        status: 'wont_fix',
        comment: 'test data',
      }),
    ).toEqual({ ok: true });
    expect(await lsp.pullUntil(repo.file, (ds) => ds.length === 0)).toEqual([]);
    expect(await lsp.shutdownAndExit()).toBe(0);
    const log = readFileSync(logFile, 'utf8');
    expect(log.length).toBeGreaterThan(0);
    expect(log).not.toContain(TOKEN);
    expect(lsp.stderr()).not.toContain(TOKEN);
    expect(lsp.stdoutBytes().toString('utf8')).not.toContain(TOKEN);
  });

  it('ends within 5 s of shutdown and exit while a bind still waits on a slow server', async () => {
    const fake = await startServer();
    fake.delay('projectByKey', 30_000);
    const repo = makeRepo();
    const lsp = await child(path.join(tmp(), 'lsp.log'));
    await lsp.initialize({
      folders: [repo.uri],
      settings: { serverUrl: fake.url, projectKey: KEY },
    });
    await lsp.notify('qualor/setToken', { serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    // The bind has reached the slow route.
    await expect
      .poll(() => fake.requests.some((r) => r.url.startsWith('/api/v0/projects/by-key')), {
        timeout: 10_000,
      })
      .toBe(true);
    const started = Date.now();
    const code = await lsp.shutdownAndExit();
    expect(code).toBe(0);
    expect(Date.now() - started).toBeLessThan(5_000);
  });
});
