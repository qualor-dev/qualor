import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import type { QualorBinding } from '../../cli/src/lsp/connected/protocol';
import { startChildLsp, stopChild, type ChildLsp } from '../../cli/test/lsp-client';
import { createIngestHarness, type IngestHarness } from './ingest';
import { mainBranchId } from './issues';
import { oauthTokens } from './oauth';
import { engine, file, reportWith } from './reports';
import { BASE_SOURCE, FLAGGED_LINE, sourceFinding } from './tracking-fixtures';

/**
 * Plan 0.18-4 Task 13: `qualor lsp` (the TypeScript sources, as a child process: the CLI never
 * imports server code) in connected mode against a real server (Fastify on a local port, a real
 * database), once with a personal token and once with an OAuth token of the `api:` scopes. It runs
 * without engines or rules, as the universal VSIX does (§C5): every diagnostic is the server's.
 */
type Diagnostic = Awaited<ReturnType<ChildLsp['pullUntil']>>[number];

const CI_VARIABLE =
  /^(CI|CI_.*|FORGEJO_.*|GITHUB_.*|GITLAB_.*|TF_BUILD|BUILD_.*|SYSTEM_.*|QUALOR_.*)$/i;
const RULE_KEY = 'e2e-tool:no-magic';
/** One step's bound: the child runs the CLI's sources through tsx on a loaded host. */
const STEP_MS = 30_000;

let harness: IngestHarness;
let url: string;
const work = mkdtempSync(path.join(os.tmpdir(), 'qualor-lsp-e2e-'));
const gitConfig = path.join(work, 'empty.gitconfig');
writeFileSync(gitConfig, '');
const gitIsolation = {
  GIT_CONFIG_GLOBAL: gitConfig,
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 'e2e',
  GIT_AUTHOR_EMAIL: 'e2e@qualor.invalid',
  GIT_COMMITTER_NAME: 'e2e',
  GIT_COMMITTER_EMAIL: 'e2e@qualor.invalid',
};
/**
 * What the child gets on top of the test's environment (startChildLsp spreads `process.env`
 * first): every CI and QUALOR_* variable removed, and git isolated from the user's configuration.
 */
const isolatedEnv: Record<string, string | undefined> = {
  ...Object.fromEntries(
    Object.keys(process.env)
      .filter((k) => CI_VARIABLE.test(k))
      .map((k) => [k, undefined]),
  ),
  ...gitIsolation,
};
const gitEnv: Record<string, string> = {
  ...Object.fromEntries(
    Object.entries(process.env).filter(
      (e): e is [string, string] => e[1] !== undefined && !CI_VARIABLE.test(e[0]),
    ),
  ),
  ...gitIsolation,
};

function git(cwd: string, ...args: string[]): void {
  const r = spawnSync('git', ['-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false', ...args], {
    cwd,
    env: gitEnv,
    encoding: 'utf8',
  });
  if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
}

/** A repository on `main` whose qualor.yml names `key`, with `src/a.ts` = BASE_SOURCE committed. */
function newRepo(name: string, key: string): string {
  const root = path.join(work, name);
  mkdirSync(path.join(root, 'src'), { recursive: true });
  writeFileSync(path.join(root, 'qualor.yml'), `version: 1\nproject:\n  key: ${key}\n`);
  writeFileSync(path.join(root, 'src', 'a.ts'), BASE_SOURCE);
  git(root, 'init', '-q', '-b', 'main');
  git(root, 'add', '-A');
  git(root, 'commit', '-q', '-m', 'first');
  return root;
}

async function tokenFor(kind: 'pat' | 'oauth'): Promise<string> {
  if (kind === 'oauth') {
    return (await oauthTokens(harness.ctx, harness.orgAdmin, ['api:read', 'api:write']))
      .accessToken;
  }
  const res = await harness.ctx.app.inject({
    method: 'POST',
    url: '/api/v0/tokens',
    headers: harness.orgAdmin.headers,
    payload: { name: 'lsp-e2e', scopes: ['read', 'write'] },
  });
  if (res.statusCode !== 201) throw new Error(`token failed: ${res.statusCode}`);
  return (res.json() as { token: string }).token;
}

/** The bindings up to the first connected one: signed out (before the token) is the only other. */
async function connectedBinding(lsp: ChildLsp): Promise<QualorBinding> {
  for (;;) {
    const b = (await lsp.nextNotification('qualor/binding', STEP_MS)) as QualorBinding;
    expect(['signedOut', 'connected'], JSON.stringify(b)).toContain(b.state);
    if (b.state === 'connected') return b;
  }
}

const commandsOf = (actions: Awaited<ReturnType<ChildLsp['codeActions']>>) =>
  actions.map((a) => a.command?.command);

const started: ChildLsp[] = [];

beforeAll(async () => {
  // The OAuth server is on only with a public URL (oauth-principal.db.test.ts).
  harness = await createIngestHarness({ config: { publicUrl: 'https://q.example' } });
  await harness.ctx.app.listen({ port: 0, host: '127.0.0.1' });
  url = `http://127.0.0.1:${(harness.ctx.app.server.address() as AddressInfo).port}`;
});

afterEach(async () => {
  await Promise.all(started.splice(0).map((c) => stopChild(c)));
});

afterAll(async () => {
  await harness.close();
  rmSync(work, { recursive: true, force: true, maxRetries: 5 });
});

describe.each([
  ['a personal token', 'pat'],
  ['an OAuth token with api:read api:write', 'oauth'],
] as const)('qualor lsp in connected mode against a real server, with %s', (_label, kind) => {
  it('binds from qualor.yml, places the server issue on the edited buffer, describes its rule and triages it', async () => {
    // 1. A project and a repository of this run's own, so the other run's verdict touches neither.
    const KEY = `acme/lsp-${kind}`;
    const project = await harness.project(KEY);
    const token = await tokenFor(kind);
    const root = newRepo(`repo-${kind}`, KEY);
    const REPO_URI = pathToFileURL(root).href;
    const A_TS = pathToFileURL(path.join(root, 'src', 'a.ts')).href;
    await project.ingestOk(
      reportWith({
        projectKey: KEY,
        engines: [
          engine('e2e-tool', [
            { id: 'no-magic', name: 'No magic numbers', defaultSeverity: 'medium' },
          ]),
        ],
        files: [file('src/a.ts')],
        findings: [
          sourceFinding('src/a.ts', BASE_SOURCE, FLAGGED_LINE, {
            engineId: 'e2e-tool',
            ruleId: 'no-magic',
          }),
        ],
      }),
    );
    const branchId = await mainBranchId(harness.ctx.db, project.id);
    const listed = await harness.ctx.app.inject({
      method: 'GET',
      url: `/api/v0/issues?branchId=${branchId}`,
      headers: harness.orgAdmin.headers,
    });
    const serverIssues = (listed.json() as { items: Array<{ id: string; rule: { key: string } }> })
      .items;
    expect(serverIssues.map((i) => i.rule.key)).toEqual([RULE_KEY]);
    const issueId = serverIssues[0]!.id;

    // 2. No engines, no rules: the universal VSIX. The project comes from qualor.yml, never a pick.
    const logFile = path.join(work, `lsp-${kind}.log`);
    const lsp = await startChildLsp({
      flags: { enginesDir: null, rulesDir: null, logFile },
      // At debug level the log file's token check covers every line the LSP writes.
      env: { ...isolatedEnv, QUALOR_TELEMETRY: 'false', QUALOR_LOG_LEVEL: 'debug' },
    });
    started.push(lsp);
    lsp.onRequest('qualor/selectProject', () => {
      throw new Error('not expected');
    });
    await lsp.initialize({
      folders: [REPO_URI],
      settings: { serverUrl: url, projectKey: null, caFile: null },
    });

    // 3. The token binds the folder to the project and to its analysed main branch.
    await lsp.notify('qualor/setToken', { serverUrl: url, accessToken: token, kind });
    expect(await connectedBinding(lsp)).toMatchObject({
      state: 'connected',
      project: { key: KEY },
      branch: { id: branchId, name: 'main', source: 'branch' },
    });

    // 4. The sample report's scanner is 0.1.0: one notice that the editor's rules are newer.
    const notice = (await lsp.nextNotification('window/showMessage', STEP_MS)) as {
      type: number;
      message: string;
    };
    expect(notice.type).toBe(3);
    expect(notice.message).toMatch(
      /^Your CI analysed this branch with Qualor 0\.1; the editor runs \d+\.\d+'s rules$/,
    );

    // 5. Two lines inserted above and CRLF endings: the issue analysed on LF text still lands
    // on its line, two lower.
    await lsp.open(A_TS, 'typescript', ('// one\n// two\n' + BASE_SOURCE).replaceAll('\n', '\r\n'));
    const items = await lsp.pullUntil(A_TS, (ds) => ds.some((x) => x.code === RULE_KEY), STEP_MS);
    expect(items.map((x) => x.code)).toEqual([RULE_KEY]);
    const d: Diagnostic = items[0]!;
    expect(d.range.start.line).toBe(FLAGGED_LINE + 1);
    expect(d.data).toMatchObject({ origin: 'server', issueId, ruleKey: RULE_KEY });
    expect(d.data).not.toHaveProperty('stale');

    // 6. Server actions; no AI on this server.
    const commands = commandsOf(await lsp.codeActions(A_TS, [d]));
    expect(commands).toContain('qualor.markFalsePositive');
    expect(commands).not.toContain('qualor.explain');

    // 7. The rule's name as the server stored it from the report.
    expect(
      await lsp.request('qualor/ruleDescription', { folderUri: REPO_URI, ruleKey: RULE_KEY }),
    ).toMatchObject({ title: 'No magic numbers' });

    // 8. A false positive with a comment (on the OAuth run: issue.triage through api:write).
    expect(
      await lsp.request('qualor/transition', {
        folderUri: REPO_URI,
        issueId,
        status: 'false_positive',
        comment: 'A test fixture, not a magic number.',
      }),
    ).toEqual({ ok: true });
    const detail = await harness.ctx.app.inject({
      method: 'GET',
      url: `/api/v0/issues/${issueId}`,
      headers: harness.orgAdmin.headers,
    });
    expect((detail.json() as { status: string }).status).toBe('false_positive');
    expect(await lsp.pullUntil(A_TS, (ds) => ds.length === 0, STEP_MS)).toEqual([]);

    // 9. Won't fix needs a comment: the server's 422 comes back as a failure, not an error.
    expect(
      await lsp.request('qualor/transition', {
        folderUri: REPO_URI,
        issueId,
        status: 'wont_fix',
        comment: '',
      }),
    ).toMatchObject({ ok: false, status: 422, code: 'COMMENT_REQUIRED' });

    // 10. No picker was ever asked for, the process ends cleanly, and the token is in no output.
    expect(lsp.serverRequests.map((r) => r.method)).not.toContain('qualor/selectProject');
    expect(await lsp.shutdownAndExit()).toBe(0);
    await expect(lsp.nextNotification('window/showMessage', 0)).rejects.toThrow();
    const log = readFileSync(logFile, 'utf8');
    expect(log).toContain(`connected mode for ${REPO_URI}: connected`);
    expect(log).not.toContain(token);
    expect(lsp.stderr()).not.toContain(token);
    expect(lsp.stdoutBytes().toString('utf8')).not.toContain(token);
  }, 120_000);
});
