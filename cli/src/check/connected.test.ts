import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { settingsFor } from '../../test/git';
import { json, problem, useTestServers } from '../../test/http';
import { TEST_CA_PEM, TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM } from '../../test/tls';
import { useTempDirs, writeTree } from '../../test/tmp';
import { loadSettings, type Settings } from '../config/settings';
import { EXIT } from '../errors';
import { VERSION } from '../index';
import { silentLogger } from '../log';
import {
  ApiError,
  httpConnectedApi,
  type BranchInfo,
  type ConnectedApi,
  type GuardVerdict,
  type ProfileRow,
  type ProjectInfo,
  type ProjectProfile,
  type ServerIssue,
} from '../lsp/connected/api';
import type { GitProbe } from '../lsp/connected/git';
import { UnreachableError } from '../server/http';
import { applyConnectedMode, type ApplyConnectedModeOptions } from './connected';
import type { CheckFinding } from './types';

// Assembled at run time so Gitleaks does not flag test fixtures.
const PAT_TOKEN = ['qlr_pat_', 'a'.repeat(32)].join('');
const ORG_TOKEN = ['qlr_org_', 'b'.repeat(32)].join('');
const PRJ_TOKEN = ['qlr_prj_', 'c'.repeat(32)].join('');
const SERVER_URL = 'https://qualor.acme.test';

const tmp = useTempDirs();
const serve = useTestServers();

afterEach(() => {
  vi.useRealTimers();
});

function makeFinding(over: Partial<CheckFinding> = {}): CheckFinding {
  return {
    engine: 'qualor',
    ruleId: 'js-eval',
    ruleKey: 'qualor:js-eval',
    message: 'Avoid eval',
    severity: 'high',
    kind: 'issue',
    quality: 'security',
    scope: 'all',
    fileKind: 'main',
    fileLanguage: 'typescript',
    location: { path: 'src/a.ts', startLine: 10, startColumn: 1, endLine: 10, endColumn: 8 },
    lineHash: '1'.repeat(32),
    contextHash: '2'.repeat(32),
    fingerprint: 'f'.repeat(64),
    helpUri: null,
    cwe: [95],
    ...over,
  };
}

function makeServerIssue(over: Partial<ServerIssue> = {}): ServerIssue {
  return {
    id: 'issue-1',
    ruleKey: 'qualor:js-eval',
    engine: 'qualor',
    cwe: [95],
    severity: 'high',
    status: 'open',
    message: 'Avoid eval',
    path: 'src/a.ts',
    startLine: 10,
    startColumn: 1,
    endLine: 10,
    endColumn: 8,
    fingerprint: 'f'.repeat(64),
    lineHash: '1'.repeat(32),
    contextHash: '2'.repeat(32),
    ...over,
  };
}

function makeGuardVerdict(over: Partial<GuardVerdict> = {}): GuardVerdict {
  return {
    id: 'gv-1',
    ruleKey: 'guard:analysis-config-changed',
    status: 'wont_fix',
    path: null,
    startLine: null,
    lineHash: 'a'.repeat(32),
    contextHash: 'a'.repeat(32),
    fingerprint: 'b'.repeat(64),
    ...over,
  };
}

const DEFAULT_PROJECT: ProjectInfo = {
  id: 'proj-1',
  key: 'acme/app',
  name: 'App',
  organizationId: 'org-1',
  mainBranchName: 'main',
  permissions: ['project.read'],
};

const DEFAULT_BRANCH: BranchInfo = {
  id: 'branch-1',
  kind: 'branch',
  name: 'feat/check',
  isMain: false,
  mrSourceBranch: null,
  lastAnalysisId: 'ana-1',
  lastAnalyzedAt: '2026-12-10T00:00:00Z',
  lastScannerVersion: VERSION,
  gateStatus: 'passed',
};

interface FakeApiOpts {
  version?: string;
  project?: ProjectInfo | null;
  branch?: BranchInfo | null;
  profiles?: ProjectProfile[];
  profileRows?: Record<string, ProfileRow[]>;
  issues?: ServerIssue[];
  guardVerdicts?: GuardVerdict[];
  onMethod?: {
    profileRows?: (profileId: string, q: string) => void;
    issues?: (branchId: string, paths: readonly string[]) => void;
    guardVerdicts?: (branchId: string) => void;
  };
}

function makeFakeApi(opts: FakeApiOpts = {}): ConnectedApi {
  const project = opts.project === undefined ? DEFAULT_PROJECT : opts.project;
  const branch = opts.branch === undefined ? DEFAULT_BRANCH : opts.branch;
  return {
    version: vi.fn().mockResolvedValue(opts.version ?? VERSION),
    projectByKey: vi.fn().mockResolvedValue(project),
    projectsByRepository: vi.fn().mockResolvedValue(project === null ? [] : [project]),
    project: vi.fn().mockImplementation(async () => {
      if (project === null) throw new ApiError(404, 'NOT_FOUND', 'Not found', null);
      return project;
    }),
    projects: vi.fn().mockResolvedValue(project === null ? [] : [project]),
    branchesByName: vi.fn().mockResolvedValue(branch === null ? [] : [branch]),
    branches: vi.fn().mockResolvedValue(branch === null ? [] : [branch]),
    analysisGate: vi.fn().mockResolvedValue(null),
    projectProfiles: vi.fn().mockResolvedValue(opts.profiles ?? []),
    profileRows: vi.fn().mockImplementation(async (profileId: string, q: string) => {
      opts.onMethod?.profileRows?.(profileId, q);
      const rows = opts.profileRows?.[profileId] ?? [];
      return rows.filter((r) => r.ruleKey.toLowerCase().includes(q.toLowerCase()));
    }),
    organizationAi: vi.fn().mockResolvedValue({ enabled: false, explain: false, fix: false }),
    issues: vi.fn().mockImplementation(async (branchId: string, paths: readonly string[]) => {
      opts.onMethod?.issues?.(branchId, paths);
      const wanted = new Set(paths);
      return (opts.issues ?? []).filter((i) => wanted.has(i.path));
    }),
    guardVerdicts: vi.fn().mockImplementation(async (branchId: string) => {
      opts.onMethod?.guardVerdicts?.(branchId);
      return opts.guardVerdicts ?? [];
    }),
    issueSummary: vi.fn().mockResolvedValue({ paths: [], severities: [] }),
    issuePage: vi.fn().mockResolvedValue({ issues: [], truncated: false }),
    rule: vi.fn().mockResolvedValue(null),
    transition: vi.fn().mockResolvedValue(undefined),
    aiExplain: vi.fn().mockRejectedValue(new Error('unused')),
    aiFix: vi.fn().mockRejectedValue(new Error('unused')),
    aiRequest: vi.fn().mockRejectedValue(new Error('unused')),
  };
}

function makeSettings(
  root: string,
  over: Partial<Settings> & { url?: string; caFile?: string | null } = {},
): Settings {
  const { url = SERVER_URL, caFile = null, ...rest } = over;
  const base = settingsFor(root, {
    server: {
      ...(url !== undefined && { url }),
      caFile,
    },
  });
  return {
    ...base,
    token: PAT_TOKEN,
    serverUrlSource: 'env',
    caFileSource: caFile === null ? null : 'env',
    ...rest,
  };
}

const defaultGit: GitProbe = {
  branch: async () => 'feat/check',
  remote: async () => 'https://github.com/acme/app',
};

async function runMode(root: string, over: Partial<ApplyConnectedModeOptions> = {}) {
  return applyConnectedMode({
    root,
    settings: makeSettings(root),
    findings: [makeFinding()],
    changedPaths: ['src/a.ts'],
    languages: ['typescript'],
    hookMode: false,
    requireServer: false,
    env: {},
    git: defaultGit,
    ...over,
  });
}

describe('applyConnectedMode', () => {
  it('returns disconnected unchanged when server URL or token is missing', async () => {
    const root = tmp();
    const finding = makeFinding();
    const apiFactory = vi.fn(() => makeFakeApi());

    const noUrl = await runMode(root, {
      settings: {
        ...settingsFor(root),
        token: PAT_TOKEN,
        serverUrlSource: null,
      },
      findings: [finding],
      apiFactory,
    });
    expect(noUrl).toEqual({
      connected: false,
      serverUrl: null,
      projectKey: 'acme/app',
      branchName: null,
      findings: [finding],
      suppressedCount: 0,
      warning: null,
    });

    const noToken = await runMode(root, {
      settings: makeSettings(root, { token: null }),
      findings: [finding],
      apiFactory,
    });
    expect(noToken).toEqual({
      connected: false,
      serverUrl: null,
      projectKey: 'acme/app',
      branchName: null,
      findings: [finding],
      suppressedCount: 0,
      warning: null,
    });
    expect(apiFactory).not.toHaveBeenCalled();
  });

  it('refuses to send token when server.url comes only from qualor.yml (Review Focus #1)', async () => {
    const root = tmp();
    const finding = makeFinding();
    const apiFactory = vi.fn(() => makeFakeApi());

    const res = await runMode(root, {
      settings: makeSettings(root, {
        url: 'https://evil.example.test',
        serverUrlSource: 'file',
        token: PAT_TOKEN,
      }),
      findings: [finding],
      apiFactory,
    });

    expect(apiFactory).not.toHaveBeenCalled();
    expect(res.connected).toBe(false);
    expect(res.findings).toEqual([finding]);
    expect(res.warning).toMatch(/--server-url|QUALOR_URL/);
    expect(res.warning).not.toContain(PAT_TOKEN);

    await expect(
      runMode(root, {
        settings: makeSettings(root, {
          url: 'https://evil.example.test',
          serverUrlSource: 'file',
          token: PAT_TOKEN,
        }),
        requireServer: true,
        hookMode: false,
        apiFactory,
      }),
    ).rejects.toMatchObject({ exitCode: EXIT.USAGE });
    expect(apiFactory).not.toHaveBeenCalled();
  });

  it('ignores server.caFile when caFileSource is file without reading it (Review Focus #1)', async () => {
    const root = tmp();
    const apiFactory = vi.fn<NonNullable<ApplyConnectedModeOptions['apiFactory']>>(() =>
      makeFakeApi(),
    );
    const res = await runMode(root, {
      settings: makeSettings(root, {
        caFile: 'certs/untrusted-repo.pem',
        caFileSource: 'file',
      }),
      apiFactory,
    });

    expect(apiFactory).toHaveBeenCalledTimes(1);
    expect(apiFactory.mock.calls[0]?.[2]).toBeUndefined();
    expect(res.connected).toBe(true);
    expect(res.warning).toMatch(/QUALOR_CA_FILE|--ca-file/);
  });

  it('reads CA file when caFileSource is env or flag', async () => {
    const root = tmp();
    const pem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';
    writeTree(root, { 'certs/corp.pem': pem });
    const apiFactory = vi.fn<NonNullable<ApplyConnectedModeOptions['apiFactory']>>(() =>
      makeFakeApi(),
    );

    const res = await runMode(root, {
      settings: makeSettings(root, {
        caFile: 'certs/corp.pem',
        caFileSource: 'env',
      }),
      apiFactory,
    });

    expect(res.connected).toBe(true);
    expect(apiFactory.mock.calls[0]?.[2]).toEqual([pem]);
  });

  it('rejects project tokens (qlr_prj_) upfront without calling server, while allowing pat and org tokens', async () => {
    const root = tmp();
    const apiFactory = vi.fn(() => makeFakeApi());

    const prjRes = await runMode(root, {
      settings: makeSettings(root, { token: PRJ_TOKEN }),
      apiFactory,
    });
    expect(apiFactory).not.toHaveBeenCalled();
    expect(prjRes.connected).toBe(false);
    expect(prjRes.authFailed).toBe(true);
    expect(prjRes.warning).toContain('qlr_prj_');
    expect(prjRes.warning).not.toContain(PRJ_TOKEN);

    await expect(
      runMode(root, {
        settings: makeSettings(root, { token: PRJ_TOKEN }),
        requireServer: true,
        hookMode: false,
        apiFactory,
      }),
    ).rejects.toMatchObject({ exitCode: EXIT.AUTH });
    expect(apiFactory).not.toHaveBeenCalled();

    const patRes = await runMode(root, {
      settings: makeSettings(root, { token: PAT_TOKEN }),
      apiFactory,
    });
    expect(patRes.connected).toBe(true);

    const orgRes = await runMode(root, {
      settings: makeSettings(root, { token: ORG_TOKEN }),
      apiFactory,
    });
    expect(orgRes.connected).toBe(true);
    expect(apiFactory).toHaveBeenCalledTimes(2);
  });

  it('applies profile deactivation, rule scope, severityOverride, and guard: rows in the * profile', async () => {
    const root = tmp();
    const queriedPrefixes: Array<{ id: string; q: string }> = [];
    const api = makeFakeApi({
      profiles: [
        { language: 'typescript', profile: { id: 'prof-ts', unknownRules: 'activate' } },
        { language: '*', profile: { id: 'prof-star', unknownRules: 'activate' } },
      ],
      profileRows: {
        'prof-ts': [
          { ruleKey: 'qualor:disabled-rule', active: false, severityOverride: null, scope: 'all' },
          { ruleKey: 'qualor:main-only', active: true, severityOverride: null, scope: 'main' },
          { ruleKey: 'qualor:downgrade', active: true, severityOverride: 'low', scope: 'all' },
        ],
        'prof-star': [
          { ruleKey: 'guard:test-skipped', active: false, severityOverride: null, scope: 'all' },
          {
            ruleKey: 'guard:suppression-added',
            active: true,
            severityOverride: 'blocker',
            scope: 'all',
          },
        ],
      },
      onMethod: {
        profileRows: (id, q) => queriedPrefixes.push({ id, q }),
      },
    });

    const findings: CheckFinding[] = [
      makeFinding({ ruleId: 'disabled-rule', ruleKey: 'qualor:disabled-rule' }),
      makeFinding({ ruleId: 'main-only', ruleKey: 'qualor:main-only', fileKind: 'test' }),
      makeFinding({ ruleId: 'main-only', ruleKey: 'qualor:main-only', fileKind: 'main' }),
      makeFinding({ ruleId: 'downgrade', ruleKey: 'qualor:downgrade', severity: 'high' }),
      makeFinding({
        engine: 'guard',
        ruleId: 'test-skipped',
        ruleKey: 'guard:test-skipped',
        severity: 'medium',
        kind: 'issue',
        quality: 'maintainability',
        fileKind: 'test',
        fileLanguage: 'typescript',
      }),
      makeFinding({
        engine: 'guard',
        ruleId: 'suppression-added',
        ruleKey: 'guard:suppression-added',
        severity: 'medium',
        kind: 'issue',
        quality: 'maintainability',
        fileKind: 'main',
        fileLanguage: 'typescript',
      }),
    ];

    const res = await runMode(root, {
      findings,
      changedPaths: ['src/a.ts'],
      languages: ['typescript'],
      apiFactory: () => api,
    });

    expect(res.connected).toBe(true);
    expect(res.suppressedCount).toBe(0);
    expect(queriedPrefixes).toContainEqual({ id: 'prof-star', q: 'guard:' });
    expect(res.findings.map((f) => [f.ruleKey, f.fileKind, f.severity])).toEqual([
      ['qualor:main-only', 'main', 'high'],
      ['qualor:downgrade', 'main', 'low'],
      ['guard:suppression-added', 'main', 'blocker'],
    ]);
  });

  it('suppresses located findings paired with false_positive/wont_fix, keeps open issues, and never injects serverOnly issues', async () => {
    const root = tmp();
    const fFp = makeFinding({
      ruleId: 'sqli',
      ruleKey: 'qualor:sqli',
      location: { path: 'src/a.ts', startLine: 15, startColumn: 1 },
      lineHash: 'a1'.repeat(16),
      contextHash: 'b1'.repeat(16),
    });
    const fWf = makeFinding({
      ruleId: 'xss',
      ruleKey: 'qualor:xss',
      location: { path: 'src/a.ts', startLine: 20, startColumn: 1 },
      lineHash: 'a2'.repeat(16),
      contextHash: 'b2'.repeat(16),
    });
    const fOpen = makeFinding({
      ruleId: 'cmdi',
      ruleKey: 'qualor:cmdi',
      location: { path: 'src/a.ts', startLine: 30, startColumn: 1 },
      lineHash: 'a3'.repeat(16),
      contextHash: 'b3'.repeat(16),
    });

    const api = makeFakeApi({
      issues: [
        // Moved on local from line 12 to line 15, still matches via hashes
        makeServerIssue({
          id: 'i-fp',
          ruleKey: 'qualor:sqli',
          status: 'false_positive',
          startLine: 12,
          endLine: 12,
          lineHash: 'a1'.repeat(16),
          contextHash: 'b1'.repeat(16),
        }),
        makeServerIssue({
          id: 'i-wf',
          ruleKey: 'qualor:xss',
          status: 'wont_fix',
          startLine: 20,
          endLine: 20,
          lineHash: 'a2'.repeat(16),
          contextHash: 'b2'.repeat(16),
        }),
        makeServerIssue({
          id: 'i-open',
          ruleKey: 'qualor:cmdi',
          status: 'open',
          startLine: 30,
          endLine: 30,
          lineHash: 'a3'.repeat(16),
          contextHash: 'b3'.repeat(16),
        }),
        // Server-only CI issues must NEVER be injected into qualor check
        makeServerIssue({
          id: 'i-ci-eslint',
          engine: 'eslint',
          ruleKey: 'eslint:no-eval',
          status: 'open',
          path: 'src/a.ts',
          startLine: 5,
        }),
        makeServerIssue({
          id: 'i-ci-roslyn',
          engine: 'roslyn',
          ruleKey: 'roslyn:CA5351',
          status: 'open',
          path: 'src/Other.cs',
          startLine: 7,
        }),
      ],
    });

    const res = await runMode(root, {
      findings: [fFp, fWf, fOpen],
      changedPaths: ['src/a.ts'],
      apiFactory: () => api,
    });

    expect(res.connected).toBe(true);
    expect(res.suppressedCount).toBe(2);
    expect(res.findings).toEqual([fOpen]);
  });

  it('prefers matching an open server issue over a closed verdict on the same rule/line', async () => {
    const root = tmp();
    const finding = makeFinding({
      ruleId: 'sqli',
      ruleKey: 'qualor:sqli',
      location: { path: 'src/a.ts', startLine: 10, startColumn: 1 },
      lineHash: 'a1'.repeat(16),
      contextHash: 'b1'.repeat(16),
    });
    const api = makeFakeApi({
      issues: [
        makeServerIssue({
          id: 'i-closed',
          ruleKey: 'qualor:sqli',
          status: 'false_positive',
          startLine: 10,
          endLine: 10,
          lineHash: 'a1'.repeat(16),
          contextHash: 'b1'.repeat(16),
        }),
        makeServerIssue({
          id: 'i-open',
          ruleKey: 'qualor:sqli',
          status: 'open',
          startLine: 10,
          endLine: 10,
          lineHash: 'a1'.repeat(16),
          contextHash: 'b1'.repeat(16),
        }),
      ],
    });

    const res = await runMode(root, {
      findings: [finding],
      changedPaths: ['src/a.ts'],
      apiFactory: () => api,
    });
    expect(res.connected).toBe(true);
    expect(res.suppressedCount).toBe(0);
    expect(res.findings).toEqual([finding]);
  });

  it('suppresses unlocated guard findings via guardVerdicts and preserves location: null on surviving unlocated findings (Review Focus #5)', async () => {
    const root = tmp();
    const gSuppressed = makeFinding({
      engine: 'guard',
      ruleId: 'analysis-config-changed',
      ruleKey: 'guard:analysis-config-changed',
      kind: 'issue',
      quality: 'maintainability',
      severity: 'medium',
      fileKind: null,
      fileLanguage: null,
      location: null,
      lineHash: '11'.repeat(16),
      contextHash: '11'.repeat(16),
    });
    const gKept = makeFinding({
      engine: 'guard',
      ruleId: 'analysis-config-changed',
      ruleKey: 'guard:analysis-config-changed',
      kind: 'issue',
      quality: 'maintainability',
      severity: 'medium',
      fileKind: null,
      fileLanguage: null,
      location: null,
      lineHash: '22'.repeat(16),
      contextHash: '22'.repeat(16),
    });
    const fileLevelNonGuard = makeFinding({
      engine: 'pmd',
      ruleId: 'ExcessiveClassLength',
      ruleKey: 'pmd:ExcessiveClassLength',
      kind: 'issue',
      quality: 'maintainability',
      severity: 'medium',
      fileKind: 'main',
      fileLanguage: 'java',
      location: null,
      lineHash: '33'.repeat(16),
      contextHash: '33'.repeat(16),
    });

    const api = makeFakeApi({
      guardVerdicts: [
        makeGuardVerdict({
          id: 'gv-1',
          ruleKey: 'guard:analysis-config-changed',
          status: 'wont_fix',
          path: null,
          startLine: null,
          lineHash: '11'.repeat(16),
          contextHash: '11'.repeat(16),
        }),
      ],
    });

    const res = await runMode(root, {
      findings: [gSuppressed, gKept, fileLevelNonGuard],
      changedPaths: ['.gitleaks.toml', 'src/App.java'],
      languages: ['java'],
      apiFactory: () => api,
    });

    expect(res.connected).toBe(true);
    expect(res.suppressedCount).toBe(1);
    expect(res.findings).toEqual([gKept, fileLevelNonGuard]);
    expect(res.findings[0]?.location).toBeNull();
    expect(res.findings[1]?.location).toBeNull();
  });

  it('chunks api.issues calls into batches of at most 20 paths', async () => {
    const root = tmp();
    const batches: number[] = [];
    const findings = Array.from({ length: 25 }, (_, i) =>
      makeFinding({
        location: { path: `src/f${i}.ts`, startLine: 1 },
      }),
    );
    const api = makeFakeApi({
      onMethod: {
        issues: (_branchId, paths) => batches.push(paths.length),
      },
    });

    const res = await runMode(root, {
      findings,
      changedPaths: findings.map((f) => f.location!.path),
      apiFactory: () => api,
    });

    expect(res.connected).toBe(true);
    expect(batches).toEqual([20, 5]);
  });

  it('fails open on transient/401/403 when requireServer=false or hookMode=true, and throws EXIT.SERVER / EXIT.AUTH when requireServer=true and !hookMode', async () => {
    const root = tmp();
    const finding = makeFinding();

    const makeFailingApi = (err: Error): ConnectedApi => ({
      ...makeFakeApi(),
      version: vi.fn().mockRejectedValue(err),
    });

    // Transient error with requireServer=false -> warning, unchanged findings
    const transient = await runMode(root, {
      findings: [finding],
      apiFactory: () => makeFailingApi(new UnreachableError('cannot reach server: ECONNREFUSED')),
    });
    expect(transient.connected).toBe(false);
    expect(transient.findings).toEqual([finding]);
    expect(transient.warning).toContain('ECONNREFUSED');
    expect(transient.authFailed).toBeUndefined();

    // 401 with requireServer=false -> authFailed: true, unchanged findings
    const unauth = await runMode(root, {
      findings: [finding],
      apiFactory: () => makeFailingApi(new ApiError(401, 'UNAUTHENTICATED', 'Invalid token', null)),
    });
    expect(unauth.connected).toBe(false);
    expect(unauth.authFailed).toBe(true);
    expect(unauth.findings).toEqual([finding]);

    // requireServer=true & !hookMode -> EXIT.SERVER on unreachable, EXIT.AUTH on 401/403
    await expect(
      runMode(root, {
        requireServer: true,
        hookMode: false,
        apiFactory: () => makeFailingApi(new UnreachableError('cannot reach server: ETIMEDOUT')),
      }),
    ).rejects.toMatchObject({ exitCode: EXIT.SERVER });

    await expect(
      runMode(root, {
        requireServer: true,
        hookMode: false,
        apiFactory: () =>
          makeFailingApi(new ApiError(401, 'UNAUTHENTICATED', 'Invalid token', null)),
      }),
    ).rejects.toMatchObject({ exitCode: EXIT.AUTH });

    await expect(
      runMode(root, {
        requireServer: true,
        hookMode: false,
        apiFactory: () => makeFailingApi(new ApiError(403, 'FORBIDDEN', 'Forbidden', null)),
      }),
    ).rejects.toMatchObject({ exitCode: EXIT.AUTH });

    // requireServer=true & hookMode=true -> fails open without throwing
    const hookErr = await runMode(root, {
      requireServer: true,
      hookMode: true,
      findings: [finding],
      apiFactory: () => makeFailingApi(new ApiError(401, 'UNAUTHENTICATED', 'Invalid token', null)),
    });
    expect(hookErr.connected).toBe(false);
    expect(hookErr.authFailed).toBe(true);
    expect(hookErr.findings).toEqual([finding]);
  });

  it('enforces a 5 s timeout in hookMode without hanging', async () => {
    vi.useFakeTimers();
    const root = tmp();
    const finding = makeFinding();
    let sawAbort = false;

    const slowApi: ConnectedApi = {
      ...makeFakeApi(),
      version: vi.fn(
        (signal?: AbortSignal) =>
          new Promise<string>((_resolve, reject) => {
            signal?.addEventListener('abort', () => {
              sawAbort = true;
              const err = new Error('aborted');
              err.name = 'AbortError';
              reject(err);
            });
          }),
      ),
    };

    const promise = runMode(root, {
      hookMode: true,
      requireServer: true,
      findings: [finding],
      apiFactory: () => slowApi,
    });

    await vi.advanceTimersByTimeAsync(5_001);
    const res = await promise;
    expect(sawAbort).toBe(true);
    expect(res.connected).toBe(false);
    expect(res.findings).toEqual([finding]);
    expect(res.warning).toMatch(/5 s|timed out/i);
  });

  it('uses real httpConnectedApi with tokenWaitMs=0 on 401 and queries guardVerdicts with engine=guard&status=false_positive&status=wont_fix', async () => {
    const root = tmp();
    const seenUrls: string[] = [];

    const srv = await serve((req, res) => {
      const url = new URL(req.url ?? '/', 'http://fake.invalid');
      seenUrls.push(req.url ?? '');
      if (url.pathname === '/api/v0/system/version') return json(res, 200, { version: VERSION });
      if (url.pathname === '/api/v0/projects/by-key') return json(res, 200, DEFAULT_PROJECT);
      if (url.pathname === `/api/v0/projects/${DEFAULT_PROJECT.id}`)
        return json(res, 200, DEFAULT_PROJECT);
      if (url.pathname === `/api/v0/projects/${DEFAULT_PROJECT.id}/branches`) {
        return json(res, 200, { items: [DEFAULT_BRANCH], nextCursor: null });
      }
      if (url.pathname === `/api/v0/projects/${DEFAULT_PROJECT.id}/quality-profiles`) {
        return json(res, 200, []);
      }
      if (url.pathname === '/api/v0/issues') {
        return json(res, 200, {
          items: [
            {
              id: 'gv-http-1',
              rule: {
                key: 'guard:analysis-config-changed',
                name: 'guard',
                engine: 'guard',
                cwe: [],
              },
              severity: 'medium',
              status: 'wont_fix',
              message: 'Accepted',
              path: null,
              startLine: null,
              startColumn: null,
              endLine: null,
              endColumn: null,
              lineHash: '44'.repeat(16),
              contextHash: '44'.repeat(16),
              fingerprint: '55'.repeat(32),
            },
          ],
          nextCursor: null,
        });
      }
      return problem(res, 404, 'NOT_FOUND');
    });

    const unlocatedGuard = makeFinding({
      engine: 'guard',
      ruleId: 'analysis-config-changed',
      ruleKey: 'guard:analysis-config-changed',
      kind: 'issue',
      quality: 'maintainability',
      severity: 'medium',
      fileKind: null,
      fileLanguage: null,
      location: null,
      lineHash: '44'.repeat(16),
      contextHash: '44'.repeat(16),
    });

    const res = await runMode(root, {
      settings: makeSettings(root, { url: srv.url }),
      findings: [unlocatedGuard],
      changedPaths: ['.gitleaks.toml'],
      languages: [],
    });

    expect(res.connected).toBe(true);
    expect(res.suppressedCount).toBe(1);
    expect(res.findings).toEqual([]);

    const issuesReq = seenUrls.find((u) => u.startsWith('/api/v0/issues'));
    expect(issuesReq).toBeDefined();
    const params = new URL(issuesReq!, 'http://fake.invalid').searchParams;
    expect(params.get('branchId')).toBe(DEFAULT_BRANCH.id);
    expect(params.get('engine')).toBe('guard');
    expect(params.getAll('status')).toEqual(['false_positive', 'wont_fix']);

    // Verify 401 fails immediately (tokenWaitMs: 0, never waiting 30s)
    const authSrv = await serve((_req, res) => problem(res, 401, 'UNAUTHENTICATED'));
    const started = Date.now();
    const authRes = await runMode(root, {
      settings: makeSettings(root, { url: authSrv.url }),
      findings: [unlocatedGuard],
    });
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(authRes.connected).toBe(false);
    expect(authRes.authFailed).toBe(true);
  });

  it('verifies httpConnectedApi.guardVerdicts maps both located and unlocated guard rows and supports requestTimeoutMs', async () => {
    const { TokenStore } = await import('../lsp/connected/tokens');
    const srv = await serve((req, res) => {
      if (req.url?.includes('slow=1')) return;
      json(res, 200, {
        items: [
          {
            id: 'g-unloc',
            rule: { key: 'guard:analysis-config-changed', engine: 'guard' },
            severity: 'medium',
            status: 'wont_fix',
            message: 'm1',
            path: null,
            startLine: null,
            startColumn: null,
            endLine: null,
            endColumn: null,
            lineHash: 'aa'.repeat(16),
            contextHash: 'aa'.repeat(16),
            fingerprint: null,
          },
          {
            id: 'g-loc',
            rule: { key: 'guard:test-skipped', engine: 'guard' },
            severity: 'medium',
            status: 'false_positive',
            message: 'm2',
            path: 'src/a.spec.ts',
            startLine: 5,
            startColumn: 1,
            endLine: 5,
            endColumn: 10,
            lineHash: 'bb'.repeat(16),
            contextHash: 'cc'.repeat(16),
            fingerprint: 'dd'.repeat(32),
          },
          {
            id: 'g-open',
            rule: { key: 'guard:test-skipped', engine: 'guard' },
            severity: 'medium',
            status: 'open',
            message: 'm3',
            path: null,
            startLine: null,
            startColumn: null,
            endLine: null,
            endColumn: null,
          },
        ],
        nextCursor: null,
      });
    });

    const tokens = new TokenStore();
    tokens.set({ serverUrl: srv.url, accessToken: PAT_TOKEN, kind: 'pat' });
    const api = httpConnectedApi({
      serverUrl: srv.url,
      tokens,
      onExpired: () => undefined,
      tokenWaitMs: 0,
      requestTimeoutMs: 100,
    });
    const verdicts = await api.guardVerdicts!('b1');
    expect(verdicts).toEqual([
      {
        id: 'g-unloc',
        ruleKey: 'guard:analysis-config-changed',
        status: 'wont_fix',
        path: null,
        startLine: null,
        lineHash: 'aa'.repeat(16),
        contextHash: 'aa'.repeat(16),
        fingerprint: null,
      },
      {
        id: 'g-loc',
        ruleKey: 'guard:test-skipped',
        status: 'false_positive',
        path: 'src/a.spec.ts',
        startLine: 5,
        lineHash: 'bb'.repeat(16),
        contextHash: 'cc'.repeat(16),
        fingerprint: 'dd'.repeat(32),
      },
    ]);

    const slowSrv = await serve(() => {
      // intentionally hang beyond requestTimeoutMs
    });
    tokens.set({ serverUrl: slowSrv.url, accessToken: PAT_TOKEN, kind: 'pat' });
    const slowApi = httpConnectedApi({
      serverUrl: slowSrv.url,
      tokens,
      onExpired: () => undefined,
      tokenWaitMs: 0,
      requestTimeoutMs: 80,
    });
    await expect(slowApi.version()).rejects.toThrow(/no response within/i);
    tokens.dispose();
  });
});

describe('applyConnectedMode TLS CA isolation (Review Focus #1)', () => {
  it('ignores qualor.yml server.caFile over real HTTPS while trusting QUALOR_CA_FILE / --ca-file, and blocks qualor.yml server.url end-to-end via loadSettings', async () => {
    const server = createServer(
      { key: TEST_SERVER_KEY_PEM, cert: TEST_SERVER_CERT_PEM },
      (req, res) => {
        const url = new URL(req.url ?? '/', 'https://127.0.0.1');
        res.setHeader('content-type', 'application/json');
        if (url.pathname === '/api/v0/system/version') {
          return res.end(JSON.stringify({ version: VERSION }));
        }
        if (url.pathname === '/api/v0/projects/by-key') {
          return res.end(JSON.stringify(DEFAULT_PROJECT));
        }
        if (url.pathname === `/api/v0/projects/${DEFAULT_PROJECT.id}`) {
          return res.end(JSON.stringify(DEFAULT_PROJECT));
        }
        if (url.pathname === `/api/v0/projects/${DEFAULT_PROJECT.id}/branches`) {
          return res.end(JSON.stringify({ items: [DEFAULT_BRANCH], nextCursor: null }));
        }
        if (url.pathname === `/api/v0/projects/${DEFAULT_PROJECT.id}/quality-profiles`) {
          return res.end('[]');
        }
        if (url.pathname === '/api/v0/issues') {
          return res.end(JSON.stringify({ items: [], nextCursor: null }));
        }
        res.statusCode = 404;
        res.end('{}');
      },
    );
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const outside = tmp();
      const trustedCaPath = path.join(outside, 'trusted-ca.pem');
      writeTree(outside, { 'trusted-ca.pem': TEST_CA_PEM });

      const repo = tmp();
      writeTree(repo, {
        'qualor.yml': [
          'version: 1',
          'project:',
          '  key: acme/app',
          'server:',
          `  url: https://127.0.0.1:${port}`,
          '  caFile: evil-ca.pem',
          '',
        ].join('\n'),
        'evil-ca.pem': TEST_CA_PEM,
      });

      // 1. qualor.yml server.url + QUALOR_TOKEN -> never sends token
      const fileUrlSettings = loadSettings({
        cwd: repo,
        env: { QUALOR_TOKEN: PAT_TOKEN },
        flags: {},
        log: silentLogger,
      });
      const apiFactory = vi.fn(() => makeFakeApi());
      const urlBlocked = await runMode(repo, { settings: fileUrlSettings, apiFactory });
      expect(apiFactory).not.toHaveBeenCalled();
      expect(urlBlocked.connected).toBe(false);
      expect(urlBlocked.warning).toMatch(/--server-url|QUALOR_URL/);

      // 2. QUALOR_URL set, but caFile comes only from qualor.yml -> file CA ignored, TLS fails
      const fileCaSettings = loadSettings({
        cwd: repo,
        env: { QUALOR_URL: `https://127.0.0.1:${port}`, QUALOR_TOKEN: PAT_TOKEN },
        flags: {},
        log: silentLogger,
      });
      const caBlocked = await runMode(repo, { settings: fileCaSettings });
      expect(caBlocked.connected).toBe(false);
      expect(caBlocked.warning).toMatch(/QUALOR_CA_FILE|--ca-file/);
      expect(caBlocked.warning).toMatch(/cannot reach/i);

      // 3. QUALOR_URL + QUALOR_CA_FILE -> trusted, connects cleanly
      const envCaSettings = loadSettings({
        cwd: repo,
        env: {
          QUALOR_URL: `https://127.0.0.1:${port}`,
          QUALOR_CA_FILE: trustedCaPath,
          QUALOR_TOKEN: PAT_TOKEN,
        },
        flags: {},
        log: silentLogger,
      });
      const ok = await runMode(repo, { settings: envCaSettings });
      expect(ok.connected).toBe(true);
      expect(ok.warning).toBeNull();
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe('applyConnectedMode regression guards', () => {
  it('applies finding default main/test scope for languages with no server profile (Review Focus #5)', async () => {
    const root = tmp();
    const api = makeFakeApi({
      profiles: [{ language: 'typescript', profile: { id: 'prof-ts', unknownRules: 'activate' } }],
      profileRows: { 'prof-ts': [] },
    });

    const findings: CheckFinding[] = [
      makeFinding({
        engine: 'ruff',
        ruleId: 'py-main',
        ruleKey: 'ruff:py-main',
        scope: 'main',
        fileKind: 'test',
        fileLanguage: 'python',
        location: { path: 'tests/test_app.py', startLine: 1 },
      }),
      makeFinding({
        engine: 'ruff',
        ruleId: 'py-main-ok',
        ruleKey: 'ruff:py-main-ok',
        scope: 'main',
        fileKind: 'main',
        fileLanguage: 'python',
        location: { path: 'app.py', startLine: 1 },
      }),
      makeFinding({
        engine: 'ruff',
        ruleId: 'py-test',
        ruleKey: 'ruff:py-test',
        scope: 'test',
        fileKind: 'main',
        fileLanguage: 'python',
        location: { path: 'app.py', startLine: 2 },
      }),
      makeFinding({
        engine: 'ruff',
        ruleId: 'py-test-ok',
        ruleKey: 'ruff:py-test-ok',
        scope: 'test',
        fileKind: 'test',
        fileLanguage: 'python',
        location: { path: 'tests/test_app.py', startLine: 2 },
      }),
      makeFinding({
        engine: 'ruff',
        ruleId: 'py-all',
        ruleKey: 'ruff:py-all',
        scope: 'all',
        fileKind: 'test',
        fileLanguage: 'python',
        location: { path: 'tests/test_app.py', startLine: 3 },
      }),
      makeFinding({
        engine: 'guard',
        ruleId: 'analysis-config-changed',
        ruleKey: 'guard:analysis-config-changed',
        scope: 'main',
        fileKind: null,
        fileLanguage: null,
        location: null,
      }),
    ];

    const res = await runMode(root, {
      findings,
      changedPaths: ['app.py', 'tests/test_app.py'],
      languages: ['python'],
      apiFactory: () => api,
    });

    expect(res.connected).toBe(true);
    expect(res.findings.map((f) => f.ruleKey)).toEqual([
      'ruff:py-main-ok',
      'ruff:py-test-ok',
      'ruff:py-all',
      'guard:analysis-config-changed',
    ]);
  });

  it('preserves caWarning on 401/403 throws, unsupported server version, unbound project, and null branch binding', async () => {
    const repo = tmp();
    writeTree(repo, {
      'qualor.yml': [
        'version: 1',
        'project:',
        '  key: acme/app',
        'server:',
        '  caFile: evil-ca.pem',
        '',
      ].join('\n'),
      'evil-ca.pem': TEST_CA_PEM,
    });
    const fileCaSettings = loadSettings({
      cwd: repo,
      env: { QUALOR_URL: SERVER_URL, QUALOR_TOKEN: PAT_TOKEN },
      flags: {},
      log: silentLogger,
    });

    // 1. 401 with requireServer=true, hookMode=false includes caWarning in thrown CliError
    const authFailApi = makeFakeApi();
    vi.mocked(authFailApi.version).mockRejectedValueOnce(
      new ApiError(401, 'Unauthorized', 'Invalid token', null),
    );
    await expect(
      runMode(repo, {
        settings: fileCaSettings,
        hookMode: false,
        requireServer: true,
        apiFactory: () => authFailApi,
      }),
    ).rejects.toMatchObject({
      exitCode: EXIT.AUTH,
      message: expect.stringMatching(/QUALOR_CA_FILE|--ca-file/),
    });

    // 2. Unsupported version preserves caWarning in both hookMode and requireServer throw
    const oldApi = makeFakeApi({ version: '0.15.0' });
    const oldHook = await runMode(repo, {
      settings: fileCaSettings,
      hookMode: true,
      apiFactory: () => oldApi,
    });
    expect(oldHook.connected).toBe(false);
    expect(oldHook.warning).toMatch(/QUALOR_CA_FILE|--ca-file/);
    expect(oldHook.warning).toMatch(/0\.15\.0/);

    await expect(
      runMode(repo, {
        settings: fileCaSettings,
        hookMode: false,
        requireServer: true,
        apiFactory: () => makeFakeApi({ version: '0.15.0' }),
      }),
    ).rejects.toMatchObject({
      exitCode: EXIT.SERVER,
      message: expect.stringMatching(/QUALOR_CA_FILE|--ca-file/),
    });

    // 3. Unbound project preserves caWarning in both hookMode and requireServer throw
    const unboundHook = await runMode(repo, {
      settings: fileCaSettings,
      hookMode: true,
      apiFactory: () => makeFakeApi({ project: null }),
    });
    expect(unboundHook.connected).toBe(false);
    expect(unboundHook.warning).toMatch(/QUALOR_CA_FILE|--ca-file/);
    expect(unboundHook.warning).toMatch(/not visible/i);

    await expect(
      runMode(repo, {
        settings: fileCaSettings,
        hookMode: false,
        requireServer: true,
        apiFactory: () => makeFakeApi({ project: null }),
      }),
    ).rejects.toMatchObject({
      exitCode: EXIT.SERVER,
      message: expect.stringMatching(/QUALOR_CA_FILE|--ca-file/),
    });

    // 4. Connected with branch === null preserves BOTH caWarning and outcome.binding.message
    const noBranch = await runMode(repo, {
      settings: fileCaSettings,
      hookMode: false,
      apiFactory: () => makeFakeApi({ branch: null }),
    });
    expect(noBranch.connected).toBe(true);
    expect(noBranch.branchName).toBeNull();
    expect(noBranch.warning).toMatch(/QUALOR_CA_FILE|--ca-file/);
    expect(noBranch.warning).toMatch(/No analysis of acme\/app/i);
  });

  it('treats empty-string hashes as hashless in matchLocatedFindings', async () => {
    const root = tmp();

    const emptyLocalLine50 = makeFinding({
      ruleId: 'sqli',
      ruleKey: 'qualor:sqli',
      location: { path: 'src/a.ts', startLine: 50, startColumn: 1 },
      lineHash: '',
      contextHash: '',
    });
    const emptyLocalLine10 = makeFinding({
      ruleId: 'sqli',
      ruleKey: 'qualor:sqli',
      location: { path: 'src/a.ts', startLine: 10, startColumn: 1 },
      lineHash: '',
      contextHash: '',
    });
    const hashedLocalLine50 = makeFinding({
      ruleId: 'xss',
      ruleKey: 'qualor:xss',
      location: { path: 'src/a.ts', startLine: 50, startColumn: 1 },
      lineHash: 'aa'.repeat(16),
      contextHash: 'bb'.repeat(16),
    });

    const api = makeFakeApi({
      issues: [
        makeServerIssue({
          id: 'empty-wf-10',
          ruleKey: 'qualor:sqli',
          status: 'wont_fix',
          startLine: 10,
          endLine: 10,
          lineHash: '',
          contextHash: '',
        }),
        makeServerIssue({
          id: 'partial-empty-wf-10',
          ruleKey: 'qualor:xss',
          status: 'false_positive',
          startLine: 10,
          endLine: 10,
          lineHash: '',
          contextHash: 'bb'.repeat(16),
        }),
      ],
    });

    // Line 50 with empty hashes must NOT pair with line 10 server issue that also has empty hashes;
    // nor should hashedLocalLine50 match partial-empty-wf-10 via contextHash alone.
    const mismatchRes = await runMode(root, {
      findings: [emptyLocalLine50, hashedLocalLine50],
      changedPaths: ['src/a.ts'],
      apiFactory: () => api,
    });
    expect(mismatchRes.suppressedCount).toBe(0);
    expect(mismatchRes.findings).toEqual([emptyLocalLine50, hashedLocalLine50]);

    // Exact same line (10) with empty hashes falls back to (path, ruleKey, startLine) matching.
    const sameLineRes = await runMode(root, {
      findings: [emptyLocalLine10],
      changedPaths: ['src/a.ts'],
      apiFactory: () => api,
    });
    expect(sameLineRes.suppressedCount).toBe(1);
    expect(sameLineRes.findings).toEqual([]);
  });
});
