import { describe, expect, it, vi } from 'vitest';
import { UnreachableError } from '../../server/http';
import {
  ApiError,
  type BranchInfo,
  type ConnectedApi,
  type ProjectInfo,
  type ProjectRef,
} from './api';
import { caFileMessage, resolveBinding, type ResolveInput } from './binding';

const ORIGIN = 'https://q.example.com';
const ref = (id: string, key = `k-${id}`): ProjectRef => ({
  id,
  key,
  name: `Name ${id}`,
  organizationId: 'org1',
});
const info = (id: string, permissions: string[] = ['ai.use']): ProjectInfo => ({
  ...ref(id),
  mainBranchName: 'main',
  permissions,
});
let n = 0;
const branch = (o: Partial<BranchInfo> & { name: string }): BranchInfo => ({
  id: `b${(n += 1)}`,
  kind: 'branch',
  isMain: false,
  mrSourceBranch: null,
  lastAnalysisId: 'a1',
  lastAnalyzedAt: '2026-11-01T00:00:00Z',
  lastScannerVersion: null,
  gateStatus: null,
  ...o,
});

function stubApi(o: Partial<Record<keyof ConnectedApi, unknown>> = {}) {
  const api = {
    projectByKey: vi.fn().mockResolvedValue(ref('p1', 'acme')),
    projectsByRepository: vi.fn().mockResolvedValue([]),
    project: vi.fn().mockResolvedValue(info('p1')),
    projects: vi.fn().mockResolvedValue([ref('p1'), ref('p2')]),
    branchesByName: vi.fn().mockResolvedValue([]),
    branches: vi.fn().mockResolvedValue([]),
    organizationAi: vi.fn().mockResolvedValue({ enabled: true, explain: true, fix: false }),
    ...o,
  };
  return api as typeof api & ConnectedApi;
}

type RunOptions = Partial<ResolveInput> & { local?: string | null; remote?: string | null };

function run(api: ConnectedApi, o: RunOptions = {}) {
  const { local = 'feat', remote = null, ...rest } = o;
  return resolveBinding({
    api,
    tier: 'full',
    origin: ORIGIN,
    root: '/w',
    git: { branch: async () => local, remote: async () => remote },
    projectKeySetting: null,
    configKey: undefined,
    pick: async () => null,
    ...rest,
  });
}

const bound = async (p: ReturnType<typeof run>) => {
  const out = await p;
  if (!out.ok) throw new Error(out.message);
  return out.binding;
};

describe('project', () => {
  it('uses qualor.projectKey before the qualor.yml key and the remote', async () => {
    const api = stubApi();
    await run(api, {
      projectKeySetting: 'from-setting',
      configKey: 'from-yml',
      remote: 'https://h/a/b',
    });
    expect(api.projectByKey).toHaveBeenCalledWith('from-setting');
    expect(api.projectsByRepository).not.toHaveBeenCalled();
  });

  it('uses the qualor.yml key when the setting is empty', async () => {
    const api = stubApi();
    await run(api, { projectKeySetting: '  ', configKey: 'from-yml' });
    expect(api.projectByKey).toHaveBeenCalledWith('from-yml');
  });

  it('reports a key the user cannot see as notVisible', async () => {
    const api = stubApi({ projectByKey: vi.fn().mockResolvedValue(null) });
    expect(await run(api, { configKey: 'secret' })).toEqual({
      ok: false,
      notVisible: true,
      message: `Project secret is not visible to you on ${ORIGIN}`,
    });
  });

  it('reports a project that turns out to be a 404 as notVisible', async () => {
    const api = stubApi({ project: vi.fn().mockRejectedValue(new ApiError(404, null, 'x', null)) });
    expect(await run(api, { configKey: 'acme' })).toMatchObject({ ok: false, notVisible: true });
  });

  it('finds the project by the git remote on a full server, with credentials stripped', async () => {
    const api = stubApi({ projectsByRepository: vi.fn().mockResolvedValue([ref('p1')]) });
    const b = await bound(run(api, { remote: 'https://ci:tok@gitlab.example.com/acme/api.git' }));
    expect(api.projectsByRepository).toHaveBeenCalledWith(
      'https://gitlab.example.com/acme/api.git',
    );
    expect(b.project.id).toBe('p1');
  });

  it('asks qualor/selectProject when the remote matches several projects, and binds the answer', async () => {
    const two = [ref('p1'), ref('p2')];
    const api = stubApi({
      projectsByRepository: vi.fn().mockResolvedValue(two),
      project: vi.fn().mockResolvedValue(info('p2')),
    });
    const pick = vi.fn().mockResolvedValue('p2');
    const b = await bound(run(api, { remote: 'https://h/a/b', pick }));
    expect(pick).toHaveBeenCalledWith(two);
    expect(api.project).toHaveBeenCalledWith('p2');
    expect(b.project.id).toBe('p2');
  });

  it('offers the first 500 visible projects when nothing matches; a null answer is "no project"', async () => {
    const api = stubApi();
    const pick = vi.fn().mockResolvedValue(null);
    const out = await run(api, { remote: 'https://h/a/b', pick });
    expect(api.projects).toHaveBeenCalledWith(500);
    expect(pick).toHaveBeenCalledWith([ref('p1'), ref('p2')]);
    expect(out).toEqual({
      ok: false,
      notVisible: false,
      message: `No project on ${ORIGIN} is bound to this folder`,
    });
  });

  it('asks again on the next resolution', async () => {
    const api = stubApi();
    const pick = vi.fn().mockResolvedValue('p1');
    await run(api, { pick });
    await run(api, { pick });
    expect(pick).toHaveBeenCalledTimes(2);
  });

  it('treats an answer that is not among the candidates as null', async () => {
    const api = stubApi();
    const out = await run(api, { pick: async () => 'elsewhere' });
    expect(out).toMatchObject({ ok: false, notVisible: false });
    expect(api.project).not.toHaveBeenCalled();
  });
});

describe('branch', () => {
  it('on a limited server never calls projectsByRepository or branchesByName, and pages the branches', async () => {
    const api = stubApi({
      branches: vi.fn().mockResolvedValue([branch({ name: 'other' }), branch({ name: 'feat' })]),
    });
    const b = await bound(
      run(api, { tier: 'limited', remote: 'https://h/a/b', pick: async () => 'p1' }),
    );
    expect(api.projectsByRepository).not.toHaveBeenCalled();
    expect(api.branchesByName).not.toHaveBeenCalled();
    expect(b.branch?.name).toBe('feat');
    expect(b.source).toBe('branch');
  });

  it('on a limited server pages the branches once for the local branch and main (M-3)', async () => {
    const main = branch({ name: 'main', isMain: true });
    const api = stubApi({
      branches: vi.fn().mockResolvedValue([branch({ name: 'other' }), main]),
    });
    const b = await bound(run(api, { tier: 'limited', configKey: 'acme' }));
    expect(b).toMatchObject({ source: 'mainFallback', branch: main });
    expect(api.branches).toHaveBeenCalledTimes(1);
  });

  it('binds the branch of the local name', async () => {
    const own = branch({ name: 'feat' });
    const mr = branch({ kind: 'merge_request', name: '!1', mrSourceBranch: 'feat' });
    const api = stubApi({ branchesByName: vi.fn().mockResolvedValue([mr, own]) });
    const b = await bound(run(api, { configKey: 'acme' }));
    expect(b).toMatchObject({ source: 'branch', message: null, localBranch: 'feat' });
    expect(b.branch).toBe(own);
  });

  it('else the newest merge request from it', async () => {
    const older = branch({ kind: 'merge_request', name: '!1', mrSourceBranch: 'feat' });
    const newer = branch({
      kind: 'merge_request',
      name: '!2',
      mrSourceBranch: 'feat',
      lastAnalyzedAt: '2026-11-05T00:00:00Z',
    });
    const api = stubApi({ branchesByName: vi.fn().mockResolvedValue([older, newer]) });
    const b = await bound(run(api, { configKey: 'acme' }));
    expect(b.source).toBe('mergeRequest');
    expect(b.branch).toBe(newer);
  });

  it('else main as mainFallback, and skips a branch of that name without an analysis', async () => {
    const main = branch({ name: 'main', isMain: true });
    const noAnalysis = branch({ name: 'feat', lastAnalysisId: null, lastAnalyzedAt: null });
    const api = stubApi({
      branchesByName: vi.fn(async (_id: string, name: string) =>
        name === 'feat' ? [noAnalysis] : [main],
      ),
    });
    const b = await bound(run(api, { configKey: 'acme' }));
    expect(b).toMatchObject({
      source: 'mainFallback',
      message: 'No analysis of feat yet: showing main',
    });
    expect(b.branch).toBe(main);
  });

  it('binds main as mainFallback on a detached HEAD', async () => {
    const main = branch({ name: 'main', isMain: true });
    const api = stubApi({ branchesByName: vi.fn().mockResolvedValue([main]) });
    const b = await bound(run(api, { configKey: 'acme', local: null }));
    expect(b).toMatchObject({
      source: 'mainFallback',
      localBranch: null,
      message: 'No branch is checked out: showing main',
    });
    expect(api.branchesByName).toHaveBeenCalledTimes(1);
  });

  it('is connected with no branch when main has no analysis', async () => {
    const api = stubApi();
    const b = await bound(run(api, { configKey: 'acme' }));
    expect(b.branch).toBeNull();
    expect(b.message).toBe(`No analysis of k-p1 on ${ORIGIN} yet`);
  });
});

describe('AI', () => {
  const ai = async (
    org: { enabled: boolean; explain: boolean; fix?: boolean },
    perms: string[],
  ) => {
    const api = stubApi({
      project: vi.fn().mockResolvedValue(info('p1', perms)),
      organizationAi: vi.fn().mockResolvedValue(org),
    });
    return bound(run(api, { configKey: 'acme' }));
  };

  it('is available only when the organisation, the explain feature and ai.use all allow it', async () => {
    expect((await ai({ enabled: true, explain: true }, ['ai.use'])).aiAvailable).toBe(true);
    expect((await ai({ enabled: false, explain: true }, ['ai.use'])).aiAvailable).toBe(false);
    expect((await ai({ enabled: true, explain: false }, ['ai.use'])).aiAvailable).toBe(false);
    expect((await ai({ enabled: true, explain: true }, ['project.read'])).aiAvailable).toBe(false);
  });

  it('offers fix only when the organisation, its fix feature and ai.use all allow it, whatever explain says', async () => {
    const on = { enabled: true, explain: false, fix: true };
    expect((await ai(on, ['ai.use'])).aiFix).toBe(true);
    expect((await ai({ ...on, fix: false }, ['ai.use'])).aiFix).toBe(false);
    expect((await ai({ ...on, enabled: false }, ['ai.use'])).aiFix).toBe(false);
    expect((await ai(on, ['project.read'])).aiFix).toBe(false);
  });

  it('is false, with one debug line, when the lookup fails; the binding still succeeds', async () => {
    const api = stubApi({
      organizationAi: vi.fn().mockRejectedValue(new ApiError(503, null, 'down', null)),
    });
    const debug = vi.fn();
    const b = await bound(run(api, { configKey: 'acme', debug }));
    expect(b.aiAvailable).toBe(false);
    expect(b.aiFix).toBe(false);
    expect(debug).toHaveBeenCalledExactlyOnceWith('GET /api/v0/organizations/org1/ai failed (503)');
  });
});

describe('failures', () => {
  it('says "Cannot reach" with the short reason only', async () => {
    const err = new UnreachableError(
      `cannot reach ${ORIGIN} (GET /api/v0/projects/by-key): ECONNREFUSED`,
    );
    const api = stubApi({ projectByKey: vi.fn().mockRejectedValue(err) });
    expect(await run(api, { configKey: 'acme' })).toEqual({
      ok: false,
      notVisible: false,
      message: `Cannot reach ${ORIGIN} (ECONNREFUSED); local analysis still runs`,
    });
  });

  it('rethrows other errors', async () => {
    const api = stubApi({
      projectByKey: vi.fn().mockRejectedValue(new ApiError(503, null, 'x', null)),
    });
    await expect(run(api, { configKey: 'acme' })).rejects.toBeInstanceOf(ApiError);
  });

  it('words an unusable CA file with its code', () => {
    expect(caFileMessage('/etc/ca.pem', Object.assign(new Error('x'), { code: 'ENOENT' }))).toBe(
      'qualor.caFile /etc/ca.pem cannot be used (ENOENT)',
    );
    expect(caFileMessage('/etc/ca.pem', new Error('not pem'))).toBe(
      'qualor.caFile /etc/ca.pem cannot be used (INVALID_PEM)',
    );
  });
});
