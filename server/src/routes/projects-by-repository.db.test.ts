import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  addMember,
  ADMIN_PASSWORD,
  bearer,
  createProject,
  createProjectToken,
  createTestContext,
  createUser,
  login,
  organizationId,
  type Session,
  type TestContext,
} from '../../test/app';
import { encryptionKey, encryptSecret } from '../crypto/secrets';
import { grantProject } from '../../test/rbac';
import { projects, scmConnections } from '../db/schema';
import type { LookupClients } from '../projects/by-repository-scm';
import { GitLabError } from '../scm/gitlab/client';
import { SCM_TOKEN_AAD } from '../scm/connections';

const AZURE_GUID = 'ab12cd34-0000-4000-8000-00000000abcd';

describe('GET /projects/by-repository', () => {
  /** What the fake SCM clients were asked: `gitlab:<path>` and `azure:<project>/<repository>`. */
  const asked: string[] = [];
  const clients: LookupClients = {
    gitlab: () => ({
      client: {
        project: async (path) => {
          asked.push(`gitlab:${path}`);
          if (path === 'group/proj') return { id: 42 };
          if (path === 'group/visible-one') return { id: 4001 };
          if (path === 'group/hidden-one') return { id: 4002 };
          throw new GitLabError('not_found', 'not found');
        },
      },
    }),
    azure: () => ({
      client: {
        repositoryByName: async (project, name) => {
          asked.push(`azure:${project}/${name}`);
          if (project === 'shop' && name === 'web') return { id: AZURE_GUID.toUpperCase() };
          throw new GitLabError('not_found', 'not found');
        },
      },
    }),
  };
  let gitlabById: { id: string; key: string };
  let azureById: { id: string; key: string };
  let ctx: TestContext;
  let admin: Session;
  let outsider: Session;
  let defaultOrg: string;
  let otherOrg: string;
  let gitlabId: string;
  let githubId: string;
  let mapped: { id: string; key: string };

  const get = (remote: string, headers: Record<string, string> = admin.headers) =>
    ctx.app.inject({
      method: 'GET',
      url: `/api/v0/projects/by-repository?remote=${encodeURIComponent(remote)}`,
      headers,
    });
  const map = async (projectId: string, scmConnectionId: string, scmProjectRef: string) => {
    const res = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/v0/projects/${projectId}`,
      headers: admin.headers,
      payload: { scmConnectionId, scmProjectRef },
    });
    expect(res.statusCode).toBe(200);
  };

  beforeAll(async () => {
    ctx = await createTestContext({ repositoryLookup: { clients } });
    admin = await login(ctx, 'admin', ADMIN_PASSWORD);
    defaultOrg = await organizationId(ctx, 'default');
    otherOrg = (
      await ctx.app.inject({
        method: 'POST',
        url: '/api/v0/organizations',
        headers: admin.headers,
        payload: { key: 'byrepo-other', name: 'Other' },
      })
    ).json().id;
    const o = await createUser(ctx, { username: 'byrepo-outsider' });
    await addMember(ctx, otherOrg, o.id, 'member');
    outsider = await login(ctx, o.username, o.password);
    const tokenEnc = encryptSecret(encryptionKey(ctx.config.secretKey), 'x', SCM_TOKEN_AAD);
    const [gitlab, github] = await ctx.db
      .insert(scmConnections)
      .values([
        {
          organizationId: defaultOrg,
          provider: 'gitlab',
          baseUrl: 'https://gitlab.example.com',
          tokenEnc,
        },
        {
          organizationId: defaultOrg,
          provider: 'github',
          baseUrl: 'https://api.github.com',
          appId: '1',
          tokenEnc,
        },
      ])
      .returning();
    gitlabId = gitlab!.id;
    githubId = github!.id;
    mapped = await createProject(ctx, admin, { organizationId: defaultOrg, key: 'byrepo/one' });
    await map(mapped.id, githubId, 'acme/api');
    const [azure] = await ctx.db
      .insert(scmConnections)
      .values({
        organizationId: defaultOrg,
        provider: 'azure',
        baseUrl: 'https://dev.azure.com/acme',
        azureAuth: 'pat',
        tokenEnc,
      })
      .returning();
    const byId = async (key: string, connectionId: string, ref: string) => {
      const p = await createProject(ctx, admin, { organizationId: defaultOrg, key });
      await ctx.db
        .update(projects)
        .set({ scmConnectionId: connectionId, scmProjectRef: ref })
        .where(eq(projects.id, p.id));
      return p;
    };
    gitlabById = await byId('byrepo/by-gitlab-id', gitlabId, '42');
    azureById = await byId('byrepo/by-azure-guid', azure!.id, AZURE_GUID);
  });
  afterAll(async () => {
    await ctx.close();
  });

  it('returns the visible projects mapped to the remote, by key, at most 20', async () => {
    const res = await get('git@github.com:Acme/API.git');
    expect(res.statusCode).toBe(200);
    expect(res.json().items).toEqual([
      { id: mapped.id, key: 'byrepo/one', name: 'byrepo/one', organizationId: defaultOrg },
    ]);
    for (let i = 0; i < 22; i += 1) {
      const p = await createProject(ctx, admin, {
        organizationId: defaultOrg,
        key: `byrepo/many-${String(i).padStart(2, '0')}`,
      });
      await map(p.id, gitlabId, 'group/many');
    }
    const many = await get('https://gitlab.example.com/group/many.git');
    const keys = many.json().items.map((i: { key: string }) => i.key);
    expect(keys).toHaveLength(20);
    expect(keys).toEqual([...keys].sort());
  });

  it('leaves out projects the caller cannot see', async () => {
    const res = await get('git@github.com:acme/api.git', outsider.headers);
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ items: [] });
  });

  it('answers an empty list for a remote it cannot read', async () => {
    const res = await get('/srv/git/api.git');
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ items: [] });
  });

  it('answers an empty list for a path of more than 32 segments, even one a project maps', async () => {
    const path = (n: number) => Array.from({ length: n }, (_, i) => `s${i}`).join('/');
    for (const n of [32, 33]) {
      const p = await createProject(ctx, admin, {
        organizationId: defaultOrg,
        key: `byrepo/deep-${n}`,
      });
      await map(p.id, gitlabId, path(n));
    }
    const at32 = await get(`https://gitlab.example.com/${path(32)}.git`);
    expect(at32.json().items.map((i: { key: string }) => i.key)).toEqual(['byrepo/deep-32']);
    const at33 = await get(`https://gitlab.example.com/${path(33)}.git`);
    expect([at33.statusCode, at33.json()]).toEqual([200, { items: [] }]);
  });

  it('refuses a project token with 403 TOKEN_NOT_ALLOWED', async () => {
    const token = await createProjectToken(ctx, admin, mapped.id);
    const res = await get('git@github.com:acme/api.git', bearer(token));
    expect([res.statusCode, res.json().code]).toEqual([403, 'TOKEN_NOT_ALLOWED']);
  });

  it('finds the project mapped by a GitLab numeric id and by an Azure DevOps GUID', async () => {
    const gitlab = await get('git@gitlab.example.com:group/proj.git');
    expect(gitlab.statusCode).toBe(200);
    expect(gitlab.json()).toEqual({
      items: [
        {
          id: gitlabById.id,
          key: 'byrepo/by-gitlab-id',
          name: 'byrepo/by-gitlab-id',
          organizationId: defaultOrg,
        },
      ],
    });
    const azure = await get('https://dev.azure.com/acme/shop/_git/web');
    expect(azure.json().items.map((i: { id: string }) => i.id)).toEqual([azureById.id]);
    expect(asked).toContain('gitlab:group/proj');
    expect(asked).toContain('azure:shop/web');
  });

  it('asks the SCM only for callers who see an id-mapped project on the connection', async () => {
    const before = asked.length;
    expect((await get('git@gitlab.example.com:group/other.git')).json()).toEqual({ items: [] });
    expect(asked.length).toBe(before + 1);
    const hidden = await get('git@gitlab.example.com:group/third.git', outsider.headers);
    expect(asked.length).toBe(before + 1);
    // A name no earlier request asked for: no cached answer can stand in for the lookup.
    const other = await get('https://dev.azure.com/acme/shop/_git/outsider-only', outsider.headers);
    expect([hidden.json(), other.json()]).toEqual([{ items: [] }, { items: [] }]);
    expect(asked.length).toBe(before + 1);
  });

  it('never returns a hidden project that shares a connection with a visible id-mapped one', async () => {
    const [conn] = await ctx.db
      .insert(scmConnections)
      .values({
        organizationId: defaultOrg,
        provider: 'gitlab',
        baseUrl: 'https://gitlab.example.com',
        tokenEnc: encryptSecret(encryptionKey(ctx.config.secretKey), 'x', SCM_TOKEN_AAD),
      })
      .returning();
    const place = async (key: string, ref: string) => {
      const p = await createProject(ctx, admin, { organizationId: defaultOrg, key });
      await ctx.db
        .update(projects)
        .set({ scmConnectionId: conn!.id, scmProjectRef: ref })
        .where(eq(projects.id, p.id));
      return p;
    };
    const visibleOne = await place('byrepo/visible-one', '4001');
    await place('byrepo/hidden-one', '4002');
    const u = await createUser(ctx, { username: 'byrepo-granted' });
    await grantProject(ctx, visibleOne.id, u.id, 'viewer');
    const granted = await login(ctx, u.username, u.password);
    const hidden = await get('https://gitlab.example.com/group/hidden-one.git', granted.headers);
    expect([hidden.statusCode, hidden.json()]).toEqual([200, { items: [] }]);
    const own = await get('https://gitlab.example.com/group/visible-one.git', granted.headers);
    expect(own.json().items.map((i: { id: string }) => i.id)).toEqual([visibleOne.id]);
  });

  it('refuses an empty or 2049-character remote with 422, and takes 2048 characters', async () => {
    const remote = (length: number) => `https://h/g/${'a'.repeat(length - 'https://h/g/'.length)}`;
    expect(remote(2049)).toHaveLength(2049);
    expect((await get('')).statusCode).toBe(422);
    expect((await get(remote(2049))).statusCode).toBe(422);
    const longest = await get(remote(2048));
    expect([longest.statusCode, longest.json()]).toEqual([200, { items: [] }]);
  });
});
