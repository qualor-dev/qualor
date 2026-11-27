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
import { scmConnections } from '../db/schema';
import { SCM_TOKEN_AAD } from '../scm/connections';

describe('GET /projects/by-repository', () => {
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
    ctx = await createTestContext();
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

  it('refuses an empty or 2049-character remote with 422, and takes 2048 characters', async () => {
    const remote = (length: number) => `https://h/g/${'a'.repeat(length - 'https://h/g/'.length)}`;
    expect(remote(2049)).toHaveLength(2049);
    expect((await get('')).statusCode).toBe(422);
    expect((await get(remote(2049))).statusCode).toBe(422);
    const longest = await get(remote(2048));
    expect([longest.statusCode, longest.json()]).toEqual([200, { items: [] }]);
  });
});
