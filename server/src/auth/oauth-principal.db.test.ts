import { randomUUID } from 'node:crypto';
import { and, asc, eq } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  addMember,
  ADMIN_PASSWORD,
  bearer,
  createProject,
  createTestContext,
  createUser,
  login,
  organizationId,
  type Session,
  type TestContext,
} from '../../test/app';
import { mainBranchId, seedIssue, seedRule } from '../../test/issues';
import {
  authorizeAndApprove,
  oauthTokens as runOAuth,
  registerClient,
  tokenRequest,
} from '../../test/oauth';
import { rbacContext } from '../../test/rbac';
import { auditEvents, oauthGrants, oauthTokens, users, type TokenScope } from '../db/schema';
import { resolveAccessToken } from '../oauth/grants';
import type { OAuthScope } from '../oauth/tokens';
import { INTERNAL_HEADER } from '../mcp/internal';

/** One more consent of `scopes` for a client the user already uses; returns its access token. */
async function consentAgain(
  ctx: TestContext,
  session: Session,
  clientId: string,
  scopes: OAuthScope[],
): Promise<string> {
  const { code, verifier, redirectUri } = await authorizeAndApprove(ctx, session, clientId, scopes);
  const res = await tokenRequest(ctx, {
    grant_type: 'authorization_code',
    code,
    client_id: clientId,
    redirect_uri: redirectUri,
    code_verifier: verifier,
  });
  if (res.statusCode !== 200) throw new Error(`token failed: ${res.statusCode} ${res.body}`);
  return (res.json() as { access_token: string }).access_token;
}

describe('OAuth tokens and the REST API (Review Focus 1, 2)', () => {
  let ctx: TestContext;
  let alice: Session;
  let access: string;
  beforeAll(async () => {
    ctx = await createTestContext({ config: { publicUrl: 'https://q.example' } });
    const a = await createUser(ctx, { username: 'alice' });
    alice = await login(ctx, a.username, a.password);
    access = (await runOAuth(ctx, alice)).accessToken;
  });
  afterAll(async () => {
    await ctx.close();
  });

  it('refuses an MCP-scoped OAuth access token on every /api/v0 route', async () => {
    for (const [method, url] of [
      ['GET', '/api/v0/auth/me'],
      ['GET', '/api/v0/projects'],
      ['POST', '/api/v0/issues/00000000-0000-0000-0000-000000000000/transition'],
    ] as const) {
      const res = await ctx.app.inject({
        method,
        url,
        headers: bearer(access),
        payload: method === 'POST' ? {} : undefined,
      });
      expect([url, res.statusCode]).toEqual([url, 401]);
    }
  });

  it('refuses a forged internal header, random or replayed', async () => {
    const forged = await ctx.app.inject({
      method: 'GET',
      url: '/api/v0/auth/me',
      headers: { [INTERNAL_HEADER]: 'A'.repeat(43) },
    });
    expect(forged.statusCode).toBe(401);
    const key = ctx.app.internalCalls.issue({
      kind: 'oauth',
      user: (
        await ctx.app.inject({ method: 'GET', url: '/api/v0/auth/me', headers: alice.headers })
      ).json().user,
    } as never);
    ctx.app.internalCalls.take(key);
    const replayed = await ctx.app.inject({
      method: 'GET',
      url: '/api/v0/auth/me',
      headers: { [INTERNAL_HEADER]: key },
    });
    expect(replayed.statusCode).toBe(401);
  });

  it('accepts a valid internal key as the OAuth principal, without CSRF', async () => {
    const me = await ctx.app.inject({
      method: 'GET',
      url: '/api/v0/auth/me',
      headers: alice.headers,
    });
    const [user] = await ctx.db.select().from(users).where(eq(users.id, me.json().user.id));
    if (!user) throw new Error('alice missing');
    const key = ctx.app.internalCalls.issue({
      kind: 'oauth',
      user,
      grantId: 'g',
      clientId: 'c',
      clientName: 'Test agent',
      audience: 'mcp',
      mcpScopes: ['mcp:read'],
      apiScopes: [],
      scopes: ['read'],
    });
    const res = await ctx.app.inject({
      method: 'GET',
      url: '/api/v0/auth/me',
      headers: { [INTERNAL_HEADER]: key },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ user: { username: 'alice' }, csrfToken: null });
  });

  async function internalKey(username: string, scopes: TokenScope[]): Promise<string> {
    const [user] = await ctx.db.select().from(users).where(eq(users.username, username));
    if (!user) throw new Error(`${username} missing`);
    return ctx.app.internalCalls.issue({
      kind: 'oauth',
      user,
      grantId: 'g',
      clientId: 'c',
      clientName: 'Test agent',
      audience: 'mcp',
      mcpScopes: ['mcp:read', 'mcp:write'],
      apiScopes: [],
      scopes,
    });
  }

  it('lets an internal key mutate without X-Qualor-CSRF', async () => {
    const res = await ctx.app.inject({
      method: 'POST',
      url: '/api/v0/auth/logout',
      headers: { [INTERNAL_HEADER]: await internalKey('alice', ['write']) },
    });
    expect(res.statusCode).toBe(204);
  });

  it('holds an internal key to the password change its user still owes', async () => {
    await createUser(ctx, { username: 'must-change', passwordChangeRequired: true });
    const res = await ctx.app.inject({
      method: 'GET',
      url: '/api/v0/projects',
      headers: { [INTERNAL_HEADER]: await internalKey('must-change', ['read']) },
    });
    expect([res.statusCode, res.json().code]).toEqual([403, 'PASSWORD_CHANGE_REQUIRED']);
  });

  it('holds an internal key to its REST scopes', async () => {
    const org = await organizationId(ctx, 'default');
    const res = await ctx.app.inject({
      method: 'POST',
      url: '/api/v0/projects',
      headers: { [INTERNAL_HEADER]: await internalKey('admin', ['read']) },
      payload: { organizationId: org, key: 'nope', name: 'Nope' },
    });
    expect([res.statusCode, res.json().code]).toEqual([403, 'INSUFFICIENT_SCOPE']);
  });

  it('keeps a PAT and a session working as before', async () => {
    const pat = await ctx.app.inject({
      method: 'POST',
      url: '/api/v0/tokens',
      headers: alice.headers,
      payload: { name: 'p', scopes: ['read'] },
    });
    const res = await ctx.app.inject({
      method: 'GET',
      url: '/api/v0/auth/me',
      headers: bearer(pat.json().token),
    });
    expect(res.statusCode).toBe(200);
  });
});

describe('OAuth tokens with api: scopes on the REST API (contract C1)', () => {
  let ctx: TestContext;
  let member: Session;
  let viewer: Session;
  let projectId: string;
  let branchId: string;
  let ruleId: string;
  let issueId: string;
  /** Stays open: a refusal on it is never INVALID_TRANSITION. */
  let openIssueId: string;
  let read: string;
  let write: { clientId: string; accessToken: string };
  const FALSE_POSITIVE = { to: 'false_positive', comment: 'not reachable' };
  const issueUrl = (id: string, rest = '') => `/api/v0/issues/${id}${rest}`;
  const as = (
    token: string,
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
    url: string,
    payload?: object,
  ) =>
    ctx.app.inject({
      method,
      url,
      headers: bearer(token),
      ...(payload === undefined ? {} : { payload }),
    });

  beforeAll(async () => {
    // Licensed with the audit log, so the status change below records its event.
    ctx = await rbacContext({ now: () => new Date(), config: { publicUrl: 'https://q.example' } });
    const admin = await login(ctx, 'admin', ADMIN_PASSWORD);
    const org = await organizationId(ctx, 'default');
    const m = await createUser(ctx, { username: 'm' });
    const v = await createUser(ctx, { username: 'v' });
    await addMember(ctx, org, m.id, 'member');
    await addMember(ctx, org, v.id, 'viewer');
    member = await login(ctx, m.username, m.password);
    viewer = await login(ctx, v.username, v.password);
    projectId = (await createProject(ctx, admin, { organizationId: org, key: 'shop' })).id;
    branchId = await mainBranchId(ctx.db, projectId);
    ruleId = await seedRule(ctx.db, { key: 'eslint:eqeqeq' });
    issueId = await seedIssue(ctx.db, { projectId, branchId, ruleId });
    openIssueId = await seedIssue(ctx.db, { projectId, branchId, ruleId });
    read = (await runOAuth(ctx, member, ['api:read'])).accessToken;
    write = await runOAuth(ctx, member, ['api:read', 'api:write']);
  });
  afterAll(async () => {
    await ctx.close();
  });

  it('accepts an api:read token on reads, as its user', async () => {
    const me = await as(read, 'GET', '/api/v0/auth/me');
    expect(me.statusCode).toBe(200);
    expect(me.json()).toMatchObject({ user: { username: 'm' }, csrfToken: null });
    expect((await as(read, 'GET', '/api/v0/projects')).statusCode).toBe(200);
    const issue = await as(read, 'GET', issueUrl(issueId));
    expect([issue.statusCode, issue.json().status]).toEqual([200, 'open']);
  });

  it('refuses every change to an api:read token with 403 INSUFFICIENT_SCOPE', async () => {
    for (const [url, payload] of [
      [issueUrl(issueId, '/transition'), FALSE_POSITIVE],
      [issueUrl(issueId, '/ai/explain'), {}],
    ] as const) {
      const res = await as(read, 'POST', url, payload);
      expect([url, res.statusCode, res.json()]).toEqual([
        url,
        403,
        expect.objectContaining({
          code: 'INSUFFICIENT_SCOPE',
          title: 'This app was allowed to read only',
        }),
      ]);
    }
    expect((await as(read, 'GET', issueUrl(issueId))).json().status).toBe('open');
  });

  it('lets an api:write token mark an issue false positive with a comment and ask the AI assistant', async () => {
    const res = await as(
      write.accessToken,
      'POST',
      issueUrl(issueId, '/transition'),
      FALSE_POSITIVE,
    );
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toMatchObject({ id: issueId, status: 'false_positive' });
    for (const feature of ['explain', 'fix']) {
      const ai = await as(write.accessToken, 'POST', issueUrl(issueId, `/ai/${feature}`), {});
      // Past the scope gate: this server has no LLM provider.
      expect([feature, ai.statusCode, ai.json().code]).toEqual([feature, 409, 'AI_DISABLED']);
    }
  });

  it('refuses an api:write token every other change', async () => {
    for (const [method, url, payload] of [
      ['POST', issueUrl(issueId, '/ai/triage'), {}],
      ['PATCH', issueUrl(issueId), { severity: 'low' }],
      ['POST', '/api/v0/issues/bulk-transition', { ids: [issueId], to: 'open' }],
      ['POST', `/api/v0/projects/${projectId}/jira/links`, { issueIds: [issueId] }],
      ['PUT', '/api/v0/me/notifications', {}],
      ['DELETE', `/api/v0/tokens/${randomUUID()}`, undefined],
      ['POST', '/api/v0/auth/logout', undefined],
    ] as const) {
      const res = await as(write.accessToken, method, url, payload);
      expect([method, url, res.statusCode, res.json()]).toEqual([
        method,
        url,
        403,
        expect.objectContaining({
          code: 'INSUFFICIENT_SCOPE',
          title: 'This app may only change issue statuses and use the AI assistant',
        }),
      ]);
    }
    const issue = (await as(write.accessToken, 'GET', issueUrl(issueId))).json();
    expect([issue.status, issue.severity]).toEqual(['false_positive', 'medium']);
  });

  it("holds an api:write token to its user's role", async () => {
    const token = (await runOAuth(ctx, viewer, ['api:read', 'api:write'])).accessToken;
    for (const [url, payload] of [
      [issueUrl(openIssueId, '/transition'), FALSE_POSITIVE],
      [issueUrl(openIssueId, '/ai/explain'), {}],
    ] as const) {
      const res = await as(token, 'POST', url, payload);
      expect([url, res.statusCode, res.json().code]).toEqual([url, 403, 'FORBIDDEN']);
    }
    expect((await as(token, 'GET', issueUrl(openIssueId))).json().status).toBe('open');
  });

  it('runs a grant holding both families with its api scopes alone', async () => {
    const clientId = await registerClient(ctx);
    const mcp = await consentAgain(ctx, member, clientId, ['mcp:read', 'mcp:write']);
    const api = await consentAgain(ctx, member, clientId, ['api:read']);
    const grant = await resolveAccessToken(ctx.db, api);
    expect(grant).toMatchObject({ mcpScopes: ['mcp:read', 'mcp:write'], apiScopes: ['api:read'] });
    expect((await resolveAccessToken(ctx.db, mcp))?.grantId).toBe(grant?.grantId);
    // The audience is the grant's (contract C1): both its tokens read, neither writes with mcp:write.
    for (const token of [api, mcp]) {
      expect((await as(token, 'GET', '/api/v0/projects')).statusCode).toBe(200);
      const res = await as(token, 'POST', issueUrl(openIssueId, '/transition'), FALSE_POSITIVE);
      expect([res.statusCode, res.json().code]).toEqual([403, 'INSUFFICIENT_SCOPE']);
    }
  });

  it('stops an api token once its grant is disconnected', async () => {
    const t = await runOAuth(ctx, member, ['api:read']);
    expect((await as(t.accessToken, 'GET', '/api/v0/projects')).statusCode).toBe(200);
    const grantId = (await resolveAccessToken(ctx.db, t.accessToken))?.grantId;
    const del = await ctx.app.inject({
      method: 'DELETE',
      url: `/api/v0/me/oauth-grants/${grantId}`,
      headers: member.headers,
    });
    expect(del.statusCode).toBe(204);
    expect((await as(t.accessToken, 'GET', '/api/v0/projects')).statusCode).toBe(401);
  });

  it("records the OAuth client on the status change's audit event", async () => {
    const id = await seedIssue(ctx.db, { projectId, branchId, ruleId });
    const res = await as(write.accessToken, 'POST', issueUrl(id, '/transition'), FALSE_POSITIVE);
    expect(res.statusCode, res.body).toBe(200);
    const events = await ctx.db
      .select()
      .from(auditEvents)
      .where(and(eq(auditEvents.action, 'issue.status_changed'), eq(auditEvents.targetId, id)))
      .orderBy(asc(auditEvents.seq));
    expect(events.map((e) => [e.actorUsername, e.details])).toEqual([
      [
        'm',
        expect.objectContaining({
          from: 'open',
          to: 'false_positive',
          mcpClientId: write.clientId,
        }),
      ],
    ]);
  });
});

describe('resolveAccessToken (spec §4.3)', () => {
  let ctx: TestContext;
  beforeAll(async () => {
    ctx = await createTestContext({ config: { publicUrl: 'https://q.example' } });
  });
  afterAll(async () => {
    await ctx.close();
  });

  async function fresh(name: string, scopes: Parameters<typeof runOAuth>[2] = undefined) {
    const u = await createUser(ctx, { username: name });
    const session = await login(ctx, u.username, u.password);
    const t = await runOAuth(ctx, session, scopes);
    return { ...t, userId: u.id };
  }

  it('resolves a live token to the grant, client and granted scopes', async () => {
    const t = await fresh('rv-live', ['mcp:read']);
    const p = await resolveAccessToken(ctx.db, t.accessToken);
    expect(p).toMatchObject({
      kind: 'oauth',
      clientId: t.clientId,
      clientName: 'Test agent',
      mcpScopes: ['mcp:read'],
      apiScopes: [],
      user: { username: 'rv-live' },
    });
    expect(p?.grantId).toEqual(expect.any(String));
  });

  it("splits a grant's scopes into mcpScopes and apiScopes", async () => {
    const api = await fresh('rv-api', ['api:read', 'api:write']);
    expect(await resolveAccessToken(ctx.db, api.accessToken)).toMatchObject({
      mcpScopes: [],
      apiScopes: ['api:read', 'api:write'],
    });
    const u = await createUser(ctx, { username: 'rv-both' });
    const session = await login(ctx, u.username, u.password);
    const clientId = await registerClient(ctx);
    await consentAgain(ctx, session, clientId, ['mcp:read']);
    const both = await consentAgain(ctx, session, clientId, ['api:read', 'api:write']);
    const p = await resolveAccessToken(ctx.db, both);
    expect(p).toMatchObject({ mcpScopes: ['mcp:read'], apiScopes: ['api:read', 'api:write'] });
    expect(p).not.toHaveProperty('audience');
    expect(p).not.toHaveProperty('scopes');
  });

  it('refuses garbage, a refresh token and a wrong secret with a real prefix', async () => {
    const t = await fresh('rv-bad');
    expect(await resolveAccessToken(ctx.db, 'nonsense')).toBeNull();
    expect(await resolveAccessToken(ctx.db, t.refreshToken)).toBeNull();
    const wrong = t.accessToken.slice(0, -1) + (t.accessToken.endsWith('a') ? 'b' : 'a');
    expect(await resolveAccessToken(ctx.db, wrong)).toBeNull();
  });

  it('refuses revoked, expired, revoked-grant, idle-grant and inactive-user cases', async () => {
    const revoked = await fresh('rv-revoked');
    await ctx.db
      .update(oauthTokens)
      .set({ revokedAt: new Date() })
      .where(eq(oauthTokens.prefix, revoked.accessToken.slice(0, 12)));
    expect(await resolveAccessToken(ctx.db, revoked.accessToken)).toBeNull();

    const live = await fresh('rv-expired');
    expect(await resolveAccessToken(ctx.db, live.accessToken)).not.toBeNull();
    expect(
      await resolveAccessToken(ctx.db, live.accessToken, new Date(Date.now() + 3601_000)),
    ).toBeNull();

    const grantRevoked = await fresh('rv-grant');
    await ctx.db
      .update(oauthGrants)
      .set({ revokedAt: new Date() })
      .where(eq(oauthGrants.userId, grantRevoked.userId));
    expect(await resolveAccessToken(ctx.db, grantRevoked.accessToken)).toBeNull();

    const idle = await fresh('rv-idle');
    await ctx.db
      .update(oauthGrants)
      .set({ lastUsedAt: new Date(Date.now() - 91 * 86_400_000) })
      .where(eq(oauthGrants.userId, idle.userId));
    // A lastUsedAt 91 days back with the present clock: the grant is idle while its access token
    // is still unexpired, so only the idle check can refuse it.
    expect(await resolveAccessToken(ctx.db, idle.accessToken)).toBeNull();

    const gone = await fresh('rv-inactive');
    await ctx.db.update(users).set({ active: false }).where(eq(users.id, gone.userId));
    expect(await resolveAccessToken(ctx.db, gone.accessToken)).toBeNull();
  });

  it('records use on the grant at most once a minute', async () => {
    const t = await fresh('rv-touch');
    const read = async () =>
      (await ctx.db.select().from(oauthGrants).where(eq(oauthGrants.userId, t.userId)))[0]
        ?.lastUsedAt;
    const t0 = new Date(Date.now() + 120_000);
    await resolveAccessToken(ctx.db, t.accessToken, t0);
    expect((await read())?.getTime()).toBe(t0.getTime());
    await resolveAccessToken(ctx.db, t.accessToken, new Date(t0.getTime() + 10_000));
    expect((await read())?.getTime()).toBe(t0.getTime());
  });
});

describe('approving over an idle grant (Task 7 carry-over)', () => {
  let ctx: TestContext;
  beforeAll(async () => {
    ctx = await createTestContext({ config: { publicUrl: 'https://q.example' } });
  });
  afterAll(async () => {
    await ctx.close();
  });

  it('revokes the old grant together with its tokens when it replaces it', async () => {
    const u = await createUser(ctx, { username: 'idle-user' });
    const session = await login(ctx, u.username, u.password);
    const clientId = await registerClient(ctx);
    const first = await authorizeAndApprove(ctx, session, clientId);
    const exchange = await ctx.app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        grant_type: 'authorization_code',
        code: first.code,
        client_id: clientId,
        redirect_uri: first.redirectUri,
        code_verifier: first.verifier,
      }).toString(),
    });
    expect(exchange.statusCode).toBe(200);
    const [old] = await ctx.db.select().from(oauthGrants).where(eq(oauthGrants.userId, u.id));
    if (!old) throw new Error('grant missing');
    await ctx.db
      .update(oauthGrants)
      .set({ lastUsedAt: new Date(Date.now() - 91 * 86_400_000) })
      .where(eq(oauthGrants.id, old.id));

    await authorizeAndApprove(ctx, session, clientId);

    const grants = await ctx.db.select().from(oauthGrants).where(eq(oauthGrants.userId, u.id));
    expect(grants).toHaveLength(2);
    expect(grants.find((g) => g.id === old.id)?.revokedAt).not.toBeNull();
    const tokens = await ctx.db.select().from(oauthTokens).where(eq(oauthTokens.grantId, old.id));
    expect(tokens.length).toBeGreaterThan(0);
    for (const t of tokens) expect(t.revokedAt).not.toBeNull();
  });
});
