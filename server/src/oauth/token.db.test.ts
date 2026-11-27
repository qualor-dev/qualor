import { desc, eq, sql } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  ADMIN_PASSWORD,
  createTestContext,
  createUser,
  login,
  type Session,
  type TestContext,
} from '../../test/app';
import { authorizeAndApprove, oauthTokens, registerClient, tokenRequest } from '../../test/oauth';
import { rbacContext } from '../../test/rbac';
import { auditEvents, oauthGrants, oauthTokens as tokensTable, users } from '../db/schema';
import { refresh, revokeGrant } from './grants';
import { writeMcpPolicy } from './policy';
import { REFRESH_REUSE_GRACE_SECONDS } from './tokens';
import { mcpUrls } from './urls';

const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

/** Moves the replacement time of a rotated refresh token: the created_at of the row replaced_by names. */
async function ageReplacement(ctx: TestContext, refreshToken: string, seconds: number) {
  const [row] = await ctx.db
    .select({ replacedBy: tokensTable.replacedBy })
    .from(tokensTable)
    .where(eq(tokensTable.prefix, refreshToken.slice(0, 12)));
  if (!row?.replacedBy) throw new Error('the token has no replacement');
  await ctx.db
    .update(tokensTable)
    .set({ createdAt: new Date(Date.now() - seconds * 1000) })
    .where(eq(tokensTable.id, row.replacedBy));
}

describe('POST /oauth/token and /oauth/revoke', () => {
  let ctx: TestContext;
  let alice: Session;
  beforeAll(async () => {
    ctx = await createTestContext({ config: { publicUrl: 'https://q.example' } });
    const a = await createUser(ctx, { username: 'alice' });
    alice = await login(ctx, a.username, a.password);
  });
  afterAll(async () => {
    await ctx.close();
  });

  const revoke = (form: Record<string, string>) =>
    ctx.app.inject({
      method: 'POST',
      url: '/oauth/revoke',
      headers: FORM,
      payload: new URLSearchParams(form).toString(),
    });

  it('exchanges a code for tokens, once', async () => {
    const clientId = await registerClient(ctx);
    const { code, verifier, redirectUri } = await authorizeAndApprove(ctx, alice, clientId);
    const form = {
      grant_type: 'authorization_code',
      code,
      client_id: clientId,
      redirect_uri: redirectUri,
      code_verifier: verifier,
    };
    const res = await tokenRequest(ctx, form);
    expect(res.statusCode).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.json()).toMatchObject({
      access_token: expect.stringMatching(/^qlr_oat_/),
      refresh_token: expect.stringMatching(/^qlr_ort_/),
      token_type: 'Bearer',
      expires_in: 3600,
      scope: 'mcp:read mcp:write',
    });
    const replay = await tokenRequest(ctx, form);
    expect([replay.statusCode, replay.json().error]).toEqual([400, 'invalid_grant']);
    // Ruling R6: the replay revoked the grant, so the first refresh token is dead too.
    const refreshed = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: res.json().refresh_token,
      client_id: clientId,
    });
    expect(refreshed.json().error).toBe('invalid_grant');
  });

  it.each([
    ['a wrong verifier', { code_verifier: 'x'.repeat(43) }],
    ['another client', { client_id: 'qlr_cli_other' }],
    ['another redirect URI', { redirect_uri: 'http://127.0.0.1/other' }],
  ])('refuses %s with invalid_grant', async (_name, over) => {
    const clientId = await registerClient(ctx);
    const { code, verifier, redirectUri } = await authorizeAndApprove(ctx, alice, clientId);
    const res = await tokenRequest(ctx, {
      grant_type: 'authorization_code',
      code,
      client_id: clientId,
      redirect_uri: redirectUri,
      code_verifier: verifier,
      ...over,
    });
    expect([res.statusCode, res.json().error]).toEqual([400, 'invalid_grant']);
  });

  it('exchanges and refreshes an api grant; the answer names the api scopes', async () => {
    const clientId = await registerClient(ctx);
    const { code, verifier, redirectUri } = await authorizeAndApprove(ctx, alice, clientId, [
      'api:read',
      'api:write',
    ]);
    const res = await tokenRequest(ctx, {
      grant_type: 'authorization_code',
      code,
      client_id: clientId,
      redirect_uri: redirectUri,
      code_verifier: verifier,
      resource: 'https://q.example/api',
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().scope).toBe('api:read api:write');
    const refreshed = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: res.json().refresh_token,
      client_id: clientId,
    });
    expect(refreshed.statusCode).toBe(200);
    expect(refreshed.json().scope).toBe('api:read api:write');
  });

  it('treats a blank scope and resource as omitted on exchange and refresh (RFC 6749 §3.2)', async () => {
    const clientId = await registerClient(ctx);
    const { code, verifier, redirectUri } = await authorizeAndApprove(ctx, alice, clientId, [
      'api:read',
    ]);
    const exchanged = await tokenRequest(ctx, {
      grant_type: 'authorization_code',
      code,
      client_id: clientId,
      redirect_uri: redirectUri,
      code_verifier: verifier,
      resource: '',
    });
    expect([exchanged.statusCode, exchanged.json().scope]).toEqual([200, 'api:read']);
    const refreshed = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: exchanged.json().refresh_token,
      client_id: clientId,
      scope: '',
      resource: '',
    });
    expect([refreshed.statusCode, refreshed.json().scope]).toEqual([200, 'api:read']);
  });

  it('checks the resource of a code against its request and of a refresh against the grant', async () => {
    const clientId = await registerClient(ctx);
    const { code, verifier, redirectUri } = await authorizeAndApprove(ctx, alice, clientId, [
      'api:read',
    ]);
    const form = {
      grant_type: 'authorization_code',
      code,
      client_id: clientId,
      redirect_uri: redirectUri,
      code_verifier: verifier,
    };
    const wrong = await tokenRequest(ctx, { ...form, resource: 'https://q.example/mcp' });
    expect(wrong.json().error).toBe('invalid_target');
    // The failed try did not spend the code.
    const ok = await tokenRequest(ctx, form);
    expect(ok.statusCode).toBe(200);
    const refresh = (token: string, resource: string) =>
      tokenRequest(ctx, {
        grant_type: 'refresh_token',
        refresh_token: token,
        client_id: clientId,
        resource,
      });
    const bad = await refresh(ok.json().refresh_token, 'https://q.example/mcp');
    expect(bad.json().error).toBe('invalid_target');
    const good = await refresh(ok.json().refresh_token, 'https://q.example/api');
    expect(good.statusCode).toBe(200);
  });

  it('accepts a refresh that echoes the scope of a grant holding both families', async () => {
    const clientId = await registerClient(ctx);
    const exchange = (c: { code: string; verifier: string; redirectUri: string }) =>
      tokenRequest(ctx, {
        grant_type: 'authorization_code',
        code: c.code,
        client_id: clientId,
        redirect_uri: c.redirectUri,
        code_verifier: c.verifier,
      });
    await exchange(await authorizeAndApprove(ctx, alice, clientId, ['mcp:read']));
    const pair = await exchange(await authorizeAndApprove(ctx, alice, clientId, ['api:read']));
    expect(pair.json().scope).toBe('mcp:read api:read');
    const echoed = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: pair.json().refresh_token,
      client_id: clientId,
      scope: 'mcp:read api:read',
    });
    expect(echoed.statusCode).toBe(200);
    // Wider than the grant stays refused.
    const wider = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: echoed.json().refresh_token,
      client_id: clientId,
      scope: 'mcp:read api:write',
    });
    expect(wider.json().error).toBe('invalid_scope');
  });

  it('refuses a wrong resource, an unknown grant type and a repeated parameter', async () => {
    const clientId = await registerClient(ctx);
    const { code, verifier, redirectUri } = await authorizeAndApprove(ctx, alice, clientId);
    const target = await tokenRequest(ctx, {
      grant_type: 'authorization_code',
      code,
      client_id: clientId,
      redirect_uri: redirectUri,
      code_verifier: verifier,
      resource: 'https://other.example/mcp',
    });
    expect(target.json().error).toBe('invalid_target');
    expect((await tokenRequest(ctx, { grant_type: 'password' })).json().error).toBe(
      'unsupported_grant_type',
    );
    const dup = await ctx.app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: 'grant_type=authorization_code&code=a&code=b',
    });
    expect(dup.json().error).toBe('invalid_request');
  });

  it('expires a code after 60 seconds', async () => {
    const clientId = await registerClient(ctx);
    const { code, verifier, redirectUri } = await authorizeAndApprove(ctx, alice, clientId);
    await ctx.db.execute(
      sql`UPDATE oauth_requests SET expires_at = now() - interval '1 second' WHERE status = 'code_issued'`,
    );
    const res = await tokenRequest(ctx, {
      grant_type: 'authorization_code',
      code,
      client_id: clientId,
      redirect_uri: redirectUri,
      code_verifier: verifier,
    });
    expect(res.json().error).toBe('invalid_grant');
  });

  it('rotates refresh tokens, and revokes the grant when a replaced one comes back after the grace period', async () => {
    const t = await oauthTokens(ctx, alice);
    const first = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: t.refreshToken,
      client_id: t.clientId,
    });
    expect(first.statusCode).toBe(200);
    const next = first.json().refresh_token as string;
    expect(next).not.toBe(t.refreshToken);
    await ageReplacement(ctx, t.refreshToken, 31);
    const reuse = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: t.refreshToken,
      client_id: t.clientId,
    });
    expect(reuse.json().error).toBe('invalid_grant');
    const after = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: next,
      client_id: t.clientId,
    });
    expect(after.json().error).toBe('invalid_grant');
  });

  it('narrows the scope on refresh, never widens it', async () => {
    const t = await oauthTokens(ctx, alice, ['mcp:read']);
    const wider = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: t.refreshToken,
      client_id: t.clientId,
      scope: 'mcp:read mcp:write',
    });
    expect(wider.json().error).toBe('invalid_scope');
    const same = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: t.refreshToken,
      client_id: t.clientId,
      scope: 'mcp:read',
    });
    expect([same.statusCode, same.json().scope]).toEqual([200, 'mcp:read']);
  });

  it('stops refreshing for a deactivated user (Review Focus 5)', async () => {
    const b = await createUser(ctx, { username: 'bob' });
    const bob = await login(ctx, b.username, b.password);
    const t = await oauthTokens(ctx, bob);
    await ctx.db.update(users).set({ active: false }).where(eq(users.id, b.id));
    const res = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: t.refreshToken,
      client_id: t.clientId,
    });
    expect(res.json().error).toBe('invalid_grant');
  });

  it('expires a grant unused for 90 days', async () => {
    const c = await createUser(ctx, { username: 'carol' });
    const carol = await login(ctx, c.username, c.password);
    const t = await oauthTokens(ctx, carol);
    const old = new Date(Date.now() - 91 * 86_400_000);
    await ctx.db
      .update(oauthGrants)
      .set({ lastUsedAt: old, createdAt: old })
      .where(eq(oauthGrants.userId, c.id));
    const res = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: t.refreshToken,
      client_id: t.clientId,
    });
    expect(res.json().error).toBe('invalid_grant');
  });

  it('revokes a refresh token (and so its grant), always answering 200', async () => {
    const t = await oauthTokens(ctx, alice);
    const res = await revoke({ token: t.refreshToken, client_id: t.clientId });
    expect(res.statusCode).toBe(200);
    const after = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: t.refreshToken,
      client_id: t.clientId,
    });
    expect(after.json().error).toBe('invalid_grant');
    expect((await revoke({ token: 'qlr_ort_nope', client_id: 'x' })).statusCode).toBe(200);
  });

  it('ignores a revocation from another client', async () => {
    const t = await oauthTokens(ctx, alice);
    const other = await registerClient(ctx);
    expect((await revoke({ token: t.refreshToken, client_id: other })).statusCode).toBe(200);
    const still = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: t.refreshToken,
      client_id: t.clientId,
    });
    expect(still.statusCode).toBe(200);
  });

  it('revokes only an access token when that is what is presented', async () => {
    const t = await oauthTokens(ctx, alice);
    expect((await revoke({ token: t.accessToken, client_id: t.clientId })).statusCode).toBe(200);
    const still = await tokenRequest(ctx, {
      grant_type: 'refresh_token',
      refresh_token: t.refreshToken,
      client_id: t.clientId,
    });
    expect(still.statusCode).toBe(200);
  });

  it('answers two simultaneous refreshes of one token with a pair each, keeping the grant', async () => {
    const t = await oauthTokens(ctx, alice);
    const form = {
      grant_type: 'refresh_token',
      refresh_token: t.refreshToken,
      client_id: t.clientId,
    };
    const [a, b] = await Promise.all([tokenRequest(ctx, form), tokenRequest(ctx, form)]);
    // The loser saw the winner's rotation inside the grace window: a pair of its own.
    expect([a.statusCode, b.statusCode]).toEqual([200, 200]);
    expect(a.json().refresh_token).not.toBe(b.json().refresh_token);
    for (const r of [a, b]) {
      const next = await tokenRequest(ctx, {
        ...form,
        refresh_token: r.json().refresh_token as string,
      });
      expect(next.statusCode).toBe(200);
    }
  });

  const refreshForm = (t: { refreshToken: string; clientId: string }) => ({
    grant_type: 'refresh_token',
    refresh_token: t.refreshToken,
    client_id: t.clientId,
  });

  it('survives a refresh racing a replayed old token: no 500, grant revoked', async () => {
    const iterations = 8;
    for (let i = 0; i < iterations; i += 1) {
      const t = await oauthTokens(ctx, alice);
      const first = await tokenRequest(ctx, refreshForm(t));
      expect(first.statusCode).toBe(200);
      const current = first.json().refresh_token as string;
      await ageReplacement(ctx, t.refreshToken, 31);
      const [a, b] = await Promise.all([
        tokenRequest(ctx, refreshForm({ ...t, refreshToken: current })),
        tokenRequest(ctx, refreshForm(t)),
      ]);
      expect(a.statusCode).toBeLessThan(500);
      expect(b.statusCode).toBeLessThan(500);
      const [grant] = await ctx.db
        .select({ revokedAt: oauthGrants.revokedAt })
        .from(oauthGrants)
        .innerJoin(tokensTable, eq(tokensTable.grantId, oauthGrants.id))
        .where(eq(tokensTable.prefix, t.refreshToken.slice(0, 12)));
      expect(grant?.revokedAt).not.toBeNull();
    }
  });

  const grantRevokedAt = async (refreshToken: string) => {
    const [grant] = await ctx.db
      .select({ revokedAt: oauthGrants.revokedAt })
      .from(oauthGrants)
      .innerJoin(tokensTable, eq(tokensTable.grantId, oauthGrants.id))
      .where(eq(tokensTable.prefix, refreshToken.slice(0, 12)));
    return grant?.revokedAt ?? null;
  };
  const replacedByOf = async (refreshToken: string) => {
    const [row] = await ctx.db
      .select({ replacedBy: tokensTable.replacedBy })
      .from(tokensTable)
      .where(eq(tokensTable.prefix, refreshToken.slice(0, 12)));
    return row?.replacedBy ?? null;
  };

  it('accepts a replaced refresh token for 30 seconds from the same client: a fresh pair, the grant kept', async () => {
    const t = await oauthTokens(ctx, alice);
    const from = ctx.logs.length;
    const r1 = await tokenRequest(ctx, refreshForm(t));
    expect(r1.statusCode).toBe(200);
    const again = await tokenRequest(ctx, refreshForm(t));
    expect(again.statusCode).toBe(200);
    expect(again.json().refresh_token).not.toBe(r1.json().refresh_token);
    expect(await grantRevokedAt(t.refreshToken)).toBeNull();
    // The grace presentation, not the first rotation, leaves one info line: grant and client only.
    const [row] = await ctx.db
      .select({ grantId: tokensTable.grantId })
      .from(tokensTable)
      .where(eq(tokensTable.prefix, t.refreshToken.slice(0, 12)));
    const lines = ctx.logs.slice(from);
    const grace = lines
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .filter((line) => line.msg === 'refresh token presented again inside the grace window');
    expect(grace).toEqual([
      expect.objectContaining({ level: 30, grantId: row?.grantId, clientId: t.clientId }),
    ]);
    for (const token of [t.refreshToken, r1.json().refresh_token, again.json().refresh_token]) {
      expect(lines.join('\n')).not.toContain(token);
    }
  });

  it('keeps every token issued from one predecessor inside the window valid until its first use', async () => {
    const t = await oauthTokens(ctx, alice);
    const r1 = (await tokenRequest(ctx, refreshForm(t))).json().refresh_token as string;
    const r2 = (await tokenRequest(ctx, refreshForm(t))).json().refresh_token as string;
    const r3 = await tokenRequest(ctx, refreshForm({ ...t, refreshToken: r1 }));
    const r4 = await tokenRequest(ctx, refreshForm({ ...t, refreshToken: r2 }));
    expect([r3.statusCode, r4.statusCode]).toEqual([200, 200]);
    await ageReplacement(ctx, r2, 31);
    const late = await tokenRequest(ctx, refreshForm({ ...t, refreshToken: r2 }));
    expect(late.json().error).toBe('invalid_grant');
    expect(await grantRevokedAt(t.refreshToken)).not.toBeNull();
  });

  it('keeps the window fixed: a second presentation inside it works and the replacement time does not move', async () => {
    const t = await oauthTokens(ctx, alice);
    const r1 = (await tokenRequest(ctx, refreshForm(t))).json().refresh_token as string;
    const before = await replacedByOf(t.refreshToken);
    expect((await tokenRequest(ctx, refreshForm(t))).statusCode).toBe(200);
    expect((await tokenRequest(ctx, refreshForm(t))).statusCode).toBe(200);
    expect(await replacedByOf(t.refreshToken)).toBe(before);
    const [named] = await ctx.db
      .select({ prefix: tokensTable.prefix })
      .from(tokensTable)
      .where(eq(tokensTable.id, before!));
    expect(named?.prefix).toBe(r1.slice(0, 12));
  });

  it('refuses a replaced token from another client inside the window without revoking the grant', async () => {
    const t = await oauthTokens(ctx, alice);
    expect((await tokenRequest(ctx, refreshForm(t))).statusCode).toBe(200);
    const other = await registerClient(ctx);
    const res = await tokenRequest(ctx, refreshForm({ ...t, clientId: other }));
    expect(res.json().error).toBe('invalid_grant');
    expect(await grantRevokedAt(t.refreshToken)).toBeNull();
  });

  it('treats a replaced token whose replacement row is gone as reuse', async () => {
    const t = await oauthTokens(ctx, alice);
    expect((await tokenRequest(ctx, refreshForm(t))).statusCode).toBe(200);
    // replaced_by has no foreign key, so the row can disappear (a purge of old tokens).
    await ctx.db
      .delete(tokensTable)
      .where(eq(tokensTable.id, (await replacedByOf(t.refreshToken))!));
    const res = await tokenRequest(ctx, refreshForm(t));
    expect(res.json().error).toBe('invalid_grant');
    expect(await grantRevokedAt(t.refreshToken)).not.toBeNull();
  });

  it('counts the window inclusively: 30 000 ms is inside, 30 001 ms is outside', async () => {
    expect(REFRESH_REUSE_GRACE_SECONDS).toBe(30);
    const resources = mcpUrls('https://q.example')!;
    const t0 = new Date(Date.now() + 1000);
    const call = (t: { refreshToken: string; clientId: string }, at: Date) =>
      refresh(
        ctx.db,
        {
          refreshToken: t.refreshToken,
          clientId: t.clientId,
          scopes: null,
          resource: null,
          resources,
        },
        at,
      );
    const inside = await oauthTokens(ctx, alice);
    expect((await call(inside, t0)).ok).toBe(true);
    expect((await call(inside, new Date(t0.getTime() + 30_000))).ok).toBe(true);
    const outside = await oauthTokens(ctx, alice);
    expect((await call(outside, t0)).ok).toBe(true);
    expect(await call(outside, new Date(t0.getTime() + 30_001))).toMatchObject({
      ok: false,
      error: 'invalid_grant',
      revokedGrant: { reason: 'refresh_reuse' },
    });
  });

  it('refuses a refresh from another client, an expired token, a wrong resource and a revoked grant', async () => {
    const t = await oauthTokens(ctx, alice);
    const other = await registerClient(ctx);
    expect((await tokenRequest(ctx, { ...refreshForm(t), client_id: other })).json().error).toBe(
      'invalid_grant',
    );
    expect(
      (await tokenRequest(ctx, { ...refreshForm(t), resource: 'https://other.example/mcp' })).json()
        .error,
    ).toBe('invalid_target');
    await ctx.db
      .update(tokensTable)
      .set({ expiresAt: new Date(Date.now() - 1000) })
      .where(eq(tokensTable.prefix, t.refreshToken.slice(0, 12)));
    expect((await tokenRequest(ctx, refreshForm(t))).json().error).toBe('invalid_grant');

    const u = await oauthTokens(ctx, alice);
    const [row] = await ctx.db
      .select({ grantId: tokensTable.grantId })
      .from(tokensTable)
      .where(eq(tokensTable.prefix, u.refreshToken.slice(0, 12)));
    expect(await revokeGrant(ctx.db, row?.grantId ?? '', null)).toBe(true);
    expect((await tokenRequest(ctx, refreshForm(u))).json().error).toBe('invalid_grant');
  });

  it('refuses a refresh once the administrator blocked the client, keeping the grant', async () => {
    const t = await oauthTokens(ctx, alice);
    await writeMcpPolicy(ctx.db, { dcr: false, cimd: true, allowedClients: [] });
    try {
      expect((await tokenRequest(ctx, refreshForm(t))).json().error).toBe('invalid_grant');
    } finally {
      await writeMcpPolicy(ctx.db, { dcr: true, cimd: true, allowedClients: [] });
    }
    const [row] = await ctx.db
      .select({ revokedAt: oauthGrants.revokedAt })
      .from(oauthGrants)
      .innerJoin(tokensTable, eq(tokensTable.grantId, oauthGrants.id))
      .where(eq(tokensTable.prefix, t.refreshToken.slice(0, 12)));
    expect(row?.revokedAt).toBeNull();
    expect((await tokenRequest(ctx, refreshForm(t))).statusCode).toBe(200);
  });

  it('rejects a repeated parameter on /oauth/revoke', async () => {
    const res = await ctx.app.inject({
      method: 'POST',
      url: '/oauth/revoke',
      headers: FORM,
      payload: 'token=a&token=b&client_id=x',
    });
    expect([res.statusCode, res.json().error]).toEqual([400, 'invalid_request']);
  });

  it('answers two simultaneous exchanges of one code with at most one pair', async () => {
    const clientId = await registerClient(ctx);
    const { code, verifier, redirectUri } = await authorizeAndApprove(ctx, alice, clientId);
    const form = {
      grant_type: 'authorization_code',
      code,
      client_id: clientId,
      redirect_uri: redirectUri,
      code_verifier: verifier,
    };
    const [a, b] = await Promise.all([tokenRequest(ctx, form), tokenRequest(ctx, form)]);
    expect([a, b].filter((r) => r.statusCode === 200).length).toBeLessThanOrEqual(1);
    // The loser's replay revoked the grant the winner just got: its refresh token is dead.
    const winner = [a, b].find((r) => r.statusCode === 200);
    if (winner) {
      const next = await tokenRequest(ctx, {
        grant_type: 'refresh_token',
        refresh_token: winner.json().refresh_token as string,
        client_id: clientId,
      });
      expect(next.json().error).toBe('invalid_grant');
    }
  });
});

describe('OAuth grant revocation audit', () => {
  it('records oauth.grant_revoked on refresh reuse, code reuse and a client revoke', async () => {
    const ctx = await rbacContext({
      now: () => new Date('2027-01-01T00:00:00Z'),
      config: { publicUrl: 'https://q.example' },
    });
    try {
      const admin = await login(ctx, 'admin', ADMIN_PASSWORD);
      const latest = async () => {
        const [event] = await ctx.db
          .select()
          .from(auditEvents)
          .where(eq(auditEvents.action, 'oauth.grant_revoked'))
          .orderBy(desc(auditEvents.seq))
          .limit(1);
        return event;
      };

      const t = await oauthTokens(ctx, admin);
      const form = {
        grant_type: 'refresh_token',
        refresh_token: t.refreshToken,
        client_id: t.clientId,
      };
      expect((await tokenRequest(ctx, form)).statusCode).toBe(200);
      await ageReplacement(ctx, t.refreshToken, 31);
      expect((await tokenRequest(ctx, form)).statusCode).toBe(400);
      const reuse = await latest();
      // The request context is kept: no user acted, but the address and user agent are known.
      expect(reuse?.actorType).toBe('anonymous');
      expect(reuse?.ip).toBe('127.0.0.1');
      expect(reuse?.userAgent).toBe('lightMyRequest');
      expect(reuse?.targetType).toBe('oauth_grant');
      expect(reuse?.details).toMatchObject({ clientId: t.clientId, reason: 'refresh_reuse' });

      const clientId = await registerClient(ctx);
      const { code, verifier, redirectUri } = await authorizeAndApprove(ctx, admin, clientId);
      const exchange = {
        grant_type: 'authorization_code',
        code,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      };
      expect((await tokenRequest(ctx, exchange)).statusCode).toBe(200);
      expect((await tokenRequest(ctx, exchange)).statusCode).toBe(400);
      const codeReuse = await latest();
      expect(codeReuse?.details).toMatchObject({ clientId, reason: 'code_reuse' });
      expect(codeReuse?.ip).toBe('127.0.0.1');

      const u = await oauthTokens(ctx, admin);
      const res = await ctx.app.inject({
        method: 'POST',
        url: '/oauth/revoke',
        headers: FORM,
        payload: new URLSearchParams({ token: u.refreshToken, client_id: u.clientId }).toString(),
      });
      expect(res.statusCode).toBe(200);
      const revoked = await latest();
      expect(revoked?.details).toMatchObject({ clientId: u.clientId, reason: 'user' });
      expect(revoked?.ip).toBe('127.0.0.1');
    } finally {
      await ctx.close();
    }
  });
});
