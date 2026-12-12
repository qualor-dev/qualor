import { and, eq, like, sql } from 'drizzle-orm';
import Fastify, { type FastifyInstance, type LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { addMember, createUser, organizationId, type TestContext } from '../../test/app';
import { ENTERPRISE_FEATURES } from '../../test/license';
import {
  activeSessions,
  auditRows,
  givePersonalToken,
  giveSession,
  linkScimIdentityToAdmin,
  licensedEdition,
  liveTokens,
  ONE_CONNECTION_FEATURES,
  oidcConnection,
  orgRoleOf,
  scimApp,
  scimDeps,
  ssoContext,
  userActive,
  userIdOfIdentity,
} from '../../test/sso';
import { SYSTEM_ACTOR } from '../audit/recorder';
import { issueAccountToken, peekAccountToken } from '../auth/account-tokens';
import {
  accountTokens,
  identities,
  memberships,
  users,
  type IdentityLinkMethod,
} from '../db/schema';
import { inEffectConnectionIds } from '../sso/connections';
import { replaceMappings } from '../sso/groups';
import { updateSignInSettings } from '../sso/sign-in-policy';
import { handleScim } from './handle';
import { createScimToken } from './tokens';

/** Inside the test licence's validity (issued 2026-10-01). */
const LICENSED = () => new Date('2027-01-01T00:00:00Z');
const USER = 'urn:ietf:params:scim:schemas:core:2.0:User';
const PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';

type Scim = (
  method: string,
  path: string,
  body?: unknown,
  auth?: string | null,
) => Promise<LightMyRequestResponse>;

function client(app: FastifyInstance, token: string): Scim {
  return (method, path, body, auth = `Bearer ${token}`) =>
    app.inject({
      method: method as never,
      url: `/scim/v2${path}`,
      headers: {
        ...(auth === null ? {} : { authorization: auth }),
        'content-type': 'application/scim+json',
      },
      ...(body === undefined ? {} : { payload: JSON.stringify(body) }),
    });
}

async function tokenFor(ctx: TestContext, connectionId: string): Promise<string> {
  return (
    await createScimToken(scimDeps(ctx), SYSTEM_ACTOR, {
      connectionId,
      name: `t-${Math.random().toString(36).slice(2, 8)}`,
      expiresAt: null,
    })
  ).token;
}

const deactivate = {
  schemas: [PATCH],
  Operations: [{ op: 'replace', path: 'active', value: false }],
};

describe('SCIM Users (sso-scim.md §12.4–§12.6)', () => {
  let ctx: TestContext;
  let conn: string;
  let linking: string;
  let app: FastifyInstance;
  let scim: Scim;
  let scimLinking: Scim;
  const newUser = async (userName: string, extra: Record<string, unknown> = {}, as = scim) => {
    const res = await as('POST', '/Users', { schemas: [USER], userName, ...extra });
    expect(res.statusCode, res.body).toBe(201);
    return res.json().id as string;
  };

  beforeAll(async () => {
    ctx = await ssoContext({ now: LICENSED });
    conn = await oidcConnection(ctx, { groupSource: 'scim' });
    linking = await oidcConnection(ctx, { name: 'Linking', linkByEmail: true });
    app = scimApp(ctx);
    await app.ready();
    scim = client(app, await tokenFor(ctx, conn));
    scimLinking = client(app, await tokenFor(ctx, linking));
  });
  afterAll(async () => {
    await app.close();
    await ctx.close();
  });

  it('creates a user without a password, the username from userName’s local part, and records scim.user_created', async () => {
    const id = await newUser('Kim.Lee@acme.example', {
      name: { givenName: 'Kim', familyName: 'Lee' },
      emails: [{ value: 'kim@acme.example', type: 'work' }],
    });
    const [row] = await ctx.db
      .select({ user: users, identity: identities })
      .from(identities)
      .innerJoin(users, eq(users.id, identities.userId))
      .where(eq(identities.id, id));
    expect(row?.user).toMatchObject({
      username: 'Kim.Lee',
      passwordHash: null,
      isInstanceAdmin: false,
      email: 'kim@acme.example',
      displayName: 'Kim Lee',
      active: true,
    });
    expect(row?.identity).toMatchObject({ subject: null, linkedBy: 'scim', connectionId: conn });
    const events = (await auditRows(ctx)).filter((e) => e.action === 'scim.user_created');
    expect(events.at(-1)).toMatchObject({
      actorType: 'system',
      targetId: row?.user.id,
      details: { connectionId: conn, linkedExisting: false },
    });
  });

  it('refuses a taken externalId on create and on PATCH (409 uniqueness)', async () => {
    await newUser('ext1@acme.example', { externalId: 'oid-1' });
    const other = await newUser('ext2@acme.example', { externalId: 'oid-2' });
    expect(
      (
        await scim('POST', '/Users', {
          schemas: [USER],
          userName: 'ext3@acme.example',
          externalId: 'oid-1',
        })
      ).json(),
    ).toMatchObject({ status: '409', scimType: 'uniqueness' });
    const res = await scim('PATCH', `/Users/${other}`, {
      schemas: [PATCH],
      Operations: [{ op: 'replace', path: 'externalId', value: 'oid-1' }],
    });
    expect(res.statusCode).toBe(409);
    expect(res.headers['content-type']).toBe('application/scim+json; charset=utf-8');
    expect(res.json()).toMatchObject({ scimType: 'uniqueness' });
  });

  it('refuses an email another account has, on create and on PATCH', async () => {
    await createUser(ctx, { username: 'owner1', email: 'owner1@acme.example' });
    const res = await scim('POST', '/Users', {
      schemas: [USER],
      userName: 'x1@acme.example',
      emails: [{ value: 'OWNER1@acme.example', primary: true }],
    });
    expect(res.json()).toMatchObject({
      status: '409',
      scimType: 'uniqueness',
      detail: expect.stringContaining('enable linking by verified email'),
    });
    const id = await newUser('x2@acme.example');
    expect(
      (
        await scim('PATCH', `/Users/${id}`, {
          schemas: [PATCH],
          Operations: [
            { op: 'add', path: 'emails[type eq "work"].value', value: 'owner1@acme.example' },
          ],
        })
      ).json(),
    ).toMatchObject({ status: '409', scimType: 'uniqueness' });
  });

  it('links an existing user by email with linkByEmail, never an instance admin', async () => {
    const existing = await createUser(ctx, { username: 'lena', email: 'lena@acme.example' });
    const res = await scimLinking('POST', '/Users', {
      schemas: [USER],
      userName: 'lena@idp.example',
      displayName: 'Lena L',
      emails: [{ value: 'lena@acme.example', primary: true }],
    });
    expect(res.statusCode).toBe(201);
    expect(await userIdOfIdentity(ctx, res.json().id)).toBe(existing.id);
    expect(res.json()).toMatchObject({ displayName: 'Lena L', active: true });
    const created = (await auditRows(ctx)).filter((e) => e.action === 'scim.user_created');
    expect(created.at(-1)).toMatchObject({
      targetId: existing.id,
      details: { linkedExisting: true },
    });
    // A second SCIM user with the same email: that user already has an identity here.
    expect(
      (
        await scimLinking('POST', '/Users', {
          schemas: [USER],
          userName: 'lena2@idp.example',
          emails: [{ value: 'lena@acme.example', primary: true }],
        })
      ).json(),
    ).toMatchObject({
      status: '409',
      scimType: 'uniqueness',
      detail: 'That Qualor account already has a SCIM user on this connection',
    });
    // An instance admin is never linked (spec §8.3), nor an inactive user.
    await createUser(ctx, { username: 'boss', email: 'boss@acme.example', isInstanceAdmin: true });
    await createUser(ctx, { username: 'gone', email: 'gone@acme.example', active: false });
    for (const email of ['boss@acme.example', 'gone@acme.example']) {
      expect(
        (
          await scimLinking('POST', '/Users', {
            schemas: [USER],
            userName: `x-${email}`,
            emails: [{ value: email, primary: true }],
          })
        ).json(),
      ).toMatchObject({ status: '409', scimType: 'uniqueness' });
    }
  });

  it('PUT clears the optional attributes it leaves out, and active absent means true', async () => {
    const id = await newUser('put@acme.example', {
      externalId: 'put-ext',
      displayName: 'Put P',
      name: { givenName: 'Put', familyName: 'P' },
      emails: [{ value: 'put@acme.example' }],
      active: false,
    });
    const res = await scim('PUT', `/Users/${id}`, {
      schemas: [USER],
      userName: 'put@acme.example',
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body).toMatchObject({
      userName: 'put@acme.example',
      name: {},
      emails: [],
      active: true,
    });
    expect(body.externalId).toBeUndefined();
    expect(body.displayName).toBeUndefined();
    const updated = (await auditRows(ctx)).filter((e) => e.action === 'scim.user_updated').at(-1);
    expect(
      (updated?.details as { changes: { field: string }[] }).changes.map((c) => c.field).sort(),
    ).toEqual(['displayName', 'email', 'externalId']);
    expect((await auditRows(ctx)).at(-1)?.action).toBe('scim.user_reactivated');
  });

  it('deactivation records the sessions ended and tokens revoked; memberships stay', async () => {
    const id = await newUser('deact@acme.example');
    const userId = await userIdOfIdentity(ctx, id);
    await giveSession(ctx, userId);
    await giveSession(ctx, userId);
    await givePersonalToken(ctx, userId);
    const res = await scim('PATCH', `/Users/${id}`, deactivate);
    expect(res.json().active).toBe(false);
    const event = (await auditRows(ctx)).at(-1);
    expect(event).toMatchObject({
      action: 'scim.user_deactivated',
      targetId: userId,
      details: { connectionId: conn, sessionsEnded: 2, tokensRevoked: 1 },
    });
    expect(await activeSessions(ctx, userId)).toBe(0);
    expect(await liveTokens(ctx, userId)).toBe(0);
    // Reactivation does not bring the revoked token back.
    const on = await scim('PATCH', `/Users/${id}`, {
      schemas: [PATCH],
      Operations: [{ op: 'replace', path: 'active', value: 'True' }],
    });
    expect(on.json().active).toBe(true);
    expect(await liveTokens(ctx, userId)).toBe(0);
  });

  it('deactivation also ends pending account links (mail E2)', async () => {
    const id = await newUser('linked@acme.example');
    const userId = await userIdOfIdentity(ctx, id);
    await issueAccountToken(ctx.db, {
      userId,
      kind: 'invitation',
      createdBy: null,
      ttlMinutes: 60,
    });
    await issueAccountToken(ctx.db, {
      userId,
      kind: 'password_reset',
      createdBy: null,
      ttlMinutes: 60,
    });
    await scim('PATCH', `/Users/${id}`, deactivate);
    expect(
      await ctx.db.select().from(accountTokens).where(eq(accountTokens.userId, userId)),
    ).toEqual([]);
  });

  it('deleting a user also ends their pending account links (mail E2)', async () => {
    const id = await newUser('linked-deleted@acme.example');
    const userId = await userIdOfIdentity(ctx, id);
    await issueAccountToken(ctx.db, {
      userId,
      kind: 'invitation',
      createdBy: null,
      ttlMinutes: 60,
    });
    await issueAccountToken(ctx.db, {
      userId,
      kind: 'password_reset',
      createdBy: null,
      ttlMinutes: 60,
    });
    expect((await scim('DELETE', `/Users/${id}`)).statusCode).toBe(204);
    expect(
      await ctx.db.select().from(accountTokens).where(eq(accountTokens.userId, userId)),
    ).toEqual([]);
  });

  it('an email change by PATCH or PUT ends pending account links; letter case alone keeps them (mail E2)', async () => {
    const issueBoth = async (userId: string) => {
      const links = [];
      for (const kind of ['invitation', 'password_reset'] as const) {
        const { token } = await issueAccountToken(ctx.db, {
          userId,
          kind,
          createdBy: null,
          ttlMinutes: 60,
        });
        links.push({ token, kind });
      }
      return links;
    };
    const live = async (links: { token: string; kind: 'invitation' | 'password_reset' }[]) =>
      Promise.all(
        links.map(async (l) => (await peekAccountToken(ctx.db, l.token, l.kind)) !== null),
      );
    const putEmail = (id: string, value: string) =>
      scim('PUT', `/Users/${id}`, {
        schemas: [USER],
        userName: 'mover@acme.example',
        emails: [{ value, primary: true }],
      });
    const id = await newUser('mover@acme.example', { emails: [{ value: 'mover@acme.example' }] });
    const userId = await userIdOfIdentity(ctx, id);
    const links = await issueBoth(userId);
    expect((await putEmail(id, 'MOVER@acme.example')).statusCode).toBe(200);
    expect(await live(links)).toEqual([true, true]);
    const patched = await scim('PATCH', `/Users/${id}`, {
      schemas: [PATCH],
      Operations: [
        { op: 'replace', path: 'emails[type eq "work"].value', value: 'mover2@acme.example' },
      ],
    });
    expect(patched.statusCode, patched.body).toBe(200);
    expect(await live(links)).toEqual([false, false]);
    const again = await issueBoth(userId);
    expect((await putEmail(id, 'mover3@acme.example')).statusCode).toBe(200);
    expect(await live(again)).toEqual([false, false]);
  });

  it('refuses to deactivate or delete the last usable break-glass admin while the policy is break_glass_only', async () => {
    const bg = await createUser(ctx, { username: 'glass', isInstanceAdmin: true });
    const identity = await linkScimIdentityToAdmin(ctx, conn, bg.id);
    const enabled = await oidcConnection(ctx, { name: 'Enabled', enabled: true });
    expect(enabled).toBeTruthy();
    await updateSignInSettings({ db: ctx.db, audit: scimDeps(ctx).audit }, SYSTEM_ACTOR, {
      passwordSignIn: 'break_glass_only',
      breakGlassUserIds: [bg.id],
    });
    try {
      for (const res of [
        await scim('PATCH', `/Users/${identity}`, deactivate),
        await scim('DELETE', `/Users/${identity}`),
      ]) {
        expect(res.statusCode).toBe(400);
        expect(res.json()).toMatchObject({ status: '400', scimType: 'mutability' });
      }
      expect(await userActive(ctx, bg.id)).toBe(true);
    } finally {
      await updateSignInSettings({ db: ctx.db, audit: scimDeps(ctx).audit }, SYSTEM_ACTOR, {
        passwordSignIn: 'everyone',
        breakGlassUserIds: [],
      });
    }
  });

  it('never changes is_instance_admin', async () => {
    const id = await newUser('noadmin@acme.example');
    await scim('PATCH', `/Users/${id}`, {
      schemas: [PATCH],
      Operations: [
        { op: 'replace', path: 'isInstanceAdmin', value: true },
        { op: 'replace', value: { isInstanceAdmin: true, roles: [{ value: 'admin' }] } },
      ],
    });
    const [row] = await ctx.db
      .select({ admin: users.isInstanceAdmin })
      .from(users)
      .where(eq(users.id, await userIdOfIdentity(ctx, id)));
    expect(row?.admin).toBe(false);
  });

  it('attributes= keeps id, schemas, meta and the listed ones', async () => {
    const id = await newUser('attrs@acme.example', { emails: [{ value: 'attrs@acme.example' }] });
    const res = await scim(
      'GET',
      `/Users?filter=${encodeURIComponent(`id eq "${id}"`)}&attributes=userName,name.givenName`,
    );
    const [r] = res.json().Resources;
    expect(Object.keys(r).sort()).toEqual(['id', 'meta', 'name', 'schemas', 'userName']);
  });

  it('pages with startIndex and count: clamps, count=0 and the order of creation', async () => {
    const pager = await oidcConnection(ctx, { name: 'Pager' });
    const p = client(app, await tokenFor(ctx, pager));
    const ids = [];
    for (const n of [1, 2, 3]) ids.push(await newUser(`page${n}@acme.example`, {}, p));
    expect((await p('GET', '/Users?count=0')).json()).toMatchObject({
      totalResults: 3,
      itemsPerPage: 0,
      Resources: [],
    });
    expect((await p('GET', '/Users?count=-4')).json()).toMatchObject({
      totalResults: 3,
      Resources: [],
    });
    const all = (await p('GET', '/Users?count=5000&startIndex=0')).json();
    expect(all).toMatchObject({ totalResults: 3, startIndex: 1, itemsPerPage: 3 });
    expect(all.Resources.map((r: { id: string }) => r.id)).toEqual(ids);
    const second = (await p('GET', '/Users?startIndex=2&count=1')).json();
    expect(second).toMatchObject({ totalResults: 3, startIndex: 2, itemsPerPage: 1 });
    expect(second.Resources[0].id).toBe(ids[1]);
    expect((await p('GET', '/Users?startIndex=abc&count=x')).json().itemsPerPage).toBe(3);
    expect((await p('GET', '/Users?startIndex=9')).json()).toMatchObject({
      totalResults: 3,
      Resources: [],
    });
  });

  it('filters by emails.value and externalId; a malformed id is 404 or no result', async () => {
    const id = await newUser('filt@acme.example', {
      externalId: 'filt-ext',
      emails: [{ value: 'Filt@Acme.example' }],
    });
    for (const f of [
      'emails.value eq "filt@acme.example"',
      'emails[type eq "work"].value eq "FILT@acme.example"',
      'externalId eq "filt-ext"',
    ]) {
      expect((await scim('GET', `/Users?filter=${encodeURIComponent(f)}`)).json()).toMatchObject({
        totalResults: 1,
        Resources: [{ id }],
      });
    }
    expect(
      (await scim('GET', `/Users?filter=${encodeURIComponent('externalId eq "FILT-EXT"')}`)).json()
        .totalResults,
    ).toBe(0);
    expect(
      (await scim('GET', `/Users?filter=${encodeURIComponent('id eq "nope"')}`)).json()
        .totalResults,
    ).toBe(0);
    expect((await scim('GET', '/Users/nope')).statusCode).toBe(404);
    expect((await scim('GET', '/Users/0192a000-0000-7000-8000-000000000000')).statusCode).toBe(404);
  });

  it('a token of another connection sees none of this connection’s users (404 on every verb)', async () => {
    const id = await newUser('mine@acme.example');
    const other = client(app, await tokenFor(ctx, linking));
    expect((await other('GET', `/Users/${id}`)).statusCode).toBe(404);
    expect(
      (await other('PUT', `/Users/${id}`, { schemas: [USER], userName: 'mine@acme.example' }))
        .statusCode,
    ).toBe(404);
    expect((await other('PATCH', `/Users/${id}`, deactivate)).statusCode).toBe(404);
    expect((await other('DELETE', `/Users/${id}`)).statusCode).toBe(404);
    expect(
      (
        await other('GET', `/Users?filter=${encodeURIComponent('userName eq "mine@acme.example"')}`)
      ).json().totalResults,
    ).toBe(0);
    expect(await userActive(ctx, await userIdOfIdentity(ctx, id))).toBe(true);
  });

  it('answers malformed bodies, unknown paths and a revoked token with SCIM errors', async () => {
    expect((await scim('POST', '/Users', { schemas: [USER] })).json()).toMatchObject({
      status: '400',
      scimType: 'invalidValue',
    });
    expect((await scim('POST', '/Users', [1, 2])).json()).toMatchObject({
      status: '400',
      scimType: 'invalidSyntax',
    });
    expect(
      (await scim('POST', '/Users', { schemas: [USER], userName: 'a\u0007b' })).json(),
    ).toMatchObject({ status: '400' });
    expect(
      (
        await scim('PATCH', '/Users/0192a000-0000-7000-8000-000000000000', { Operations: [] })
      ).json(),
    ).toMatchObject({ status: '404' });
    for (const path of ['/Nope', '/Users/a/b', '/Bulk']) {
      const res = await scim('GET', path);
      expect(res.statusCode).toBe(404);
      expect(res.headers['content-type']).toBe('application/scim+json; charset=utf-8');
    }
    expect((await scim('POST', '/Users/abc', { userName: 'x' })).statusCode).toBe(404);
  });

  it('after a DELETE, a POST with the same email is refused (409 uniqueness): the user row stays', async () => {
    const id = await newUser('again@acme.example', { emails: [{ value: 'again@acme.example' }] });
    expect((await scim('DELETE', `/Users/${id}`)).statusCode).toBe(204);
    const res = await scim('POST', '/Users', {
      schemas: [USER],
      userName: 'again@acme.example',
      emails: [{ value: 'again@acme.example' }],
    });
    expect(res.json()).toMatchObject({
      status: '409',
      scimType: 'uniqueness',
      detail: expect.stringContaining('enable linking by verified email'),
    });
  });

  it('GET /Users/{id} honours attributes=', async () => {
    const id = await newUser('one@acme.example', { emails: [{ value: 'one@acme.example' }] });
    const res = await scim('GET', `/Users/${id}?attributes=emails`);
    expect(Object.keys(res.json()).sort()).toEqual(['emails', 'id', 'meta', 'schemas']);
    expect(
      Object.keys((await scim('GET', `/Users/${id}?excludedAttributes=members`)).json()),
    ).toContain('userName');
  });

  it('every 401 names the Bearer scheme', async () => {
    for (const auth of [null, 'Basic dXNlcjpwYXNz', 'Bearer qlr_scim_' + 'z'.repeat(32)]) {
      const res = await scim('GET', '/Users', undefined, auth);
      expect(res.statusCode).toBe(401);
      expect(res.headers['www-authenticate']).toBe('Bearer');
    }
  });

  it('answers 500 "Set QUALOR_PUBLIC_URL" without a public URL', async () => {
    const bare = Fastify({ logger: false });
    const deps = scimDeps(ctx);
    bare.all('/scim/v2/*', (req, reply) =>
      handleScim({ ...deps, config: { ...deps.config, publicUrl: null } }, req, reply),
    );
    const res = await client(bare, await tokenFor(ctx, conn))('GET', '/ServiceProviderConfig');
    expect(res.statusCode).toBe(500);
    expect(res.json()).toMatchObject({ status: '500', detail: 'Set QUALOR_PUBLIC_URL' });
    await bare.close();
  });

  it('rate-limits each token to 1 200 requests a minute (429 with Retry-After)', async () => {
    const limited = client(app, await tokenFor(ctx, conn));
    const statuses = await Promise.all(
      Array.from({ length: 1_200 }, () =>
        limited('GET', '/ServiceProviderConfig').then((r) => r.statusCode),
      ),
    );
    expect(statuses.every((s) => s === 200)).toBe(true);
    const res = await limited('GET', '/ServiceProviderConfig');
    expect(res.statusCode).toBe(429);
    expect(res.headers['retry-after']).toBe('60');
    expect(res.json()).toMatchObject({ status: '429' });
    // Another token is not limited.
    expect((await scim('GET', '/ServiceProviderConfig')).statusCode).toBe(200);
  }, 60_000);

  it('never logs the token', async () => {
    const token = await tokenFor(ctx, conn);
    await client(app, token)('GET', '/Users');
    expect(ctx.logs.join('\n')).not.toContain(token.slice(9));
  });
});

describe('SCIM deactivation while the audit anchor is malformed (rbac-audit.md §10.2.1)', () => {
  let ctx: TestContext;
  let app: FastifyInstance;
  let scim: Scim;
  let a: string;
  let b: string;

  beforeAll(async () => {
    ctx = await ssoContext({ now: LICENSED });
    const conn = await oidcConnection(ctx, {});
    app = scimApp(ctx);
    await app.ready();
    scim = client(app, await tokenFor(ctx, conn));
    a = (await scim('POST', '/Users', { schemas: [USER], userName: 'a@acme.example' })).json().id;
    b = (await scim('POST', '/Users', { schemas: [USER], userName: 'b@acme.example' })).json().id;
    await ctx.db.transaction(async (tx) => {
      await tx.execute(sql`ALTER TABLE audit_events DISABLE TRIGGER audit_events_guard`);
      await tx.execute(sql`DELETE FROM audit_events`);
      await tx.execute(sql`ALTER TABLE audit_events ENABLE ALWAYS TRIGGER audit_events_guard`);
    });
    await ctx.db.execute(sql`
      INSERT INTO instance_settings (key, value) VALUES ('audit-chain', '{"throughSeq":1}'::jsonb)`);
  });
  afterAll(async () => {
    await app.close();
    await ctx.close();
  });

  it('deactivates and deletes (the events skipped), but refuses a change that is not access-removing', async () => {
    const userA = await userIdOfIdentity(ctx, a);
    await giveSession(ctx, userA);
    expect((await scim('PATCH', `/Users/${a}`, deactivate)).statusCode).toBe(200);
    expect(await activeSessions(ctx, userA)).toBe(0);
    expect(await userActive(ctx, userA)).toBe(false);
    const rename = await scim('PATCH', `/Users/${b}`, {
      schemas: [PATCH],
      Operations: [{ op: 'replace', path: 'displayName', value: 'B' }],
    });
    expect(rename.statusCode).toBe(409);
    expect(rename.json()).toMatchObject({
      status: '409',
      schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'],
    });
    const userB = await userIdOfIdentity(ctx, b);
    expect((await scim('DELETE', `/Users/${b}`)).statusCode).toBe(204);
    expect(await userActive(ctx, userB)).toBe(false);
    const [left] = await ctx.db
      .select({ id: identities.id })
      .from(identities)
      .where(and(eq(identities.id, b)));
    expect(left).toBeUndefined();
    expect(await auditRows(ctx)).toEqual([]);
  });
});

describe('SCIM on a connection not in effect (sso-scim.md §4.4)', () => {
  it('a SCIM token of a connection not in effect still deactivates a user', async () => {
    // Review Focus 7: a key listing sso, scim and audit-log, without sso.multi.
    const ctx = await ssoContext({ now: LICENSED, features: ONE_CONNECTION_FEATURES });
    const app = scimApp(ctx);
    try {
      await app.ready();
      expect(ctx.edition?.isFeatureActive('sso.multi')).toBe(false);
      // Both enabled under an Enterprise key; the older one stays in effect.
      const enterprise = licensedEdition(ENTERPRISE_FEATURES);
      const inEffect = await oidcConnection(ctx, { enabled: true, edition: enterprise });
      const kept = await oidcConnection(ctx, { enabled: true, edition: enterprise });
      expect([...(await inEffectConnectionIds(ctx.db, ctx.edition!))]).toEqual([inEffect]);
      const scim = client(app, await tokenFor(ctx, kept));
      const created = await scim('POST', '/Users', {
        schemas: [USER],
        userName: 'leaver@acme.example',
      });
      expect(created.statusCode, created.body).toBe(201);
      const identityId = created.json().id as string;
      const userId = await userIdOfIdentity(ctx, identityId);
      await giveSession(ctx, userId);
      await givePersonalToken(ctx, userId);
      const res = await scim('PATCH', `/Users/${identityId}`, deactivate);
      expect(res.statusCode, res.body).toBe(200);
      expect(await userActive(ctx, userId)).toBe(false);
      expect(await activeSessions(ctx, userId)).toBe(0);
      expect(await liveTokens(ctx, userId)).toBe(0);
    } finally {
      await app.close();
      await ctx.close();
    }
  });
});

describe('SCIM adoption of existing same-connection identities (sso-scim.md §12.4)', () => {
  let ctx: TestContext;
  let conn: string;
  let linkingConn: string;
  let otherConn: string;
  let everyoneConn: string;
  let defaultOrg: string;
  let app: FastifyInstance;
  let scim: Scim;
  let scimLinking: Scim;
  let scimEveryone: Scim;

  async function seedIdentity(input: {
    connectionId?: string;
    username: string;
    email?: string | null;
    displayName?: string | null;
    active?: boolean;
    isInstanceAdmin?: boolean;
    subject?: string | null;
    linkedBy?: IdentityLinkMethod;
    ssoUsername?: string | null;
    scimUserName?: string | null;
    lastSignInAt?: Date | null;
  }) {
    const [user] = await ctx.db
      .insert(users)
      .values({
        username: input.username,
        email: input.email ?? null,
        displayName: input.displayName ?? null,
        passwordHash: null,
        passwordChangeRequired: false,
        isInstanceAdmin: input.isInstanceAdmin ?? false,
        active: input.active ?? true,
      })
      .returning();
    if (!user) throw new Error('user insert returned nothing');
    const [identity] = await ctx.db
      .insert(identities)
      .values({
        connectionId: input.connectionId ?? conn,
        userId: user.id,
        subject: input.subject === undefined ? `sub-${input.username}` : input.subject,
        linkedBy: input.linkedBy ?? 'jit',
        ssoUsername: input.ssoUsername ?? null,
        scimUserName: input.scimUserName ?? null,
        lastSignInAt: input.lastSignInAt ?? null,
      })
      .returning();
    if (!identity) throw new Error('identity insert returned nothing');
    return { user, identity };
  }

  beforeAll(async () => {
    ctx = await ssoContext({ now: LICENSED });
    conn = await oidcConnection(ctx, { name: 'Adopt', linkByEmail: false, groupSource: 'none' });
    linkingConn = await oidcConnection(ctx, {
      name: 'Adopt Linking',
      linkByEmail: true,
      groupSource: 'none',
    });
    otherConn = await oidcConnection(ctx, {
      name: 'Adopt Other',
      linkByEmail: false,
      groupSource: 'none',
    });
    everyoneConn = await oidcConnection(ctx, {
      name: 'Adopt Everyone',
      linkByEmail: false,
      groupSource: 'scim',
    });
    defaultOrg = await organizationId(ctx, 'default');
    await replaceMappings({ db: ctx.db, audit: scimDeps(ctx).audit }, SYSTEM_ACTOR, everyoneConn, [
      { group: '*', organizationId: defaultOrg, projectId: null, role: 'member' },
    ]);
    app = scimApp(ctx);
    await app.ready();
    scim = client(app, await tokenFor(ctx, conn));
    scimLinking = client(app, await tokenFor(ctx, linkingConn));
    scimEveryone = client(app, await tokenFor(ctx, everyoneConn));
  });
  afterAll(async () => {
    await app.close();
    await ctx.close();
  });

  it('adopts a JIT identity by ssoUsername when linkByEmail is false and email is null', async () => {
    const signedAt = new Date('2027-01-01T12:00:00.000Z');
    const { user, identity } = await seedIdentity({
      username: 'jit.one',
      email: null,
      displayName: 'Jit One',
      subject: 'sub-jit-one',
      linkedBy: 'jit',
      ssoUsername: 'Jit.One@Acme.Example',
      lastSignInAt: signedAt,
    });
    await addMember(ctx, defaultOrg, user.id, 'project_admin');
    await giveSession(ctx, user.id);
    await givePersonalToken(ctx, user.id);

    // Non-SCIM identities stay invisible to GET /Users until POST /Users adopts them.
    expect(
      (
        await scim(
          'GET',
          `/Users?filter=${encodeURIComponent('userName eq "jit.one@acme.example"')}`,
        )
      ).json().totalResults,
    ).toBe(0);
    expect((await scim('GET', `/Users/${identity.id}`)).statusCode).toBe(404);

    const res = await scim('POST', '/Users', {
      schemas: [USER],
      userName: 'jit.one@acme.example',
      externalId: 'ext-jit-one',
      displayName: 'Jit One SCIM',
      name: { givenName: 'Jit', familyName: 'One' },
      active: true,
    });
    expect(res.statusCode, res.body).toBe(201);
    expect(res.headers.location).toBe(`https://q.example/api/v0/ee/scim/v2/Users/${identity.id}`);
    expect(res.json()).toMatchObject({
      id: identity.id,
      externalId: 'ext-jit-one',
      userName: 'jit.one@acme.example',
      displayName: 'Jit One SCIM',
      name: { givenName: 'Jit', familyName: 'One' },
      emails: [],
      active: true,
    });

    const userRows = await ctx.db.select().from(users).where(like(users.username, 'jit.one%'));
    expect(userRows).toHaveLength(1);
    expect(userRows[0]).toMatchObject({
      id: user.id,
      username: 'jit.one',
      passwordHash: null,
      displayName: 'Jit One SCIM',
      email: null,
      active: true,
    });

    const idRows = await ctx.db
      .select()
      .from(identities)
      .where(and(eq(identities.connectionId, conn), eq(identities.userId, user.id)));
    expect(idRows).toHaveLength(1);
    expect(idRows[0]).toMatchObject({
      id: identity.id,
      subject: 'sub-jit-one',
      linkedBy: 'jit',
      ssoUsername: 'Jit.One@Acme.Example',
      scimUserName: 'jit.one@acme.example',
      scimExternalId: 'ext-jit-one',
      scimName: { givenName: 'Jit', familyName: 'One' },
    });
    expect(idRows[0]?.lastSignInAt?.toISOString()).toBe(signedAt.toISOString());
    expect(idRows[0]?.createdAt.toISOString()).toBe(identity.createdAt.toISOString());

    const [membership] = await ctx.db
      .select()
      .from(memberships)
      .where(and(eq(memberships.organizationId, defaultOrg), eq(memberships.userId, user.id)));
    expect(membership).toMatchObject({ role: 'project_admin', managedByConnectionId: null });
    expect(await activeSessions(ctx, user.id)).toBe(1);
    expect(await liveTokens(ctx, user.id)).toBe(1);

    const events = await auditRows(ctx);
    const tail = events.slice(-2);
    expect(tail[0]).toMatchObject({
      action: 'scim.user_created',
      targetId: user.id,
      details: { connectionId: conn, linkedExisting: true },
    });
    expect(tail[1]).toMatchObject({
      action: 'scim.user_updated',
      targetId: user.id,
      details: {
        connectionId: conn,
        changes: [{ field: 'displayName', from: 'Jit One', to: 'Jit One SCIM' }],
      },
    });
  });

  it.each(['jit', 'verified_email', 'user'] as const)(
    'adopts a pre-0.20 %s identity (ssoUsername null) by email even when linkByEmail is false',
    async (linkedBy) => {
      const signedAt = new Date('2026-10-15T08:00:00.000Z');
      const email = `pre020.${linkedBy}@acme.example`;
      const { user, identity } = await seedIdentity({
        username: `pre020.${linkedBy}`,
        email: `Pre020.${linkedBy}@Acme.Example`,
        subject: `sub-pre020-${linkedBy}`,
        linkedBy,
        ssoUsername: null,
        lastSignInAt: signedAt,
      });

      const res = await scim('POST', '/Users', {
        schemas: [USER],
        userName: `upn.${linkedBy}@acme.example`,
        emails: [{ value: email, primary: true }],
      });
      expect(res.statusCode, res.body).toBe(201);
      expect(res.json()).toMatchObject({
        id: identity.id,
        userName: `upn.${linkedBy}@acme.example`,
        emails: [{ value: email, primary: true, type: 'work' }],
        active: true,
      });

      const idRows = await ctx.db
        .select()
        .from(identities)
        .where(and(eq(identities.connectionId, conn), eq(identities.userId, user.id)));
      expect(idRows).toHaveLength(1);
      expect(idRows[0]).toMatchObject({
        id: identity.id,
        subject: `sub-pre020-${linkedBy}`,
        linkedBy,
        ssoUsername: null,
        scimUserName: `upn.${linkedBy}@acme.example`,
      });
      expect(idRows[0]?.lastSignInAt?.toISOString()).toBe(signedAt.toISOString());
      expect(
        await ctx.db
          .select()
          .from(users)
          .where(like(users.username, `upn.${linkedBy}%`)),
      ).toEqual([]);
      const created = (await auditRows(ctx)).filter((e) => e.action === 'scim.user_created');
      expect(created.at(-1)).toMatchObject({
        targetId: user.id,
        details: { connectionId: conn, linkedExisting: true },
      });
    },
  );

  it('adopts by email when the IdP UPN changed (ssoUsername differs from userName) with linkByEmail false', async () => {
    const { user, identity } = await seedIdentity({
      username: 'upn.changed',
      email: 'changed.upn@acme.example',
      ssoUsername: 'old.upn@acme.example',
    });

    const res = await scim('POST', '/Users', {
      schemas: [USER],
      userName: 'new.upn@acme.example',
      emails: [{ value: 'changed.upn@acme.example', primary: true }],
    });
    expect(res.statusCode, res.body).toBe(201);
    expect(res.json().id).toBe(identity.id);
    const [row] = await ctx.db.select().from(identities).where(eq(identities.id, identity.id));
    expect(row).toMatchObject({
      userId: user.id,
      ssoUsername: 'old.upn@acme.example',
      scimUserName: 'new.upn@acme.example',
    });
  });

  it('applies name-derived displayName, email updates, deactivation, and group sync on adoption', async () => {
    const profile = await seedIdentity({
      username: 'adopt.profile',
      email: 'adopt.old@acme.example',
      displayName: null,
      ssoUsername: 'adopt.profile@acme.example',
    });
    await issueAccountToken(ctx.db, {
      userId: profile.user.id,
      kind: 'invitation',
      createdBy: null,
      ttlMinutes: 60,
    });
    await issueAccountToken(ctx.db, {
      userId: profile.user.id,
      kind: 'password_reset',
      createdBy: null,
      ttlMinutes: 60,
    });
    const updatedRes = await scim('POST', '/Users', {
      schemas: [USER],
      userName: 'adopt.profile@acme.example',
      name: { givenName: 'Ada', familyName: 'Lovelace' },
      emails: [{ value: 'adopt.new@acme.example', primary: true }],
    });
    expect(updatedRes.statusCode, updatedRes.body).toBe(201);
    expect(updatedRes.json()).toMatchObject({
      id: profile.identity.id,
      displayName: 'Ada Lovelace',
      emails: [{ value: 'adopt.new@acme.example', primary: true, type: 'work' }],
    });
    expect(
      await ctx.db.select().from(accountTokens).where(eq(accountTokens.userId, profile.user.id)),
    ).toEqual([]);
    expect((await auditRows(ctx)).at(-1)).toMatchObject({
      action: 'scim.user_updated',
      targetId: profile.user.id,
      details: {
        changes: [
          { field: 'displayName', from: null, to: 'Ada Lovelace' },
          { field: 'email', from: 'adopt.old@acme.example', to: 'adopt.new@acme.example' },
        ],
      },
    });

    const leaver = await seedIdentity({
      username: 'adopt.leaver',
      ssoUsername: 'adopt.leaver@acme.example',
    });
    await giveSession(ctx, leaver.user.id);
    await giveSession(ctx, leaver.user.id);
    await givePersonalToken(ctx, leaver.user.id);
    await issueAccountToken(ctx.db, {
      userId: leaver.user.id,
      kind: 'invitation',
      createdBy: null,
      ttlMinutes: 60,
    });
    const deactivatedRes = await scim('POST', '/Users', {
      schemas: [USER],
      userName: 'adopt.leaver@acme.example',
      active: false,
    });
    expect(deactivatedRes.statusCode, deactivatedRes.body).toBe(201);
    expect(deactivatedRes.json()).toMatchObject({ id: leaver.identity.id, active: false });
    expect(await userActive(ctx, leaver.user.id)).toBe(false);
    expect(await activeSessions(ctx, leaver.user.id)).toBe(0);
    expect(await liveTokens(ctx, leaver.user.id)).toBe(0);
    expect(
      await ctx.db.select().from(accountTokens).where(eq(accountTokens.userId, leaver.user.id)),
    ).toEqual([]);
    const leaverEvents = (await auditRows(ctx)).filter((e) => e.targetId === leaver.user.id);
    expect(leaverEvents.map((e) => e.action)).toEqual([
      'scim.user_created',
      'scim.user_deactivated',
    ]);
    expect(leaverEvents[0]).toMatchObject({ details: { linkedExisting: true } });
    expect(leaverEvents[1]).toMatchObject({ details: { sessionsEnded: 2, tokensRevoked: 1 } });

    const synced = await seedIdentity({
      connectionId: everyoneConn,
      username: 'adopt.synced',
      ssoUsername: 'adopt.synced@acme.example',
    });
    const syncedRes = await scimEveryone('POST', '/Users', {
      schemas: [USER],
      userName: 'adopt.synced@acme.example',
    });
    expect(syncedRes.statusCode, syncedRes.body).toBe(201);
    expect(syncedRes.json().id).toBe(synced.identity.id);
    expect(await orgRoleOf(ctx, synced.user.id)).toBe('member');
  });

  it('refuses ambiguous ssoUsername (>1 match) with 409 uniqueness without creating a user', async () => {
    const first = await seedIdentity({
      username: 'ambig.one',
      ssoUsername: 'ambig@acme.example',
    });
    const second = await seedIdentity({
      username: 'ambig.two',
      ssoUsername: 'AMBIG@acme.example',
    });

    const res = await scim('POST', '/Users', {
      schemas: [USER],
      userName: 'ambig@acme.example',
    });
    expect(res.statusCode).toBe(409);
    expect(res.json()).toMatchObject({ status: '409', scimType: 'uniqueness' });

    expect(await ctx.db.select().from(users).where(like(users.username, 'ambig%'))).toHaveLength(2);
    for (const id of [first.identity.id, second.identity.id]) {
      const [row] = await ctx.db.select().from(identities).where(eq(identities.id, id));
      expect(row?.scimUserName).toBeNull();
    }
  });

  it('refuses cross-user email conflict (ssoUsername matches user A, email belongs to user B)', async () => {
    const userA = await seedIdentity({
      username: 'cross.a',
      ssoUsername: 'cross.a@acme.example',
    });
    const userB = await createUser(ctx, { username: 'cross.b', email: 'cross.b@acme.example' });

    const offRes = await scim('POST', '/Users', {
      schemas: [USER],
      userName: 'cross.a@acme.example',
      emails: [{ value: 'cross.b@acme.example', primary: true }],
    });
    expect(offRes.statusCode).toBe(409);
    expect(offRes.json()).toMatchObject({
      status: '409',
      scimType: 'uniqueness',
      detail: 'The email belongs to another Qualor account',
    });
    const [untouchedA] = await ctx.db
      .select()
      .from(identities)
      .where(eq(identities.id, userA.identity.id));
    expect(untouchedA?.scimUserName).toBeNull();
    expect(await ctx.db.select().from(identities).where(eq(identities.userId, userB.id))).toEqual(
      [],
    );

    const linkingA = await seedIdentity({
      connectionId: linkingConn,
      username: 'cross.link.a',
      ssoUsername: 'cross.link.a@acme.example',
    });
    const linkingB = await createUser(ctx, {
      username: 'cross.link.b',
      email: 'cross.link.b@acme.example',
    });
    const onRes = await scimLinking('POST', '/Users', {
      schemas: [USER],
      userName: 'cross.link.a@acme.example',
      emails: [{ value: 'cross.link.b@acme.example', primary: true }],
    });
    expect(onRes.statusCode).toBe(409);
    expect(onRes.json()).toMatchObject({ status: '409', scimType: 'uniqueness' });
    const [untouchedLinkingA] = await ctx.db
      .select()
      .from(identities)
      .where(eq(identities.id, linkingA.identity.id));
    expect(untouchedLinkingA?.scimUserName).toBeNull();
    expect(
      await ctx.db.select().from(identities).where(eq(identities.userId, linkingB.id)),
    ).toEqual([]);
  });

  it('refuses already SCIM-managed identities on the same connection', async () => {
    await seedIdentity({
      username: 'scim.managed',
      email: 'managed@acme.example',
      linkedBy: 'scim_match',
      ssoUsername: 'managed.sso@acme.example',
      scimUserName: 'managed.scim@acme.example',
    });

    for (const [body, detail] of [
      [
        { schemas: [USER], userName: 'managed.scim@acme.example' },
        'userName is already in use on this connection',
      ],
      [
        {
          schemas: [USER],
          userName: 'managed.other@acme.example',
          emails: [{ value: 'managed@acme.example', primary: true }],
        },
        'That Qualor account already has a SCIM user on this connection',
      ],
    ] as const) {
      const res = await scim('POST', '/Users', body);
      expect(res.statusCode).toBe(409);
      expect(res.json()).toMatchObject({ status: '409', scimType: 'uniqueness', detail });
    }
    expect(await ctx.db.select().from(users).where(like(users.username, 'managed.%'))).toEqual([]);
  });

  it('never adopts or duplicates an instance admin matching ssoUsername or email', async () => {
    const adminByUser = await seedIdentity({
      username: 'adm.sso',
      isInstanceAdmin: true,
      linkedBy: 'user',
      ssoUsername: 'adm.sso@acme.example',
    });
    const resByUser = await scim('POST', '/Users', {
      schemas: [USER],
      userName: 'adm.sso@acme.example',
    });
    expect(resByUser.statusCode).toBe(409);
    expect(resByUser.json()).toMatchObject({ status: '409', scimType: 'uniqueness' });
    const [adminIdRow] = await ctx.db
      .select()
      .from(identities)
      .where(eq(identities.id, adminByUser.identity.id));
    expect(adminIdRow?.scimUserName).toBeNull();
    expect(await ctx.db.select().from(users).where(like(users.username, 'adm.sso%'))).toHaveLength(
      1,
    );

    const adminByMail = await seedIdentity({
      username: 'adm.mail',
      email: 'adm.mail@acme.example',
      isInstanceAdmin: true,
      linkedBy: 'user',
      ssoUsername: null,
    });
    const resByMail = await scim('POST', '/Users', {
      schemas: [USER],
      userName: 'adm.mail.scim@acme.example',
      emails: [{ value: 'adm.mail@acme.example', primary: true }],
    });
    expect(resByMail.statusCode).toBe(409);
    expect(resByMail.json()).toMatchObject({ status: '409', scimType: 'uniqueness' });
    const [adminMailIdRow] = await ctx.db
      .select()
      .from(identities)
      .where(eq(identities.id, adminByMail.identity.id));
    expect(adminMailIdRow?.scimUserName).toBeNull();
    expect(await ctx.db.select().from(users).where(like(users.username, 'adm.mail%'))).toHaveLength(
      1,
    );

    const adminLinking = await seedIdentity({
      connectionId: linkingConn,
      username: 'adm.link.mail',
      email: 'adm.link.mail@acme.example',
      isInstanceAdmin: true,
      linkedBy: 'user',
      ssoUsername: null,
    });
    const resLinking = await scimLinking('POST', '/Users', {
      schemas: [USER],
      userName: 'adm.link.scim@acme.example',
      emails: [{ value: 'adm.link.mail@acme.example', primary: true }],
    });
    expect(resLinking.statusCode).toBe(409);
    expect(resLinking.json()).toMatchObject({ status: '409', scimType: 'uniqueness' });
    const [adminLinkRow] = await ctx.db
      .select()
      .from(identities)
      .where(eq(identities.id, adminLinking.identity.id));
    expect(adminLinkRow?.scimUserName).toBeNull();
  });

  it('never adopts or duplicates an inactive user matching ssoUsername or email', async () => {
    const inactiveByUser = await seedIdentity({
      username: 'off.sso',
      active: false,
      ssoUsername: 'off.sso@acme.example',
    });
    const resByUser = await scim('POST', '/Users', {
      schemas: [USER],
      userName: 'off.sso@acme.example',
    });
    expect(resByUser.statusCode).toBe(409);
    expect(resByUser.json()).toMatchObject({ status: '409', scimType: 'uniqueness' });
    const [offUserIdRow] = await ctx.db
      .select()
      .from(identities)
      .where(eq(identities.id, inactiveByUser.identity.id));
    expect(offUserIdRow?.scimUserName).toBeNull();
    expect(await ctx.db.select().from(users).where(like(users.username, 'off.sso%'))).toHaveLength(
      1,
    );

    const inactiveByMail = await seedIdentity({
      username: 'off.mail',
      email: 'off.mail@acme.example',
      active: false,
      ssoUsername: null,
    });
    const resByMail = await scim('POST', '/Users', {
      schemas: [USER],
      userName: 'off.mail.scim@acme.example',
      emails: [{ value: 'off.mail@acme.example', primary: true }],
    });
    expect(resByMail.statusCode).toBe(409);
    expect(resByMail.json()).toMatchObject({ status: '409', scimType: 'uniqueness' });
    const [offMailIdRow] = await ctx.db
      .select()
      .from(identities)
      .where(eq(identities.id, inactiveByMail.identity.id));
    expect(offMailIdRow?.scimUserName).toBeNull();
    expect(await ctx.db.select().from(users).where(like(users.username, 'off.mail%'))).toHaveLength(
      1,
    );

    const inactiveLinking = await seedIdentity({
      connectionId: linkingConn,
      username: 'off.link.mail',
      email: 'off.link.mail@acme.example',
      active: false,
      ssoUsername: null,
    });
    const resLinking = await scimLinking('POST', '/Users', {
      schemas: [USER],
      userName: 'off.link.scim@acme.example',
      emails: [{ value: 'off.link.mail@acme.example', primary: true }],
    });
    expect(resLinking.statusCode).toBe(409);
    expect(resLinking.json()).toMatchObject({ status: '409', scimType: 'uniqueness' });
    const [offLinkRow] = await ctx.db
      .select()
      .from(identities)
      .where(eq(identities.id, inactiveLinking.identity.id));
    expect(offLinkRow?.scimUserName).toBeNull();
  });

  it('never adopts across connections; linkByEmail still governs cross-connection and local accounts', async () => {
    const otherUser = await seedIdentity({
      connectionId: otherConn,
      username: 'other.idp',
      email: 'other.idp@acme.example',
      ssoUsername: 'other.idp@acme.example',
    });

    const refused = await scim('POST', '/Users', {
      schemas: [USER],
      userName: 'other.idp@acme.example',
      emails: [{ value: 'other.idp@acme.example', primary: true }],
    });
    expect(refused.statusCode).toBe(409);
    expect(refused.json()).toMatchObject({
      status: '409',
      scimType: 'uniqueness',
      detail: expect.stringContaining('enable linking by verified email'),
    });
    expect(
      await ctx.db
        .select()
        .from(identities)
        .where(and(eq(identities.connectionId, conn), eq(identities.userId, otherUser.user.id))),
    ).toEqual([]);
    const [untouchedOther] = await ctx.db
      .select()
      .from(identities)
      .where(eq(identities.id, otherUser.identity.id));
    expect(untouchedOther?.scimUserName).toBeNull();

    // With linkByEmail enabled, a cross-connection user receives a new identity on linkingConn.
    const linked = await scimLinking('POST', '/Users', {
      schemas: [USER],
      userName: 'other.idp@acme.example',
      emails: [{ value: 'other.idp@acme.example', primary: true }],
    });
    expect(linked.statusCode, linked.body).toBe(201);
    expect(linked.json().id).not.toBe(otherUser.identity.id);
    expect(await userIdOfIdentity(ctx, linked.json().id)).toBe(otherUser.user.id);
    const [stillUntouched] = await ctx.db
      .select()
      .from(identities)
      .where(eq(identities.id, otherUser.identity.id));
    expect(stillUntouched?.scimUserName).toBeNull();
  });
});
