import { randomUUID } from 'node:crypto';
import { and, eq, sql } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  ADMIN_PASSWORD,
  addMember,
  bearer,
  createProject,
  createProjectToken,
  createTestContext,
  createUser,
  DEFAULT_TEST_PASSWORD,
  login,
  organizationId,
  type Session,
  type TestContext,
} from '../../test/app';
import { fillProjectGrants, grantProject } from '../../test/rbac';
import { gzipJson, REPORT_CONTENT_TYPE, sampleReport } from '../../test/reports';
import { memberships, projectMemberships, ssoConnections } from '../db/schema';
import { PROJECT_GRANT_LIMIT } from '../rbac/grants';
import { communityLimits } from '../limits';

type Method = 'GET' | 'POST' | 'PUT' | 'DELETE';
type Grant = {
  userId: string;
  username: string;
  displayName: string | null;
  role: string;
  createdAt: string;
};
type InheritedAccessItem = {
  userId: string;
  username: string;
  displayName: string | null;
  source: string;
  role: string;
  managedBy: { connectionId: string; connectionName: string } | null;
};

/**
 * rbac-audit.md §16: the project grant routes are core routes, in every edition. This suite runs
 * on a community server (no licence, no plugin), so it also shows that nothing about them needs a
 * licence, and that they record nothing without `audit-log` (§8.1).
 */
describe('project grants in core (rbac-audit.md §16)', () => {
  let ctx: TestContext;
  let root: Session;
  let org: string;
  let p1: { id: string; key: string };
  let p2: { id: string; key: string };
  let full: { id: string; key: string };
  const s: Record<string, Session> = {};
  const ids: Record<string, string> = {};
  const tokens: Record<string, Record<string, string>> = {};

  async function personalToken(session: Session, scopes: string[]) {
    const res = await ctx.app.inject({
      method: 'POST',
      url: '/api/v0/tokens',
      headers: session.headers,
      payload: { name: scopes.join('-'), scopes },
    });
    if (res.statusCode !== 201) throw new Error(`token: ${res.statusCode} ${res.body}`);
    return bearer((res.json() as { token: string }).token);
  }

  const call = (
    headers: Record<string, string>,
    method: Method,
    url: string,
    payload?: Record<string, unknown>,
  ) =>
    ctx.app.inject({
      method,
      url: `/api/v0${url}`,
      headers,
      ...(payload === undefined ? {} : { payload }),
    });
  const grantUrl = (projectId: string, userId: string) =>
    `/projects/${projectId}/members/${userId}`;
  const put = (who: string, projectId: string, userId: string, role: string) =>
    call(s[who]!.headers, 'PUT', grantUrl(projectId, userId), { role });

  beforeAll(async () => {
    ctx = await createTestContext({ limits: communityLimits() });
    root = await login(ctx, 'admin', ADMIN_PASSWORD);
    org = await organizationId(ctx, 'default');
    p1 = await createProject(ctx, root, { organizationId: org, key: 'pm-one' });
    p2 = await createProject(ctx, root, { organizationId: org, key: 'pm-two' });
    full = await createProject(ctx, root, { organizationId: org, key: 'pm-full' });
    const roles = {
      orgadmin: 'admin',
      padmin: 'project_admin',
      maintainer: 'member',
      viewer: 'viewer',
      contractor: null,
      granted: null,
      outsider: null,
      gina: null,
      hal: null,
      synced: null,
    } as const;
    for (const [name, role] of Object.entries(roles)) {
      const u = await createUser(ctx, { username: name });
      ids[name] = u.id;
      if (role) await addMember(ctx, org, u.id, role);
      s[name] = await login(ctx, u.username, u.password);
    }
    ids.gone = (await createUser(ctx, { username: 'gone', active: false })).id;
    // A project admin by grant: it administers the project, but manages no grants.
    await grantProject(ctx, p1.id, ids.granted!, 'project_admin');
    tokens.orgadminWrite = await personalToken(s.orgadmin!, ['write']);
    tokens.orgadminAdmin = await personalToken(s.orgadmin!, ['admin']);
    tokens.project = bearer(await createProjectToken(ctx, root, p1.id));
  });
  afterAll(async () => ctx.close());

  it('a community grant makes the project, and only it, visible', async () => {
    const res = await put('orgadmin', p1.id, ids.contractor!, 'member');
    expect(res.statusCode, res.body).toBe(200);
    const grant = res.json() as Grant;
    expect(grant).toEqual({
      userId: ids.contractor,
      username: 'contractor',
      displayName: null,
      role: 'member',
      createdAt: expect.any(String),
    });

    const contractor = s.contractor!.headers;
    const projects = await call(contractor, 'GET', '/projects');
    expect(projects.statusCode).toBe(200);
    expect((projects.json() as { items: { key: string }[] }).items.map((p) => p.key)).toEqual([
      'pm-one',
    ]);
    const orgs = await call(contractor, 'GET', '/organizations');
    expect((orgs.json() as { items: { id: string }[] }).items.map((o) => o.id)).toEqual([org]);
    expect((await call(contractor, 'GET', `/quality-gates?organizationId=${org}`)).statusCode).toBe(
      200,
    );
    const upload = await ctx.app.inject({
      method: 'POST',
      url: `/api/v0/analyses?projectKey=${p1.key}`,
      headers: {
        ...(await personalToken(s.contractor!, ['analysis:write'])),
        'content-type': REPORT_CONTENT_TYPE,
        'content-encoding': 'gzip',
      },
      payload: gzipJson(sampleReport({ projectKey: p1.key })),
    });
    expect(upload.statusCode, upload.body).toBe(202);
    const other = await call(contractor, 'GET', `/projects/${p2.id}`);
    expect([other.statusCode, other.json().code]).toEqual([404, 'NOT_FOUND']);
  });

  it('lets an organisation admin with an admin-scoped token manage grants', async () => {
    const res = await call(tokens.orgadminAdmin!, 'PUT', grantUrl(p2.id, ids.hal!), {
      role: 'viewer',
    });
    expect([res.statusCode, res.json().role]).toEqual([200, 'viewer']);
    expect(
      (await call(tokens.orgadminAdmin!, 'DELETE', grantUrl(p2.id, ids.hal!))).statusCode,
    ).toBe(204);
  });

  it('lists, changes and removes grants', async () => {
    expect((await put('orgadmin', p1.id, ids.gina!, 'member')).statusCode).toBe(200);
    expect((await put('orgadmin', p1.id, ids.hal!, 'project_admin')).statusCode).toBe(200);

    const seen: Grant[] = [];
    let cursor: string | null = null;
    let pages = 0;
    do {
      const query: string = cursor === null ? '' : `&cursor=${encodeURIComponent(cursor)}`;
      const page = await call(
        s.orgadmin!.headers,
        'GET',
        `/projects/${p1.id}/members?limit=1${query}`,
      );
      expect(page.statusCode, page.body).toBe(200);
      const body = page.json() as { items: Grant[]; nextCursor: string | null };
      expect(body.items).toHaveLength(1);
      seen.push(...body.items);
      cursor = body.nextCursor;
      pages += 1;
    } while (cursor !== null && pages < 10);
    // The grant-only project admin, the contractor, gina and hal, ordered by user id.
    const expected = ['granted', 'contractor', 'gina', 'hal'].map((n) => ids[n]!).sort();
    expect(seen.map((g) => g.userId)).toEqual(expected);
    expect(seen.find((g) => g.userId === ids.gina)).toMatchObject({
      username: 'gina',
      role: 'member',
    });

    const changed = await put('orgadmin', p1.id, ids.gina!, 'viewer');
    expect([changed.statusCode, changed.json().role]).toEqual([200, 'viewer']);
    const [row] = await ctx.db
      .select({ role: projectMemberships.role })
      .from(projectMemberships)
      .where(
        and(eq(projectMemberships.projectId, p1.id), eq(projectMemberships.userId, ids.gina!)),
      );
    expect(row).toEqual({ role: 'viewer' });

    const removed = await call(s.orgadmin!.headers, 'DELETE', grantUrl(p1.id, ids.gina!));
    expect(removed.statusCode).toBe(204);
    const again = await call(s.orgadmin!.headers, 'DELETE', grantUrl(p1.id, ids.gina!));
    expect([again.statusCode, again.json().code]).toEqual([404, 'NOT_FOUND']);
    // A grant elsewhere is not this project's: removing it through p1 is 404 too.
    await grantProject(ctx, p2.id, ids.gina!, 'viewer');
    const elsewhere = await call(s.orgadmin!.headers, 'DELETE', grantUrl(p1.id, ids.gina!));
    expect(elsewhere.statusCode).toBe(404);
  });

  it("answers in §3.3's order", async () => {
    const cases: [string, Record<string, string>, number, string][] = [
      ['an outsider', s.outsider!.headers, 404, 'NOT_FOUND'],
      ['a maintainer', s.maintainer!.headers, 403, 'FORBIDDEN'],
      ['a viewer', s.viewer!.headers, 403, 'FORBIDDEN'],
      ['an organisation project admin', s.padmin!.headers, 403, 'FORBIDDEN'],
      ['a project admin by grant', s.granted!.headers, 403, 'FORBIDDEN'],
      ['an org admin with a write token', tokens.orgadminWrite!, 403, 'INSUFFICIENT_SCOPE'],
      ['a project token', tokens.project!, 403, 'TOKEN_NOT_ALLOWED'],
    ];
    const before = await ctx.db.select().from(projectMemberships);
    for (const [who, headers, status, code] of cases) {
      for (const [method, url, payload] of [
        ['PUT', grantUrl(p1.id, ids.hal!), { role: 'viewer' }],
        ['DELETE', grantUrl(p1.id, ids.hal!), undefined],
      ] as const) {
        const res = await call(headers, method, url, payload);
        expect([res.statusCode, res.json().code], `${who} ${method}`).toEqual([status, code]);
      }
    }
    // The read: org.members.read, which only organisation admins hold.
    for (const [who, headers, status, code] of cases) {
      const res = await call(headers, 'GET', `/projects/${p1.id}/members`);
      expect([res.statusCode, res.json().code], `${who} GET`).toEqual([status, code]);
    }
    expect(await ctx.db.select().from(projectMemberships)).toEqual(before);
    // An unknown project is 404 to an organisation admin too.
    const unknown = await put('orgadmin', randomUUID(), ids.hal!, 'viewer');
    expect([unknown.statusCode, unknown.json().code]).toEqual([404, 'NOT_FOUND']);
  });

  it('refuses admin and unknown roles', async () => {
    for (const role of ['admin', 'owner', '']) {
      const res = await put('orgadmin', p1.id, ids.hal!, role);
      expect(res.statusCode, role).toBe(422);
      expect((res.json() as { errors: { path: string }[] }).errors.map((e) => e.path)).toEqual([
        'body.role',
      ]);
    }
    const [row] = await ctx.db
      .select({ role: projectMemberships.role })
      .from(projectMemberships)
      .where(and(eq(projectMemberships.projectId, p1.id), eq(projectMemberships.userId, ids.hal!)));
    expect(row).toEqual({ role: 'project_admin' });
  });

  it('404 for an unknown or inactive user', async () => {
    for (const userId of [ids.gone!, randomUUID()]) {
      const res = await put('orgadmin', p2.id, userId, 'viewer');
      expect([res.statusCode, res.json().code]).toEqual([404, 'NOT_FOUND']);
    }
    const rows = await ctx.db
      .select()
      .from(projectMemberships)
      .where(eq(projectMemberships.userId, ids.gone!));
    expect(rows).toEqual([]);
  });

  it(`409 PROJECT_GRANT_LIMIT_REACHED beyond ${PROJECT_GRANT_LIMIT}`, async () => {
    await fillProjectGrants(ctx, full.id, PROJECT_GRANT_LIMIT);
    const res = await put('orgadmin', full.id, ids.hal!, 'viewer');
    expect([res.statusCode, res.json().code]).toEqual([409, 'PROJECT_GRANT_LIMIT_REACHED']);
    // An existing grant still changes at the bound.
    const bulk = await ctx.db.execute<{ id: string }>(
      sql`SELECT id FROM users WHERE username = 'bulk-1'`,
    );
    const changed = await put('orgadmin', full.id, bulk.rows[0]!.id, 'member');
    expect([changed.statusCode, changed.json().role]).toEqual([200, 'member']);
  });

  it('takes a grant made by group sync over', async () => {
    const connection = randomUUID();
    await ctx.db.execute(
      sql`INSERT INTO sso_connections (id, name, protocol, config) VALUES (${connection}, 'Sync', 'saml', '{}')`,
    );
    await ctx.db.insert(projectMemberships).values({
      projectId: p2.id,
      userId: ids.synced!,
      role: 'viewer',
      managedByConnectionId: connection,
    });
    const res = await put('orgadmin', p2.id, ids.synced!, 'viewer');
    expect([res.statusCode, res.json().role]).toEqual([200, 'viewer']);
    const [row] = await ctx.db
      .select({ role: projectMemberships.role, managed: projectMemberships.managedByConnectionId })
      .from(projectMemberships)
      .where(
        and(eq(projectMemberships.projectId, p2.id), eq(projectMemberships.userId, ids.synced!)),
      );
    expect(row).toEqual({ role: 'viewer', managed: null });
  });

  it('the removed /ee/rbac paths answer 404', async () => {
    const base = `/ee/rbac/projects/${p1.id}/members`;
    for (const [method, url, payload] of [
      ['GET', base, undefined],
      ['PUT', `${base}/${ids.hal!}`, { role: 'viewer' }],
      ['DELETE', `${base}/${ids.hal!}`, undefined],
    ] as const) {
      const res = await call(s.orgadmin!.headers, method, url, payload);
      expect(res.statusCode, `${method} ${url}`).toBe(404);
    }
  });

  it('writes no audit event without audit-log', async () => {
    const counts = await ctx.db.execute<{ n: number }>(
      sql`SELECT count(*)::int AS n FROM audit_events`,
    );
    expect(counts.rows[0]).toEqual({ n: 0 });
  });

  describe('GET /projects/:id/inherited-access', () => {
    let sysadminId: string;
    let ssoAdminId: string;
    let inactiveSysadminId: string;
    let inactiveMemberId: string;
    let ssoConnId: string;
    const ssoConnName = 'Entra Group Sync';
    let ssoMemberId: string;
    let dualId: string;
    let otherOrgMemberId: string;

    beforeAll(async () => {
      const sysadmin = await createUser(ctx, {
        username: 'sysadmin',
        displayName: 'System Admin',
        email: 'sysadmin@example.com',
        isInstanceAdmin: true,
      });
      sysadminId = sysadmin.id;

      const ssoAdmin = await createUser(ctx, {
        username: 'sso-admin',
        displayName: 'SSO Admin',
        email: 'sso-admin@example.com',
        isInstanceAdmin: true,
      });
      ssoAdminId = ssoAdmin.id;

      inactiveSysadminId = (
        await createUser(ctx, {
          username: 'gone-sysadmin',
          isInstanceAdmin: true,
          active: false,
        })
      ).id;

      const inactiveMember = await createUser(ctx, {
        username: 'gone-member',
        active: false,
      });
      inactiveMemberId = inactiveMember.id;
      await addMember(ctx, org, inactiveMemberId, 'viewer');

      ssoConnId = randomUUID();
      await ctx.db.insert(ssoConnections).values({
        id: ssoConnId,
        name: ssoConnName,
        protocol: 'oidc',
        config: {},
      });

      const ssoMember = await createUser(ctx, {
        username: 'sso-member',
        displayName: 'SSO Member',
      });
      ssoMemberId = ssoMember.id;
      await ctx.db.insert(memberships).values([
        {
          organizationId: org,
          userId: ssoMemberId,
          role: 'member',
          managedByConnectionId: ssoConnId,
        },
        {
          organizationId: org,
          userId: ssoAdminId,
          role: 'viewer',
          managedByConnectionId: ssoConnId,
        },
      ]);

      const dual = await createUser(ctx, {
        username: 'dual',
        displayName: 'Dual Access',
      });
      dualId = dual.id;
      await addMember(ctx, org, dualId, 'viewer');
      await grantProject(ctx, p1.id, dualId, 'member');

      const otherOrg = await call(root.headers, 'POST', '/organizations', {
        key: 'other-org',
        name: 'Other Org',
      });
      expect(otherOrg.statusCode, otherOrg.body).toBe(201);
      const otherOrgId = (otherOrg.json() as { id: string }).id;
      const otherOrgMember = await createUser(ctx, { username: 'other-org-member' });
      otherOrgMemberId = otherOrgMember.id;
      await addMember(ctx, otherOrgId, otherOrgMemberId, 'admin');
    });

    it('lists active instance admins and org members, deduplicates overlaps, excludes inactive and grant-only users', async () => {
      const res = await call(
        s.orgadmin!.headers,
        'GET',
        `/projects/${p1.id}/inherited-access?limit=500`,
      );
      expect(res.statusCode, res.body).toBe(200);
      const body = res.json() as { items: InheritedAccessItem[]; nextCursor: string | null };
      expect(body.nextCursor).toBeNull();

      for (const item of body.items) {
        expect(Object.keys(item).sort()).toEqual([
          'displayName',
          'managedBy',
          'role',
          'source',
          'userId',
          'username',
        ]);
      }

      expect(body.items.filter((i) => i.userId === sysadminId)).toEqual([
        {
          userId: sysadminId,
          username: 'sysadmin',
          displayName: 'System Admin',
          source: 'instance_admin',
          role: 'instance_admin',
          managedBy: null,
        },
      ]);
      expect(body.items.filter((i) => i.userId === ctx.adminId)).toEqual([
        {
          userId: ctx.adminId,
          username: 'admin',
          displayName: 'Administrator',
          source: 'instance_admin',
          role: 'instance_admin',
          managedBy: null,
        },
      ]);
      expect(body.items.filter((i) => i.userId === ssoAdminId)).toEqual([
        {
          userId: ssoAdminId,
          username: 'sso-admin',
          displayName: 'SSO Admin',
          source: 'instance_admin',
          role: 'instance_admin',
          managedBy: null,
        },
      ]);
      expect(body.items.filter((i) => i.userId === ids.orgadmin)).toEqual([
        {
          userId: ids.orgadmin,
          username: 'orgadmin',
          displayName: null,
          source: 'organization',
          role: 'admin',
          managedBy: null,
        },
      ]);
      expect(body.items.filter((i) => i.userId === ids.padmin)).toEqual([
        {
          userId: ids.padmin,
          username: 'padmin',
          displayName: null,
          source: 'organization',
          role: 'project_admin',
          managedBy: null,
        },
      ]);
      expect(body.items.filter((i) => i.userId === ids.maintainer)).toEqual([
        {
          userId: ids.maintainer,
          username: 'maintainer',
          displayName: null,
          source: 'organization',
          role: 'member',
          managedBy: null,
        },
      ]);
      expect(body.items.filter((i) => i.userId === ids.viewer)).toEqual([
        {
          userId: ids.viewer,
          username: 'viewer',
          displayName: null,
          source: 'organization',
          role: 'viewer',
          managedBy: null,
        },
      ]);
      expect(body.items.filter((i) => i.userId === ssoMemberId)).toEqual([
        {
          userId: ssoMemberId,
          username: 'sso-member',
          displayName: 'SSO Member',
          source: 'organization',
          role: 'member',
          managedBy: { connectionId: ssoConnId, connectionName: ssoConnName },
        },
      ]);
      expect(body.items.filter((i) => i.userId === dualId)).toEqual([
        {
          userId: dualId,
          username: 'dual',
          displayName: 'Dual Access',
          source: 'organization',
          role: 'viewer',
          managedBy: null,
        },
      ]);

      const returnedIds = body.items.map((i) => i.userId);
      for (const excludedId of [
        inactiveSysadminId,
        inactiveMemberId,
        ids.gone!,
        ids.granted!,
        ids.outsider!,
        otherOrgMemberId,
      ]) {
        expect(returnedIds).not.toContain(excludedId);
      }

      const expectedOrder = [
        ...[ctx.adminId, sysadminId, ssoAdminId].sort(),
        ids.orgadmin!,
        ids.padmin!,
        ...[ids.maintainer!, ssoMemberId].sort(),
        ...[ids.viewer!, dualId].sort(),
      ];
      expect(returnedIds).toEqual(expectedOrder);
    });

    it('paginates inherited access with limit=1 across role boundaries and rejects invalid cursors', async () => {
      const fullRes = await call(
        s.orgadmin!.headers,
        'GET',
        `/projects/${p1.id}/inherited-access?limit=500`,
      );
      expect(fullRes.statusCode, fullRes.body).toBe(200);
      const expectedIds = (fullRes.json() as { items: InheritedAccessItem[] }).items.map(
        (i) => i.userId,
      );

      const collected: string[] = [];
      let cursor: string | null = null;
      let pages = 0;
      do {
        const query: string = cursor === null ? '' : `&cursor=${encodeURIComponent(cursor)}`;
        const page = await call(
          s.orgadmin!.headers,
          'GET',
          `/projects/${p1.id}/inherited-access?limit=1${query}`,
        );
        expect(page.statusCode, page.body).toBe(200);
        const body = page.json() as { items: InheritedAccessItem[]; nextCursor: string | null };
        expect(body.items).toHaveLength(1);
        collected.push(body.items[0]!.userId);
        cursor = body.nextCursor;
        pages += 1;
      } while (cursor !== null && pages < 50);

      expect(cursor).toBeNull();
      expect(new Set(collected).size).toBe(collected.length);
      expect(collected).toEqual(expectedIds);

      const encodeBad = (v: unknown) =>
        Buffer.from(JSON.stringify(v), 'utf8').toString('base64url');
      for (const badCursor of [
        'not-base64',
        encodeBad({ rank: 5, id: ctx.adminId }),
        encodeBad({ rank: -1, id: ctx.adminId }),
        encodeBad({ rank: 0, id: 'bad' }),
      ]) {
        const res = await call(
          s.orgadmin!.headers,
          'GET',
          `/projects/${p1.id}/inherited-access?cursor=${encodeURIComponent(badCursor)}`,
        );
        expect(res.statusCode, badCursor).toBe(422);
        const problem = res.json() as { code: string; errors: { path: string }[] };
        expect(problem.code).toBe('VALIDATION_FAILED');
        expect(problem.errors[0]?.path).toBe('query.cursor');
      }
    });

    it('enforces project.read and org.members.read on inherited access', async () => {
      const sysadminSession = await login(ctx, 'sysadmin', DEFAULT_TEST_PASSWORD);
      const sysadminWrite = await personalToken(sysadminSession, ['write']);

      for (const [label, headers] of [
        ['session', s.orgadmin!.headers],
        ['admin token', tokens.orgadminAdmin!],
        ['instance admin session', sysadminSession.headers],
      ] as const) {
        const ok = await call(headers, 'GET', `/projects/${p1.id}/inherited-access`);
        expect(ok.statusCode, label).toBe(200);
        const returnedIds = (ok.json() as { items: InheritedAccessItem[] }).items.map(
          (i) => i.userId,
        );
        expect(returnedIds).toContain(ctx.adminId);
        expect(returnedIds).toContain(sysadminId);
        expect(returnedIds).toContain(ssoAdminId);
      }

      const cases: [string, Record<string, string>, string, number, string][] = [
        ['unauthenticated', {}, p1.id, 401, 'UNAUTHENTICATED'],
        ['orgadmin write token', tokens.orgadminWrite!, p1.id, 403, 'INSUFFICIENT_SCOPE'],
        ['sysadmin write token', sysadminWrite, p1.id, 403, 'INSUFFICIENT_SCOPE'],
        ['project token', tokens.project!, p1.id, 403, 'TOKEN_NOT_ALLOWED'],
        ['padmin', s.padmin!.headers, p1.id, 403, 'FORBIDDEN'],
        ['maintainer', s.maintainer!.headers, p1.id, 403, 'FORBIDDEN'],
        ['viewer', s.viewer!.headers, p1.id, 403, 'FORBIDDEN'],
        ['grant-only user', s.granted!.headers, p1.id, 403, 'FORBIDDEN'],
        ['outsider', s.outsider!.headers, p1.id, 404, 'NOT_FOUND'],
        ['unknown project', s.orgadmin!.headers, randomUUID(), 404, 'NOT_FOUND'],
      ];
      for (const [who, headers, projectId, status, code] of cases) {
        const res = await call(headers, 'GET', `/projects/${projectId}/inherited-access`);
        expect([res.statusCode, res.json().code], who).toEqual([status, code]);
      }
    });
  });
});
