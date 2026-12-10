import { eq, sql } from 'drizzle-orm';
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
import { rbacContext } from '../../test/rbac';
import { hashToken, randomBase62 } from '../auth/tokens';
import { apiTokens, auditEvents, instanceSettings, organizations } from '../db/schema';
import { deleteOrganization } from '../orgs/delete';

const LICENSED_AT = new Date('2027-01-01T00:00:00Z');

describe('organization access tokens endpoints', () => {
  let ctx: TestContext;
  let instanceAdmin: Session;
  let orgAdmin: Session;
  let projectAdmin: Session;
  let member: Session;
  let viewer: Session;
  let outsider: Session;
  let orgAdminPatAdmin: string;
  let orgAdminPatRead: string;
  let orgAdminPatWrite: string;
  let orgAdminPatCreate: string;
  let orgAId: string;
  let orgAKey: string;
  let orgBId: string;
  let orgAdminId: string;
  let instanceAdminId: string;
  let projectInOrgAId: string;
  let projectToken: string;

  const call = (
    method: 'GET' | 'POST' | 'DELETE',
    url: string,
    headers: Record<string, string>,
    payload?: object,
  ) =>
    ctx.app.inject({
      method,
      url: `/api/v0${url}`,
      headers,
      ...(payload === undefined ? {} : { payload }),
    });

  const paths = (res: { json(): { errors?: { path: string }[] } }) =>
    (res.json().errors ?? []).map((e) => e.path);

  const createOrgToken = async (
    orgId: string,
    headers: Record<string, string>,
    body: { name: string; scopes: string[]; expiresInDays?: number } = {
      name: `org-${randomBase62(6)}`,
      scopes: ['read'],
    },
  ) => call('POST', `/organizations/${orgId}/tokens`, headers, body);

  beforeAll(async () => {
    ctx = await createTestContext();
    instanceAdmin = await login(ctx, 'admin', ADMIN_PASSWORD);
    instanceAdminId = ctx.adminId;
    orgAKey = 'default';
    orgAId = await organizationId(ctx, orgAKey);

    const orgBRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v0/organizations',
      headers: instanceAdmin.headers,
      payload: { key: 'org-beta', name: 'Org Beta' },
    });
    expect(orgBRes.statusCode).toBe(201);
    orgBId = (orgBRes.json() as { id: string }).id;

    const uOrgAdmin = await createUser(ctx, { username: 'org-admin' });
    const uProjectAdmin = await createUser(ctx, { username: 'org-project-admin' });
    const uMember = await createUser(ctx, { username: 'org-member' });
    const uViewer = await createUser(ctx, { username: 'org-viewer' });
    const uOutsider = await createUser(ctx, { username: 'org-outsider' });
    orgAdminId = uOrgAdmin.id;

    await addMember(ctx, orgAId, uOrgAdmin.id, 'admin');
    await addMember(ctx, orgAId, uProjectAdmin.id, 'project_admin');
    await addMember(ctx, orgAId, uMember.id, 'member');
    await addMember(ctx, orgAId, uViewer.id, 'viewer');
    await addMember(ctx, orgBId, uOutsider.id, 'admin');

    orgAdmin = await login(ctx, uOrgAdmin.username, uOrgAdmin.password);
    projectAdmin = await login(ctx, uProjectAdmin.username, uProjectAdmin.password);
    member = await login(ctx, uMember.username, uMember.password);
    viewer = await login(ctx, uViewer.username, uViewer.password);
    outsider = await login(ctx, uOutsider.username, uOutsider.password);

    const mintPat = async (session: Session, scopes: string[]) => {
      const res = await call('POST', '/tokens', session.headers, {
        name: `pat-${scopes.join('-')}`,
        scopes,
      });
      expect(res.statusCode).toBe(201);
      return (res.json() as { token: string }).token;
    };

    orgAdminPatAdmin = await mintPat(orgAdmin, ['admin']);
    orgAdminPatRead = await mintPat(orgAdmin, ['read']);
    orgAdminPatWrite = await mintPat(orgAdmin, ['write']);
    orgAdminPatCreate = await mintPat(orgAdmin, ['projects:create']);

    const project = await createProject(ctx, orgAdmin, {
      organizationId: orgAId,
      key: 'org-a/proj',
    });
    projectInOrgAId = project.id;
    projectToken = await createProjectToken(ctx, orgAdmin, projectInOrgAId);
  });

  afterAll(async () => {
    await ctx.close();
  });

  describe('lifecycle: create, list, revoke', () => {
    it('allows org admin session, admin-scoped PAT, and instance admin to create, list, and revoke tokens', async () => {
      const createdBySession = await createOrgToken(orgAId, orgAdmin.headers, {
        name: 'ci-session',
        scopes: ['read', 'projects:create', 'analysis:write'],
        expiresInDays: 30,
      });
      expect(createdBySession.statusCode, createdBySession.body).toBe(201);
      const sessionBody = createdBySession.json() as {
        id: string;
        name: string;
        prefix: string;
        scopes: string[];
        expiresAt: string | null;
        lastUsedAt: string | null;
        createdAt: string;
        token: string;
      };
      expect(sessionBody.token).toMatch(/^qlr_org_[0-9A-Za-z]{32}$/);
      expect(sessionBody.prefix).toBe(sessionBody.token.slice(0, 12));
      expect(sessionBody.name).toBe('ci-session');
      expect(sessionBody.scopes).toEqual(['read', 'projects:create', 'analysis:write']);
      expect(sessionBody.lastUsedAt).toBeNull();
      expect(sessionBody.expiresAt).not.toBeNull();
      const expectedMinExpiry = Date.now() + 29 * 86_400_000;
      const expectedMaxExpiry = Date.now() + 31 * 86_400_000;
      expect(Date.parse(sessionBody.expiresAt!)).toBeGreaterThan(expectedMinExpiry);
      expect(Date.parse(sessionBody.expiresAt!)).toBeLessThan(expectedMaxExpiry);

      const [dbRow] = await ctx.db.select().from(apiTokens).where(eq(apiTokens.id, sessionBody.id));
      expect(dbRow).toMatchObject({
        kind: 'organization',
        organizationId: orgAId,
        userId: null,
        projectId: null,
        name: 'ci-session',
        prefix: sessionBody.prefix,
        scopes: ['read', 'projects:create', 'analysis:write'],
        createdBy: orgAdminId,
      });
      expect(dbRow!.secretHash.equals(hashToken(sessionBody.token))).toBe(true);
      expect(JSON.stringify(dbRow)).not.toContain(sessionBody.token.slice(12));

      const createdByPat = await createOrgToken(orgAId, bearer(orgAdminPatAdmin), {
        name: 'ci-pat',
        scopes: ['projects:create'],
      });
      expect(createdByPat.statusCode, createdByPat.body).toBe(201);
      const patBody = createdByPat.json() as {
        id: string;
        expiresAt: string | null;
        token: string;
      };
      expect(patBody.token).toMatch(/^qlr_org_[0-9A-Za-z]{32}$/);
      expect(patBody.expiresAt).toBeNull();

      const createdByInstanceAdmin = await createOrgToken(orgAId, instanceAdmin.headers, {
        name: 'ci-root',
        scopes: ['analysis:write'],
      });
      expect(createdByInstanceAdmin.statusCode, createdByInstanceAdmin.body).toBe(201);
      const rootBody = createdByInstanceAdmin.json() as {
        id: string;
        token: string;
      };
      const [rootDbRow] = await ctx.db
        .select()
        .from(apiTokens)
        .where(eq(apiTokens.id, rootBody.id));
      expect(rootDbRow!.createdBy).toBe(instanceAdminId);

      // All three are returned by GET for org admin PAT, instance admin, and org admin session, without plaintext `token`.
      for (const headers of [orgAdmin.headers, bearer(orgAdminPatAdmin), instanceAdmin.headers]) {
        const listed = await call('GET', `/organizations/${orgAId}/tokens`, headers);
        expect(listed.statusCode, listed.body).toBe(200);
        const items = listed.json().items as Array<Record<string, unknown>>;
        const ids = items.map((t) => t.id);
        expect(ids).toContain(sessionBody.id);
        expect(ids).toContain(patBody.id);
        expect(ids).toContain(rootBody.id);
        for (const item of items) {
          expect(item).not.toHaveProperty('token');
        }
      }

      // Revoke via org admin PAT, instance admin, and org admin session.
      const del1 = await call(
        'DELETE',
        `/organizations/${orgAId}/tokens/${sessionBody.id}`,
        bearer(orgAdminPatAdmin),
      );
      expect(del1.statusCode).toBe(204);
      const del2 = await call(
        'DELETE',
        `/organizations/${orgAId}/tokens/${patBody.id}`,
        instanceAdmin.headers,
      );
      expect(del2.statusCode).toBe(204);
      const del3 = await call(
        'DELETE',
        `/organizations/${orgAId}/tokens/${rootBody.id}`,
        orgAdmin.headers,
      );
      expect(del3.statusCode).toBe(204);

      // Second revoke returns 404 Token not found.
      const repeat = await call(
        'DELETE',
        `/organizations/${orgAId}/tokens/${sessionBody.id}`,
        orgAdmin.headers,
      );
      expect([repeat.statusCode, repeat.json().code, repeat.json().title]).toEqual([
        404,
        'NOT_FOUND',
        'Token not found',
      ]);

      // Revoked tokens are no longer valid credentials.
      const version = await ctx.app.inject({
        method: 'GET',
        url: '/api/v0/system/version',
        headers: bearer(sessionBody.token),
      });
      expect(version.statusCode).toBe(401);
    });

    it('accepts expiresInDays boundaries 1 and 3650, updates lastUsedAt after use, updates updated_at on revoke, and allows many tokens per org', async () => {
      const minExpiry = await createOrgToken(orgAId, orgAdmin.headers, {
        name: 'min-expiry',
        scopes: ['read'],
        expiresInDays: 1,
      });
      const maxExpiry = await createOrgToken(orgAId, orgAdmin.headers, {
        name: 'max-expiry',
        scopes: ['read'],
        expiresInDays: 3650,
      });
      expect(minExpiry.statusCode).toBe(201);
      expect(maxExpiry.statusCode).toBe(201);

      const extraIds: string[] = [
        (minExpiry.json() as { id: string }).id,
        (maxExpiry.json() as { id: string }).id,
      ];
      const firstPlaintext = (minExpiry.json() as { token: string }).token;

      // No token count limit per organization.
      for (let i = 0; i < 4; i += 1) {
        const res = await createOrgToken(orgAId, orgAdmin.headers, {
          name: `multi-${i}`,
          scopes: ['read'],
        });
        expect(res.statusCode).toBe(201);
        extraIds.push((res.json() as { id: string }).id);
      }

      // Using the token updates lastUsedAt, visible via GET.
      expect(
        (
          await ctx.app.inject({
            method: 'GET',
            url: '/api/v0/system/version',
            headers: bearer(firstPlaintext),
          })
        ).statusCode,
      ).toBe(200);
      const listed = await call(
        'GET',
        `/organizations/${orgAId}/tokens?limit=500`,
        orgAdmin.headers,
      );
      const listedFirst = (
        listed.json().items as Array<{ id: string; lastUsedAt: string | null }>
      ).find((t) => t.id === extraIds[0]);
      expect(listedFirst?.lastUsedAt).not.toBeNull();

      // Revocation maintains updated_at.
      const oldUpdatedAt = new Date('2000-01-01T00:00:00Z');
      await ctx.db.execute(
        sql`UPDATE api_tokens SET updated_at = ${oldUpdatedAt} WHERE id = ${extraIds[0]}`,
      );
      expect(
        (await call('DELETE', `/organizations/${orgAId}/tokens/${extraIds[0]}`, orgAdmin.headers))
          .statusCode,
      ).toBe(204);
      const [revokedRow] = await ctx.db
        .select()
        .from(apiTokens)
        .where(eq(apiTokens.id, extraIds[0]!));
      expect(revokedRow!.revokedAt).not.toBeNull();
      expect(revokedRow!.updatedAt.getTime()).toBeGreaterThan(oldUpdatedAt.getTime());

      for (const id of extraIds.slice(1)) {
        expect(
          (await call('DELETE', `/organizations/${orgAId}/tokens/${id}`, orgAdmin.headers))
            .statusCode,
        ).toBe(204);
      }
    });

    it('supports cursor pagination, keeps expired tokens listed, and excludes revoked, personal, project, and other-org tokens', async () => {
      const orgBTok = await createOrgToken(orgBId, instanceAdmin.headers, {
        name: 'org-b-only',
        scopes: ['read'],
      });
      expect(orgBTok.statusCode).toBe(201);
      const orgBTokenId = (orgBTok.json() as { id: string }).id;

      const t1 = (
        await createOrgToken(orgAId, orgAdmin.headers, { name: 'page-1', scopes: ['read'] })
      ).json() as { id: string };
      const t2 = (
        await createOrgToken(orgAId, orgAdmin.headers, { name: 'page-2', scopes: ['read'] })
      ).json() as { id: string };
      const tExpired = (
        await createOrgToken(orgAId, orgAdmin.headers, {
          name: 'expired-still-listed',
          scopes: ['read'],
        })
      ).json() as { id: string };
      const tRevoked = (
        await createOrgToken(orgAId, orgAdmin.headers, {
          name: 'revoked-excluded',
          scopes: ['read'],
        })
      ).json() as { id: string };

      await ctx.db
        .update(apiTokens)
        .set({ expiresAt: new Date(Date.now() - 60_000) })
        .where(eq(apiTokens.id, tExpired.id));
      expect(
        (await call('DELETE', `/organizations/${orgAId}/tokens/${tRevoked.id}`, orgAdmin.headers))
          .statusCode,
      ).toBe(204);

      const allItems: Array<{ id: string }> = [];
      let cursor: string | null = null;
      do {
        const qs = cursor ? `?limit=2&cursor=${encodeURIComponent(cursor)}` : '?limit=2';
        const pageRes = await call('GET', `/organizations/${orgAId}/tokens${qs}`, orgAdmin.headers);
        expect(pageRes.statusCode).toBe(200);
        const body = pageRes.json() as { items: Array<{ id: string }>; nextCursor: string | null };
        expect(body.items.length).toBeLessThanOrEqual(2);
        allItems.push(...body.items);
        cursor = body.nextCursor;
      } while (cursor !== null);

      const ids = allItems.map((i) => i.id);
      expect(ids).toEqual([...ids].sort());
      expect(ids).toContain(t1.id);
      expect(ids).toContain(t2.id);
      expect(ids).toContain(tExpired.id);
      expect(ids).not.toContain(tRevoked.id);
      expect(ids).not.toContain(orgBTokenId);

      // Personal and project tokens in the DB must never show up in GET /organizations/:id/tokens.
      const dbTokens = await ctx.db
        .select({ id: apiTokens.id, kind: apiTokens.kind })
        .from(apiTokens);
      for (const row of dbTokens) {
        if (row.kind !== 'organization') {
          expect(ids).not.toContain(row.id);
        }
      }

      // Clean up created tokens so other tests stay isolated.
      for (const id of [t1.id, t2.id, tExpired.id]) {
        await call('DELETE', `/organizations/${orgAId}/tokens/${id}`, orgAdmin.headers);
      }
      await call('DELETE', `/organizations/${orgBId}/tokens/${orgBTokenId}`, instanceAdmin.headers);
    });
  });

  describe('authorization, isolation, and Ruling R10', () => {
    it('rejects project_admin, member, and viewer with 403 FORBIDDEN on GET, POST, and DELETE', async () => {
      const target = (
        await createOrgToken(orgAId, orgAdmin.headers, { name: 'role-check', scopes: ['read'] })
      ).json() as { id: string };

      for (const s of [projectAdmin, member, viewer]) {
        const g = await call('GET', `/organizations/${orgAId}/tokens`, s.headers);
        expect([g.statusCode, g.json().code]).toEqual([403, 'FORBIDDEN']);

        const p = await createOrgToken(orgAId, s.headers, { name: 'nope', scopes: ['read'] });
        expect([p.statusCode, p.json().code]).toEqual([403, 'FORBIDDEN']);

        const d = await call('DELETE', `/organizations/${orgAId}/tokens/${target.id}`, s.headers);
        expect([d.statusCode, d.json().code]).toEqual([403, 'FORBIDDEN']);
      }

      await call('DELETE', `/organizations/${orgAId}/tokens/${target.id}`, orgAdmin.headers);
    });

    it('returns 404 Organization not found for outsiders and unknown org IDs on GET, POST, and DELETE', async () => {
      const target = (
        await createOrgToken(orgAId, orgAdmin.headers, { name: 'outsider-check', scopes: ['read'] })
      ).json() as { id: string };
      const unknownOrgId = '0190a0b0-0000-7000-8000-000000000000';

      const outsiderPatRead = (
        await call('POST', '/tokens', outsider.headers, { name: 'out-r', scopes: ['read'] })
      ).json() as { token: string };
      const outsiderPatCreate = (
        await call('POST', '/tokens', outsider.headers, {
          name: 'out-c',
          scopes: ['projects:create'],
        })
      ).json() as { token: string };

      for (const [headers, orgId] of [
        [outsider.headers, orgAId],
        [bearer(outsiderPatRead.token), orgAId],
        [bearer(outsiderPatCreate.token), orgAId],
        [orgAdmin.headers, unknownOrgId],
      ] as const) {
        const g = await call('GET', `/organizations/${orgId}/tokens`, headers);
        expect([g.statusCode, g.json().code, g.json().title]).toEqual([
          404,
          'NOT_FOUND',
          'Organization not found',
        ]);

        const p = await createOrgToken(orgId, headers, { name: 'nope', scopes: ['read'] });
        expect([p.statusCode, p.json().code, p.json().title]).toEqual([
          404,
          'NOT_FOUND',
          'Organization not found',
        ]);

        const d = await call('DELETE', `/organizations/${orgId}/tokens/${target.id}`, headers);
        expect([d.statusCode, d.json().code, d.json().title]).toEqual([
          404,
          'NOT_FOUND',
          'Organization not found',
        ]);
      }

      await call('DELETE', `/organizations/${orgAId}/tokens/${target.id}`, orgAdmin.headers);
    });

    it('rejects org admin PATs lacking admin scope with 403 INSUFFICIENT_SCOPE', async () => {
      const target = (
        await createOrgToken(orgAId, orgAdmin.headers, { name: 'scope-check', scopes: ['read'] })
      ).json() as { id: string };

      for (const pat of [orgAdminPatRead, orgAdminPatWrite, orgAdminPatCreate]) {
        const g = await call('GET', `/organizations/${orgAId}/tokens`, bearer(pat));
        expect([g.statusCode, g.json().code]).toEqual([403, 'INSUFFICIENT_SCOPE']);

        const p = await createOrgToken(orgAId, bearer(pat), { name: 'nope', scopes: ['read'] });
        expect([p.statusCode, p.json().code]).toEqual([403, 'INSUFFICIENT_SCOPE']);

        const d = await call('DELETE', `/organizations/${orgAId}/tokens/${target.id}`, bearer(pat));
        expect([d.statusCode, d.json().code]).toEqual([403, 'INSUFFICIENT_SCOPE']);
      }

      await call('DELETE', `/organizations/${orgAId}/tokens/${target.id}`, orgAdmin.headers);
    });

    it('rejects project tokens (qlr_prj_) and organization tokens (qlr_org_) with 403 TOKEN_NOT_ALLOWED on GET, POST, and DELETE (Ruling R10)', async () => {
      const orgTokRes = await createOrgToken(orgAId, orgAdmin.headers, {
        name: 'r10-self',
        scopes: ['read', 'projects:create', 'analysis:write'],
      });
      expect(orgTokRes.statusCode).toBe(201);
      const orgTok = orgTokRes.json() as { id: string; token: string };

      for (const tok of [projectToken, orgTok.token]) {
        const g = await call('GET', `/organizations/${orgAId}/tokens`, bearer(tok));
        expect([g.statusCode, g.json().code]).toEqual([403, 'TOKEN_NOT_ALLOWED']);

        const p = await createOrgToken(orgAId, bearer(tok), {
          name: 'r10-escalate',
          scopes: ['read'],
        });
        expect([p.statusCode, p.json().code]).toEqual([403, 'TOKEN_NOT_ALLOWED']);

        const d = await call('DELETE', `/organizations/${orgAId}/tokens/${orgTok.id}`, bearer(tok));
        expect([d.statusCode, d.json().code]).toEqual([403, 'TOKEN_NOT_ALLOWED']);
      }

      await call('DELETE', `/organizations/${orgAId}/tokens/${orgTok.id}`, orgAdmin.headers);
    });

    it('requires authentication (401) on GET, POST, and DELETE', async () => {
      const someId = '0190a0b0-0000-7000-8000-000000000001';
      expect((await call('GET', `/organizations/${orgAId}/tokens`, {})).statusCode).toBe(401);
      expect(
        (
          await call(
            'POST',
            `/organizations/${orgAId}/tokens`,
            {},
            {
              name: 'anon',
              scopes: ['read'],
            },
          )
        ).statusCode,
      ).toBe(401);
      expect(
        (await call('DELETE', `/organizations/${orgAId}/tokens/${someId}`, {})).statusCode,
      ).toBe(401);
    });

    it("returns 404 Token not found when revoking Org B's token (or a personal/project token) via Org A's URL and leaves it live", async () => {
      const orgBTok = (
        await createOrgToken(orgBId, instanceAdmin.headers, {
          name: 'org-b-live',
          scopes: ['read'],
        })
      ).json() as { id: string; token: string };

      const crossOrgDel = await call(
        'DELETE',
        `/organizations/${orgAId}/tokens/${orgBTok.id}`,
        instanceAdmin.headers,
      );
      expect([crossOrgDel.statusCode, crossOrgDel.json().code, crossOrgDel.json().title]).toEqual([
        404,
        'NOT_FOUND',
        'Token not found',
      ]);

      // Org B's token still authenticates.
      const stillAlive = await ctx.app.inject({
        method: 'GET',
        url: '/api/v0/system/version',
        headers: bearer(orgBTok.token),
      });
      expect(stillAlive.statusCode).toBe(200);

      // Personal and project tokens in the DB also cannot be revoked via org token DELETE.
      const [patRow] = await ctx.db
        .select({ id: apiTokens.id })
        .from(apiTokens)
        .where(eq(apiTokens.kind, 'personal'))
        .limit(1);
      const [prjRow] = await ctx.db
        .select({ id: apiTokens.id })
        .from(apiTokens)
        .where(eq(apiTokens.projectId, projectInOrgAId))
        .limit(1);
      for (const foreignId of [patRow!.id, prjRow!.id]) {
        const res = await call(
          'DELETE',
          `/organizations/${orgAId}/tokens/${foreignId}`,
          orgAdmin.headers,
        );
        expect([res.statusCode, res.json().code, res.json().title]).toEqual([
          404,
          'NOT_FOUND',
          'Token not found',
        ]);
      }
      expect(
        (
          await ctx.app.inject({
            method: 'GET',
            url: '/api/v0/system/version',
            headers: bearer(projectToken),
          })
        ).statusCode,
      ).toBe(200);

      await call('DELETE', `/organizations/${orgBId}/tokens/${orgBTok.id}`, instanceAdmin.headers);
    });
  });

  describe('validation (422 VALIDATION_FAILED)', () => {
    it('rejects invalid scopes, names, expiresInDays, unknown fields, and non-UUID params', async () => {
      const badPayloads: Array<[object, string[]]> = [
        [{ name: 'x', scopes: [] }, ['body.scopes']],
        [{ name: 'x', scopes: ['read', 'read'] }, ['body.scopes']],
        [{ name: 'x', scopes: ['write'] }, ['body.scopes.0']],
        [{ name: 'x', scopes: ['admin'] }, ['body.scopes.0']],
        [{ name: 'x', scopes: ['read', 'write'] }, ['body.scopes.1']],
        [{ name: '', scopes: ['read'] }, ['body.name']],
        [{ name: 'x'.repeat(101), scopes: ['read'] }, ['body.name']],
        [{ name: 'a\u0000b', scopes: ['read'] }, ['body.name']],
        [{ name: 'x', scopes: ['read'], expiresInDays: 0 }, ['body.expiresInDays']],
        [{ name: 'x', scopes: ['read'], expiresInDays: 3651 }, ['body.expiresInDays']],
        [{ name: 'x', scopes: ['read'], expiresInDays: 1.5 }, ['body.expiresInDays']],
        [{ name: 'x', scopes: ['read'], extra: true }, ['body']],
      ];
      for (const [payload, expectedPaths] of badPayloads) {
        const res = await call(
          'POST',
          `/organizations/${orgAId}/tokens`,
          orgAdmin.headers,
          payload,
        );
        expect([res.statusCode, res.json().code], JSON.stringify(payload)).toEqual([
          422,
          'VALIDATION_FAILED',
        ]);
        expect(paths(res), JSON.stringify(payload)).toEqual(expectedPaths);
      }

      const badListOrg = await call('GET', '/organizations/not-a-uuid/tokens', orgAdmin.headers);
      expect([badListOrg.statusCode, paths(badListOrg)]).toEqual([422, ['params.id']]);

      const badCursor = await call(
        'GET',
        `/organizations/${orgAId}/tokens?cursor=not-base64`,
        orgAdmin.headers,
      );
      expect([badCursor.statusCode, paths(badCursor)]).toEqual([422, ['query.cursor']]);

      const badDelete = await call(
        'DELETE',
        `/organizations/${orgAId}/tokens/not-a-uuid`,
        orgAdmin.headers,
      );
      expect([badDelete.statusCode, paths(badDelete)]).toEqual([422, ['params.tokenId']]);
    });
  });

  describe('organization delete cascade', () => {
    it('invalidates qlr_org_ tokens (401 UNAUTHENTICATED) when deleteOrganization removes the org', async () => {
      const createdOrg = await ctx.app.inject({
        method: 'POST',
        url: '/api/v0/organizations',
        headers: instanceAdmin.headers,
        payload: { key: 'ephemeral-org', name: 'Ephemeral' },
      });
      expect(createdOrg.statusCode).toBe(201);
      const ephemeralOrgId = (createdOrg.json() as { id: string }).id;

      const createdTok = await createOrgToken(ephemeralOrgId, instanceAdmin.headers, {
        name: 'ephemeral-ci',
        scopes: ['read', 'analysis:write'],
      });
      expect(createdTok.statusCode).toBe(201);
      const { id: tokenId, token } = createdTok.json() as { id: string; token: string };

      const beforeDelete = await ctx.app.inject({
        method: 'GET',
        url: '/api/v0/system/version',
        headers: bearer(token),
      });
      expect(beforeDelete.statusCode).toBe(200);

      expect(await deleteOrganization(ctx.db, ephemeralOrgId)).toBe('deleted');
      expect(
        await ctx.db.select().from(organizations).where(eq(organizations.id, ephemeralOrgId)),
      ).toEqual([]);
      expect(await ctx.db.select().from(apiTokens).where(eq(apiTokens.id, tokenId))).toEqual([]);

      const afterDelete = await ctx.app.inject({
        method: 'GET',
        url: '/api/v0/system/version',
        headers: bearer(token),
      });
      expect([afterDelete.statusCode, afterDelete.json().code]).toEqual([401, 'UNAUTHENTICATED']);
    });
  });

  describe('audit recording and malformed anchor resilience', () => {
    it('writes no audit events in community edition', async () => {
      const created = await createOrgToken(orgAId, orgAdmin.headers, {
        name: 'community-audit-check',
        scopes: ['read'],
      });
      expect(created.statusCode).toBe(201);
      const id = (created.json() as { id: string }).id;
      expect(
        (await call('DELETE', `/organizations/${orgAId}/tokens/${id}`, orgAdmin.headers))
          .statusCode,
      ).toBe(204);
      expect(await ctx.db.select().from(auditEvents)).toEqual([]);
    });

    it('records organization_token.created and organization_token.revoked under audit-log without plaintext secret', async () => {
      const auditedCtx = await rbacContext({ now: () => LICENSED_AT });
      try {
        const root = await login(auditedCtx, 'admin', ADMIN_PASSWORD);
        const orgId = await organizationId(auditedCtx, 'default');

        const created = await auditedCtx.app.inject({
          method: 'POST',
          url: `/api/v0/organizations/${orgId}/tokens`,
          headers: root.headers,
          payload: { name: 'audited-ci', scopes: ['read', 'projects:create'], expiresInDays: 14 },
        });
        expect(created.statusCode, created.body).toBe(201);
        const body = created.json() as {
          id: string;
          prefix: string;
          expiresAt: string;
          token: string;
        };

        const createdNoExpiry = await auditedCtx.app.inject({
          method: 'POST',
          url: `/api/v0/organizations/${orgId}/tokens`,
          headers: root.headers,
          payload: { name: 'audited-never-expires', scopes: ['analysis:write'] },
        });
        expect(createdNoExpiry.statusCode, createdNoExpiry.body).toBe(201);
        const noExpiryBody = createdNoExpiry.json() as {
          id: string;
          prefix: string;
          token: string;
        };

        const revoked = await auditedCtx.app.inject({
          method: 'DELETE',
          url: `/api/v0/organizations/${orgId}/tokens/${body.id}`,
          headers: root.headers,
        });
        expect(revoked.statusCode).toBe(204);

        const events = await auditedCtx.db.select().from(auditEvents).orderBy(auditEvents.seq);
        const createdEvents = events.filter((e) => e.action === 'organization_token.created');
        const createdEvent = createdEvents[0];
        const createdNoExpiryEvent = createdEvents[1];
        const revokedEvent = events.find((e) => e.action === 'organization_token.revoked');

        expect(createdEvent).toMatchObject({
          action: 'organization_token.created',
          organizationId: orgId,
          organizationKey: 'default',
          projectId: null,
          targetType: 'token',
          targetId: body.id,
          targetLabel: 'audited-ci',
          details: {
            name: 'audited-ci',
            prefix: body.prefix,
            scopes: ['read', 'projects:create'],
            expiresAt: body.expiresAt,
          },
        });
        expect(createdNoExpiryEvent).toMatchObject({
          action: 'organization_token.created',
          organizationId: orgId,
          organizationKey: 'default',
          projectId: null,
          targetType: 'token',
          targetId: noExpiryBody.id,
          targetLabel: 'audited-never-expires',
          details: {
            name: 'audited-never-expires',
            prefix: noExpiryBody.prefix,
            scopes: ['analysis:write'],
            expiresAt: null,
          },
        });
        expect(revokedEvent).toMatchObject({
          action: 'organization_token.revoked',
          organizationId: orgId,
          organizationKey: 'default',
          projectId: null,
          targetType: 'token',
          targetId: body.id,
          targetLabel: 'audited-ci',
          details: {
            name: 'audited-ci',
            prefix: body.prefix,
          },
        });
        expect(JSON.stringify(events)).not.toContain(body.token);
        expect(JSON.stringify(events)).not.toContain(body.token.slice(12));
        expect(JSON.stringify(events)).not.toContain(noExpiryBody.token);
        expect(JSON.stringify(events)).not.toContain(noExpiryBody.token.slice(12));
      } finally {
        await auditedCtx.close();
      }
    });

    it('never blocks DELETE /organizations/:id/tokens/:tokenId when the audit-chain anchor is malformed while POST fails closed', async () => {
      const auditedCtx = await rbacContext({ now: () => LICENSED_AT });
      try {
        const root = await login(auditedCtx, 'admin', ADMIN_PASSWORD);
        const orgId = await organizationId(auditedCtx, 'default');

        const created = await auditedCtx.app.inject({
          method: 'POST',
          url: `/api/v0/organizations/${orgId}/tokens`,
          headers: root.headers,
          payload: { name: 'survives-broken-anchor', scopes: ['read'] },
        });
        expect(created.statusCode).toBe(201);
        const { id: tokenId, token } = created.json() as { id: string; token: string };

        await auditedCtx.db.transaction(async (tx) => {
          await tx.execute(sql`ALTER TABLE audit_events DISABLE TRIGGER audit_events_guard`);
          await tx.execute(sql`DELETE FROM audit_events`);
          await tx.execute(sql`ALTER TABLE audit_events ENABLE ALWAYS TRIGGER audit_events_guard`);
        });
        await auditedCtx.db
          .insert(instanceSettings)
          .values({ key: 'audit-chain', value: { throughSeq: 1 } });

        // POST fails closed with 409 AUDIT_CHAIN_ANCHOR_MALFORMED and writes nothing.
        const blockedCreate = await auditedCtx.app.inject({
          method: 'POST',
          url: `/api/v0/organizations/${orgId}/tokens`,
          headers: root.headers,
          payload: { name: 'blocked-create', scopes: ['read'] },
        });
        expect([blockedCreate.statusCode, blockedCreate.json().code]).toEqual([
          409,
          'AUDIT_CHAIN_ANCHOR_MALFORMED',
        ]);
        const blockedRows = await auditedCtx.db
          .select()
          .from(apiTokens)
          .where(eq(apiTokens.name, 'blocked-create'));
        expect(blockedRows).toEqual([]);

        // DELETE still revokes the token and skips the malformed anchor with one log line.
        const fromLog = auditedCtx.logs.length;
        const del = await auditedCtx.app.inject({
          method: 'DELETE',
          url: `/api/v0/organizations/${orgId}/tokens/${tokenId}`,
          headers: root.headers,
        });
        expect(del.statusCode).toBe(204);

        const [revokedRow] = await auditedCtx.db
          .select()
          .from(apiTokens)
          .where(eq(apiTokens.id, tokenId));
        expect(revokedRow!.revokedAt).not.toBeNull();
        expect(
          (
            await auditedCtx.app.inject({
              method: 'GET',
              url: '/api/v0/system/version',
              headers: bearer(token),
            })
          ).statusCode,
        ).toBe(401);
        expect(await auditedCtx.db.select().from(auditEvents)).toEqual([]);

        const skippedLogs = auditedCtx.logs
          .slice(fromLog)
          .map((line) => JSON.parse(line) as Record<string, unknown>)
          .filter(
            (entry) => entry.msg === 'audit event skipped: the audit-chain anchor is malformed',
          );
        expect(skippedLogs).toEqual([
          expect.objectContaining({
            level: 50,
            component: 'audit',
            action: 'organization_token.revoked',
            actorId: auditedCtx.adminId,
            targetId: tokenId,
          }),
        ]);
      } finally {
        await auditedCtx.close();
      }
    });
  });
});
