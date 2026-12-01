import { and, eq } from 'drizzle-orm';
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
import { auditEvents, branches, projects } from '../db/schema';

describe('POST /api/v0/projects/ensure', () => {
  let ctx: TestContext;
  let admin: Session;
  let defaultOrgId: string;
  let orgAlphaId: string;
  let orgBetaId: string;

  let singleOrgAdmin: Session;
  let multiOrgAdmin: Session;
  let orgMember: Session;
  let orgProjectAdmin: Session;
  let orgViewer: Session;
  let outsider: Session;

  const call = (targetCtx: TestContext, headers: Record<string, string>, payload?: object) =>
    targetCtx.app.inject({
      method: 'POST',
      url: '/api/v0/projects/ensure',
      headers,
      ...(payload === undefined ? {} : { payload }),
    });

  const mintPat = async (
    targetCtx: TestContext,
    session: Session,
    scopes: string[],
  ): Promise<string> => {
    const res = await targetCtx.app.inject({
      method: 'POST',
      url: '/api/v0/tokens',
      headers: session.headers,
      payload: {
        name: `pat-${scopes.join('+')}-${Math.random().toString(36).slice(2, 8)}`,
        scopes,
      },
    });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { token: string }).token;
  };

  const createOrg = async (key: string, name: string): Promise<string> => {
    const res = await ctx.app.inject({
      method: 'POST',
      url: '/api/v0/organizations',
      headers: admin.headers,
      payload: { key, name },
    });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };

  beforeAll(async () => {
    ctx = await createTestContext();
    admin = await login(ctx, 'admin', ADMIN_PASSWORD);
    defaultOrgId = await organizationId(ctx, 'default');
    orgAlphaId = await createOrg('alpha', 'Alpha');
    orgBetaId = await createOrg('beta', 'Beta');

    const uSingle = await createUser(ctx, { username: 'ensure-single-admin' });
    const uMulti = await createUser(ctx, { username: 'ensure-multi-admin' });
    const uMember = await createUser(ctx, { username: 'ensure-member' });
    const uProjectAdmin = await createUser(ctx, { username: 'ensure-project-admin' });
    const uViewer = await createUser(ctx, { username: 'ensure-viewer' });
    const uOutsider = await createUser(ctx, { username: 'ensure-outsider' });

    await addMember(ctx, orgAlphaId, uSingle.id, 'admin');
    await addMember(ctx, orgBetaId, uSingle.id, 'viewer');

    await addMember(ctx, orgBetaId, uMulti.id, 'admin');
    await addMember(ctx, orgAlphaId, uMulti.id, 'admin');

    await addMember(ctx, orgAlphaId, uMember.id, 'member');
    await addMember(ctx, orgAlphaId, uProjectAdmin.id, 'project_admin');
    await addMember(ctx, orgAlphaId, uViewer.id, 'viewer');
    await addMember(ctx, defaultOrgId, uOutsider.id, 'member');

    singleOrgAdmin = await login(ctx, uSingle.username, uSingle.password);
    multiOrgAdmin = await login(ctx, uMulti.username, uMulti.password);
    orgMember = await login(ctx, uMember.username, uMember.password);
    orgProjectAdmin = await login(ctx, uProjectAdmin.username, uProjectAdmin.password);
    orgViewer = await login(ctx, uViewer.username, uViewer.password);
    outsider = await login(ctx, uOutsider.username, uOutsider.password);
  });

  afterAll(async () => {
    await ctx.close();
  });

  it('creates missing project without organizationKey using projects:create-only PAT (201, main branch, and audit event)', async () => {
    const auditedCtx = await rbacContext({ now: () => new Date('2026-10-01T00:00:00Z') });
    try {
      const auditedAdmin = await login(auditedCtx, 'admin', ADMIN_PASSWORD);
      const auditedOrgId = await organizationId(auditedCtx, 'default');
      const u = await createUser(auditedCtx, { username: 'audited-org-admin' });
      await addMember(auditedCtx, auditedOrgId, u.id, 'admin');
      const uSession = await login(auditedCtx, u.username, u.password);
      const pat = await mintPat(auditedCtx, uSession, ['projects:create']);

      const res = await call(auditedCtx, bearer(pat), { key: 'ensure/auto-default' });
      expect(res.statusCode, res.body).toBe(201);
      const body = res.json();
      expect(body).toEqual({
        id: expect.any(String),
        organizationId: auditedOrgId,
        key: 'ensure/auto-default',
        name: 'ensure/auto-default',
        mainBranchName: 'main',
        created: true,
      });

      const [projectRow] = await auditedCtx.db
        .select()
        .from(projects)
        .where(eq(projects.id, body.id));
      expect(projectRow).toMatchObject({
        id: body.id,
        organizationId: auditedOrgId,
        key: 'ensure/auto-default',
        name: 'ensure/auto-default',
        mainBranchName: 'main',
      });

      const [mainBranch] = await auditedCtx.db
        .select()
        .from(branches)
        .where(and(eq(branches.projectId, body.id), eq(branches.isMain, true)));
      expect(mainBranch).toMatchObject({
        projectId: body.id,
        kind: 'branch',
        name: 'main',
        isMain: true,
      });

      const events = await auditedCtx.db
        .select()
        .from(auditEvents)
        .where(and(eq(auditEvents.action, 'project.created'), eq(auditEvents.projectId, body.id)));
      expect(events).toHaveLength(1);
      expect(events[0]!.actorUserId).toBe(u.id);

      // Re-running ensure returns 200 without emitting a second project.created event.
      const again = await call(auditedCtx, bearer(pat), { key: 'ensure/auto-default' });
      expect(again.statusCode, again.body).toBe(200);
      expect(again.json()).toEqual({ ...body, created: false });

      const eventsAfter = await auditedCtx.db
        .select()
        .from(auditEvents)
        .where(and(eq(auditEvents.action, 'project.created'), eq(auditEvents.projectId, body.id)));
      expect(eventsAfter).toHaveLength(1);

      // Verify instance admin session also works cleanly on a single-org instance.
      const second = await call(auditedCtx, auditedAdmin.headers, { key: 'ensure/admin-single' });
      expect(second.statusCode, second.body).toBe(201);
      expect(second.json().created).toBe(true);
    } finally {
      await auditedCtx.close();
    }
  });

  it('respects custom name, mainBranchName, and explicit organizationKey (201)', async () => {
    const pat = await mintPat(ctx, singleOrgAdmin, ['projects:create']);
    const res = await call(ctx, bearer(pat), {
      key: 'ensure/custom',
      name: 'Custom Service',
      mainBranchName: 'master',
      organizationKey: 'alpha',
    });
    expect(res.statusCode, res.body).toBe(201);
    expect(res.json()).toEqual({
      id: expect.any(String),
      organizationId: orgAlphaId,
      key: 'ensure/custom',
      name: 'Custom Service',
      mainBranchName: 'master',
      created: true,
    });
  });

  it('returns 200 with created: false on existing project in same org without overwriting name or mainBranchName', async () => {
    const pat = await mintPat(ctx, singleOrgAdmin, ['projects:create']);
    const first = await call(ctx, bearer(pat), {
      key: 'ensure/idempotent',
      name: 'Original Name',
      mainBranchName: 'trunk',
    });
    expect(first.statusCode, first.body).toBe(201);

    const second = await call(ctx, bearer(pat), {
      key: 'ensure/idempotent',
      name: 'Different Name',
      mainBranchName: 'develop',
    });
    expect(second.statusCode, second.body).toBe(200);
    expect(second.json()).toEqual({
      id: first.json().id,
      organizationId: orgAlphaId,
      key: 'ensure/idempotent',
      name: 'Original Name',
      mainBranchName: 'trunk',
      created: false,
    });
  });

  it('handles concurrent ensure calls for the same new key in the same org', async () => {
    const pat = await mintPat(ctx, singleOrgAdmin, ['projects:create']);
    const responses = await Promise.all([
      call(ctx, bearer(pat), { key: 'ensure/concurrent', name: 'Concurrent A' }),
      call(ctx, bearer(pat), { key: 'ensure/concurrent', name: 'Concurrent B' }),
      call(ctx, bearer(pat), { key: 'ensure/concurrent', name: 'Concurrent C' }),
    ]);

    const statuses = responses.map((r) => r.statusCode).sort();
    expect(statuses).toEqual([200, 200, 201]);

    const createdFlags = responses.map((r) => r.json().created).sort();
    expect(createdFlags).toEqual([false, false, true]);

    const ids = new Set(responses.map((r) => r.json().id));
    expect(ids.size).toBe(1);

    const rows = await ctx.db.select().from(projects).where(eq(projects.key, 'ensure/concurrent'));
    expect(rows).toHaveLength(1);
  });

  it('returns 409 PROJECT_KEY_TAKEN when key belongs to another org (visible or invisible)', async () => {
    await createProject(ctx, admin, {
      organizationId: defaultOrgId,
      key: 'ensure/owned-by-default',
    });

    // Caller cannot see defaultOrgId
    const singlePat = await mintPat(ctx, singleOrgAdmin, ['projects:create']);
    const invisibleConflict = await call(ctx, bearer(singlePat), {
      key: 'ensure/owned-by-default',
    });
    expect([invisibleConflict.statusCode, invisibleConflict.json().code]).toEqual([
      409,
      'PROJECT_KEY_TAKEN',
    ]);

    // Caller can see both orgs (instance admin)
    const visibleConflict = await call(ctx, admin.headers, {
      key: 'ensure/owned-by-default',
      organizationKey: 'alpha',
    });
    expect([visibleConflict.statusCode, visibleConflict.json().code]).toEqual([
      409,
      'PROJECT_KEY_TAKEN',
    ]);
  });

  it('enforces multi-org ambiguity and INSUFFICIENT_SCOPE precedence', async () => {
    // 1. Multi-org admin without organizationKey and with projects:create -> 409 ORGANIZATION_REQUIRED
    const multiCreatePat = await mintPat(ctx, multiOrgAdmin, ['projects:create']);
    const ambiguous = await call(ctx, bearer(multiCreatePat), { key: 'ensure/multi-ambiguous' });
    expect([ambiguous.statusCode, ambiguous.json().code]).toEqual([409, 'ORGANIZATION_REQUIRED']);
    expect(ambiguous.json().title).toContain('alpha, beta');

    // 2. Multi-org admin without organizationKey and with read-only token -> 403 INSUFFICIENT_SCOPE (NOT 409!)
    const multiReadPat = await mintPat(ctx, multiOrgAdmin, ['read']);
    const deniedScope = await call(ctx, bearer(multiReadPat), { key: 'ensure/multi-read-denied' });
    expect([deniedScope.statusCode, deniedScope.json().code]).toEqual([403, 'INSUFFICIENT_SCOPE']);
    expect(deniedScope.json().title).toContain('"projects:create"');

    // 3. Multi-org admin with explicit organizationKey -> 201
    const explicit = await call(ctx, bearer(multiCreatePat), {
      key: 'ensure/multi-explicit',
      organizationKey: 'beta',
    });
    expect(explicit.statusCode, explicit.body).toBe(201);
    expect(explicit.json().organizationId).toBe(orgBetaId);

    // 4. Instance admin with 2+ orgs without organizationKey -> 409 ORGANIZATION_REQUIRED
    const instanceAmbiguous = await call(ctx, admin.headers, { key: 'ensure/instance-ambiguous' });
    expect([instanceAmbiguous.statusCode, instanceAmbiguous.json().code]).toEqual([
      409,
      'ORGANIZATION_REQUIRED',
    ]);
    expect(instanceAmbiguous.json().title).toContain('alpha, beta, default');

    // 5. Instance admin with read-only PAT without organizationKey -> 403 INSUFFICIENT_SCOPE
    const adminReadPat = await mintPat(ctx, admin, ['read']);
    const instanceScope = await call(ctx, bearer(adminReadPat), { key: 'ensure/instance-scope' });
    expect([instanceScope.statusCode, instanceScope.json().code]).toEqual([
      403,
      'INSUFFICIENT_SCOPE',
    ]);

    // 6. Instance admin with explicit organizationKey -> 201
    const instanceExplicit = await call(ctx, admin.headers, {
      key: 'ensure/instance-explicit',
      organizationKey: 'beta',
    });
    expect(instanceExplicit.statusCode, instanceExplicit.body).toBe(201);
    expect(instanceExplicit.json().organizationId).toBe(orgBetaId);
  });

  it('truncates >5 sorted org keys with ", …" in 409 ORGANIZATION_REQUIRED', async () => {
    const manyAdmin = await createUser(ctx, { username: 'ensure-many-orgs' });
    const orgKeys = ['zeta', 'gamma', 'epsilon', 'delta', 'theta', 'iota'];
    for (const k of orgKeys) {
      const id = await createOrg(`m-${k}`, `Many ${k}`);
      await addMember(ctx, id, manyAdmin.id, 'admin');
    }
    const s = await login(ctx, manyAdmin.username, manyAdmin.password);
    const pat = await mintPat(ctx, s, ['projects:create']);
    const res = await call(ctx, bearer(pat), { key: 'ensure/many-orgs-key' });
    expect([res.statusCode, res.json().code]).toEqual([409, 'ORGANIZATION_REQUIRED']);
    expect(res.json().title).toBe(
      'Multiple organizations allow creating projects (m-delta, m-epsilon, m-gamma, m-iota, m-theta, …); specify organizationKey',
    );
  });

  it('returns identical 404 ORGANIZATION_NOT_FOUND for unknown and invisible organizationKey, and 403 FORBIDDEN for non-admin roles', async () => {
    const unknownRes = await call(ctx, singleOrgAdmin.headers, {
      key: 'ensure/unknown-org',
      organizationKey: 'does-not-exist',
    });
    expect([unknownRes.statusCode, unknownRes.json().code]).toEqual([
      404,
      'ORGANIZATION_NOT_FOUND',
    ]);

    const invisibleRes = await call(ctx, outsider.headers, {
      key: 'ensure/invisible-org',
      organizationKey: 'alpha',
    });
    expect([invisibleRes.statusCode, invisibleRes.json().code]).toEqual([
      404,
      'ORGANIZATION_NOT_FOUND',
    ]);
    expect(invisibleRes.json().title).toBe(unknownRes.json().title);

    for (const [label, session] of [
      ['member', orgMember],
      ['project_admin', orgProjectAdmin],
      ['viewer', orgViewer],
    ] as const) {
      const pat = await mintPat(ctx, session, ['projects:create']);
      const res = await call(ctx, bearer(pat), {
        key: `ensure/role-explicit-${label}`,
        organizationKey: 'alpha',
      });
      expect([res.statusCode, res.json().code], label).toEqual([403, 'FORBIDDEN']);
    }
  });

  it('with explicit organizationKey and read-only PAT, returns 403 INSUFFICIENT_SCOPE on a visible org where caller is admin and 404 ORGANIZATION_NOT_FOUND on an invisible org', async () => {
    const readPat = await mintPat(ctx, singleOrgAdmin, ['read']);

    const visibleDenied = await call(ctx, bearer(readPat), {
      key: 'ensure/explicit-read-visible',
      organizationKey: 'alpha',
    });
    expect([visibleDenied.statusCode, visibleDenied.json().code]).toEqual([
      403,
      'INSUFFICIENT_SCOPE',
    ]);
    expect(visibleDenied.json().title).toContain('"projects:create"');

    const invisibleRes = await call(ctx, bearer(readPat), {
      key: 'ensure/explicit-read-invisible',
      organizationKey: 'default',
    });
    expect([invisibleRes.statusCode, invisibleRes.json().code]).toEqual([
      404,
      'ORGANIZATION_NOT_FOUND',
    ]);
  });

  it('returns 403 FORBIDDEN when organizationKey is omitted and caller holds org.projects.create in 0 orgs', async () => {
    const noOrgUser = await createUser(ctx, { username: 'ensure-no-org' });
    const noOrgSession = await login(ctx, noOrgUser.username, noOrgUser.password);

    for (const [label, session] of [
      ['member', orgMember],
      ['project_admin', orgProjectAdmin],
      ['viewer', orgViewer],
      ['outsider', outsider],
      ['no-org', noOrgSession],
    ] as const) {
      const pat = await mintPat(ctx, session, ['projects:create']);
      const res = await call(ctx, bearer(pat), { key: `ensure/zero-orgs-${label}` });
      expect([res.statusCode, res.json().code], label).toEqual([403, 'FORBIDDEN']);
    }

    // Read-only PAT on 0 eligible orgs still gets 403 FORBIDDEN (role checked before scope).
    const readPat = await mintPat(ctx, orgMember, ['read']);
    const readRes = await call(ctx, bearer(readPat), { key: 'ensure/zero-orgs-read' });
    expect([readRes.statusCode, readRes.json().code]).toEqual([403, 'FORBIDDEN']);
  });

  it('rejects project analysis tokens (403 TOKEN_NOT_ALLOWED) and unauthenticated callers (401)', async () => {
    const p = await createProject(ctx, admin, {
      organizationId: orgAlphaId,
      key: 'ensure/project-token-host',
    });
    const projectToken = await createProjectToken(ctx, admin, p.id);

    const tokenRes = await call(ctx, bearer(projectToken), { key: 'ensure/from-project-token' });
    expect([tokenRes.statusCode, tokenRes.json().code]).toEqual([403, 'TOKEN_NOT_ALLOWED']);

    const unauthRes = await call(ctx, {}, { key: 'ensure/unauth' });
    expect([unauthRes.statusCode, unauthRes.json().code]).toEqual([401, 'UNAUTHENTICATED']);
  });

  it('allows admin-scoped PAT (backward compat) and browser session (201)', async () => {
    const adminPat = await mintPat(ctx, singleOrgAdmin, ['admin']);
    const patRes = await call(ctx, bearer(adminPat), { key: 'ensure/admin-pat' });
    expect(patRes.statusCode, patRes.body).toBe(201);
    expect(patRes.json()).toMatchObject({
      organizationId: orgAlphaId,
      key: 'ensure/admin-pat',
      created: true,
    });

    const sessionRes = await call(ctx, singleOrgAdmin.headers, { key: 'ensure/browser-session' });
    expect(sessionRes.statusCode, sessionRes.body).toBe(201);
    expect(sessionRes.json()).toMatchObject({
      organizationId: orgAlphaId,
      key: 'ensure/browser-session',
      created: true,
    });
  });

  it('validates body fields strictly (422 VALIDATION_FAILED)', async () => {
    const badKey = await call(ctx, singleOrgAdmin.headers, { key: 'has space' });
    expect(badKey.statusCode).toBe(422);

    const badOrgKey = await call(ctx, singleOrgAdmin.headers, {
      key: 'ensure/valid',
      organizationKey: 'Bad Org',
    });
    expect(badOrgKey.statusCode).toBe(422);

    const extraField = await call(ctx, singleOrgAdmin.headers, {
      key: 'ensure/valid',
      extra: true,
    });
    expect(extraField.statusCode).toBe(422);
  });
});
