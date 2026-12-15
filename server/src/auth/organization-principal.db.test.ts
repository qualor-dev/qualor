import { randomUUID } from 'node:crypto';
import { asc, eq, inArray } from 'drizzle-orm';
import type { FastifyRequest } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { bearer, createTestContext, organizationId } from '../../test/app';
import { createTestDatabase, type TestDatabase } from '../../test/db';
import { seedIssue, seedRule } from '../../test/issues';
import { actorOf } from '../audit/recorder';
import {
  analyses,
  apiTokens,
  branches,
  llmRequests,
  memberships,
  organizations,
  projects,
  scmConnections,
  taskChecks,
  users,
  type TokenScope,
} from '../db/schema';
import { ProblemError } from '../http/problem';
import { DEFAULT_AUTO_FIX, DEFAULT_LLM_SETTINGS, writeLlmSettings } from '../llm/settings';
import {
  aiRequestFor,
  analysisForPrincipal,
  branchForUser,
  issueForUser,
  projectForExport,
  projectForUpload,
  projectForUser,
} from '../projects/access';
import { resolveEnsureOrganizationId } from '../projects/ensure';
import { defaultReview, reviewProvider } from '../review/settings';
import { taskCheckResult } from '../taskcheck/result';
import {
  accessOf,
  hasScope,
  ORG_TOKEN_ORG_PERMISSIONS,
  ORG_TOKEN_PROJECT_PERMISSIONS,
  orgTokenOrganizationPermissions,
  orgTokenProjectPermissions,
  requireApiPrincipal,
  requireOrganizationAccess,
  requireUser,
} from './access';
import { visibleOrganizationsCondition, visibleProjectsCondition } from './facts';
import {
  ORGANIZATION_TOKEN_SCOPES,
  resolveRequestPrincipal,
  resolveToken,
  type ApiPrincipal,
  type OrganizationPrincipal,
  type OrganizationTokenScope,
  type Principal,
  type UserPrincipal,
} from './principal';
import { generateToken, hashToken } from './tokens';

async function captureProblem(action: () => unknown): Promise<{
  status: number;
  code: string;
  title: string;
}> {
  try {
    await action();
  } catch (err) {
    if (err instanceof ProblemError) {
      return { status: err.status, code: err.code, title: err.message };
    }
    throw err;
  }
  throw new Error('Expected action to throw ProblemError, but it succeeded');
}

function fakeRequest(principal: Principal | null, userAgent?: string): FastifyRequest {
  return {
    principal,
    ip: '198.51.100.42',
    headers: userAgent === undefined ? {} : { 'user-agent': userAgent },
  } as unknown as FastifyRequest;
}

function orgPrincipal(
  organizationId: string,
  scopes: OrganizationTokenScope[],
  overrides: Partial<OrganizationPrincipal> = {},
): OrganizationPrincipal {
  return {
    kind: 'organization',
    tokenId: randomUUID(),
    tokenName: 'ci-org-token',
    organizationId,
    scopes,
    ...overrides,
  };
}

describe('OrganizationPrincipal, access guards, facts, and project helpers', () => {
  let t: TestDatabase;
  let orgA: { id: string; key: string };
  let orgB: { id: string; key: string };
  let projectA: { id: string; key: string };
  let projectB: { id: string; key: string };
  let branchAId: string;
  let branchBId: string;
  let mrBranchAId: string;
  let issueAId: string;
  let issueBId: string;
  let analysisAId: string;
  let analysisBId: string;
  let mrAnalysisAId: string;
  let aiRequestAId: string;
  let aiRequestBId: string;

  async function seedOrgToken(options: {
    organizationId: string;
    name: string;
    scopes: OrganizationTokenScope[];
    revokedAt?: Date | null;
    expiresAt?: Date | null;
    lastUsedAt?: Date | null;
  }): Promise<{ id: string; plaintext: string; prefix: string }> {
    const generated = generateToken('organization');
    const [row] = await t.db
      .insert(apiTokens)
      .values({
        kind: 'organization',
        organizationId: options.organizationId,
        name: options.name,
        prefix: generated.prefix,
        secretHash: generated.secretHash,
        scopes: options.scopes,
        revokedAt: options.revokedAt ?? null,
        expiresAt: options.expiresAt ?? null,
        lastUsedAt: options.lastUsedAt ?? null,
      })
      .returning({ id: apiTokens.id });
    return { id: row!.id, plaintext: generated.token, prefix: generated.prefix };
  }

  beforeAll(async () => {
    t = await createTestDatabase();

    const [a] = await t.db
      .insert(organizations)
      .values({ key: 'org-alpha', name: 'Org Alpha' })
      .returning();
    const [b] = await t.db
      .insert(organizations)
      .values({ key: 'org-beta', name: 'Org Beta' })
      .returning();
    orgA = { id: a!.id, key: a!.key };
    orgB = { id: b!.id, key: b!.key };

    const [pA] = await t.db
      .insert(projects)
      .values({ organizationId: orgA.id, key: 'alpha/service', name: 'Alpha Service' })
      .returning();
    const [pB] = await t.db
      .insert(projects)
      .values({ organizationId: orgB.id, key: 'beta/service', name: 'Beta Service' })
      .returning();
    projectA = { id: pA!.id, key: pA!.key };
    projectB = { id: pB!.id, key: pB!.key };

    const [bA] = await t.db
      .insert(branches)
      .values({ projectId: projectA.id, kind: 'branch', name: 'main', isMain: true })
      .returning();
    const [bB] = await t.db
      .insert(branches)
      .values({ projectId: projectB.id, kind: 'branch', name: 'main', isMain: true })
      .returning();
    const [mrA] = await t.db
      .insert(branches)
      .values({ projectId: projectA.id, kind: 'merge_request', name: '42', isMain: false })
      .returning();
    branchAId = bA!.id;
    branchBId = bB!.id;
    mrBranchAId = mrA!.id;

    const ruleId = await seedRule(t.db, { key: 'eslint:no-eval' });
    issueAId = await seedIssue(t.db, { projectId: projectA.id, branchId: branchAId, ruleId });
    issueBId = await seedIssue(t.db, { projectId: projectB.id, branchId: branchBId, ruleId });

    const analysisCommon = {
      status: 'succeeded' as const,
      revision: 'e'.repeat(40),
      analysisDate: new Date('2026-12-10T00:00:00Z'),
      baselineStatus: 'first_analysis' as const,
      scannerVersion: '0.0.0-test',
    };
    const [anA] = await t.db
      .insert(analyses)
      .values({ projectId: projectA.id, branchId: branchAId, ...analysisCommon })
      .returning();
    const [anB] = await t.db
      .insert(analyses)
      .values({ projectId: projectB.id, branchId: branchBId, ...analysisCommon })
      .returning();
    const [mrAnA] = await t.db
      .insert(analyses)
      .values({ projectId: projectA.id, branchId: mrBranchAId, ...analysisCommon })
      .returning();
    analysisAId = anA!.id;
    analysisBId = anB!.id;
    mrAnalysisAId = mrAnA!.id;
    await t.db
      .update(branches)
      .set({ lastAnalysisId: mrAnalysisAId })
      .where(eq(branches.id, mrBranchAId));

    const [aiA] = await t.db
      .insert(llmRequests)
      .values({
        organizationId: orgA.id,
        projectId: projectA.id,
        issueId: issueAId,
        feature: 'explain',
        cacheKey: 'a'.repeat(64),
        provider: 'openai',
        providerHost: 'api.openai.com',
        model: 'gpt-4o',
        promptVersion: '1',
        inputSha256: 'b'.repeat(64),
        inputBytes: 128,
        fields: ['message'],
      })
      .returning();
    const [aiB] = await t.db
      .insert(llmRequests)
      .values({
        organizationId: orgB.id,
        projectId: projectB.id,
        issueId: issueBId,
        feature: 'explain',
        cacheKey: 'c'.repeat(64),
        provider: 'openai',
        providerHost: 'api.openai.com',
        model: 'gpt-4o',
        promptVersion: '1',
        inputSha256: 'd'.repeat(64),
        inputBytes: 128,
        fields: ['message'],
      })
      .returning();
    aiRequestAId = aiA!.id;
    aiRequestBId = aiB!.id;
  });

  afterAll(async () => {
    await t.close();
  });

  describe('resolveToken', () => {
    it('resolves a live qlr_org_ token to OrganizationPrincipal and updates lastUsedAt', async () => {
      const seeded = await seedOrgToken({
        organizationId: orgA.id,
        name: 'deploy-pipeline',
        scopes: ['read', 'analysis:write'],
      });

      const resolved = await resolveToken(t.db, seeded.plaintext);
      expect(resolved).toEqual({
        kind: 'organization',
        tokenId: seeded.id,
        tokenName: 'deploy-pipeline',
        organizationId: orgA.id,
        scopes: ['read', 'analysis:write'],
      });

      const viaHeader = await resolveRequestPrincipal(
        t.db,
        `Bearer ${seeded.plaintext}`,
        undefined,
      );
      expect(viaHeader).toEqual(resolved);

      const [row] = await t.db.select().from(apiTokens).where(eq(apiTokens.id, seeded.id));
      expect(row?.lastUsedAt).toBeInstanceOf(Date);
    });

    it('returns null without touching lastUsedAt for revoked, expired, or wrong-secret qlr_org_ tokens', async () => {
      const initialTouch = new Date('2026-01-15T12:00:00Z');
      const revoked = await seedOrgToken({
        organizationId: orgA.id,
        name: 'revoked-org-token',
        scopes: ['read'],
        revokedAt: new Date('2026-02-01T00:00:00Z'),
        lastUsedAt: initialTouch,
      });
      const expired = await seedOrgToken({
        organizationId: orgA.id,
        name: 'expired-org-token',
        scopes: ['projects:create'],
        expiresAt: new Date('2020-01-01T00:00:00Z'),
        lastUsedAt: initialTouch,
      });
      const live = await seedOrgToken({
        organizationId: orgA.id,
        name: 'live-sibling-org-token',
        scopes: ['read'],
        lastUsedAt: initialTouch,
      });
      const wrongSecret = live.plaintext.slice(0, -1) + (live.plaintext.endsWith('a') ? 'b' : 'a');

      expect(await resolveToken(t.db, revoked.plaintext)).toBeNull();
      expect(await resolveToken(t.db, expired.plaintext)).toBeNull();
      expect(await resolveToken(t.db, wrongSecret)).toBeNull();

      // Also verify revoked/expired tokens with null lastUsedAt stay null.
      const untouchedNull = await seedOrgToken({
        organizationId: orgA.id,
        name: 'revoked-null-touch',
        scopes: ['read'],
        revokedAt: new Date(),
        lastUsedAt: null,
      });
      expect(await resolveToken(t.db, untouchedNull.plaintext)).toBeNull();

      const rows = await t.db
        .select()
        .from(apiTokens)
        .where(inArray(apiTokens.id, [revoked.id, expired.id, live.id, untouchedNull.id]));
      const byId = new Map(rows.map((r) => [r.id, r]));
      expect(byId.get(revoked.id)?.lastUsedAt?.getTime()).toBe(initialTouch.getTime());
      expect(byId.get(expired.id)?.lastUsedAt?.getTime()).toBe(initialTouch.getTime());
      expect(byId.get(live.id)?.lastUsedAt?.getTime()).toBe(initialTouch.getTime());
      expect(byId.get(untouchedNull.id)?.lastUsedAt).toBeNull();

      // Sanity check that hashToken is consistent if a prefix sibling exists.
      expect(hashToken(live.plaintext).equals(hashToken(wrongSecret))).toBe(false);
    });
  });

  describe('hasScope and permission sets', () => {
    it('treats read, projects:create, and analysis:write independently and always denies write/admin', () => {
      expect(ORGANIZATION_TOKEN_SCOPES).toEqual(['read', 'projects:create', 'analysis:write']);

      const allScopes: readonly TokenScope[] = [
        'read',
        'projects:create',
        'analysis:write',
        'write',
        'admin',
      ];
      const matrix: Array<[OrganizationTokenScope[], Record<TokenScope, boolean>]> = [
        [
          ['read'],
          {
            read: true,
            'projects:create': false,
            'analysis:write': false,
            write: false,
            admin: false,
          },
        ],
        [
          ['projects:create'],
          {
            read: false,
            'projects:create': true,
            'analysis:write': false,
            write: false,
            admin: false,
          },
        ],
        [
          ['analysis:write'],
          {
            read: false,
            'projects:create': false,
            'analysis:write': true,
            write: false,
            admin: false,
          },
        ],
        [
          ['read', 'projects:create', 'analysis:write'],
          {
            read: true,
            'projects:create': true,
            'analysis:write': true,
            write: false,
            admin: false,
          },
        ],
      ];

      for (const [granted, expected] of matrix) {
        const principal = orgPrincipal(orgA.id, granted);
        for (const scope of allScopes) {
          expect(hasScope(principal, scope), `${granted.join(',')} -> ${scope}`).toBe(
            expected[scope],
          );
        }
      }
    });

    it('exposes frozen org-token capability sets scoped strictly to the token organization', () => {
      const p = orgPrincipal(orgA.id, ['read']);
      expect([...ORG_TOKEN_ORG_PERMISSIONS].sort()).toEqual(['org.projects.create', 'org.read']);
      expect([...ORG_TOKEN_PROJECT_PERMISSIONS].sort()).toEqual([
        'project.analyze',
        'project.read',
      ]);

      expect(orgTokenOrganizationPermissions(p, orgA.id)).toBe(ORG_TOKEN_ORG_PERMISSIONS);
      expect(orgTokenOrganizationPermissions(p, orgA.id.toUpperCase())).toBe(
        ORG_TOKEN_ORG_PERMISSIONS,
      );
      expect(orgTokenOrganizationPermissions(p, orgB.id).size).toBe(0);
      expect(orgTokenProjectPermissions(p, orgA.id)).toBe(ORG_TOKEN_PROJECT_PERMISSIONS);
      expect(orgTokenProjectPermissions(p, orgA.id.toUpperCase())).toBe(
        ORG_TOKEN_PROJECT_PERMISSIONS,
      );
      expect(orgTokenProjectPermissions(p, orgB.id).size).toBe(0);

      const upperPrincipal = orgPrincipal(orgA.id.toUpperCase(), ['read']);
      expect(orgTokenOrganizationPermissions(upperPrincipal, orgA.id)).toBe(
        ORG_TOKEN_ORG_PERMISSIONS,
      );
      expect(orgTokenProjectPermissions(upperPrincipal, orgA.id)).toBe(
        ORG_TOKEN_PROJECT_PERMISSIONS,
      );
    });
  });

  describe('requireUser vs requireApiPrincipal', () => {
    it('requireUser rejects OrganizationPrincipal with 403 TOKEN_NOT_ALLOWED even when scope is missing', async () => {
      const readOrg = orgPrincipal(orgA.id, ['read']);
      const createOnlyOrg = orgPrincipal(orgA.id, ['projects:create']);

      const res1 = await captureProblem(() => requireUser(fakeRequest(readOrg)));
      expect(res1).toEqual({
        status: 403,
        code: 'TOKEN_NOT_ALLOWED',
        title:
          'Organization tokens can only read organization resources, create projects, and upload analyses',
      });

      const res2 = await captureProblem(() => requireUser(fakeRequest(createOnlyOrg), 'read'));
      expect(res2.status).toBe(403);
      expect(res2.code).toBe('TOKEN_NOT_ALLOWED');
    });

    it('requireApiPrincipal accepts OrganizationPrincipal with matching scope, enforces INSUFFICIENT_SCOPE, and rejects project tokens', async () => {
      const readOrg = orgPrincipal(orgA.id, ['read']);
      const returned: ApiPrincipal = requireApiPrincipal(fakeRequest(readOrg));
      expect(returned).toBe(readOrg);
      expect(requireApiPrincipal(fakeRequest(readOrg), null)).toBe(readOrg);

      const insufficient = await captureProblem(() =>
        requireApiPrincipal(fakeRequest(readOrg), 'projects:create'),
      );
      expect(insufficient).toEqual({
        status: 403,
        code: 'INSUFFICIENT_SCOPE',
        title: 'This token lacks the "projects:create" scope',
      });

      const projectTok: Principal = {
        kind: 'project',
        tokenId: randomUUID(),
        projectId: projectA.id,
      };
      expect(
        await captureProblem(() => requireApiPrincipal(fakeRequest(projectTok), 'analysis:write')),
      ).toMatchObject({ status: 403, code: 'TOKEN_NOT_ALLOWED' });
      expect(
        await captureProblem(() => requireApiPrincipal(fakeRequest(projectTok), null)),
      ).toMatchObject({ status: 403, code: 'TOKEN_NOT_ALLOWED' });

      expect(await captureProblem(() => requireApiPrincipal(fakeRequest(null)))).toMatchObject({
        status: 401,
        code: 'UNAUTHENTICATED',
      });
    });
  });

  describe('requireOrganizationAccess', () => {
    it('enforces org permissions, scopes, and strict 404 isolation for Org B and unknown orgs', async () => {
      const access = accessOf({ db: t.db });
      const readOnly = orgPrincipal(orgA.id, ['read']);
      const createOnly = orgPrincipal(orgA.id, ['projects:create']);
      const fullOrg = orgPrincipal(orgA.id, ['read', 'projects:create', 'analysis:write']);

      const orgReadAccess = await requireOrganizationAccess(access, readOnly, orgA.id, 'org.read');
      expect(orgReadAccess).toEqual({
        organizationId: orgA.id,
        organizationKey: orgA.key,
        role: null,
        permissions: ORG_TOKEN_ORG_PERMISSIONS,
      });

      expect(
        await captureProblem(() =>
          requireOrganizationAccess(access, createOnly, orgA.id, 'org.read'),
        ),
      ).toMatchObject({ status: 403, code: 'INSUFFICIENT_SCOPE' });

      const orgCreateAccess = await requireOrganizationAccess(
        access,
        createOnly,
        orgA.id,
        'org.projects.create',
      );
      expect(orgCreateAccess.organizationId).toBe(orgA.id);
      expect(orgCreateAccess.role).toBeNull();

      expect(
        await captureProblem(() =>
          requireOrganizationAccess(access, readOnly, orgA.id, 'org.projects.create'),
        ),
      ).toMatchObject({ status: 403, code: 'INSUFFICIENT_SCOPE' });

      for (const deniedPerm of ['org.gates.manage', 'org.tokens.manage'] as const) {
        expect(
          await captureProblem(() =>
            requireOrganizationAccess(access, fullOrg, orgA.id, deniedPerm),
          ),
        ).toMatchObject({ status: 403, code: 'FORBIDDEN' });
      }

      const missingOrgId = randomUUID();
      const missingRes = await captureProblem(() =>
        requireOrganizationAccess(access, fullOrg, missingOrgId, 'org.read'),
      );
      expect(missingRes).toEqual({
        status: 404,
        code: 'NOT_FOUND',
        title: 'Organization not found',
      });

      for (const perm of ['org.read', 'org.projects.create', 'org.gates.manage'] as const) {
        const orgBRes = await captureProblem(() =>
          requireOrganizationAccess(access, createOnly, orgB.id, perm),
        );
        expect(orgBRes, perm).toEqual(missingRes);
      }

      const upperAccess = await requireOrganizationAccess(
        access,
        readOnly,
        orgA.id.toUpperCase(),
        'org.read',
      );
      expect(upperAccess).toEqual({
        organizationId: orgA.id,
        organizationKey: orgA.key,
        role: null,
        permissions: ORG_TOKEN_ORG_PERMISSIONS,
      });
      expect(
        await captureProblem(() =>
          requireOrganizationAccess(access, fullOrg, orgB.id.toUpperCase(), 'org.read'),
        ),
      ).toEqual(missingRes);
    });
  });

  describe('visibleProjectsCondition and visibleOrganizationsCondition', () => {
    it('filters projects and organizations strictly to the token organization', async () => {
      const access = accessOf({ db: t.db });
      const principal = orgPrincipal(orgA.id, ['read']);

      const visibleProjects = await t.db
        .select({ id: projects.id })
        .from(projects)
        .where(visibleProjectsCondition(access, principal))
        .orderBy(asc(projects.id));
      expect(visibleProjects.map((r) => r.id)).toEqual([projectA.id]);

      const visibleOrgs = await t.db
        .select({ id: organizations.id })
        .from(organizations)
        .where(visibleOrganizationsCondition(access, principal))
        .orderBy(asc(organizations.id));
      expect(visibleOrgs.map((r) => r.id)).toEqual([orgA.id]);

      const ownOrgs = await t.db
        .select({ id: organizations.id })
        .from(organizations)
        .where(visibleOrganizationsCondition(access, principal, { own: true }));
      expect(ownOrgs.map((r) => r.id)).toEqual([orgA.id]);
    });
  });

  describe('project, branch, issue, aiRequest, upload/export, and analysis helpers', () => {
    it('projectForUser enforces Org A scope/role and masks Org B as 404', async () => {
      const access = accessOf({ db: t.db });
      const readTok = orgPrincipal(orgA.id, ['read']);
      const writeAnalysisTok = orgPrincipal(orgA.id, ['analysis:write']);
      const fullTok = orgPrincipal(orgA.id, ['read', 'projects:create', 'analysis:write']);

      expect((await projectForUser(access, readTok, projectA.id, 'project.read')).id).toBe(
        projectA.id,
      );
      expect(
        await captureProblem(() =>
          projectForUser(access, writeAnalysisTok, projectA.id, 'project.read'),
        ),
      ).toMatchObject({ status: 403, code: 'INSUFFICIENT_SCOPE' });

      expect(
        (await projectForUser(access, writeAnalysisTok, projectA.id, 'project.analyze')).id,
      ).toBe(projectA.id);
      expect(
        await captureProblem(() => projectForUser(access, readTok, projectA.id, 'project.analyze')),
      ).toMatchObject({ status: 403, code: 'INSUFFICIENT_SCOPE' });

      for (const denied of ['project.settings', 'issue.triage'] as const) {
        expect(
          await captureProblem(() => projectForUser(access, fullTok, projectA.id, denied)),
        ).toMatchObject({ status: 403, code: 'FORBIDDEN' });
      }

      const missing = await captureProblem(() =>
        projectForUser(access, fullTok, randomUUID(), 'project.read'),
      );
      expect(missing).toEqual({ status: 404, code: 'NOT_FOUND', title: 'Project not found' });
      expect(
        await captureProblem(() => projectForUser(access, fullTok, projectB.id, 'project.read')),
      ).toEqual(missing);
      expect(
        await captureProblem(() =>
          projectForUser(access, fullTok, projectB.id, 'project.settings'),
        ),
      ).toEqual(missing);
    });

    it('branchForUser enforces Org A scope/role and masks Org B as 404', async () => {
      const access = accessOf({ db: t.db });
      const readTok = orgPrincipal(orgA.id, ['read']);
      const noReadTok = orgPrincipal(orgA.id, ['analysis:write']);
      const fullTok = orgPrincipal(orgA.id, ['read', 'projects:create', 'analysis:write']);

      expect((await branchForUser(access, readTok, branchAId, 'project.read')).id).toBe(branchAId);
      expect(
        await captureProblem(() => branchForUser(access, noReadTok, branchAId, 'project.read')),
      ).toMatchObject({ status: 403, code: 'INSUFFICIENT_SCOPE' });
      expect(
        await captureProblem(() =>
          branchForUser(access, fullTok, branchAId, 'project.branches.delete'),
        ),
      ).toMatchObject({ status: 403, code: 'FORBIDDEN' });

      const missing = await captureProblem(() =>
        branchForUser(access, fullTok, randomUUID(), 'project.read'),
      );
      expect(missing).toEqual({ status: 404, code: 'NOT_FOUND', title: 'Branch not found' });
      expect(
        await captureProblem(() => branchForUser(access, fullTok, branchBId, 'project.read')),
      ).toEqual(missing);
    });

    it('issueForUser enforces Org A scope/role and masks Org B as 404', async () => {
      const access = accessOf({ db: t.db });
      const readTok = orgPrincipal(orgA.id, ['read']);
      const noReadTok = orgPrincipal(orgA.id, ['analysis:write']);
      const fullTok = orgPrincipal(orgA.id, ['read', 'projects:create', 'analysis:write']);

      expect((await issueForUser(access, readTok, issueAId, 'project.read')).id).toBe(issueAId);
      expect(
        await captureProblem(() => issueForUser(access, noReadTok, issueAId, 'project.read')),
      ).toMatchObject({ status: 403, code: 'INSUFFICIENT_SCOPE' });
      expect(
        await captureProblem(() => issueForUser(access, fullTok, issueAId, 'issue.triage')),
      ).toMatchObject({ status: 403, code: 'FORBIDDEN' });

      const missing = await captureProblem(() =>
        issueForUser(access, fullTok, randomUUID(), 'project.read'),
      );
      expect(missing).toEqual({ status: 404, code: 'NOT_FOUND', title: 'Issue not found' });
      expect(
        await captureProblem(() => issueForUser(access, fullTok, issueBId, 'project.read')),
      ).toEqual(missing);
    });

    it('aiRequestFor enforces Org A scope/role and masks Org B as 404', async () => {
      const access = accessOf({ db: t.db });
      const readTok = orgPrincipal(orgA.id, ['read']);
      const noReadTok = orgPrincipal(orgA.id, ['analysis:write']);
      const fullTok = orgPrincipal(orgA.id, ['read', 'projects:create', 'analysis:write']);

      expect((await aiRequestFor(access, readTok, aiRequestAId, 'project.read')).id).toBe(
        aiRequestAId,
      );
      expect(
        await captureProblem(() => aiRequestFor(access, noReadTok, aiRequestAId, 'project.read')),
      ).toMatchObject({ status: 403, code: 'INSUFFICIENT_SCOPE' });
      expect(
        await captureProblem(() => aiRequestFor(access, fullTok, aiRequestAId, 'ai.use')),
      ).toMatchObject({ status: 403, code: 'FORBIDDEN' });

      const missing = await captureProblem(() =>
        aiRequestFor(access, fullTok, randomUUID(), 'project.read'),
      );
      expect(missing).toEqual({ status: 404, code: 'NOT_FOUND', title: 'Request not found' });
      expect(
        await captureProblem(() => aiRequestFor(access, fullTok, aiRequestBId, 'project.read')),
      ).toEqual(missing);
    });

    it('projectForUpload and projectForExport enforce Org A scopes and return 404 PROJECT_NOT_FOUND for Org B', async () => {
      const access = accessOf({ db: t.db });
      const uploadTok = orgPrincipal(orgA.id, ['analysis:write']);
      const readTok = orgPrincipal(orgA.id, ['read']);

      expect((await projectForUpload(access, uploadTok, projectA.key)).id).toBe(projectA.id);
      expect(
        await captureProblem(() => projectForUpload(access, readTok, projectA.key)),
      ).toMatchObject({ status: 403, code: 'INSUFFICIENT_SCOPE' });

      const missingUpload = await captureProblem(() =>
        projectForUpload(access, uploadTok, 'missing/project'),
      );
      expect(missingUpload).toEqual({
        status: 404,
        code: 'PROJECT_NOT_FOUND',
        title: 'Project not found',
      });
      // Even without analysis:write scope, Org B must still answer 404 PROJECT_NOT_FOUND.
      expect(await captureProblem(() => projectForUpload(access, readTok, projectB.key))).toEqual(
        missingUpload,
      );

      expect((await projectForExport(access, readTok, projectA.key)).id).toBe(projectA.id);
      expect(
        await captureProblem(() => projectForExport(access, uploadTok, projectA.key)),
      ).toMatchObject({ status: 403, code: 'INSUFFICIENT_SCOPE' });

      const missingExport = await captureProblem(() =>
        projectForExport(access, readTok, 'missing/project'),
      );
      expect(missingExport).toEqual({
        status: 404,
        code: 'PROJECT_NOT_FOUND',
        title: 'Project not found',
      });
      expect(await captureProblem(() => projectForExport(access, uploadTok, projectB.key))).toEqual(
        missingExport,
      );
    });

    it('analysisForPrincipal accepts read or analysis:write for Org A and returns 404 for Org B', async () => {
      const access = accessOf({ db: t.db });
      const readTok = orgPrincipal(orgA.id, ['read']);
      const uploadTok = orgPrincipal(orgA.id, ['analysis:write']);
      const createOnlyTok = orgPrincipal(orgA.id, ['projects:create']);

      expect((await analysisForPrincipal(access, readTok, analysisAId)).analysis.id).toBe(
        analysisAId,
      );
      expect((await analysisForPrincipal(access, uploadTok, analysisAId)).analysis.id).toBe(
        analysisAId,
      );
      expect(
        await captureProblem(() => analysisForPrincipal(access, createOnlyTok, analysisAId)),
      ).toMatchObject({ status: 403, code: 'INSUFFICIENT_SCOPE' });

      const missing = await captureProblem(() =>
        analysisForPrincipal(access, readTok, randomUUID()),
      );
      expect(missing).toEqual({ status: 404, code: 'NOT_FOUND', title: 'Analysis not found' });
      expect(
        await captureProblem(() => analysisForPrincipal(access, createOnlyTok, analysisBId)),
      ).toEqual(missing);
    });

    it('taskCheckResult returns canCheckAgain: false and adminHint: false for OrganizationPrincipal when an org admin gets true', async () => {
      const access = accessOf({ db: t.db });
      const [adminUser] = await t.db
        .insert(users)
        .values({ username: 'task-check-org-admin' })
        .returning();
      await t.db
        .insert(memberships)
        .values({ organizationId: orgA.id, userId: adminUser!.id, role: 'admin' });

      const [conn] = await t.db
        .insert(scmConnections)
        .values({
          organizationId: orgA.id,
          provider: 'gitlab',
          baseUrl: 'https://gitlab.example',
          tokenEnc: { v: 1, iv: '00', ct: '00', tag: '00' },
        })
        .returning();
      await t.db
        .update(projects)
        .set({ scmConnectionId: conn!.id })
        .where(eq(projects.id, projectA.id));

      const baseSettings = {
        ...DEFAULT_LLM_SETTINGS,
        provider: {
          kind: 'openai' as const,
          baseUrl: 'https://llm.example/v1',
          model: 'gpt-4o',
          strongModel: null,
          fastModel: null,
          auth: 'bearer' as const,
          jsonMode: 'json_object' as const,
          maxTokensField: 'max_tokens' as const,
          temperature: null,
          api: 'chat_completions' as const,
          workspaceId: null,
          timeoutSeconds: 5,
          contextWindowTokens: null,
          apiKeyEnc: null,
        },
      };
      const provider = reviewProvider(baseSettings);
      if (!provider) throw new Error('Expected test LLM provider');
      const consent = {
        providerUrl: provider.url,
        providerHost: provider.host,
        model: provider.model,
        models: provider.models,
        userId: adminUser!.id,
        at: '2026-12-10T00:00:00.000Z',
      };
      const reviewBase = defaultReview();
      await writeLlmSettings(t.db, {
        ...baseSettings,
        organizations: {
          [orgA.id]: {
            enabled: true,
            features: { explain: true, triage: true, fix: true },
            excludedProjectIds: [],
            autoFix: { ...DEFAULT_AUTO_FIX },
            autoFixDisabledProjectIds: [],
            review: {
              ...reviewBase,
              enabled: true,
              scope: 'all',
              consent,
              taskCheck: { enabled: true, consent, jiraProjects: [] },
            },
          },
        },
      });

      await t.db.insert(taskChecks).values({
        projectId: projectA.id,
        branchId: mrBranchAId,
        analysisId: mrAnalysisAId,
        status: 'done',
        headSha: 'e'.repeat(40),
        finishedAt: new Date('2026-12-10T01:00:00Z'),
      });

      const readTok = orgPrincipal(orgA.id, ['read']);
      const adminPrincipal: UserPrincipal = {
        kind: 'personal',
        user: adminUser!,
        tokenId: randomUUID(),
        scopes: ['read', 'write', 'admin'],
      };

      const { analysis, branch } = await analysisForPrincipal(access, readTok, mrAnalysisAId);
      const adminResult = await taskCheckResult(
        { db: t.db, access },
        adminPrincipal,
        analysis,
        branch,
      );
      expect(adminResult.status).toBe('done');
      expect(adminResult.canCheckAgain).toBe(true);
      expect(adminResult.adminHint).toBe(false);

      const orgResult = await taskCheckResult({ db: t.db, access }, readTok, analysis, branch);
      expect(orgResult.analysisId).toBe(mrAnalysisAId);
      expect(orgResult.status).toBe('done');
      expect(orgResult.canCheckAgain).toBe(false);
      expect(orgResult.adminHint).toBe(false);

      // Also verify adminHint: true for org admin vs false for OrganizationPrincipal when Task check is off.
      const [mrB2] = await t.db
        .insert(branches)
        .values({ projectId: projectA.id, kind: 'merge_request', name: '43', isMain: false })
        .returning();
      const [mrAn2] = await t.db
        .insert(analyses)
        .values({
          projectId: projectA.id,
          branchId: mrB2!.id,
          status: 'succeeded',
          revision: 'f'.repeat(40),
          analysisDate: new Date('2026-12-10T02:00:00Z'),
          baselineStatus: 'first_analysis',
          scannerVersion: '0.0.0-test',
        })
        .returning();
      await writeLlmSettings(t.db, {
        ...baseSettings,
        organizations: {
          [orgA.id]: {
            enabled: true,
            features: { explain: true, triage: true, fix: true },
            excludedProjectIds: [],
            autoFix: { ...DEFAULT_AUTO_FIX },
            autoFixDisabledProjectIds: [],
            review: {
              ...reviewBase,
              enabled: true,
              scope: 'all',
              consent,
              taskCheck: { enabled: false, consent: null, jiraProjects: [] },
            },
          },
        },
      });
      const adminOff = await taskCheckResult({ db: t.db, access }, adminPrincipal, mrAn2!, mrB2!);
      expect(adminOff.status).toBe('off');
      expect(adminOff.reason).toBe('task_check_off');
      expect(adminOff.adminHint).toBe(true);
      expect(adminOff.canCheckAgain).toBe(false);

      const orgOff = await taskCheckResult({ db: t.db, access }, readTok, mrAn2!, mrB2!);
      expect(orgOff.status).toBe('off');
      expect(orgOff.reason).toBe('task_check_off');
      expect(orgOff.adminHint).toBe(false);
      expect(orgOff.canCheckAgain).toBe(false);
    });
  });

  describe('resolveEnsureOrganizationId', () => {
    it('returns Org A for omitted or matching organizationKey, 403 without projects:create when omitted, and 404 ORGANIZATION_NOT_FOUND for Org B or unknown key', async () => {
      const access = accessOf({ db: t.db });
      const createTok = orgPrincipal(orgA.id, ['projects:create']);
      const readOnlyTok = orgPrincipal(orgA.id, ['read']);

      expect(await resolveEnsureOrganizationId(access, createTok, undefined)).toBe(orgA.id);
      expect(
        await captureProblem(() => resolveEnsureOrganizationId(access, readOnlyTok, undefined)),
      ).toMatchObject({ status: 403, code: 'INSUFFICIENT_SCOPE' });

      expect(await resolveEnsureOrganizationId(access, createTok, orgA.key)).toBe(orgA.id);

      const unknownRes = await captureProblem(() =>
        resolveEnsureOrganizationId(access, createTok, 'no-such-org'),
      );
      expect(unknownRes).toEqual({
        status: 404,
        code: 'ORGANIZATION_NOT_FOUND',
        title: 'Organization not found',
      });

      // Even without projects:create scope, Org B must be indistinguishable from unknown (404).
      expect(
        await captureProblem(() => resolveEnsureOrganizationId(access, readOnlyTok, orgB.key)),
      ).toEqual(unknownRes);
    });
  });

  describe('actorOf', () => {
    it('maps OrganizationPrincipal to a token AuditActor', () => {
      const tokenId = randomUUID();
      const principal = orgPrincipal(orgA.id, ['read'], {
        tokenId,
        tokenName: 'github-actions',
      });
      expect(actorOf(fakeRequest(principal, 'qualor-cli/1.0'))).toEqual({
        actor: { type: 'token', tokenId, tokenName: 'github-actions' },
        ip: '198.51.100.42',
        userAgent: 'qualor-cli/1.0',
      });
    });
  });

  describe('HTTP authentication hook and fail-closed requireUser routes', () => {
    it('authenticates qlr_org_ tokens without demo/password crashes and rejects requireUser routes', async () => {
      const ctx = await createTestContext({ config: { demoUser: 'demo' } });
      try {
        const defaultOrgId = await organizationId(ctx, 'default');
        const generated = generateToken('organization');
        await ctx.db.insert(apiTokens).values({
          kind: 'organization',
          organizationId: defaultOrgId,
          name: 'http-org-token',
          prefix: generated.prefix,
          secretHash: generated.secretHash,
          scopes: ['read', 'projects:create', 'analysis:write'],
        });

        const vulndb = await ctx.app.inject({
          method: 'GET',
          url: '/api/v0/scanner/vulnerability-db',
          headers: bearer(generated.token),
        });
        expect(vulndb.statusCode, vulndb.body).toBe(200);

        const logout = await ctx.app.inject({
          method: 'POST',
          url: '/api/v0/auth/logout',
          headers: bearer(generated.token),
        });
        expect(logout.statusCode, logout.body).toBe(204);

        const me = await ctx.app.inject({
          method: 'GET',
          url: '/api/v0/auth/me',
          headers: bearer(generated.token),
        });
        expect([me.statusCode, me.json().code]).toEqual([403, 'TOKEN_NOT_ALLOWED']);

        const listPats = await ctx.app.inject({
          method: 'GET',
          url: '/api/v0/tokens',
          headers: bearer(generated.token),
        });
        expect([listPats.statusCode, listPats.json().code]).toEqual([403, 'TOKEN_NOT_ALLOWED']);

        const createPat = await ctx.app.inject({
          method: 'POST',
          url: '/api/v0/tokens',
          headers: bearer(generated.token),
          payload: { name: 'nope', scopes: ['read'] },
        });
        expect([createPat.statusCode, createPat.json().code]).toEqual([403, 'SESSION_REQUIRED']);
      } finally {
        await ctx.close();
      }
    });
  });
});
