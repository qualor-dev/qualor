import { randomUUID } from 'node:crypto';
import { bom, lib } from '@qualor/shared/test/sbom';
import { and, eq } from 'drizzle-orm';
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
import { createIngestHarness, type IngestHarness, type IngestProject } from '../../test/ingest';
import { mainBranchId } from '../../test/issues';
import { rbacPlugins } from '../../test/rbac';
import { file, finding, gzipJson, REPORT_CONTENT_TYPE, reportWith } from '../../test/reports';
import { seedCheck, seedInventory, seedTargetRow } from '../../test/vulnerabilities';
import { verifyAuditChain } from '../audit/verify';
import { encryptionKey, encryptSecret } from '../crypto/secrets';
import {
  analyses,
  auditEvents,
  issues,
  llmRequests,
  projects,
  qualityGates,
  qualityProfiles,
  scmConnections,
} from '../db/schema';
import type { QualorPlugin } from '../plugins/contract';
import { SCM_TOKEN_AAD } from '../scm/connections';
import { writeVulndbSettings } from '../vulndb/settings';

const LICENSED_AT = new Date('2027-01-01T00:00:00Z');
const CDX = 'application/vnd.cyclonedx+json';
const appBom = (version: string, purl = 'pkg:npm/left-pad@1.3.0') =>
  bom([lib(purl)], {
    metadata: { component: { type: 'application', name: 'app', version } },
  });

const eeTestPlugin: QualorPlugin = {
  name: 'org-tokens-access-ee-fixture',
  apiVersion: 1,
  features: ['audit-log', 'sbom'],
  register(pluginCtx) {
    pluginCtx.limits('sbom', { vulnerabilities: { sbom: true } });
    pluginCtx.routes('audit-log', async (app) => {
      app.get('/audit/events', async (request) => {
        pluginCtx.access.requireUser(request, 'admin');
        return { items: [] };
      });
    });
  },
};

async function mintOrgToken(
  ctx: TestContext,
  headers: Record<string, string>,
  orgId: string,
  name: string,
  scopes: string[],
): Promise<{ id: string; token: string }> {
  const res = await ctx.app.inject({
    method: 'POST',
    url: `/api/v0/organizations/${orgId}/tokens`,
    headers,
    payload: { name, scopes },
  });
  expect(res.statusCode, res.body).toBe(201);
  return res.json() as { id: string; token: string };
}

describe('organization token access matrix', () => {
  let h: IngestHarness;
  let root: Session;
  let orgAId: string;
  let orgAKey: string;
  let orgBId: string;
  let orgBKey: string;

  let projA: IngestProject;
  let projB: IngestProject;
  let projB2: IngestProject;
  let branchAId: string;
  let branchBId: string;
  let analysisAId: string;
  let analysisBId: string;
  let issueAId: string;
  let issueBId: string;
  let aiReqAId: string;
  let gateAId: string;
  let gateBId: string;
  let profileAId: string;
  let profileBId: string;
  let patAId: string;
  let connAId: string;

  let tokCreateOnly: { id: string; token: string };
  let tokAnalysisOnly: { id: string; token: string };
  let tokReadOnly: { id: string; token: string };
  let tokReadAndAnalyze: { id: string; token: string };
  let tokFull: { id: string; token: string };

  const call = (
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
    url: string,
    headers: Record<string, string>,
    payload?: string | Buffer | object,
    extraHeaders?: Record<string, string>,
  ) =>
    h.ctx.app.inject({
      method,
      url: `/api/v0${url}`,
      headers: { ...headers, ...extraHeaders },
      ...(payload === undefined ? {} : { payload }),
    });

  beforeAll(async () => {
    h = await createIngestHarness();
    root = await login(h.ctx, 'admin', ADMIN_PASSWORD);
    orgAKey = 'default';
    orgAId = h.organizationId;

    const orgBRes = await h.ctx.app.inject({
      method: 'POST',
      url: '/api/v0/organizations',
      headers: root.headers,
      payload: { key: 'org-beta', name: 'Org Beta' },
    });
    expect(orgBRes.statusCode, orgBRes.body).toBe(201);
    orgBId = (orgBRes.json() as { id: string }).id;
    orgBKey = 'org-beta';

    const uAdminB = await createUser(h.ctx, { username: 'orgb-admin' });
    await addMember(h.ctx, orgBId, uAdminB.id, 'admin');
    const adminB = await login(h.ctx, uAdminB.username, uAdminB.password);

    projA = await h.project('alpha/app');
    projB = await h.project('beta/app', { organizationId: orgBId, session: adminB });
    projB2 = await h.project('beta/other', { organizationId: orgBId, session: adminB });

    const dep = (name: string) => ({
      ecosystem: 'npm',
      path: 'package.json',
      name,
      version: '4.17.21',
      licenses: ['MIT'],
    });

    analysisAId = await projA.ingestOk(
      reportWith({
        projectKey: projA.key,
        analysisDate: '2026-12-01T10:00:00Z',
        files: [file('src/a.ts', { lines: 20, newLines: [[1, 3]] })],
        findings: [finding({ path: 'src/a.ts', line: 1, ruleId: 'no-console' })],
        dependencies: [dep('lodash')],
      }),
    );
    analysisBId = await projB.ingestOk(
      reportWith({
        projectKey: projB.key,
        analysisDate: '2026-12-01T10:05:00Z',
        files: [file('src/b.ts', { lines: 20, newLines: [[1, 3]] })],
        findings: [finding({ path: 'src/b.ts', line: 1, ruleId: 'org-b-only-rule' })],
        dependencies: [dep('lodash')],
      }),
    );

    branchAId = await mainBranchId(h.ctx.db, projA.id);
    branchBId = await mainBranchId(h.ctx.db, projB.id);

    const [issA] = await h.ctx.db.select().from(issues).where(eq(issues.projectId, projA.id));
    const [issB] = await h.ctx.db.select().from(issues).where(eq(issues.projectId, projB.id));
    issueAId = issA!.id;
    issueBId = issB!.id;

    const [aiA] = await h.ctx.db
      .insert(llmRequests)
      .values({
        organizationId: orgAId,
        projectId: projA.id,
        issueId: issueAId,
        feature: 'explain',
        cacheKey: 'a'.repeat(64),
        provider: 'openai',
        providerHost: 'api.openai.com',
        model: 'gpt-4o',
        promptVersion: '1',
        inputSha256: 'b'.repeat(64),
        inputBytes: 64,
        fields: ['message'],
      })
      .returning();
    aiReqAId = aiA!.id;

    const [gateA] = await h.ctx.db
      .select()
      .from(qualityGates)
      .where(eq(qualityGates.organizationId, orgAId));
    const [gateB] = await h.ctx.db
      .select()
      .from(qualityGates)
      .where(eq(qualityGates.organizationId, orgBId));
    gateAId = gateA!.id;
    gateBId = gateB!.id;

    const [profA] = await h.ctx.db
      .select()
      .from(qualityProfiles)
      .where(eq(qualityProfiles.organizationId, orgAId));
    const [profB] = await h.ctx.db
      .select()
      .from(qualityProfiles)
      .where(eq(qualityProfiles.organizationId, orgBId));
    profileAId = profA!.id;
    profileBId = profB!.id;

    // Seed SCM connections and repository mappings so /projects/by-repository tests cross-org filtering.
    const tokenEnc = encryptSecret(encryptionKey(h.ctx.config.secretKey), 'x', SCM_TOKEN_AAD);
    const [connA, connB] = await h.ctx.db
      .insert(scmConnections)
      .values([
        {
          organizationId: orgAId,
          provider: 'github',
          baseUrl: 'https://api.github.com',
          appId: '101',
          tokenEnc,
        },
        {
          organizationId: orgBId,
          provider: 'github',
          baseUrl: 'https://api.github.com',
          appId: '102',
          tokenEnc,
        },
      ])
      .returning();
    connAId = connA!.id;
    await h.ctx.db
      .update(projects)
      .set({ scmConnectionId: connAId, scmProjectRef: 'acme/shared-repo' })
      .where(eq(projects.id, projA.id));
    await h.ctx.db
      .update(projects)
      .set({ scmConnectionId: connB!.id, scmProjectRef: 'acme/shared-repo' })
      .where(eq(projects.id, projB.id));
    await h.ctx.db
      .update(projects)
      .set({ scmConnectionId: connB!.id, scmProjectRef: 'acme/beta-only-repo' })
      .where(eq(projects.id, projB2.id));

    const patRes = await h.ctx.app.inject({
      method: 'POST',
      url: '/api/v0/tokens',
      headers: h.orgAdmin.headers,
      payload: { name: 'admin-pat', scopes: ['read'] },
    });
    expect(patRes.statusCode).toBe(201);
    patAId = (patRes.json() as { id: string }).id;

    tokCreateOnly = await mintOrgToken(h.ctx, h.orgAdmin.headers, orgAId, 'create-only', [
      'projects:create',
    ]);
    tokAnalysisOnly = await mintOrgToken(h.ctx, h.orgAdmin.headers, orgAId, 'analysis-only', [
      'analysis:write',
    ]);
    tokReadOnly = await mintOrgToken(h.ctx, h.orgAdmin.headers, orgAId, 'read-only', ['read']);
    tokReadAndAnalyze = await mintOrgToken(h.ctx, h.orgAdmin.headers, orgAId, 'read-analyze', [
      'read',
      'analysis:write',
    ]);
    tokFull = await mintOrgToken(h.ctx, h.orgAdmin.headers, orgAId, 'full-org', [
      'read',
      'projects:create',
      'analysis:write',
    ]);
  });

  afterAll(async () => {
    await h.close();
  });

  it('Group 1 (projects:create-only org token): creates and ensures projects in Org A and rejects read/upload with 403 INSUFFICIENT_SCOPE', async () => {
    const auth = bearer(tokCreateOnly.token);

    const created = await call('POST', '/projects', auth, {
      organizationId: orgAId,
      key: 'org-tok/created-direct',
      name: 'Created Direct',
    });
    expect(created.statusCode, created.body).toBe(201);
    expect(created.json()).toMatchObject({
      organizationId: orgAId,
      key: 'org-tok/created-direct',
      permissions: [],
    });

    const ensureFirst = await call('POST', '/projects/ensure', auth, {
      key: 'org-tok/ensured-auto',
    });
    expect(ensureFirst.statusCode, ensureFirst.body).toBe(201);
    expect(ensureFirst.json()).toMatchObject({
      organizationId: orgAId,
      key: 'org-tok/ensured-auto',
      created: true,
    });

    const ensureRepeat = await call('POST', '/projects/ensure', auth, {
      key: 'org-tok/ensured-auto',
    });
    expect(ensureRepeat.statusCode, ensureRepeat.body).toBe(200);
    expect(ensureRepeat.json()).toMatchObject({
      id: (ensureFirst.json() as { id: string }).id,
      organizationId: orgAId,
      created: false,
    });

    const ensureExplicitCreate = await call('POST', '/projects/ensure', auth, {
      key: 'org-tok/ensured-explicit',
      organizationKey: orgAKey,
    });
    expect(ensureExplicitCreate.statusCode, ensureExplicitCreate.body).toBe(201);
    expect(ensureExplicitCreate.json()).toMatchObject({
      organizationId: orgAId,
      key: 'org-tok/ensured-explicit',
      created: true,
    });

    const ensureExplicitRepeat = await call('POST', '/projects/ensure', auth, {
      key: 'org-tok/ensured-explicit',
      organizationKey: orgAKey,
    });
    expect(ensureExplicitRepeat.statusCode, ensureExplicitRepeat.body).toBe(200);
    expect(ensureExplicitRepeat.json()).toMatchObject({ created: false });

    const listProjects = await call('GET', '/projects', auth);
    expect([listProjects.statusCode, listProjects.json().code]).toEqual([
      403,
      'INSUFFICIENT_SCOPE',
    ]);

    const upload = await call(
      'POST',
      `/analyses?projectKey=${encodeURIComponent(projA.key)}`,
      auth,
      gzipJson(reportWith({ projectKey: projA.key })),
      { 'content-type': REPORT_CONTENT_TYPE, 'content-encoding': 'gzip' },
    );
    expect([upload.statusCode, upload.json().code]).toEqual([403, 'INSUFFICIENT_SCOPE']);

    const readAnalysis = await call('GET', `/analyses/${analysisAId}`, auth);
    expect([readAnalysis.statusCode, readAnalysis.json().code]).toEqual([
      403,
      'INSUFFICIENT_SCOPE',
    ]);
  });

  it('Group 2 (analysis:write-only org token scanner loop): runs scanner endpoints, records uploaded_by_token_id, and denies read endpoints with 403 INSUFFICIENT_SCOPE', async () => {
    const auth = bearer(tokAnalysisOnly.token);

    expect((await call('GET', '/system/version', auth)).statusCode).toBe(200);
    expect((await call('GET', '/scanner/vulnerability-db', auth)).statusCode).toBe(200);

    const baseline = await call(
      'GET',
      `/projects/new-code-baseline?projectKey=${encodeURIComponent(projA.key)}`,
      auth,
    );
    expect(baseline.statusCode, baseline.body).toBe(200);

    const upload = await call(
      'POST',
      `/analyses?projectKey=${encodeURIComponent(projA.key)}`,
      auth,
      gzipJson(reportWith({ projectKey: projA.key, analysisDate: '2026-12-02T10:00:00Z' })),
      { 'content-type': REPORT_CONTENT_TYPE, 'content-encoding': 'gzip' },
    );
    expect(upload.statusCode, upload.body).toBe(202);
    const uploadedId = (upload.json() as { analysisId: string }).analysisId;

    const [analysisRow] = await h.ctx.db.select().from(analyses).where(eq(analyses.id, uploadedId));
    expect(analysisRow?.uploadedByTokenId).toBe(tokAnalysisOnly.id);

    const poll = await call('GET', `/analyses/${uploadedId}`, auth);
    expect(poll.statusCode, poll.body).toBe(200);

    const sbomPut = await call(
      'PUT',
      `/projects/sbom?projectKey=${encodeURIComponent(projA.key)}&version=1.0.0`,
      auth,
      appBom('1.0.0'),
      { 'content-type': CDX },
    );
    expect([200, 201], sbomPut.body).toContain(sbomPut.statusCode);

    for (const deniedUrl of [
      '/projects',
      `/issues?branchId=${branchAId}`,
      `/projects/sbom?projectKey=${encodeURIComponent(projA.key)}`,
    ]) {
      const res = await call('GET', deniedUrl, auth);
      expect([res.statusCode, res.json().code], deniedUrl).toEqual([403, 'INSUFFICIENT_SCOPE']);
    }
  });

  it('Group 3 (read org token): reads all opted-in endpoints for Org A, isolates org lists, and computes project permissions', async () => {
    const auth = bearer(tokReadOnly.token);
    const authAnalyze = bearer(tokReadAndAnalyze.token);

    expect((await call('GET', '/system/info', auth)).statusCode).toBe(200);
    expect((await call('GET', '/metrics', auth)).statusCode).toBe(200);

    const orgsRes = await call('GET', '/organizations', auth);
    expect(orgsRes.statusCode, orgsRes.body).toBe(200);
    expect((orgsRes.json().items as Array<{ id: string }>).map((o) => o.id)).toEqual([orgAId]);

    const projectsRead = await call('GET', '/projects', auth);
    expect(projectsRead.statusCode, projectsRead.body).toBe(200);
    const projectItems = projectsRead.json().items as Array<{
      id: string;
      organizationId: string;
      permissions: string[];
    }>;
    expect(projectItems.length).toBeGreaterThan(0);
    expect(projectItems.every((p) => p.organizationId === orgAId)).toBe(true);
    expect(projectItems.find((p) => p.id === projA.id)?.permissions).toEqual(['project.read']);

    const projectsFilteredOrgB = await call('GET', `/projects?organizationId=${orgBId}`, auth);
    expect(projectsFilteredOrgB.statusCode).toBe(200);
    expect(projectsFilteredOrgB.json().items).toEqual([]);

    const projectsReadAnalyze = await call('GET', '/projects', authAnalyze);
    expect(projectsReadAnalyze.statusCode).toBe(200);
    const analyzeItems = projectsReadAnalyze.json().items as Array<{
      id: string;
      permissions: string[];
    }>;
    expect(analyzeItems.find((p) => p.id === projA.id)?.permissions).toEqual([
      'project.analyze',
      'project.read',
    ]);

    const byKey = await call('GET', `/projects/by-key?key=${encodeURIComponent(projA.key)}`, auth);
    expect(byKey.statusCode, byKey.body).toBe(200);
    expect(byKey.json()).toMatchObject({ id: projA.id, permissions: ['project.read'] });

    const byRepo = await call(
      'GET',
      `/projects/by-repository?remote=${encodeURIComponent('https://github.com/acme/shared-repo.git')}`,
      auth,
    );
    expect(byRepo.statusCode, byRepo.body).toBe(200);
    expect(
      (byRepo.json().items as Array<{ id: string; organizationId: string }>).map((p) => p.id),
    ).toEqual([projA.id]);

    const getProject = await call('GET', `/projects/${projA.id}`, auth);
    expect(getProject.statusCode, getProject.body).toBe(200);
    expect(getProject.json()).toMatchObject({ id: projA.id, permissions: ['project.read'] });

    const byKeyAnalyze = await call(
      'GET',
      `/projects/by-key?key=${encodeURIComponent(projA.key)}`,
      authAnalyze,
    );
    expect(byKeyAnalyze.statusCode, byKeyAnalyze.body).toBe(200);
    expect(byKeyAnalyze.json()).toMatchObject({
      id: projA.id,
      permissions: ['project.analyze', 'project.read'],
    });

    const getProjectAnalyze = await call('GET', `/projects/${projA.id}`, authAnalyze);
    expect(getProjectAnalyze.statusCode, getProjectAnalyze.body).toBe(200);
    expect(getProjectAnalyze.json()).toMatchObject({
      id: projA.id,
      permissions: ['project.analyze', 'project.read'],
    });

    const okUrls = [
      `/projects/${projA.id}/branches`,
      `/branches/${branchAId}/analyses`,
      `/branches/${branchAId}/measures`,
      `/branches/${branchAId}/measures/history?metrics=issues`,
      `/branches/${branchAId}/files`,
      `/branches/${branchAId}/file?path=${encodeURIComponent('src/a.ts')}`,
      `/issues?branchId=${branchAId}`,
      `/issues/${issueAId}`,
      `/issues/${issueAId}/changelog`,
      `/projects/${projA.id}/dependencies`,
      `/projects/${projA.id}/versions`,
      `/projects/${projA.id}/vulnerability-monitoring`,
      `/projects/${projA.id}/vulnerabilities/targets`,
      `/projects/${projA.id}/vulnerabilities`,
      `/packages/usages?q=lodash`,
      `/rules?organizationId=${orgAId}`,
      `/rules/${encodeURIComponent('eslint:no-console')}?organizationId=${orgAId}`,
      `/quality-gates?organizationId=${orgAId}`,
      `/quality-gates/${gateAId}`,
      `/quality-profiles?organizationId=${orgAId}`,
      `/quality-profiles/${profileAId}`,
      `/quality-profiles/${profileAId}/rules`,
      `/projects/${projA.id}/quality-profiles`,
      `/organizations/${orgAId}/ai`,
      `/organizations/${orgAId}/license-policy`,
      `/projects/${projA.id}/cleanup`,
      `/projects/${projA.id}/fixes/settings`,
      `/projects/${projA.id}/fixes`,
      `/projects/${projA.id}/jira`,
      `/projects/${projA.id}/boards`,
      `/issues/${issueAId}/ai`,
      `/ai-requests/${aiReqAId}`,
      `/analyses/${analysisAId}/task-check`,
    ];

    for (const url of okUrls) {
      const res = await call('GET', url, auth);
      expect(res.statusCode, `${url}: ${res.body}`).toBe(200);
    }

    const usagesRes = await call('GET', '/packages/usages?q=lodash', auth);
    expect(usagesRes.statusCode).toBe(200);
    const usageProjectIds = (usagesRes.json().rows as Array<{ project: { id: string } }>).map(
      (r) => r.project.id,
    );
    expect(usageProjectIds).toContain(projA.id);
    expect(usageProjectIds).not.toContain(projB.id);

    // In community edition, SBOM/VEX exports pass projectForExport (no 401/TOKEN_NOT_ALLOWED/INSUFFICIENT_SCOPE) and hit FEATURE_NOT_LICENSED.
    for (const exportUrl of [
      `/projects/sbom?projectKey=${encodeURIComponent(projA.key)}`,
      `/projects/vex?projectKey=${encodeURIComponent(projA.key)}`,
    ]) {
      const res = await call('GET', exportUrl, auth);
      expect([res.statusCode, res.json().code], exportUrl).toEqual([403, 'FEATURE_NOT_LICENSED']);
    }
  });

  it('Group 5 (cross-org 404 non-disclosure): Org A full-scope token gets 404 for Org B resources and zero Org B rows on list searches', async () => {
    const auth = bearer(tokFull.token);

    const postProjB = await call('POST', '/projects', auth, {
      organizationId: orgBId,
      key: 'cross/proj',
      name: 'Cross',
    });
    expect([postProjB.statusCode, postProjB.json().code]).toEqual([404, 'NOT_FOUND']);

    const ensureOrgB = await call('POST', '/projects/ensure', auth, {
      key: 'cross/ensure',
      organizationKey: orgBKey,
    });
    expect([ensureOrgB.statusCode, ensureOrgB.json().code]).toEqual([
      404,
      'ORGANIZATION_NOT_FOUND',
    ]);

    for (const url of [
      `/projects/${projB.id}`,
      `/projects/by-key?key=${encodeURIComponent(projB.key)}`,
      `/branches/${branchBId}/measures`,
      `/branches/${branchBId}/analyses`,
      `/issues/${issueBId}`,
      `/analyses/${analysisBId}`,
      `/quality-gates/${gateBId}`,
      `/quality-profiles/${profileBId}`,
      `/rules/${encodeURIComponent('eslint:no-console')}?organizationId=${orgBId}`,
      `/rules/${encodeURIComponent('eslint:org-b-only-rule')}?organizationId=${orgAId}`,
      `/organizations/${orgBId}/ai`,
      `/organizations/${orgBId}/license-policy`,
    ]) {
      const res = await call('GET', url, auth);
      expect([res.statusCode, res.json().code], url).toEqual([404, 'NOT_FOUND']);
    }

    const missingBranchAnalyses = await call('GET', `/branches/${randomUUID()}/analyses`, auth);
    const orgBBranchAnalyses = await call('GET', `/branches/${branchBId}/analyses`, auth);
    expect(orgBBranchAnalyses.statusCode).toBe(404);
    expect(orgBBranchAnalyses.json()).toMatchObject({
      status: 404,
      code: 'NOT_FOUND',
      title: 'Branch not found',
    });
    expect(orgBBranchAnalyses.json()).toEqual(missingBranchAnalyses.json());

    const uploadOrgB = await call(
      'POST',
      `/analyses?projectKey=${encodeURIComponent(projB.key)}`,
      auth,
      gzipJson(reportWith({ projectKey: projB.key })),
      { 'content-type': REPORT_CONTENT_TYPE, 'content-encoding': 'gzip' },
    );
    expect([uploadOrgB.statusCode, uploadOrgB.json().code]).toEqual([404, 'PROJECT_NOT_FOUND']);

    const putSbomOrgB = await call(
      'PUT',
      `/projects/sbom?projectKey=${encodeURIComponent(projB.key)}&version=1.0.0`,
      auth,
      appBom('1.0.0'),
      { 'content-type': CDX },
    );
    expect([putSbomOrgB.statusCode, putSbomOrgB.json().code]).toEqual([404, 'PROJECT_NOT_FOUND']);

    for (const exportOrgBUrl of [
      `/projects/sbom?projectKey=${encodeURIComponent(projB.key)}`,
      `/projects/vex?projectKey=${encodeURIComponent(projB.key)}`,
    ]) {
      const res = await call('GET', exportOrgBUrl, auth);
      expect([res.statusCode, res.json().code], exportOrgBUrl).toEqual([404, 'PROJECT_NOT_FOUND']);
    }

    const usages = await call('GET', '/packages/usages?q=lodash', auth);
    expect(usages.statusCode).toBe(200);
    expect(
      (usages.json().rows as Array<{ project: { id: string } }>).every(
        (r) => r.project.id !== projB.id && r.project.id !== projB2.id,
      ),
    ).toBe(true);

    const byRepoShared = await call(
      'GET',
      `/projects/by-repository?remote=${encodeURIComponent('https://github.com/acme/shared-repo.git')}`,
      auth,
    );
    expect(byRepoShared.statusCode).toBe(200);
    expect((byRepoShared.json().items as Array<{ id: string }>).map((p) => p.id)).toEqual([
      projA.id,
    ]);

    const byRepoBetaOnly = await call(
      'GET',
      `/projects/by-repository?remote=${encodeURIComponent('https://github.com/acme/beta-only-repo.git')}`,
      auth,
    );
    expect(byRepoBetaOnly.statusCode).toBe(200);
    expect(byRepoBetaOnly.json().items).toEqual([]);
  });

  it('Group 6 (fail-closed matrix): user-only, admin, write, onboarding, token-management, and fix-job routes reject org tokens', async () => {
    const auth = bearer(tokFull.token);

    const tokenNotAllowedCalls: Array<
      ['GET' | 'POST' | 'PUT' | 'DELETE', string, object | undefined]
    > = [
      ['GET', '/auth/me', undefined],
      ['GET', '/tokens', undefined],
      ['DELETE', `/tokens/${patAId}`, undefined],
      ['GET', '/me/notifications', undefined],
      ['GET', `/projects/${projA.id}/watch`, undefined],
      [
        'PUT',
        `/projects/${projA.id}/watch`,
        {
          branches: 'main',
          events: {
            gateFailed: true,
            gateRecovered: true,
            analysisFailed: true,
            newVulnerabilities: true,
          },
        },
      ],
      [
        'POST',
        `/projects/fixes/claim?projectKey=${encodeURIComponent(projA.key)}`,
        { families: ['js'], branch: 'main' },
      ],
      ['PUT', `/fixes/${randomUUID()}/result`, { outcome: 'no_fix' }],
      ['GET', `/organizations/${orgAId}/tokens`, undefined],
      ['POST', `/organizations/${orgAId}/tokens`, { name: 'r10', scopes: ['read'] }],
      ['GET', `/projects/${projA.id}/tokens`, undefined],
      ['POST', `/projects/${projA.id}/tokens`, { name: 'r10-prj' }],
      ['POST', `/issues/${issueAId}/transition`, { to: 'resolved' }],
      ['POST', `/issues/${issueAId}/ai/explain`, {}],
      ['POST', '/quality-gates', { organizationId: orgAId, name: 'denied-gate' }],
      ['GET', '/users', undefined],
      ['GET', `/scm-connections/${connAId}/repositories`, undefined],
      [
        'POST',
        '/repository-setups',
        {
          organizationId: orgAId,
          connectionId: connAId,
          repositories: ['acme/repo'],
          ciSetup: false,
        },
      ],
      ['GET', `/organizations/${orgAId}/setup-checklist`, undefined],
      ['GET', `/projects/${projA.id}/jira/projects`, undefined],
      ['GET', `/projects/${projA.id}/boards/projects?connection=${connAId}`, undefined],
    ];

    for (const [method, url, payload] of tokenNotAllowedCalls) {
      const res = await call(method, url, auth, payload);
      expect([res.statusCode, res.json().code], `${method} ${url}`).toEqual([
        403,
        'TOKEN_NOT_ALLOWED',
      ]);
    }

    // POST /tokens is browser-session-only (requireSession) per Ruling R10 and fails closed for all tokens.
    const mintPatRes = await call('POST', '/tokens', auth, { name: 'r10-pat', scopes: ['read'] });
    expect([mintPatRes.statusCode, mintPatRes.json().code]).toEqual([403, 'SESSION_REQUIRED']);
  });
});

describe('organization token licensed audit, SBOM/VEX, and enterprise fail-closed checks', () => {
  let ctx: TestContext;
  let root: Session;
  let orgAId: string;
  let orgBId: string;
  let projAId: string;
  let projAKey: string;
  let projBKey: string;
  let createTok: { id: string; token: string };
  let analyzeTok: { id: string; token: string };
  let readTok: { id: string; token: string };
  let fullTok: { id: string; token: string };

  beforeAll(async () => {
    ctx = await createTestContext({
      pluginsFor: rbacPlugins({
        features: ['audit-log', 'sbom'],
        now: () => LICENSED_AT,
        plugin: eeTestPlugin,
      }),
    });
    root = await login(ctx, 'admin', ADMIN_PASSWORD);
    orgAId = await organizationId(ctx, 'default');

    const orgBRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v0/organizations',
      headers: root.headers,
      payload: { key: 'ee-beta', name: 'EE Beta' },
    });
    expect(orgBRes.statusCode).toBe(201);
    orgBId = (orgBRes.json() as { id: string }).id;

    const pA = await createProject(ctx, root, { organizationId: orgAId, key: 'ee-a/app' });
    const pB = await createProject(ctx, root, { organizationId: orgBId, key: 'ee-b/app' });
    projAId = pA.id;
    projAKey = pA.key;
    projBKey = pB.key;

    const mainA = await mainBranchId(ctx.db, pA.id);
    const mainB = await mainBranchId(ctx.db, pB.id);
    await writeVulndbSettings(ctx.db, { enabled: true }, ctx.config.secretKey);
    await seedInventory(ctx.db, { projectId: pA.id, branchId: mainA });
    await seedInventory(ctx.db, { projectId: pB.id, branchId: mainB });
    await seedCheck(ctx.db, {
      projectId: pA.id,
      branchId: mainA,
      baselineAt: LICENSED_AT,
    });
    await seedTargetRow(ctx.db, {
      projectId: pA.id,
      branchId: mainA,
      packageName: 'lodash',
      vulnerabilityId: 'CVE-2026-0001',
    });

    createTok = await mintOrgToken(ctx, root.headers, orgAId, 'ci-audit-creator', [
      'projects:create',
    ]);
    analyzeTok = await mintOrgToken(ctx, root.headers, orgAId, 'ci-sbom-uploader', [
      'analysis:write',
    ]);
    readTok = await mintOrgToken(ctx, root.headers, orgAId, 'ci-sbom-reader', ['read']);
    fullTok = await mintOrgToken(ctx, root.headers, orgAId, 'ci-ee-denied', [
      'read',
      'projects:create',
      'analysis:write',
    ]);
  });

  afterAll(async () => {
    await ctx.close();
  });

  it('Group 4 (audit attribution & chain integrity): records token actor on POST /projects, POST /projects/ensure, and PUT /projects/sbom and preserves audit chain', async () => {
    const auth = bearer(createTok.token);

    const postRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v0/projects',
      headers: auth,
      payload: { organizationId: orgAId, key: 'audited/direct', name: 'Audited Direct' },
    });
    expect(postRes.statusCode, postRes.body).toBe(201);
    const postProjectId = (postRes.json() as { id: string }).id;

    const ensureRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v0/projects/ensure',
      headers: auth,
      payload: { key: 'audited/ensured' },
    });
    expect(ensureRes.statusCode, ensureRes.body).toBe(201);
    const ensureProjectId = (ensureRes.json() as { id: string }).id;

    for (const pid of [postProjectId, ensureProjectId]) {
      const [ev] = await ctx.db
        .select()
        .from(auditEvents)
        .where(and(eq(auditEvents.action, 'project.created'), eq(auditEvents.projectId, pid)));
      expect(ev).toMatchObject({
        action: 'project.created',
        actorType: 'token',
        actorUserId: null,
        actorUsername: 'ci-audit-creator',
        actorTokenId: createTok.id,
        organizationId: orgAId,
        projectId: pid,
      });
    }

    const sbomRes = await ctx.app.inject({
      method: 'PUT',
      url: `/api/v0/projects/sbom?projectKey=${encodeURIComponent(projAKey)}&version=2.0.0`,
      headers: { ...bearer(analyzeTok.token), 'content-type': CDX },
      payload: appBom('2.0.0'),
    });
    expect(sbomRes.statusCode, sbomRes.body).toBe(201);

    const [sbomEv] = await ctx.db
      .select()
      .from(auditEvents)
      .where(
        and(
          eq(auditEvents.action, 'project_version.sbom_uploaded'),
          eq(auditEvents.projectId, projAId),
        ),
      );
    expect(sbomEv).toMatchObject({
      action: 'project_version.sbom_uploaded',
      actorType: 'token',
      actorUserId: null,
      actorUsername: 'ci-sbom-uploader',
      actorTokenId: analyzeTok.id,
      organizationId: orgAId,
      projectId: projAId,
      projectKey: projAKey,
    });

    const chain = await verifyAuditChain(ctx.db);
    expect(chain).toMatchObject({ ok: true, break: null });
  });

  it('Group 3 & 5 (licensed SBOM/VEX): allows Org A read token (200) and masks Org B as 404 PROJECT_NOT_FOUND', async () => {
    const auth = bearer(readTok.token);

    for (const url of [
      `/api/v0/projects/sbom?projectKey=${encodeURIComponent(projAKey)}`,
      `/api/v0/projects/vex?projectKey=${encodeURIComponent(projAKey)}`,
    ]) {
      const res = await ctx.app.inject({ method: 'GET', url, headers: auth });
      expect(res.statusCode, `${url}: ${res.body}`).toBe(200);
    }

    for (const url of [
      `/api/v0/projects/sbom?projectKey=${encodeURIComponent(projBKey)}`,
      `/api/v0/projects/vex?projectKey=${encodeURIComponent(projBKey)}`,
    ]) {
      const res = await ctx.app.inject({ method: 'GET', url, headers: auth });
      expect([res.statusCode, res.json().code], url).toEqual([404, 'PROJECT_NOT_FOUND']);
    }
  });

  it('Group 6 (/api/v0/ee/* under rbacContext): rejects org tokens with 403 TOKEN_NOT_ALLOWED', async () => {
    const res = await ctx.app.inject({
      method: 'GET',
      url: '/api/v0/ee/audit/events',
      headers: bearer(fullTok.token),
    });
    expect([res.statusCode, res.json().code]).toEqual([403, 'TOKEN_NOT_ALLOWED']);
  });
});
