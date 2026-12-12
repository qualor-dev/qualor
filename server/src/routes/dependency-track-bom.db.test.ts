import { randomUUID } from 'node:crypto';
import net, { type AddressInfo, type Socket } from 'node:net';
import { gzipSync } from 'node:zlib';
import { and, asc, eq } from 'drizzle-orm';
import { bom, lib, sample } from '@qualor/shared/test/sbom';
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
import { QUIET_AUDIT_LOG } from '../../test/audit-log';
import { oauthTokens as runOAuth } from '../../test/oauth';
import { rawExchange } from '../../test/raw-socket';
import { rbacPlugins } from '../../test/rbac';
import type { RouteDeps } from '../app';
import { createAuditRecorder } from '../audit/recorder';
import { generateToken } from '../auth/tokens';
import {
  apiTokens,
  auditEvents,
  branches,
  jobs,
  projects,
  projectVersions,
  versionDependencies,
  type OrganizationTokenScope,
  type TokenScope,
} from '../db/schema';
import { TransferSlots } from '../ingest/upload';
import { DT_JSON_BODY_MAX_BYTES, DT_MULTIPART_BODY_MAX_BYTES } from '../sbom/multipart';
import { RECHECK_QUEUE } from '../vulnerabilities/recheck';
import { writeVulndbSettings } from '../vulndb/settings';
import { dependencyTrackBomRoutes } from './dependency-track-bom';
import { sbomUploadRoutes } from './sbom-upload';

const NOW = new Date('2027-01-01T00:00:00Z');
const BOUNDARY = 'dt-bom-boundary-12345';
const CONTINUE = 'HTTP/1.1 100 Continue\r\n\r\n';
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const KEY_A = 'acme/shop';
const KEY_OTHER = 'acme/other';
const KEY_BETA = 'beta/app';

const DEBIAN_CDX = sample('trivy-debian.cdx.json');
const DEBIAN_SPDX = sample('trivy-debian.spdx.json');

const appBom = (version: string, purl = 'pkg:npm/left-pad@1.3.0') =>
  bom([lib(purl)], {
    metadata: { component: { type: 'application', name: 'shop', version } },
  });

const versionlessBom = (purl = 'pkg:npm/left-pad@1.3.0') => bom([lib(purl)]);

interface MultipartPart {
  name: string;
  value: string | Buffer;
  filename?: string;
  contentType?: string;
}

function buildMultipart(parts: readonly MultipartPart[], boundary = BOUNDARY): Buffer {
  const chunks: Buffer[] = [];
  for (const part of parts) {
    const disposition =
      part.filename === undefined
        ? `Content-Disposition: form-data; name="${part.name}"`
        : `Content-Disposition: form-data; name="${part.name}"; filename="${part.filename}"`;
    const headers = [disposition];
    if (part.contentType !== undefined) headers.push(`Content-Type: ${part.contentType}`);
    chunks.push(Buffer.from(`--${boundary}\r\n${headers.join('\r\n')}\r\n\r\n`, 'utf8'));
    chunks.push(typeof part.value === 'string' ? Buffer.from(part.value, 'utf8') : part.value);
    chunks.push(Buffer.from('\r\n', 'utf8'));
  }
  chunks.push(Buffer.from(`--${boundary}--\r\n`, 'utf8'));
  return Buffer.concat(chunks);
}

function multipartFields(
  fields: Record<string, string | Buffer | undefined>,
  boundary = BOUNDARY,
): Buffer {
  const parts: MultipartPart[] = [];
  for (const [name, value] of Object.entries(fields)) {
    if (value === undefined) continue;
    if (name === 'bom') {
      parts.push({ name, value, filename: 'bom.json', contentType: 'application/json' });
    } else {
      parts.push({ name, value });
    }
  }
  return buildMultipart(parts, boundary);
}

function apiKey(token: string): Record<string, string> {
  return { 'x-api-key': token };
}

function wrapBase64(bytes: Buffer, lineLen = 64): string {
  const b64 = bytes.toString('base64');
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += lineLen) lines.push(b64.slice(i, i + lineLen));
  return lines.join('\n');
}

function bomBase64(text: string, opts: { utf8Bom?: boolean; wrap?: boolean } = {}): string {
  const raw = Buffer.from(text, 'utf8');
  const bytes = opts.utf8Bom ? Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), raw]) : raw;
  return opts.wrap ? wrapBase64(bytes) : bytes.toString('base64');
}

describe('Dependency-Track BOM API (/api/v1/bom)', () => {
  let ctx: TestContext;
  let port: number;
  let instanceAdmin: Session;
  let orgAId: string;
  let orgBId: string;

  let orgAAdminSession: Session;
  let multiOrgAdminSession: Session;
  let orgAMemberSession: Session;
  let orgAViewerSession: Session;
  let outsiderSession: Session;

  let orgTokenFull: { id: string; token: string; name: string };
  let orgTokenWriteOnly: { id: string; token: string };
  let orgTokenCreateOnly: { id: string; token: string };
  let orgTokenReadOnly: { id: string; token: string };

  let orgAAdminPatWrite: { id: string; token: string };
  let orgAAdminPatCreateWrite: string;
  let orgAAdminPatReadOnly: string;
  let multiOrgAdminPatCreateWrite: string;
  let orgAMemberPatCreateWrite: string;
  let orgAViewerPatWrite: string;
  let outsiderPatWrite: string;

  let projectAId: string;
  let projectOtherAId: string;
  let projectBId: string;
  let projectAToken: string;
  let projectOtherAToken: string;

  const slotDeps = {} as RouteDeps;
  const one = { uploadSlots: new TransferSlots(1), parseSlots: new TransferSlots(1) };
  const two = { uploadSlots: new TransferSlots(2), parseSlots: new TransferSlots(2) };

  const mintOrgToken = async (
    targetCtx: TestContext,
    orgId: string,
    session: Session,
    name: string,
    scopes: OrganizationTokenScope[],
  ): Promise<{ id: string; token: string; name: string }> => {
    const res = await targetCtx.app.inject({
      method: 'POST',
      url: `/api/v0/organizations/${orgId}/tokens`,
      headers: session.headers,
      payload: { name, scopes },
    });
    expect(res.statusCode, res.body).toBe(201);
    const body = res.json() as { id: string; token: string; name: string };
    return { id: body.id, token: body.token, name: body.name };
  };

  const mintPat = async (
    targetCtx: TestContext,
    session: Session,
    scopes: TokenScope[],
    name = `pat-${scopes.join('+')}`,
  ): Promise<{ id: string; token: string }> => {
    const res = await targetCtx.app.inject({
      method: 'POST',
      url: '/api/v0/tokens',
      headers: session.headers,
      payload: { name, scopes },
    });
    expect(res.statusCode, res.body).toBe(201);
    const body = res.json() as { id: string; token: string };
    return { id: body.id, token: body.token };
  };

  const postBom = (
    headers: Record<string, string | string[]>,
    fields: Record<string, string | Buffer | undefined>,
    options: {
      prefix?: string;
      contentType?: string;
      rawBody?: Buffer | string;
      gzip?: boolean;
    } = {},
  ) => {
    const raw = options.rawBody ?? multipartFields(fields);
    const payload = options.gzip
      ? gzipSync(typeof raw === 'string' ? Buffer.from(raw, 'utf8') : raw)
      : raw;
    const reqHeaders: Record<string, string | string[]> = {
      ...(options.contentType === undefined
        ? { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` }
        : options.contentType === ''
          ? {}
          : { 'content-type': options.contentType }),
      ...(options.gzip ? { 'content-encoding': 'gzip' } : {}),
      ...headers,
    };
    return ctx.app.inject({
      method: 'POST',
      url: `${options.prefix ?? ''}/api/v1/bom`,
      headers: reqHeaders,
      payload,
    });
  };

  const putBom = (
    headers: Record<string, string | string[]>,
    body: Record<string, unknown> | Buffer | string,
    options: { prefix?: string; contentType?: string; gzip?: boolean } = {},
  ) => {
    const raw = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
    const payload = options.gzip
      ? gzipSync(typeof raw === 'string' ? Buffer.from(raw, 'utf8') : raw)
      : raw;
    const reqHeaders: Record<string, string | string[]> = {
      ...(options.contentType === undefined
        ? { 'content-type': 'application/json' }
        : options.contentType === ''
          ? {}
          : { 'content-type': options.contentType }),
      ...(options.gzip ? { 'content-encoding': 'gzip' } : {}),
      ...headers,
    };
    return ctx.app.inject({
      method: 'PUT',
      url: `${options.prefix ?? ''}/api/v1/bom`,
      headers: reqHeaders,
      payload,
    });
  };

  const getTokenStatus = (
    headers: Record<string, string | string[]>,
    uuid: string,
    options: { prefix?: string } = {},
  ) =>
    ctx.app.inject({
      method: 'GET',
      url: `${options.prefix ?? ''}/api/v1/bom/token/${uuid}`,
      headers,
    });

  const codeOf = (res: { statusCode: number; json(): { code: string } }) => [
    res.statusCode,
    res.json().code,
  ];

  const versionById = async (versionId: string) => {
    const [row] = await ctx.db
      .select()
      .from(projectVersions)
      .where(eq(projectVersions.id, versionId));
    return row;
  };

  const versionOf = async (label: string, projectId = projectAId) => {
    const [row] = await ctx.db
      .select()
      .from(projectVersions)
      .where(and(eq(projectVersions.projectId, projectId), eq(projectVersions.label, label)));
    return row;
  };

  const depsOf = (versionId: string) =>
    ctx.db
      .select()
      .from(versionDependencies)
      .where(eq(versionDependencies.versionId, versionId))
      .orderBy(asc(versionDependencies.name));

  const projectByKey = async (key: string) => {
    const [row] = await ctx.db.select().from(projects).where(eq(projects.key, key));
    return row;
  };

  const lastAuditSeq = async (): Promise<number> => {
    const rows = await ctx.db
      .select({ seq: auditEvents.seq })
      .from(auditEvents)
      .orderBy(asc(auditEvents.seq));
    return rows.at(-1)?.seq ?? 0;
  };

  const auditEventsSince = async (afterSeq: number, action?: string) => {
    const rows = await ctx.db
      .select()
      .from(auditEvents)
      .where(action ? eq(auditEvents.action, action) : undefined)
      .orderBy(asc(auditEvents.seq));
    return rows.filter((r) => r.seq > afterSeq);
  };

  beforeAll(async () => {
    ctx = await createTestContext({
      config: { publicUrl: 'https://q.example' },
      pluginsFor: rbacPlugins({ now: () => NOW }),
      beforeReady: (app) => {
        for (const [prefix, slots] of [
          ['/one', one],
          ['/two', two],
        ] as const) {
          void app.register(sbomUploadRoutes, {
            prefix: `${prefix}/api/v0`,
            deps: slotDeps,
            ...slots,
          });
          void app.register(dependencyTrackBomRoutes, {
            prefix,
            deps: slotDeps,
            ...slots,
          });
        }
      },
    });
    Object.assign(slotDeps, {
      config: ctx.config,
      db: ctx.db,
      edition: ctx.edition!,
      audit: createAuditRecorder({
        isActive: () => ctx.edition?.isFeatureActive('audit-log') ?? false,
        log: QUIET_AUDIT_LOG,
      }),
      checkReady: async () => true,
    } satisfies RouteDeps);

    await writeVulndbSettings(ctx.db, { enabled: false }, ctx.config.secretKey);
    await ctx.app.listen({ port: 0, host: '127.0.0.1' });
    port = (ctx.app.server.address() as AddressInfo).port;

    instanceAdmin = await login(ctx, 'admin', ADMIN_PASSWORD);
    orgAId = await organizationId(ctx, 'default');
    const orgBRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v0/organizations',
      headers: instanceAdmin.headers,
      payload: { key: 'org-beta', name: 'Org Beta' },
    });
    expect(orgBRes.statusCode, orgBRes.body).toBe(201);
    orgBId = (orgBRes.json() as { id: string }).id;

    const uOrgAAdmin = await createUser(ctx, { username: 'dt-org-a-admin' });
    const uMultiAdmin = await createUser(ctx, { username: 'dt-multi-admin' });
    const uMember = await createUser(ctx, { username: 'dt-org-a-member' });
    const uViewer = await createUser(ctx, { username: 'dt-org-a-viewer' });
    const uOutsider = await createUser(ctx, { username: 'dt-org-b-member' });

    await addMember(ctx, orgAId, uOrgAAdmin.id, 'admin');
    await addMember(ctx, orgAId, uMultiAdmin.id, 'admin');
    await addMember(ctx, orgBId, uMultiAdmin.id, 'admin');
    await addMember(ctx, orgAId, uMember.id, 'member');
    await addMember(ctx, orgAId, uViewer.id, 'viewer');
    await addMember(ctx, orgBId, uOutsider.id, 'member');

    orgAAdminSession = await login(ctx, uOrgAAdmin.username, uOrgAAdmin.password);
    multiOrgAdminSession = await login(ctx, uMultiAdmin.username, uMultiAdmin.password);
    orgAMemberSession = await login(ctx, uMember.username, uMember.password);
    orgAViewerSession = await login(ctx, uViewer.username, uViewer.password);
    outsiderSession = await login(ctx, uOutsider.username, uOutsider.password);

    orgTokenFull = await mintOrgToken(ctx, orgAId, orgAAdminSession, 'dt-ci-full', [
      'read',
      'projects:create',
      'analysis:write',
    ]);
    orgTokenWriteOnly = await mintOrgToken(ctx, orgAId, orgAAdminSession, 'dt-ci-write-only', [
      'analysis:write',
    ]);
    orgTokenCreateOnly = await mintOrgToken(ctx, orgAId, orgAAdminSession, 'dt-ci-create-only', [
      'projects:create',
    ]);
    orgTokenReadOnly = await mintOrgToken(ctx, orgAId, orgAAdminSession, 'dt-ci-read-only', [
      'read',
    ]);

    orgAAdminPatWrite = await mintPat(ctx, orgAAdminSession, ['analysis:write']);
    orgAAdminPatCreateWrite = (
      await mintPat(ctx, orgAAdminSession, ['projects:create', 'analysis:write'])
    ).token;
    orgAAdminPatReadOnly = (await mintPat(ctx, orgAAdminSession, ['read'])).token;
    multiOrgAdminPatCreateWrite = (
      await mintPat(ctx, multiOrgAdminSession, ['projects:create', 'analysis:write'])
    ).token;
    orgAMemberPatCreateWrite = (
      await mintPat(ctx, orgAMemberSession, ['projects:create', 'analysis:write'])
    ).token;
    orgAViewerPatWrite = (await mintPat(ctx, orgAViewerSession, ['analysis:write'])).token;
    outsiderPatWrite = (await mintPat(ctx, outsiderSession, ['analysis:write'])).token;

    projectAId = (await createProject(ctx, instanceAdmin, { organizationId: orgAId, key: KEY_A }))
      .id;
    projectOtherAId = (
      await createProject(ctx, instanceAdmin, { organizationId: orgAId, key: KEY_OTHER })
    ).id;
    projectBId = (
      await createProject(ctx, instanceAdmin, { organizationId: orgBId, key: KEY_BETA })
    ).id;

    projectAToken = await createProjectToken(ctx, instanceAdmin, projectAId);
    projectOtherAToken = await createProjectToken(ctx, instanceAdmin, projectOtherAId);
  });

  afterAll(async () => {
    await ctx?.close();
  });

  describe('1. POST /api/v1/bom (multipart/form-data)', () => {
    it('uploads CycloneDX JSON with X-Api-Key org token, stores rows, records audit event, and queues recheck when monitoring is on', async () => {
      const beforeSeq = await lastAuditSeq();
      const res = await postBom(apiKey(orgTokenFull.token), {
        projectName: KEY_A,
        projectVersion: '1.4.0',
        bom: DEBIAN_CDX,
      });
      expect(res.statusCode, res.body).toBe(200);
      const { token } = res.json() as { token: string };
      expect(token).toMatch(UUID_PATTERN);

      const storedVersion = await versionById(token);
      expect(storedVersion).toMatchObject({
        id: token,
        projectId: projectAId,
        source: 'sbom',
        label: '1.4.0',
        tag: null,
        analysisId: null,
        hasInventory: true,
        osFamily: 'debian',
        osVersion: '12.15',
        sbomFormat: 'CycloneDX 1.7',
      });

      const deps = await depsOf(token);
      expect(deps).toHaveLength(22);
      expect(deps.find((r) => r.name === 'libssl3')).toMatchObject({
        ecosystem: 'deb',
        sourceName: 'openssl',
        arch: 'amd64',
        modularityLabel: null,
      });

      const events = await auditEventsSince(beforeSeq, 'project_version.sbom_uploaded');
      expect(events).toHaveLength(1);
      expect(events[0]).toMatchObject({
        actorType: 'token',
        actorTokenId: orgTokenFull.id,
        actorUsername: orgTokenFull.name,
        actorUserId: null,
        projectId: projectAId,
        projectKey: KEY_A,
        targetType: 'project',
        targetId: projectAId,
        details: {
          label: '1.4.0',
          format: 'CycloneDX 1.7',
          packages: 22,
          osPackages: 22,
          outcome: 'created',
        },
      });

      await writeVulndbSettings(ctx.db, { enabled: true }, ctx.config.secretKey);
      try {
        await ctx.db.delete(jobs).where(eq(jobs.queue, RECHECK_QUEUE));
        const monitoredRes = await postBom(apiKey(orgTokenFull.token), {
          projectName: KEY_A,
          projectVersion: '1.4.1',
          bom: DEBIAN_CDX,
        });
        expect(monitoredRes.statusCode, monitoredRes.body).toBe(200);
        const queued = await ctx.db.select().from(jobs).where(eq(jobs.queue, RECHECK_QUEUE));
        expect(queued).toHaveLength(1);
        expect(queued[0]).toMatchObject({
          status: 'queued',
          payload: { projectIds: [projectAId] },
        });
      } finally {
        await writeVulndbSettings(ctx.db, { enabled: false }, ctx.config.secretKey);
        await ctx.db.delete(jobs).where(eq(jobs.queue, RECHECK_QUEUE));
      }
    });

    it('uploads SPDX 2.3 JSON with Authorization: Bearer PAT and stores packages', async () => {
      const beforeSeq = await lastAuditSeq();
      const res = await postBom(bearer(orgAAdminPatWrite.token), {
        projectName: KEY_A,
        projectVersion: '1.4.2-spdx',
        bom: DEBIAN_SPDX,
      });
      expect(res.statusCode, res.body).toBe(200);
      const { token } = res.json() as { token: string };
      expect(token).toMatch(UUID_PATTERN);

      expect(await versionById(token)).toMatchObject({
        id: token,
        projectId: projectAId,
        source: 'sbom',
        label: '1.4.2-spdx',
        sbomFormat: 'SPDX 2.3',
        osFamily: 'debian',
        osVersion: '12.15',
      });
      expect(await depsOf(token)).toHaveLength(22);

      const events = await auditEventsSince(beforeSeq, 'project_version.sbom_uploaded');
      expect(events).toHaveLength(1);
      expect(events[0]).toMatchObject({
        actorType: 'user',
        actorTokenId: orgAAdminPatWrite.id,
        projectId: projectAId,
        details: {
          label: '1.4.2-spdx',
          format: 'SPDX 2.3',
          packages: 22,
          osPackages: 22,
          outcome: 'created',
        },
      });
    });

    it('targets by project UUID ahead of invalid-key projectName and autoCreate=true', async () => {
      const res = await postBom(apiKey(orgTokenFull.token), {
        project: projectAId,
        projectName: 'My App With Spaces',
        projectVersion: '1.4.3',
        autoCreate: 'true',
        bom: appBom('ignored'),
      });
      expect(res.statusCode, res.body).toBe(200);
      const { token } = res.json() as { token: string };
      expect(await versionById(token)).toMatchObject({
        projectId: projectAId,
        label: '1.4.3',
      });
      expect(await projectByKey('My App With Spaces')).toBeUndefined();
    });

    it('falls back to SBOM metadata.component.version when projectVersion is omitted or empty', async () => {
      const omitted = await postBom(apiKey(orgTokenFull.token), {
        projectName: KEY_A,
        bom: appBom('1.5.0'),
      });
      expect(omitted.statusCode, omitted.body).toBe(200);
      expect(await versionById(omitted.json().token)).toMatchObject({
        projectId: projectAId,
        label: '1.5.0',
      });

      const blank = await postBom(apiKey(orgTokenFull.token), {
        projectName: KEY_A,
        projectVersion: '',
        bom: appBom('1.5.1'),
      });
      expect(blank.statusCode, blank.body).toBe(200);
      expect(await versionById(blank.json().token)).toMatchObject({
        projectId: projectAId,
        label: '1.5.1',
      });

      const missingBoth = await postBom(apiKey(orgTokenFull.token), {
        projectName: KEY_A,
        bom: versionlessBom(),
      });
      expect(codeOf(missingBoth)).toEqual([422, 'VERSION_LABEL_INVALID']);

      const invisibleUuid = await postBom(apiKey(orgTokenFull.token), {
        project: projectBId,
        projectName: 'My App With Spaces',
        projectVersion: '1.5.9',
        autoCreate: 'true',
        bom: appBom('ignored'),
      });
      expect(codeOf(invisibleUuid)).toEqual([404, 'PROJECT_NOT_FOUND']);
      expect(await projectByKey('My App With Spaces')).toBeUndefined();
    });

    it('accepts and ignores extra optional Dependency-Track multipart fields', async () => {
      const res = await postBom(apiKey(orgTokenFull.token), {
        projectName: KEY_A,
        projectVersion: '1.5.2',
        parentName: 'parent-service',
        parentVersion: '2.0.0',
        parentUUID: randomUUID(),
        isLatest: 'true',
        projectTags: '[{"name":"prod"}]',
        bom: appBom('ignored'),
      });
      expect(res.statusCode, res.body).toBe(200);
      expect(await versionById(res.json().token)).toMatchObject({
        projectId: projectAId,
        label: '1.5.2',
      });
    });

    it('replaces an existing SBOM version cleanly and rejects tag-scanned versions with 409 VERSION_LABEL_TAKEN', async () => {
      const beforeSeq = await lastAuditSeq();
      const first = await postBom(apiKey(orgTokenFull.token), {
        projectName: KEY_A,
        projectVersion: '1.6.0',
        bom: DEBIAN_CDX,
      });
      expect(first.statusCode, first.body).toBe(200);
      const firstToken = first.json().token as string;
      expect(await depsOf(firstToken)).toHaveLength(22);

      const second = await postBom(apiKey(orgTokenFull.token), {
        projectName: KEY_A,
        projectVersion: '1.6.0',
        bom: appBom('9.9.9', 'pkg:npm/chalk@5.3.0'),
      });
      expect(second.statusCode, second.body).toBe(200);
      expect(second.json().token).toBe(firstToken);
      expect(await versionById(firstToken)).toMatchObject({
        osFamily: null,
        osVersion: null,
        sbomFormat: 'CycloneDX 1.6',
      });
      expect((await depsOf(firstToken)).map((r) => [r.ecosystem, r.name])).toEqual([
        ['npm', 'chalk'],
      ]);

      const events = await auditEventsSince(beforeSeq, 'project_version.sbom_uploaded');
      expect(events.map((e) => e.details.outcome)).toEqual(['created', 'replaced']);

      const [tagged] = await ctx.db
        .insert(projectVersions)
        .values({
          projectId: projectAId,
          label: '1.6.1-tag',
          source: 'tag',
          tag: 'v1.6.1',
          analyzedAt: new Date('2026-11-01T00:00:00Z'),
        })
        .returning();
      const taken = await postBom(apiKey(orgTokenFull.token), {
        projectName: KEY_A,
        projectVersion: '1.6.1-tag',
        bom: DEBIAN_CDX,
      });
      expect(codeOf(taken)).toEqual([409, 'VERSION_LABEL_TAKEN']);
      expect(await versionOf('1.6.1-tag')).toEqual(tagged);
      expect(await depsOf(tagged!.id)).toEqual([]);
    });

    it('enforces qlr_prj_ project token targeting and constant oracle on autoCreate=true', async () => {
      const noTarget = await postBom(apiKey(projectAToken), {
        projectVersion: '1.7.0',
        bom: appBom('ignored'),
      });
      expect(noTarget.statusCode, noTarget.body).toBe(200);
      expect(await versionById(noTarget.json().token)).toMatchObject({
        projectId: projectAId,
        label: '1.7.0',
      });

      const matchingUuid = await postBom(bearer(projectAToken), {
        project: projectAId,
        projectVersion: '1.7.1',
        bom: appBom('ignored'),
      });
      expect(matchingUuid.statusCode, matchingUuid.body).toBe(200);

      const matchingName = await postBom(apiKey(projectAToken), {
        projectName: KEY_A,
        projectVersion: '1.7.2',
        autoCreate: 'true',
        bom: appBom('ignored'),
      });
      expect(matchingName.statusCode, matchingName.body).toBe(200);

      const otherUuid = await postBom(apiKey(projectAToken), {
        project: projectOtherAId,
        projectVersion: '1.7.3',
        bom: appBom('ignored'),
      });
      expect(codeOf(otherUuid)).toEqual([404, 'PROJECT_NOT_FOUND']);

      const otherNameNoCreate = await postBom(apiKey(projectAToken), {
        projectName: KEY_OTHER,
        projectVersion: '1.7.3',
        autoCreate: 'false',
        bom: appBom('ignored'),
      });
      expect(codeOf(otherNameNoCreate)).toEqual([404, 'PROJECT_NOT_FOUND']);

      const otherOrgNoCreate = await postBom(apiKey(projectAToken), {
        projectName: KEY_BETA,
        projectVersion: '1.7.3',
        autoCreate: 'false',
        bom: appBom('ignored'),
      });
      expect(codeOf(otherOrgNoCreate)).toEqual([404, 'PROJECT_NOT_FOUND']);

      const otherNameAutoCreate = await postBom(apiKey(projectAToken), {
        projectName: KEY_OTHER,
        projectVersion: '1.7.3',
        autoCreate: 'true',
        bom: appBom('ignored'),
      });
      const otherOrgAutoCreate = await postBom(apiKey(projectAToken), {
        projectName: KEY_BETA,
        projectVersion: '1.7.3',
        autoCreate: 'true',
        bom: appBom('ignored'),
      });
      const unknownNameAutoCreate = await postBom(apiKey(projectAToken), {
        projectName: 'acme/does-not-exist-oracle',
        projectVersion: '1.7.3',
        autoCreate: 'true',
        bom: appBom('ignored'),
      });
      expect(otherNameAutoCreate.statusCode).toBe(403);
      expect(otherNameAutoCreate.json()).toEqual(unknownNameAutoCreate.json());
      expect(otherOrgAutoCreate.json()).toEqual(unknownNameAutoCreate.json());
      expect(otherNameAutoCreate.json().code).toBe('TOKEN_NOT_ALLOWED');

      expect(
        codeOf(
          await postBom(apiKey(projectOtherAToken), {
            projectName: KEY_A,
            projectVersion: '1.7.4',
            autoCreate: 'false',
            bom: appBom('ignored'),
          }),
        ),
      ).toEqual([404, 'PROJECT_NOT_FOUND']);
      expect(
        codeOf(
          await postBom(apiKey(projectOtherAToken), {
            projectName: KEY_A,
            projectVersion: '1.7.4',
            autoCreate: 'true',
            bom: appBom('ignored'),
          }),
        ),
      ).toEqual([403, 'TOKEN_NOT_ALLOWED']);
    });

    it('rejects missing target for non-project tokens and invalid project/projectName values with 422', async () => {
      for (const headers of [apiKey(orgTokenFull.token), bearer(orgAAdminPatWrite.token)]) {
        const missingTarget = await postBom(headers, {
          projectVersion: '1.8.0',
          bom: appBom('ignored'),
        });
        expect(codeOf(missingTarget)).toEqual([422, 'VALIDATION_FAILED']);
      }

      const badUuid = await postBom(apiKey(orgTokenFull.token), {
        project: 'not-a-uuid',
        projectVersion: '1.8.0',
        bom: appBom('ignored'),
      });
      expect(codeOf(badUuid)).toEqual([422, 'VALIDATION_FAILED']);

      const badName = await postBom(apiKey(orgTokenFull.token), {
        projectName: 'My App With Spaces',
        projectVersion: '1.8.0',
        bom: appBom('ignored'),
      });
      expect(codeOf(badName)).toEqual([422, 'VALIDATION_FAILED']);
    });

    it('supports gzipped multipart bodies and refuses unsupported Content-Type / Content-Encoding with 415', async () => {
      const zipped = await postBom(
        apiKey(orgTokenFull.token),
        { projectName: KEY_A, projectVersion: '1.8.1', bom: appBom('ignored') },
        { gzip: true },
      );
      expect(zipped.statusCode, zipped.body).toBe(200);

      const jsonOnPost = await postBom(
        apiKey(orgTokenFull.token),
        {},
        {
          contentType: 'application/json',
          rawBody: JSON.stringify({ projectName: KEY_A, projectVersion: '1.8.2', bom: 'e30=' }),
        },
      );
      expect(codeOf(jsonOnPost)).toEqual([415, 'UNSUPPORTED_MEDIA_TYPE']);
      expect(jsonOnPost.headers.connection).toBe('close');

      const noBoundary = await postBom(
        apiKey(orgTokenFull.token),
        { projectName: KEY_A, projectVersion: '1.8.2', bom: appBom('ignored') },
        { contentType: 'multipart/form-data' },
      );
      expect(codeOf(noBoundary)).toEqual([415, 'UNSUPPORTED_MEDIA_TYPE']);
      expect(noBoundary.headers.connection).toBe('close');

      const missingContentType = await postBom(
        apiKey(orgTokenFull.token),
        { projectName: KEY_A, projectVersion: '1.8.2', bom: appBom('ignored') },
        { contentType: '' },
      );
      expect(codeOf(missingContentType)).toEqual([415, 'UNSUPPORTED_MEDIA_TYPE']);
      expect(missingContentType.headers.connection).toBe('close');

      const badEncoding = await postBom(
        { ...apiKey(orgTokenFull.token), 'content-encoding': 'br' },
        { projectName: KEY_A, projectVersion: '1.8.2', bom: appBom('ignored') },
      );
      expect(codeOf(badEncoding)).toEqual([415, 'UNSUPPORTED_ENCODING']);
      expect(badEncoding.headers.connection).toBe('close');
    });
  });

  describe('2. PUT /api/v1/bom (application/json + base64)', () => {
    it('uploads wrapped base64 CycloneDX JSON with UTF-8 BOM via X-Api-Key and Authorization: Bearer', async () => {
      const wrappedWithBom = bomBase64(DEBIAN_CDX, { utf8Bom: true, wrap: true });
      expect(wrappedWithBom).toContain('\n');

      const beforeSeq = await lastAuditSeq();
      const viaApiKey = await putBom(apiKey(orgTokenFull.token), {
        projectName: KEY_A,
        projectVersion: '2.0.0',
        bom: wrappedWithBom,
      });
      expect(viaApiKey.statusCode, viaApiKey.body).toBe(200);
      const keyToken = viaApiKey.json().token as string;
      expect(keyToken).toMatch(UUID_PATTERN);
      expect(await depsOf(keyToken)).toHaveLength(22);

      const viaBearer = await putBom(bearer(orgAAdminPatWrite.token), {
        projectName: KEY_A,
        projectVersion: '2.0.1',
        bom: bomBase64(appBom('ignored', 'pkg:npm/zod@3.24.0'), { utf8Bom: true, wrap: true }),
      });
      expect(viaBearer.statusCode, viaBearer.body).toBe(200);
      const patToken = viaBearer.json().token as string;
      expect((await depsOf(patToken)).map((r) => r.name)).toEqual(['zod']);

      const events = await auditEventsSince(beforeSeq, 'project_version.sbom_uploaded');
      expect(events).toHaveLength(2);
      expect(events[0]).toMatchObject({
        actorType: 'token',
        actorTokenId: orgTokenFull.id,
        details: { label: '2.0.0', outcome: 'created' },
      });
      expect(events[1]).toMatchObject({
        actorType: 'user',
        actorTokenId: orgAAdminPatWrite.id,
        details: { label: '2.0.1', outcome: 'created' },
      });
    });

    it('supports gzipped JSON bodies, extra DT properties, UUID precedence, version fallback, replacement, and 409 tag precedence', async () => {
      const zipped = await putBom(
        apiKey(orgTokenFull.token),
        {
          project: projectAId,
          projectName: 'Invalid Key With Spaces',
          autoCreate: true,
          parentName: 'root-app',
          parentVersion: '1.0.0',
          parentUUID: randomUUID(),
          isLatest: false,
          projectTags: [{ name: 'backend' }],
          bom: bomBase64(appBom('2.1.0')),
        },
        { gzip: true },
      );
      expect(zipped.statusCode, zipped.body).toBe(200);
      expect(await versionById(zipped.json().token)).toMatchObject({
        projectId: projectAId,
        label: '2.1.0',
      });

      const blankVersion = await putBom(apiKey(orgTokenFull.token), {
        projectName: KEY_A,
        projectVersion: '',
        bom: bomBase64(appBom('2.1.1', 'pkg:npm/ms@2.1.3')),
      });
      expect(blankVersion.statusCode, blankVersion.body).toBe(200);
      const blankToken = blankVersion.json().token as string;
      expect(await versionById(blankToken)).toMatchObject({
        projectId: projectAId,
        label: '2.1.1',
      });

      const replaced = await putBom(apiKey(orgTokenFull.token), {
        projectName: KEY_A,
        projectVersion: '2.1.1',
        bom: bomBase64(appBom('9.9.9', 'pkg:npm/semver@7.6.3')),
      });
      expect(replaced.statusCode, replaced.body).toBe(200);
      expect(replaced.json().token).toBe(blankToken);
      expect((await depsOf(blankToken)).map((r) => r.name)).toEqual(['semver']);

      await ctx.db.insert(projectVersions).values({
        projectId: projectAId,
        label: '2.1.2-tag',
        source: 'tag',
        tag: 'v2.1.2',
        analyzedAt: new Date('2026-11-01T00:00:00Z'),
      });
      expect(
        codeOf(
          await putBom(apiKey(orgTokenFull.token), {
            projectName: KEY_A,
            projectVersion: '2.1.2-tag',
            bom: bomBase64(appBom('2.1.2-tag')),
          }),
        ),
      ).toEqual([409, 'VERSION_LABEL_TAKEN']);

      const prjOwnPut = await putBom(apiKey(projectAToken), {
        projectVersion: '2.1.3',
        bom: bomBase64(appBom('ignored')),
      });
      expect(prjOwnPut.statusCode, prjOwnPut.body).toBe(200);
      expect(
        codeOf(
          await putBom(apiKey(projectAToken), {
            projectName: KEY_OTHER,
            projectVersion: '2.1.3',
            autoCreate: true,
            bom: bomBase64(appBom('ignored')),
          }),
        ),
      ).toEqual([403, 'TOKEN_NOT_ALLOWED']);
    });

    it('rejects missing target and invalid project/projectName on PUT with 422', async () => {
      expect(
        codeOf(
          await putBom(apiKey(orgTokenFull.token), {
            projectVersion: '2.1.9',
            bom: bomBase64(appBom('2.1.9')),
          }),
        ),
      ).toEqual([422, 'VALIDATION_FAILED']);

      expect(
        codeOf(
          await putBom(apiKey(orgTokenFull.token), {
            project: 'not-a-uuid',
            projectVersion: '2.1.9',
            bom: bomBase64(appBom('2.1.9')),
          }),
        ),
      ).toEqual([422, 'VALIDATION_FAILED']);

      expect(
        codeOf(
          await putBom(apiKey(orgTokenFull.token), {
            projectName: 'Invalid Name Spaces',
            projectVersion: '2.1.9',
            bom: bomBase64(appBom('2.1.9')),
          }),
        ),
      ).toEqual([422, 'VALIDATION_FAILED']);
    });

    it('refuses malformed base64, non-zero padding bits, wrong JSON types, and unsupported media types/encodings', async () => {
      expect(
        codeOf(
          await putBom(apiKey(orgTokenFull.token), {
            projectName: KEY_A,
            projectVersion: '2.2.0',
            bom: 'not!valid!base64!',
          }),
        ),
      ).toEqual([422, 'SBOM_INVALID']);

      for (const nonCanonical of ['QR==', 'YWK=']) {
        expect(
          codeOf(
            await putBom(apiKey(orgTokenFull.token), {
              projectName: KEY_A,
              projectVersion: '2.2.0',
              bom: nonCanonical,
            }),
          ),
          nonCanonical,
        ).toEqual([422, 'SBOM_INVALID']);
      }

      expect(
        codeOf(
          await putBom(apiKey(orgTokenFull.token), {
            projectName: KEY_A,
            projectVersion: '2.2.0',
            autoCreate: 'true',
            bom: bomBase64(appBom('2.2.0')),
          }),
        ),
      ).toEqual([422, 'VALIDATION_FAILED']);

      expect(
        codeOf(
          await putBom(apiKey(orgTokenFull.token), {
            projectName: KEY_A,
            bom: 123,
          }),
        ),
      ).toEqual([422, 'VALIDATION_FAILED']);

      expect(
        codeOf(
          await putBom(apiKey(orgTokenFull.token), {
            projectName: 123,
            bom: bomBase64(appBom('2.2.0')),
          }),
        ),
      ).toEqual([422, 'VALIDATION_FAILED']);

      expect(
        codeOf(
          await putBom(
            apiKey(orgTokenFull.token),
            multipartFields({ projectName: KEY_A, projectVersion: '2.2.0', bom: appBom('2.2.0') }),
            { contentType: `multipart/form-data; boundary=${BOUNDARY}` },
          ),
        ),
      ).toEqual([415, 'UNSUPPORTED_MEDIA_TYPE']);

      expect(
        codeOf(
          await putBom(
            apiKey(orgTokenFull.token),
            JSON.stringify({ projectName: KEY_A, projectVersion: '2.2.0', bom: 'e30=' }),
            { contentType: 'text/plain' },
          ),
        ),
      ).toEqual([415, 'UNSUPPORTED_MEDIA_TYPE']);

      expect(
        codeOf(
          await putBom(
            { ...apiKey(orgTokenFull.token), 'content-encoding': 'deflate' },
            { projectName: KEY_A, projectVersion: '2.2.0', bom: 'e30=' },
          ),
        ),
      ).toEqual([415, 'UNSUPPORTED_ENCODING']);
    });
  });

  describe('3. autoCreate: true (POST and PUT)', () => {
    it('qlr_org_ with projects:create + analysis:write creates project once and reuses it idempotently', async () => {
      const keyPost = 'acme/dt-auto-post';
      const beforePostSeq = await lastAuditSeq();
      const postRes = await postBom(apiKey(orgTokenFull.token), {
        projectName: keyPost,
        projectVersion: '1.0.0',
        autoCreate: 'true',
        bom: appBom('1.0.0', 'pkg:npm/lodash@4.17.21'),
      });
      expect(postRes.statusCode, postRes.body).toBe(200);
      const createdPost = await projectByKey(keyPost);
      expect(createdPost).toMatchObject({
        organizationId: orgAId,
        key: keyPost,
        name: keyPost,
        mainBranchName: 'main',
      });
      const [mainBranch] = await ctx.db
        .select()
        .from(branches)
        .where(and(eq(branches.projectId, createdPost!.id), eq(branches.isMain, true)));
      expect(mainBranch).toMatchObject({ name: 'main', isMain: true, kind: 'branch' });

      const postEvents = await auditEventsSince(beforePostSeq);
      expect(postEvents.map((e) => e.action)).toEqual([
        'project.created',
        'project_version.sbom_uploaded',
      ]);
      expect(postEvents[0]).toMatchObject({
        actorType: 'token',
        actorTokenId: orgTokenFull.id,
        projectId: createdPost!.id,
        projectKey: keyPost,
      });
      expect(postEvents[1]).toMatchObject({
        actorType: 'token',
        actorTokenId: orgTokenFull.id,
        projectId: createdPost!.id,
      });

      const beforeSecondSeq = await lastAuditSeq();
      const secondPut = await putBom(apiKey(orgTokenFull.token), {
        projectName: keyPost,
        projectVersion: '1.1.0',
        autoCreate: true,
        bom: bomBase64(appBom('1.1.0')),
      });
      expect(secondPut.statusCode, secondPut.body).toBe(200);
      expect(await versionById(secondPut.json().token)).toMatchObject({
        projectId: createdPost!.id,
        label: '1.1.0',
      });
      const secondEvents = await auditEventsSince(beforeSecondSeq);
      expect(secondEvents.map((e) => e.action)).toEqual(['project_version.sbom_uploaded']);

      const keyPut = 'acme/dt-auto-put';
      const putRes = await putBom(apiKey(orgTokenFull.token), {
        projectName: keyPut,
        projectVersion: '1.0.0',
        autoCreate: true,
        bom: bomBase64(appBom('1.0.0')),
      });
      expect(putRes.statusCode, putRes.body).toBe(200);
      expect(await projectByKey(keyPut)).toMatchObject({
        organizationId: orgAId,
        key: keyPut,
        name: keyPut,
        mainBranchName: 'main',
      });
    });

    it('qlr_org_ with analysis:write only refuses missing project autoCreate (403) but allows existing project', async () => {
      const missingKey = 'acme/dt-write-only-missing';
      expect(
        codeOf(
          await postBom(apiKey(orgTokenWriteOnly.token), {
            projectName: missingKey,
            projectVersion: '1.0.0',
            autoCreate: 'true',
            bom: appBom('1.0.0'),
          }),
        ),
      ).toEqual([403, 'INSUFFICIENT_SCOPE']);
      expect(
        codeOf(
          await putBom(apiKey(orgTokenWriteOnly.token), {
            projectName: missingKey,
            projectVersion: '1.0.0',
            autoCreate: true,
            bom: bomBase64(appBom('1.0.0')),
          }),
        ),
      ).toEqual([403, 'INSUFFICIENT_SCOPE']);
      expect(await projectByKey(missingKey)).toBeUndefined();

      const existingPost = await postBom(apiKey(orgTokenWriteOnly.token), {
        projectName: KEY_A,
        projectVersion: '3.0.0',
        autoCreate: 'true',
        bom: appBom('3.0.0'),
      });
      expect(existingPost.statusCode, existingPost.body).toBe(200);

      const existingPut = await putBom(apiKey(orgTokenWriteOnly.token), {
        projectName: KEY_A,
        projectVersion: '3.0.1',
        autoCreate: true,
        bom: bomBase64(appBom('3.0.1')),
      });
      expect(existingPut.statusCode, existingPut.body).toBe(200);
    });

    it('qlr_org_ with projects:create only refuses autoCreate (403 INSUFFICIENT_SCOPE) without creating a project', async () => {
      const missingKey = 'acme/dt-create-only-no-write';
      expect(
        codeOf(
          await postBom(apiKey(orgTokenCreateOnly.token), {
            projectName: missingKey,
            projectVersion: '1.0.0',
            autoCreate: 'true',
            bom: appBom('1.0.0'),
          }),
        ),
      ).toEqual([403, 'INSUFFICIENT_SCOPE']);
      expect(
        codeOf(
          await putBom(apiKey(orgTokenCreateOnly.token), {
            projectName: missingKey,
            projectVersion: '1.0.0',
            autoCreate: true,
            bom: bomBase64(appBom('1.0.0')),
          }),
        ),
      ).toEqual([403, 'INSUFFICIENT_SCOPE']);
      expect(await projectByKey(missingKey)).toBeUndefined();

      expect(
        codeOf(
          await postBom(apiKey(orgTokenCreateOnly.token), {
            projectName: KEY_A,
            projectVersion: '3.0.2',
            autoCreate: 'true',
            bom: appBom('3.0.2'),
          }),
        ),
      ).toEqual([403, 'INSUFFICIENT_SCOPE']);
    });

    it('qlr_pat_ single-org admin creates project, multi-org admin gets 409 ORGANIZATION_REQUIRED, and org member gets 403 FORBIDDEN', async () => {
      const patKeyPost = 'acme/dt-pat-single-post';
      const patKeyPut = 'acme/dt-pat-single-put';

      const beforePatSeq = await lastAuditSeq();
      const singlePost = await postBom(bearer(orgAAdminPatCreateWrite), {
        projectName: patKeyPost,
        projectVersion: '1.0.0',
        autoCreate: 'true',
        bom: appBom('1.0.0'),
      });
      expect(singlePost.statusCode, singlePost.body).toBe(200);
      const patCreated = await projectByKey(patKeyPost);
      expect(patCreated).toMatchObject({
        organizationId: orgAId,
        key: patKeyPost,
        name: patKeyPost,
        mainBranchName: 'main',
      });
      const patEvents = await auditEventsSince(beforePatSeq);
      expect(patEvents.map((e) => [e.action, e.actorType])).toEqual([
        ['project.created', 'user'],
        ['project_version.sbom_uploaded', 'user'],
      ]);

      const singlePut = await putBom(bearer(orgAAdminPatCreateWrite), {
        projectName: patKeyPut,
        projectVersion: '1.0.0',
        autoCreate: true,
        bom: bomBase64(appBom('1.0.0')),
      });
      expect(singlePut.statusCode, singlePut.body).toBe(200);
      expect(await projectByKey(patKeyPut)).toMatchObject({ organizationId: orgAId });

      const multiKey = 'acme/dt-pat-multi-org';
      expect(
        codeOf(
          await postBom(bearer(multiOrgAdminPatCreateWrite), {
            projectName: multiKey,
            projectVersion: '1.0.0',
            autoCreate: 'true',
            bom: appBom('1.0.0'),
          }),
        ),
      ).toEqual([409, 'ORGANIZATION_REQUIRED']);
      expect(
        codeOf(
          await putBom(bearer(multiOrgAdminPatCreateWrite), {
            projectName: multiKey,
            projectVersion: '1.0.0',
            autoCreate: true,
            bom: bomBase64(appBom('1.0.0')),
          }),
        ),
      ).toEqual([409, 'ORGANIZATION_REQUIRED']);
      expect(await projectByKey(multiKey)).toBeUndefined();

      const memberKey = 'acme/dt-pat-member-denied';
      expect(
        codeOf(
          await postBom(bearer(orgAMemberPatCreateWrite), {
            projectName: memberKey,
            projectVersion: '1.0.0',
            autoCreate: 'true',
            bom: appBom('1.0.0'),
          }),
        ),
      ).toEqual([403, 'FORBIDDEN']);
      expect(
        codeOf(
          await putBom(bearer(orgAMemberPatCreateWrite), {
            projectName: memberKey,
            projectVersion: '1.0.0',
            autoCreate: true,
            bom: bomBase64(appBom('1.0.0')),
          }),
        ),
      ).toEqual([403, 'FORBIDDEN']);
      expect(await projectByKey(memberKey)).toBeUndefined();
    });

    it('returns 409 PROJECT_KEY_TAKEN on cross-org key collision with autoCreate=true', async () => {
      expect(
        codeOf(
          await postBom(apiKey(orgTokenFull.token), {
            projectName: KEY_BETA,
            projectVersion: '1.0.0',
            autoCreate: 'true',
            bom: appBom('1.0.0'),
          }),
        ),
      ).toEqual([409, 'PROJECT_KEY_TAKEN']);

      expect(
        codeOf(
          await putBom(bearer(orgAAdminPatCreateWrite), {
            projectName: KEY_BETA,
            projectVersion: '1.0.0',
            autoCreate: true,
            bom: bomBase64(appBom('1.0.0')),
          }),
        ),
      ).toEqual([409, 'PROJECT_KEY_TAKEN']);
      expect((await projectByKey(KEY_BETA))!.organizationId).toBe(orgBId);
    });

    it('leaves no stray project when SBOM is corrupt or version label is missing under autoCreate=true', async () => {
      const corruptKey = 'acme/dt-corrupt-autocreate';
      expect(
        codeOf(
          await postBom(apiKey(orgTokenFull.token), {
            projectName: corruptKey,
            projectVersion: '1.0.0',
            autoCreate: 'true',
            bom: '{not valid json',
          }),
        ),
      ).toEqual([422, 'SBOM_INVALID']);
      expect(
        codeOf(
          await putBom(apiKey(orgTokenFull.token), {
            projectName: corruptKey,
            projectVersion: '1.0.0',
            autoCreate: true,
            bom: bomBase64('{not valid json'),
          }),
        ),
      ).toEqual([422, 'SBOM_INVALID']);
      expect(await projectByKey(corruptKey)).toBeUndefined();

      const noVersionKey = 'acme/dt-noversion-autocreate';
      expect(
        codeOf(
          await postBom(apiKey(orgTokenFull.token), {
            projectName: noVersionKey,
            autoCreate: 'true',
            bom: versionlessBom(),
          }),
        ),
      ).toEqual([422, 'VERSION_LABEL_INVALID']);
      expect(
        codeOf(
          await putBom(apiKey(orgTokenFull.token), {
            projectName: noVersionKey,
            autoCreate: true,
            bom: bomBase64(versionlessBom()),
          }),
        ),
      ).toEqual([422, 'VERSION_LABEL_INVALID']);
      expect(await projectByKey(noVersionKey)).toBeUndefined();
    });

    it('handles concurrent autoCreate=true uploads for the same new key cleanly (exactly 1 project, both versions stored)', async () => {
      const raceKeyPost = 'acme/dt-concurrent-post';
      const beforeRaceSeq = await lastAuditSeq();
      const [p1, p2] = await Promise.all([
        postBom(
          apiKey(orgTokenFull.token),
          {
            projectName: raceKeyPost,
            projectVersion: '1.0.0',
            autoCreate: 'true',
            bom: appBom('1.0.0', 'pkg:npm/a@1.0.0'),
          },
          { prefix: '/two' },
        ),
        postBom(
          apiKey(orgTokenFull.token),
          {
            projectName: raceKeyPost,
            projectVersion: '1.1.0',
            autoCreate: 'true',
            bom: appBom('1.1.0', 'pkg:npm/b@1.0.0'),
          },
          { prefix: '/two' },
        ),
      ]);
      expect(p1.statusCode, p1.body).toBe(200);
      expect(p2.statusCode, p2.body).toBe(200);

      const createdProjects = await ctx.db
        .select()
        .from(projects)
        .where(eq(projects.key, raceKeyPost));
      expect(createdProjects).toHaveLength(1);
      const versions = await ctx.db
        .select()
        .from(projectVersions)
        .where(eq(projectVersions.projectId, createdProjects[0]!.id));
      expect(versions.map((v) => v.label).sort()).toEqual(['1.0.0', '1.1.0']);

      const raceEvents = await auditEventsSince(beforeRaceSeq);
      expect(raceEvents.filter((e) => e.action === 'project.created')).toHaveLength(1);
      expect(raceEvents.filter((e) => e.action === 'project_version.sbom_uploaded')).toHaveLength(
        2,
      );

      const raceKeyPut = 'acme/dt-concurrent-put';
      const [u1, u2] = await Promise.all([
        putBom(
          apiKey(orgTokenFull.token),
          {
            projectName: raceKeyPut,
            projectVersion: '2.0.0',
            autoCreate: true,
            bom: bomBase64(appBom('2.0.0', 'pkg:npm/c@1.0.0')),
          },
          { prefix: '/two' },
        ),
        putBom(
          apiKey(orgTokenFull.token),
          {
            projectName: raceKeyPut,
            projectVersion: '2.1.0',
            autoCreate: true,
            bom: bomBase64(appBom('2.1.0', 'pkg:npm/d@1.0.0')),
          },
          { prefix: '/two' },
        ),
      ]);
      expect(u1.statusCode, u1.body).toBe(200);
      expect(u2.statusCode, u2.body).toBe(200);

      const createdPutProjects = await ctx.db
        .select()
        .from(projects)
        .where(eq(projects.key, raceKeyPut));
      expect(createdPutProjects).toHaveLength(1);
      const putVersions = await ctx.db
        .select()
        .from(projectVersions)
        .where(eq(projectVersions.projectId, createdPutProjects[0]!.id));
      expect(putVersions.map((v) => v.label).sort()).toEqual(['2.0.0', '2.1.0']);
    });
  });

  describe('4. GET /api/v1/bom/token/:uuid', () => {
    it('returns { processing: false } for X-Api-Key and Authorization: Bearer across org, project, and personal tokens', async () => {
      const uploadRes = await postBom(apiKey(orgTokenWriteOnly.token), {
        projectName: KEY_A,
        projectVersion: '4.0.0',
        bom: appBom('4.0.0'),
      });
      expect(uploadRes.statusCode, uploadRes.body).toBe(200);
      const realTokenUuid = uploadRes.json().token as string;
      const randomUuid = randomUUID();

      for (const token of [orgTokenWriteOnly.token, projectAToken, orgAAdminPatWrite.token]) {
        for (const headers of [apiKey(token), bearer(token)]) {
          for (const uuid of [realTokenUuid, randomUuid]) {
            const res = await getTokenStatus(headers, uuid);
            expect(res.statusCode, `${uuid}: ${res.body}`).toBe(200);
            expect(res.json()).toEqual({ processing: false });
          }
        }
      }
    });

    it('rejects invalid UUID with 422 VALIDATION_FAILED and unauthenticated callers with 401', async () => {
      const invalid = await getTokenStatus(apiKey(orgTokenWriteOnly.token), 'not-a-uuid');
      expect(codeOf(invalid)).toEqual([422, 'VALIDATION_FAILED']);

      expect(codeOf(await getTokenStatus({}, randomUUID()))).toEqual([401, 'UNAUTHENTICATED']);
      expect(codeOf(await getTokenStatus(orgAAdminSession.headers, randomUUID()))).toEqual([
        401,
        'UNAUTHENTICATED',
      ]);
    });

    it('rejects live OAuth qlr_oat_ tokens across Authorization: Bearer and X-Api-Key on all /api/v1/bom* routes', async () => {
      const oauthToken = (await runOAuth(ctx, orgAAdminSession, ['api:read', 'api:write']))
        .accessToken;
      expect(oauthToken).toMatch(/^qlr_oat_/);

      const meRes = await ctx.app.inject({
        method: 'GET',
        url: '/api/v0/auth/me',
        headers: bearer(oauthToken),
      });
      expect(meRes.statusCode).toBe(200);

      for (const headers of [bearer(oauthToken), apiKey(oauthToken)]) {
        expect(
          codeOf(
            await postBom(headers, {
              projectName: KEY_A,
              projectVersion: '5.0.1',
              bom: appBom('5.0.1'),
            }),
          ),
        ).toEqual([401, 'UNAUTHENTICATED']);
        expect(
          codeOf(
            await putBom(headers, {
              projectName: KEY_A,
              projectVersion: '5.0.1',
              bom: bomBase64(appBom('5.0.1')),
            }),
          ),
        ).toEqual([401, 'UNAUTHENTICATED']);
        expect(codeOf(await getTokenStatus(headers, randomUUID()))).toEqual([
          401,
          'UNAUTHENTICATED',
        ]);
      }
    });
  });

  describe('5. Auth isolation and security guards', () => {
    it('isolates X-Api-Key strictly to /api/v1/bom* and rejects session cookies on /api/v1/bom*', async () => {
      const v0Sbom = await ctx.app.inject({
        method: 'PUT',
        url: `/api/v0/projects/sbom?projectKey=${encodeURIComponent(KEY_A)}&version=5.0.0`,
        headers: { ...apiKey(projectAToken), 'content-type': 'application/vnd.cyclonedx+json' },
        payload: appBom('5.0.0'),
      });
      expect(codeOf(v0Sbom)).toEqual([401, 'UNAUTHENTICATED']);

      const v0Me = await ctx.app.inject({
        method: 'GET',
        url: '/api/v0/auth/me',
        headers: apiKey(orgAAdminPatWrite.token),
      });
      expect(codeOf(v0Me)).toEqual([401, 'UNAUTHENTICATED']);

      expect(
        codeOf(
          await postBom(orgAAdminSession.headers, {
            projectName: KEY_A,
            projectVersion: '5.0.0',
            bom: appBom('5.0.0'),
          }),
        ),
      ).toEqual([401, 'UNAUTHENTICATED']);
      expect(
        codeOf(
          await putBom(orgAAdminSession.headers, {
            projectName: KEY_A,
            projectVersion: '5.0.0',
            bom: bomBase64(appBom('5.0.0')),
          }),
        ),
      ).toEqual([401, 'UNAUTHENTICATED']);
      expect(codeOf(await getTokenStatus(orgAAdminSession.headers, randomUUID()))).toEqual([
        401,
        'UNAUTHENTICATED',
      ]);
    });

    it('rejects live OAuth qlr_oat_ tokens across Authorization: Bearer and X-Api-Key on all /api/v1/bom* routes', async () => {
      const oauthToken = (await runOAuth(ctx, orgAAdminSession, ['api:read', 'api:write']))
        .accessToken;
      expect(oauthToken).toMatch(/^qlr_oat_/);

      const meRes = await ctx.app.inject({
        method: 'GET',
        url: '/api/v0/auth/me',
        headers: bearer(oauthToken),
      });
      expect(meRes.statusCode).toBe(200);

      for (const headers of [bearer(oauthToken), apiKey(oauthToken)]) {
        expect(
          codeOf(
            await postBom(headers, {
              projectName: KEY_A,
              projectVersion: '5.0.1',
              bom: appBom('5.0.1'),
            }),
          ),
        ).toEqual([401, 'UNAUTHENTICATED']);
        expect(
          codeOf(
            await putBom(headers, {
              projectName: KEY_A,
              projectVersion: '5.0.1',
              bom: bomBase64(appBom('5.0.1')),
            }),
          ),
        ).toEqual([401, 'UNAUTHENTICATED']);
        expect(codeOf(await getTokenStatus(headers, randomUUID()))).toEqual([
          401,
          'UNAUTHENTICATED',
        ]);
      }
    });

    it('rejects repeated X-Api-Key headers and invalid/empty X-Api-Key alongside valid Authorization: Bearer', async () => {
      const repeatedHeaders = { 'x-api-key': [orgTokenFull.token, orgTokenWriteOnly.token] };
      expect(
        codeOf(
          await postBom(repeatedHeaders, {
            projectName: KEY_A,
            projectVersion: '5.1.0',
            bom: appBom('5.1.0'),
          }),
        ),
      ).toEqual([401, 'UNAUTHENTICATED']);
      expect(
        codeOf(
          await putBom(repeatedHeaders, {
            projectName: KEY_A,
            projectVersion: '5.1.0',
            bom: bomBase64(appBom('5.1.0')),
          }),
        ),
      ).toEqual([401, 'UNAUTHENTICATED']);
      expect(codeOf(await getTokenStatus(repeatedHeaders, randomUUID()))).toEqual([
        401,
        'UNAUTHENTICATED',
      ]);

      for (const badKey of ['qlr_org_invalid000000000000000000000000', '']) {
        const mixed = {
          'x-api-key': badKey,
          ...bearer(orgAAdminPatWrite.token),
        };
        expect(
          codeOf(
            await postBom(mixed, {
              projectName: KEY_A,
              projectVersion: '5.1.0',
              bom: appBom('5.1.0'),
            }),
          ),
        ).toEqual([401, 'UNAUTHENTICATED']);
        expect(
          codeOf(
            await putBom(mixed, {
              projectName: KEY_A,
              projectVersion: '5.1.0',
              bom: bomBase64(appBom('5.1.0')),
            }),
          ),
        ).toEqual([401, 'UNAUTHENTICATED']);
        expect(codeOf(await getTokenStatus(mixed, randomUUID()))).toEqual([401, 'UNAUTHENTICATED']);
      }
    });

    it('rejects revoked and expired tokens across POST, PUT, and GET', async () => {
      const revokedOrg = await mintOrgToken(ctx, orgAId, orgAAdminSession, 'dt-revoked-org', [
        'analysis:write',
      ]);
      const revokeOrgRes = await ctx.app.inject({
        method: 'DELETE',
        url: `/api/v0/organizations/${orgAId}/tokens/${revokedOrg.id}`,
        headers: orgAAdminSession.headers,
      });
      expect(revokeOrgRes.statusCode).toBe(204);

      const revokedPat = await mintPat(ctx, orgAAdminSession, ['analysis:write'], 'dt-revoked-pat');
      const revokePatRes = await ctx.app.inject({
        method: 'DELETE',
        url: `/api/v0/tokens/${revokedPat.id}`,
        headers: orgAAdminSession.headers,
      });
      expect(revokePatRes.statusCode).toBe(204);

      const expiredOrgGen = generateToken('organization');
      await ctx.db.insert(apiTokens).values({
        kind: 'organization',
        organizationId: orgAId,
        name: 'dt-expired-org',
        prefix: expiredOrgGen.prefix,
        secretHash: expiredOrgGen.secretHash,
        scopes: ['analysis:write'],
        expiresAt: new Date('2020-01-01T00:00:00Z'),
      });

      const expiredPatGen = generateToken('personal');
      await ctx.db.insert(apiTokens).values({
        kind: 'personal',
        userId: ctx.adminId,
        name: 'dt-expired-pat',
        prefix: expiredPatGen.prefix,
        secretHash: expiredPatGen.secretHash,
        scopes: ['analysis:write'],
        expiresAt: new Date('2020-01-01T00:00:00Z'),
      });

      for (const badToken of [
        revokedOrg.token,
        revokedPat.token,
        expiredOrgGen.token,
        expiredPatGen.token,
      ]) {
        for (const headers of [apiKey(badToken), bearer(badToken)]) {
          expect(
            codeOf(
              await postBom(headers, {
                projectName: KEY_A,
                projectVersion: '5.2.0',
                bom: appBom('5.2.0'),
              }),
            ),
          ).toEqual([401, 'UNAUTHENTICATED']);
          expect(
            codeOf(
              await putBom(headers, {
                projectName: KEY_A,
                projectVersion: '5.2.0',
                bom: bomBase64(appBom('5.2.0')),
              }),
            ),
          ).toEqual([401, 'UNAUTHENTICATED']);
          expect(codeOf(await getTokenStatus(headers, randomUUID()))).toEqual([
            401,
            'UNAUTHENTICATED',
          ]);
        }
      }
    });

    it('rejects passwordChangeRequired user PAT with 403 PASSWORD_CHANGE_REQUIRED', async () => {
      const forcedUser = await createUser(ctx, {
        username: 'dt-forced-pw',
        passwordChangeRequired: true,
      });
      await addMember(ctx, orgAId, forcedUser.id, 'member');
      const generated = generateToken('personal');
      await ctx.db.insert(apiTokens).values({
        kind: 'personal',
        userId: forcedUser.id,
        name: 'dt-forced-pat',
        prefix: generated.prefix,
        secretHash: generated.secretHash,
        scopes: ['analysis:write'],
        createdBy: forcedUser.id,
      });

      for (const headers of [bearer(generated.token), apiKey(generated.token)]) {
        expect(
          codeOf(
            await postBom(headers, {
              projectName: KEY_A,
              projectVersion: '5.3.0',
              bom: appBom('5.3.0'),
            }),
          ),
        ).toEqual([403, 'PASSWORD_CHANGE_REQUIRED']);
        expect(
          codeOf(
            await putBom(headers, {
              projectName: KEY_A,
              projectVersion: '5.3.0',
              bom: bomBase64(appBom('5.3.0')),
            }),
          ),
        ).toEqual([403, 'PASSWORD_CHANGE_REQUIRED']);
        expect(codeOf(await getTokenStatus(headers, randomUUID()))).toEqual([
          403,
          'PASSWORD_CHANGE_REQUIRED',
        ]);
      }
    });

    it('rejects demo user PAT mutations with 403 DEMO_READ_ONLY', async () => {
      const demoCtx = await createTestContext({ config: { demoUser: 'guest' } });
      try {
        const admin = await login(demoCtx, 'admin', ADMIN_PASSWORD);
        const orgId = await organizationId(demoCtx, 'default');
        const guest = await createUser(demoCtx, { username: 'guest' });
        await addMember(demoCtx, orgId, guest.id, 'member');
        await createProject(demoCtx, admin, { organizationId: orgId, key: 'acme/demo' });
        const generated = generateToken('personal');
        await demoCtx.db.insert(apiTokens).values({
          kind: 'personal',
          userId: guest.id,
          name: 'demo-pat',
          prefix: generated.prefix,
          secretHash: generated.secretHash,
          scopes: ['analysis:write'],
          createdBy: guest.id,
        });

        for (const headers of [bearer(generated.token), apiKey(generated.token)]) {
          const postRes = await demoCtx.app.inject({
            method: 'POST',
            url: '/api/v1/bom',
            headers: { ...headers, 'content-type': `multipart/form-data; boundary=${BOUNDARY}` },
            payload: multipartFields({
              projectName: 'acme/demo',
              projectVersion: '1.0.0',
              bom: appBom('1.0.0'),
            }),
          });
          expect(codeOf(postRes)).toEqual([403, 'DEMO_READ_ONLY']);

          const putRes = await demoCtx.app.inject({
            method: 'PUT',
            url: '/api/v1/bom',
            headers: { ...headers, 'content-type': 'application/json' },
            payload: JSON.stringify({
              projectName: 'acme/demo',
              projectVersion: '1.0.0',
              bom: bomBase64(appBom('1.0.0')),
            }),
          });
          expect(codeOf(putRes)).toEqual([403, 'DEMO_READ_ONLY']);

          const getRes = await demoCtx.app.inject({
            method: 'GET',
            url: `/api/v1/bom/token/${randomUUID()}`,
            headers,
          });
          expect(getRes.statusCode).toBe(200);
          expect(getRes.json()).toEqual({ processing: false });
        }
      } finally {
        await demoCtx.close();
      }
    });

    it('enforces viewer 403 FORBIDDEN, non-member 404 PROJECT_NOT_FOUND, and read-only 403 INSUFFICIENT_SCOPE', async () => {
      expect(
        codeOf(
          await postBom(bearer(orgAViewerPatWrite), {
            projectName: KEY_A,
            projectVersion: '5.4.0',
            bom: appBom('5.4.0'),
          }),
        ),
      ).toEqual([403, 'FORBIDDEN']);
      expect(
        codeOf(
          await putBom(bearer(orgAViewerPatWrite), {
            projectName: KEY_A,
            projectVersion: '5.4.0',
            bom: bomBase64(appBom('5.4.0')),
          }),
        ),
      ).toEqual([403, 'FORBIDDEN']);

      expect(
        codeOf(
          await postBom(bearer(outsiderPatWrite), {
            projectName: KEY_A,
            projectVersion: '5.4.0',
            bom: appBom('5.4.0'),
          }),
        ),
      ).toEqual([404, 'PROJECT_NOT_FOUND']);
      expect(
        codeOf(
          await putBom(bearer(outsiderPatWrite), {
            projectName: KEY_A,
            projectVersion: '5.4.0',
            bom: bomBase64(appBom('5.4.0')),
          }),
        ),
      ).toEqual([404, 'PROJECT_NOT_FOUND']);

      expect(
        codeOf(
          await postBom(bearer(orgAAdminPatReadOnly), {
            projectName: KEY_A,
            projectVersion: '5.4.0',
            bom: appBom('5.4.0'),
          }),
        ),
      ).toEqual([403, 'INSUFFICIENT_SCOPE']);
      expect(
        codeOf(
          await postBom(apiKey(orgTokenReadOnly.token), {
            projectName: KEY_A,
            projectVersion: '5.4.0',
            bom: appBom('5.4.0'),
          }),
        ),
      ).toEqual([403, 'INSUFFICIENT_SCOPE']);
    });
  });

  describe('6. Size caps, shared TransferSlots, and real TCP socket Expect: 100-continue', () => {
    it('returns 413 SBOM_TOO_LARGE on oversized declared Content-Length, oversized POST body, and gzipped PUT bomb', async () => {
      const noExpectDone = (text: string): boolean =>
        text.includes('"code"') && text.slice(text.lastIndexOf('\r\n\r\n') + 4).includes('}');

      const declaredPost = await rawExchange(
        port,
        [
          'POST /api/v1/bom HTTP/1.1',
          'Host: 127.0.0.1',
          `X-Api-Key: ${orgTokenFull.token}`,
          `Content-Type: multipart/form-data; boundary=${BOUNDARY}`,
          `Content-Length: ${DT_MULTIPART_BODY_MAX_BYTES + 1}`,
          '',
          '',
        ].join('\r\n'),
        { done: noExpectDone },
      );
      expect(declaredPost.startsWith('HTTP/1.1 413 '), declaredPost).toBe(true);
      expect(declaredPost).toContain('"code":"SBOM_TOO_LARGE"');
      expect(declaredPost.toLowerCase()).toContain('\r\nconnection: close\r\n');

      const declaredPut = await rawExchange(
        port,
        [
          'PUT /api/v1/bom HTTP/1.1',
          'Host: 127.0.0.1',
          `X-Api-Key: ${orgTokenFull.token}`,
          'Content-Type: application/json',
          `Content-Length: ${DT_JSON_BODY_MAX_BYTES + 1}`,
          '',
          '',
        ].join('\r\n'),
        { done: noExpectDone },
      );
      expect(declaredPut.startsWith('HTTP/1.1 413 '), declaredPut).toBe(true);
      expect(declaredPut).toContain('"code":"SBOM_TOO_LARGE"');
      expect(declaredPut.toLowerCase()).toContain('\r\nconnection: close\r\n');

      const bigPost = await postBom(
        apiKey(orgTokenFull.token),
        {},
        { rawBody: Buffer.alloc(DT_MULTIPART_BODY_MAX_BYTES + 1, 0x20) },
      );
      expect(codeOf(bigPost)).toEqual([413, 'SBOM_TOO_LARGE']);
      expect(bigPost.headers.connection).toBe('close');

      const gzipBomb = await putBom(
        { ...apiKey(orgTokenFull.token), 'content-encoding': 'gzip' },
        gzipSync(Buffer.alloc(DT_JSON_BODY_MAX_BYTES + 1, 0x20)),
      );
      expect(codeOf(gzipBomb)).toEqual([413, 'SBOM_TOO_LARGE']);
      expect(gzipBomb.headers.connection).toBe('close');
    });

    it('shares uploadSlots and parseSlots with /api/v0/projects/sbom and frees them on every refusal', async () => {
      one.uploadSlots.take();
      try {
        const v0UploadBusy = await ctx.app.inject({
          method: 'PUT',
          url: `/one/api/v0/projects/sbom?projectKey=${encodeURIComponent(KEY_A)}&version=6.0.0`,
          headers: { ...bearer(projectAToken), 'content-type': 'application/vnd.cyclonedx+json' },
          payload: appBom('6.0.0'),
        });
        expect(codeOf(v0UploadBusy)).toEqual([503, 'UPLOADS_BUSY']);
        expect(v0UploadBusy.headers['retry-after']).toBe('1');
        expect(v0UploadBusy.headers.connection).toBe('close');

        const postBusy = await postBom(
          apiKey(orgTokenFull.token),
          { projectName: KEY_A, projectVersion: '6.0.0', bom: appBom('6.0.0') },
          { prefix: '/one' },
        );
        expect(codeOf(postBusy)).toEqual([503, 'UPLOADS_BUSY']);
        expect(postBusy.headers['retry-after']).toBe('1');
        expect(postBusy.headers.connection).toBe('close');

        const putBusy = await putBom(
          apiKey(orgTokenFull.token),
          { projectName: KEY_A, projectVersion: '6.0.0', bom: bomBase64(appBom('6.0.0')) },
          { prefix: '/one' },
        );
        expect(codeOf(putBusy)).toEqual([503, 'UPLOADS_BUSY']);
        expect(putBusy.headers['retry-after']).toBe('1');
        expect(putBusy.headers.connection).toBe('close');
      } finally {
        one.uploadSlots.release();
      }

      one.parseSlots.take();
      try {
        const v0Busy = await ctx.app.inject({
          method: 'PUT',
          url: `/one/api/v0/projects/sbom?projectKey=${encodeURIComponent(KEY_A)}&version=6.0.0`,
          headers: { ...bearer(projectAToken), 'content-type': 'application/vnd.cyclonedx+json' },
          payload: appBom('6.0.0'),
        });
        expect(codeOf(v0Busy)).toEqual([503, 'UPLOADS_BUSY']);
        expect(v0Busy.headers['retry-after']).toBe('1');

        const dtPostBusy = await postBom(
          apiKey(orgTokenFull.token),
          { projectName: KEY_A, projectVersion: '6.0.0', bom: appBom('6.0.0') },
          { prefix: '/one' },
        );
        expect(codeOf(dtPostBusy)).toEqual([503, 'UPLOADS_BUSY']);
        expect(dtPostBusy.headers['retry-after']).toBe('1');

        const dtPutBusy = await putBom(
          apiKey(orgTokenFull.token),
          { projectName: KEY_A, projectVersion: '6.0.0', bom: bomBase64(appBom('6.0.0')) },
          { prefix: '/one' },
        );
        expect(codeOf(dtPutBusy)).toEqual([503, 'UPLOADS_BUSY']);
        expect(dtPutBusy.headers['retry-after']).toBe('1');
      } finally {
        one.parseSlots.release();
      }

      expect(
        codeOf(
          await postBom(
            apiKey(orgTokenFull.token),
            {
              projectName: 'acme/missing-slot-check',
              projectVersion: '6.0.0',
              bom: appBom('6.0.0'),
            },
            { prefix: '/one' },
          ),
        ),
      ).toEqual([404, 'PROJECT_NOT_FOUND']);
      expect(
        codeOf(
          await postBom(
            apiKey(orgTokenFull.token),
            { projectName: KEY_A, projectVersion: '6.0.0', bom: 'not-json' },
            { prefix: '/one' },
          ),
        ),
      ).toEqual([422, 'SBOM_INVALID']);
      expect(
        codeOf(
          await putBom(
            apiKey(orgTokenFull.token),
            { projectName: KEY_A, projectVersion: '6.0.0', bom: 'not!b64!' },
            { prefix: '/one' },
          ),
        ),
      ).toEqual([422, 'SBOM_INVALID']);
      expect(
        codeOf(
          await putBom(
            { ...apiKey(orgTokenFull.token), 'content-encoding': 'gzip' },
            Buffer.from('not-gzip'),
            { prefix: '/one' },
          ),
        ),
      ).toEqual([422, 'SBOM_INVALID']);

      expect(
        (
          await postBom(
            apiKey(orgTokenFull.token),
            { projectName: KEY_A, projectVersion: '6.0.0', bom: appBom('6.0.0') },
            { prefix: '/one' },
          )
        ).statusCode,
      ).toBe(200);
    });

    describe('Expect: 100-continue over real TCP socket', () => {
      const socketDone = (text: string): boolean => {
        const headerEnd = text.lastIndexOf('\r\n\r\n');
        return headerEnd !== -1 && text.slice(headerEnd + 4).includes('}');
      };

      const rawHead = (
        method: 'POST' | 'PUT',
        path: string,
        headers: string[],
        contentLength: number,
      ): string =>
        [
          `${method} ${path} HTTP/1.1`,
          'Host: 127.0.0.1',
          ...headers,
          `Content-Length: ${contentLength}`,
          'Expect: 100-continue',
          '',
          '',
        ].join('\r\n');

      it('refuses invalid auth, bad media type, unsupported encoding, oversized Content-Length, and busy slot without 100 Continue and with Connection: close', async () => {
        const postAuth401 = await rawExchange(
          port,
          rawHead(
            'POST',
            '/api/v1/bom',
            [
              'X-Api-Key: qlr_org_00000000000000000000000000000000',
              `Content-Type: multipart/form-data; boundary=${BOUNDARY}`,
            ],
            1024,
          ),
          { done: socketDone },
        );
        expect(postAuth401.startsWith('HTTP/1.1 401 '), postAuth401).toBe(true);
        expect(postAuth401).toContain('"code":"UNAUTHENTICATED"');
        expect(postAuth401).not.toContain('100 Continue');
        expect(postAuth401.toLowerCase()).toContain('\r\nconnection: close\r\n');

        const putAuth401 = await rawExchange(
          port,
          rawHead(
            'PUT',
            '/api/v1/bom',
            [
              'X-Api-Key: qlr_org_00000000000000000000000000000000',
              'Content-Type: application/json',
            ],
            1024,
          ),
          { done: socketDone },
        );
        expect(putAuth401.startsWith('HTTP/1.1 401 '), putAuth401).toBe(true);
        expect(putAuth401).toContain('"code":"UNAUTHENTICATED"');
        expect(putAuth401).not.toContain('100 Continue');
        expect(putAuth401.toLowerCase()).toContain('\r\nconnection: close\r\n');

        const postBadMedia = await rawExchange(
          port,
          rawHead(
            'POST',
            '/api/v1/bom',
            [`X-Api-Key: ${orgTokenFull.token}`, 'Content-Type: application/json'],
            1024,
          ),
          { done: socketDone },
        );
        expect(postBadMedia.startsWith('HTTP/1.1 415 '), postBadMedia).toBe(true);
        expect(postBadMedia).toContain('"code":"UNSUPPORTED_MEDIA_TYPE"');
        expect(postBadMedia).not.toContain('100 Continue');
        expect(postBadMedia.toLowerCase()).toContain('\r\nconnection: close\r\n');

        const putBadMedia = await rawExchange(
          port,
          rawHead(
            'PUT',
            '/api/v1/bom',
            [`X-Api-Key: ${orgTokenFull.token}`, 'Content-Type: text/plain'],
            1024,
          ),
          { done: socketDone },
        );
        expect(putBadMedia.startsWith('HTTP/1.1 415 '), putBadMedia).toBe(true);
        expect(putBadMedia).toContain('"code":"UNSUPPORTED_MEDIA_TYPE"');
        expect(putBadMedia).not.toContain('100 Continue');
        expect(putBadMedia.toLowerCase()).toContain('\r\nconnection: close\r\n');

        const postBadEnc = await rawExchange(
          port,
          rawHead(
            'POST',
            '/api/v1/bom',
            [
              `X-Api-Key: ${orgTokenFull.token}`,
              `Content-Type: multipart/form-data; boundary=${BOUNDARY}`,
              'Content-Encoding: br',
            ],
            1024,
          ),
          { done: socketDone },
        );
        expect(postBadEnc.startsWith('HTTP/1.1 415 '), postBadEnc).toBe(true);
        expect(postBadEnc).toContain('"code":"UNSUPPORTED_ENCODING"');
        expect(postBadEnc).not.toContain('100 Continue');
        expect(postBadEnc.toLowerCase()).toContain('\r\nconnection: close\r\n');

        const postTooLarge = await rawExchange(
          port,
          rawHead(
            'POST',
            '/api/v1/bom',
            [
              `X-Api-Key: ${orgTokenFull.token}`,
              `Content-Type: multipart/form-data; boundary=${BOUNDARY}`,
            ],
            DT_MULTIPART_BODY_MAX_BYTES + 1,
          ),
          { done: socketDone },
        );
        expect(postTooLarge.startsWith('HTTP/1.1 413 '), postTooLarge).toBe(true);
        expect(postTooLarge).toContain('"code":"SBOM_TOO_LARGE"');
        expect(postTooLarge).not.toContain('100 Continue');
        expect(postTooLarge.toLowerCase()).toContain('\r\nconnection: close\r\n');

        const putTooLarge = await rawExchange(
          port,
          rawHead(
            'PUT',
            '/api/v1/bom',
            [`X-Api-Key: ${orgTokenFull.token}`, 'Content-Type: application/json'],
            DT_JSON_BODY_MAX_BYTES + 1,
          ),
          { done: socketDone },
        );
        expect(putTooLarge.startsWith('HTTP/1.1 413 '), putTooLarge).toBe(true);
        expect(putTooLarge).toContain('"code":"SBOM_TOO_LARGE"');
        expect(putTooLarge).not.toContain('100 Continue');
        expect(putTooLarge.toLowerCase()).toContain('\r\nconnection: close\r\n');

        one.uploadSlots.take();
        try {
          const busy503 = await rawExchange(
            port,
            rawHead(
              'POST',
              '/one/api/v1/bom',
              [
                `X-Api-Key: ${orgTokenFull.token}`,
                `Content-Type: multipart/form-data; boundary=${BOUNDARY}`,
              ],
              1024,
            ),
            { done: socketDone },
          );
          expect(busy503.startsWith('HTTP/1.1 503 '), busy503).toBe(true);
          expect(busy503).toContain('"code":"UPLOADS_BUSY"');
          expect(busy503).not.toContain('100 Continue');
          expect(busy503.toLowerCase()).toContain('\r\nretry-after: 1\r\n');
          expect(busy503.toLowerCase()).toContain('\r\nconnection: close\r\n');
        } finally {
          one.uploadSlots.release();
        }

        one.parseSlots.take();
        try {
          const parseBusy503 = await rawExchange(
            port,
            rawHead(
              'PUT',
              '/one/api/v1/bom',
              [`X-Api-Key: ${orgTokenFull.token}`, 'Content-Type: application/json'],
              1024,
            ),
            { done: socketDone },
          );
          expect(parseBusy503.startsWith('HTTP/1.1 503 '), parseBusy503).toBe(true);
          expect(parseBusy503).toContain('"code":"UPLOADS_BUSY"');
          expect(parseBusy503).not.toContain('100 Continue');
          expect(parseBusy503.toLowerCase()).toContain('\r\nretry-after: 1\r\n');
          expect(parseBusy503.toLowerCase()).toContain('\r\nconnection: close\r\n');
        } finally {
          one.parseSlots.release();
        }
      });

      it('sends 100 Continue on valid POST and PUT /api/v1/bom and completes with 200 { token }, while blocking shared slots in flight', async () => {
        const postBody = multipartFields({
          projectName: KEY_A,
          projectVersion: '6.1.0',
          bom: DEBIAN_CDX,
        });
        let postSent = false;
        let inFlightChecked = false;
        const postText = await new Promise<string>((resolve, reject) => {
          let received = '';
          const socket = net.createConnection({ host: '127.0.0.1', port }, () => {
            socket.write(
              rawHead(
                'POST',
                '/api/v1/bom',
                [
                  `X-Api-Key: ${orgTokenFull.token}`,
                  `Content-Type: multipart/form-data; boundary=${BOUNDARY}`,
                ],
                postBody.length,
              ),
            );
          });
          socket.on('data', (d: Buffer) => {
            received += d.toString('utf8');
            if (!postSent && received.includes(CONTINUE)) {
              postSent = true;
              void (async () => {
                try {
                  const concurrentPut = await rawExchange(
                    port,
                    rawHead(
                      'PUT',
                      '/api/v1/bom',
                      [`X-Api-Key: ${orgTokenFull.token}`, 'Content-Type: application/json'],
                      128,
                    ),
                    { done: socketDone },
                  );
                  expect(concurrentPut.startsWith('HTTP/1.1 503 '), concurrentPut).toBe(true);
                  expect(concurrentPut).toContain('"code":"UPLOADS_BUSY"');
                  expect(concurrentPut).not.toContain('100 Continue');
                  expect(concurrentPut.toLowerCase()).toContain('\r\nretry-after: 1\r\n');

                  const concurrentV0 = await ctx.app.inject({
                    method: 'PUT',
                    url: `/api/v0/projects/sbom?projectKey=${encodeURIComponent(KEY_A)}&version=6.1.9`,
                    headers: {
                      ...bearer(projectAToken),
                      'content-type': 'application/vnd.cyclonedx+json',
                    },
                    payload: appBom('6.1.9'),
                  });
                  expect(codeOf(concurrentV0)).toEqual([503, 'UPLOADS_BUSY']);
                  expect(concurrentV0.headers['retry-after']).toBe('1');
                  inFlightChecked = true;
                } catch (err) {
                  socket.destroy();
                  reject(err instanceof Error ? err : new Error(String(err)));
                  return;
                }
                socket.write(postBody);
              })();
            }
            if (received.startsWith(CONTINUE) && socketDone(received)) {
              socket.destroy();
              resolve(received);
            }
          });
          socket.on('error', (err) => {
            socket.destroy();
            reject(err);
          });
          socket.on('close', () => resolve(received));
        });

        expect(postSent).toBe(true);
        expect(inFlightChecked).toBe(true);
        expect(postText).toMatch(/^HTTP\/1\.1 100 Continue\r\n\r\nHTTP\/1\.1 200 /);
        const postJson = JSON.parse(postText.slice(postText.lastIndexOf('\r\n\r\n') + 4)) as {
          token: string;
        };
        expect(postJson.token).toMatch(UUID_PATTERN);
        expect(await versionById(postJson.token)).toMatchObject({
          projectId: projectAId,
          label: '6.1.0',
        });

        const putBody = Buffer.from(
          JSON.stringify({
            projectName: KEY_A,
            projectVersion: '6.1.1',
            bom: bomBase64(appBom('6.1.1')),
          }),
          'utf8',
        );
        let putSent = false;
        const putText = await rawExchange(
          port,
          rawHead(
            'PUT',
            '/api/v1/bom',
            [`X-Api-Key: ${orgTokenFull.token}`, 'Content-Type: application/json'],
            putBody.length,
          ),
          {
            onData: (received: string, socket: Socket) => {
              if (putSent || !received.includes(CONTINUE)) return;
              putSent = true;
              socket.write(putBody);
            },
            done: (received) => received.startsWith(CONTINUE) && socketDone(received),
          },
        );
        expect(putSent).toBe(true);
        expect(putText).toMatch(/^HTTP\/1\.1 100 Continue\r\n\r\nHTTP\/1\.1 200 /);
        const putJson = JSON.parse(putText.slice(putText.lastIndexOf('\r\n\r\n') + 4)) as {
          token: string;
        };
        expect(putJson.token).toMatch(UUID_PATTERN);
        expect(await versionById(putJson.token)).toMatchObject({
          projectId: projectAId,
          label: '6.1.1',
        });
      });
    });
  });
});
