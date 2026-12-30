import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createFakeForgejo, type FakeForgejo } from '../../test/fake-forgejo';
import { forgejoTestConfig } from '../../test/forgejo';
import { createIngestHarness, type IngestHarness } from '../../test/ingest';
import { decryptSecret, encryptionKey } from '../crypto/secrets';
import { scmConnections } from '../db/schema';
import { SCM_TOKEN_AAD } from '../scm/connections';

// Assembled at run time, so the repository's own Gitleaks check finds no fake secret here.
const SECRET = ['fjhook-test-', '0123456789abcdef'].join('');

const errorPaths = (body: string): string[] =>
  (JSON.parse(body) as { errors: { path: string }[] }).errors.map((e) => e.path);

describe('Forgejo SCM connections API (docs/guide/forgejo.md)', () => {
  let h: IngestHarness;
  let fake: FakeForgejo;
  const post = (body: Record<string, unknown> = {}) =>
    h.ctx.app.inject({
      method: 'POST',
      url: '/api/v0/scm-connections',
      headers: h.orgAdmin.headers,
      payload: {
        organizationId: h.organizationId,
        provider: 'forgejo',
        baseUrl: fake.url,
        token: fake.token,
        ...body,
      },
    });
  const patch = (id: string, body: Record<string, unknown>) =>
    h.ctx.app.inject({
      method: 'PATCH',
      url: `/api/v0/scm-connections/${id}`,
      headers: h.orgAdmin.headers,
      payload: body,
    });
  const test = (id: string, body: Record<string, unknown> = {}) =>
    h.ctx.app.inject({
      method: 'POST',
      url: `/api/v0/scm-connections/${id}/test`,
      headers: h.orgAdmin.headers,
      payload: body,
    });
  const remove = (id: string) =>
    h.ctx.app.inject({
      method: 'DELETE',
      url: `/api/v0/scm-connections/${id}`,
      headers: h.orgAdmin.headers,
    });
  const created = async (body: Record<string, unknown> = {}) => {
    const res = await post(body);
    expect(res.statusCode, res.body).toBe(201);
    return res.json() as { id: string } & Record<string, unknown>;
  };
  const rowOf = async (id: string) => {
    const [row] = await h.ctx.db.select().from(scmConnections).where(eq(scmConnections.id, id));
    return row!;
  };
  const key = () => encryptionKey(h.ctx.config.secretKey);

  beforeAll(async () => {
    fake = await createFakeForgejo();
    fake.addRepository('acme/payments');
    fake.addRepository('acme/readonly', { push: false });
    h = await createIngestHarness({ config: forgejoTestConfig(fake) });
  });
  afterAll(async () => {
    await h.close();
    await fake.close();
  });

  it('stores the token encrypted and never returns or logs it', async () => {
    const connection = await created();
    expect(connection).toEqual({
      id: expect.any(String),
      organizationId: h.organizationId,
      provider: 'forgejo',
      baseUrl: fake.url,
      createdAt: expect.any(String),
      github: null,
      gitlab: null,
      azure: null,
      forgejo: { webhookSecretSet: false, webhookSecretReadable: false },
      // CI setup and fix pull requests are not offered on Forgejo yet.
      ciSetup: { available: false, reason: expect.any(String), missing: [] },
      fixMrsAllowed: false,
      problem: null,
    });
    const row = await rowOf(connection.id);
    expect(JSON.stringify(row)).not.toContain(fake.token);
    expect(decryptSecret(key(), row.tokenEnc, SCM_TOKEN_AAD)).toBe(fake.token);
    expect(row).toMatchObject({ provider: 'forgejo', appId: null, azureAuth: null });
    const list = await h.ctx.app.inject({
      method: 'GET',
      url: `/api/v0/scm-connections?organizationId=${h.organizationId}`,
      headers: h.orgAdmin.headers,
    });
    expect(list.body).not.toContain(fake.token);
    expect(h.ctx.logs.join('\n')).not.toContain(fake.token);
    await remove(connection.id);
  });

  it('has no webhook secret yet: it is a 422 on create and change, with or without a value', async () => {
    for (const value of [SECRET, null]) {
      const res = await post({ webhookSecret: value });
      expect([res.statusCode, errorPaths(res.body)]).toEqual([422, ['body.webhookSecret']]);
      expect(res.body).toContain('Not a field of a Forgejo connection');
      expect(res.body).not.toContain(SECRET);
    }
    const connection = await created();
    for (const value of [SECRET, null]) {
      const res = await patch(connection.id, { webhookSecret: value });
      expect([res.statusCode, errorPaths(res.body)]).toEqual([422, ['body.webhookSecret']]);
      expect(res.body).toContain('Not a field of a Forgejo connection');
    }
    expect((await rowOf(connection.id)).webhookSecretEnc).toBeNull();
    await remove(connection.id);
  });

  it('refuses the fields of other providers with a 422 that names each', async () => {
    const foreign = {
      appId: '123456',
      privateKey: 'pem',
      webhookSecret: SECRET,
      ciSetupAllowed: true,
      fixMrsAllowed: true,
    };
    for (const [field, value] of Object.entries(foreign)) {
      const res = await post({ [field]: value });
      expect([res.statusCode, errorPaths(res.body)], field).toEqual([422, [`body.${field}`]]);
    }
    const connection = await created();
    for (const [field, value] of Object.entries(foreign)) {
      const res = await patch(connection.id, { [field]: value });
      expect([res.statusCode, errorPaths(res.body)], field).toEqual([422, [`body.${field}`]]);
    }
    const azure = await patch(connection.id, { azureAuth: 'pat' });
    expect(azure.statusCode).toBe(422);
    await remove(connection.id);
  });

  it('wants the web address, not the API root, and the token again when the address moves', async () => {
    const root = await post({ baseUrl: `${fake.url}/api/v1` });
    expect([root.statusCode, errorPaths(root.body)]).toEqual([422, ['body.baseUrl']]);
    expect(root.body).toContain('without /api/v1');
    const noToken = await post({ token: undefined });
    expect([noToken.statusCode, errorPaths(noToken.body)]).toEqual([422, ['body.token']]);
    const connection = await created();
    const moved = await patch(connection.id, { baseUrl: `${fake.url}/forgejo` });
    expect([moved.statusCode, errorPaths(moved.body)]).toEqual([422, ['body.token']]);
    const again = await patch(connection.id, { baseUrl: `${fake.url}/forgejo`, token: fake.token });
    expect(again.statusCode, again.body).toBe(200);
    expect(again.json().baseUrl).toBe(`${fake.url}/forgejo`);
    await remove(connection.id);
  });

  it('maps a project to owner/repo and refuses another shape', async () => {
    const connection = await created();
    const project = await h.project('forgejo/mapped');
    const map = (ref: string) =>
      h.ctx.app.inject({
        method: 'PATCH',
        url: `/api/v0/projects/${project.id}`,
        headers: h.orgAdmin.headers,
        payload: { scmConnectionId: connection.id, scmProjectRef: ref },
      });
    const ok = await map('acme/payments');
    expect(ok.statusCode, ok.body).toBe(200);
    expect(ok.json()).toMatchObject({ scmProjectRef: 'acme/payments' });
    for (const bad of ['acme', '7', 'acme/payments/api', '../x', 'acme/x?y']) {
      const res = await map(bad);
      expect([res.statusCode, errorPaths(res.body)], bad).toEqual([422, ['body.scmProjectRef']]);
    }
    await remove(connection.id);
  });

  it('tests the token, and a repository with the right to write to it', async () => {
    const connection = await created();
    const user = await test(connection.id);
    expect(user.json()).toMatchObject({
      ok: true,
      user: { username: 'qualor-bot' },
      project: null,
      problem: null,
      hooks: null,
    });
    const repo = await test(connection.id, { projectRef: 'acme/payments' });
    expect(repo.json()).toMatchObject({
      ok: true,
      project: { pathWithNamespace: 'acme/payments' },
    });
    const readOnly = await test(connection.id, { projectRef: 'acme/readonly' });
    expect(readOnly.json()).toMatchObject({
      ok: false,
      problem: { code: 'permission_missing' },
    });
    const missing = await test(connection.id, { projectRef: 'acme/absent' });
    expect(missing.json()).toMatchObject({ ok: false, problem: { code: 'not_found' } });
    const shape = await test(connection.id, { projectRef: 'acme' });
    expect([shape.statusCode, errorPaths(shape.body)]).toEqual([422, ['body.projectRef']]);
    await remove(connection.id);
  });

  it('reports a refused token without echoing it', async () => {
    const connection = await created({ token: 'wrong-token-value' });
    const res = await test(connection.id);
    expect(res.json()).toMatchObject({ ok: false, problem: { code: 'token_refused' } });
    expect(res.body).not.toContain('wrong-token-value');
    await remove(connection.id);
  });
});
