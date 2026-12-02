import { and, asc, eq } from 'drizzle-orm';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  deliverAzureEvent,
  azureServerConfig,
  servicesUrlOf,
  AZURE_TEST_PRINCIPAL,
} from '../../../test/azure';
import {
  createFakeAzureDevOps,
  type FakeAzureDevOps,
  type FakeAzureRepository,
} from '../../../test/fake-azure-devops';
import { createFakeGitHub, type FakeGitHub } from '../../../test/fake-github';
import { githubConnection } from '../../../test/github';
import { addMember, createUser, login } from '../../../test/app';
import { createIngestHarness, type IngestHarness } from '../../../test/ingest';
import { rbacPlugins } from '../../../test/rbac';
import { PUBLIC_URL } from '../../../test/scm';
import { trustTestCa } from '../../../test/tls';
import { encryptionKey } from '../../crypto/secrets';
import { auditEvents, projects, scmConnections } from '../../db/schema';
import { decryptWebhookSecret, encryptWebhookSecret } from '../github/credentials';
import { WEBHOOK_SECRET_PATTERN } from '../github/app-auth';
import { storeNewHookPassword } from './connections';
import { azureWebhookUrl } from './url';

/*
 * Qualor's service hook subscriptions in Azure DevOps (sub-plan 5, task 7): the generated
 * password, the subscribe route and the connection Test's hook states.
 */

const COMMENT = 'ms.vss-code.git-pullrequest-comment-event';
const UPDATED = 'git.pullrequest.updated';

describe('Azure DevOps service hook subscriptions (sub-plan 5, task 7)', () => {
  let untrust: () => void;
  let h: IngestHarness;
  let http: IngestHarness;
  let fake: FakeAzureDevOps;
  let github: FakeGitHub;
  let api: FakeAzureRepository;
  let web: FakeAzureRepository;
  let docs: FakeAzureRepository;
  /** Every answer, for the check that no stored password is in an answer, audit entry or log. */
  const answers: string[] = [];

  const call = async (
    harness: IngestHarness,
    method: 'POST' | 'GET' | 'PATCH',
    url: string,
    payload?: object,
  ) => {
    const res = await harness.ctx.app.inject({
      method,
      url: `/api/v0${url}`,
      headers: harness.orgAdmin.headers,
      ...(payload === undefined ? {} : { payload }),
    });
    answers.push(res.body);
    return res;
  };
  const connect = async (harness: IngestHarness = h) => {
    const res = await call(harness, 'POST', '/scm-connections', {
      organizationId: harness.organizationId,
      provider: 'azure',
      baseUrl: servicesUrlOf(fake),
      azureAuth: 'pat',
      token: fake.pat,
    });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const mapRepository = async (
    harness: IngestHarness,
    key: string,
    connectionId: string,
    repository: FakeAzureRepository,
  ) => {
    const project = await harness.project(key);
    await harness.ctx.db
      .update(projects)
      .set({ scmConnectionId: connectionId, scmProjectRef: repository.id })
      .where(eq(projects.id, project.id));
  };
  const rowOf = async (id: string) =>
    (await h.ctx.db.select().from(scmConnections).where(eq(scmConnections.id, id)))[0]!;
  const storedPassword = async (id: string) =>
    decryptWebhookSecret(encryptionKey(h.ctx.config.secretKey), (await rowOf(id)).webhookSecretEnc);
  const rotate = async (id: string) => {
    const res = await call(h, 'POST', `/scm-connections/${id}/azure-hooks/secret`);
    expect(res.statusCode, res.body).toBe(200);
    return res.json() as { url: string | null; user: string; password: string };
  };
  const subscribe = (id: string, harness: IngestHarness = h) =>
    call(harness, 'POST', `/scm-connections/${id}/azure-hooks`);
  type Outcome = 'created' | 'replaced' | 'unchanged' | 'refused';
  const outcomes = (res: { json(): unknown }) =>
    (res.json() as { projects: { projectId: string; comment: Outcome; updated: Outcome }[] })
      .projects;
  const auditOf = async (action: string, id: string) =>
    (
      await h.ctx.db
        .select()
        .from(auditEvents)
        .where(and(eq(auditEvents.action, action), eq(auditEvents.targetId, id)))
        .orderBy(asc(auditEvents.seq))
    ).map((e) => e.details);

  beforeAll(async () => {
    untrust = trustTestCa();
    fake = await createFakeAzureDevOps({
      deployment: 'services',
      principal: AZURE_TEST_PRINCIPAL,
      repositories: [
        { name: 'api', projectName: 'Payments' },
        { name: 'web', projectName: 'Payments' },
        { name: 'docs', projectName: 'Platform' },
      ],
    });
    github = await createFakeGitHub();
    [api, web, docs] = fake.repositories as [
      FakeAzureRepository,
      FakeAzureRepository,
      FakeAzureRepository,
    ];
    h = await createIngestHarness({
      config: {
        ...azureServerConfig(fake),
        scmInternalHosts: new Set([new URL(fake.url).host, new URL(github.url).host]),
        publicUrl: PUBLIC_URL,
      },
      pluginsFor: rbacPlugins({ now: () => new Date('2027-01-01T00:00:00Z') }),
    });
    http = await createIngestHarness({
      config: { ...azureServerConfig(fake), publicUrl: 'http://qualor.example.com' },
    });
  });
  afterAll(async () => {
    await h.close();
    await http.close();
    await fake.close();
    await github.close();
    untrust();
  });
  afterEach(async () => {
    await h.ctx.db.delete(scmConnections);
    await h.ctx.db.delete(projects);
    await http.ctx.db.delete(scmConnections);
    // The fake keeps its subscriptions between tests; each test starts without any.
    (fake.subscriptions as unknown[]).length = 0;
    fake.clearRequests();
  });

  it('the secret route answers a new password once; the DTO and the audit never carry it', async () => {
    const id = await connect();
    const before = (
      await call(h, 'GET', `/scm-connections?organizationId=${h.organizationId}`)
    ).json() as { items: { azure: { webhookSecretSet: boolean; webhookUrl: string | null } }[] };
    expect(before.items[0]!.azure).toMatchObject({ webhookSecretSet: false, webhookUrl: null });

    const first = await rotate(id);
    expect(first.user).toBe('qualor');
    expect(first.url).toBe(azureWebhookUrl(PUBLIC_URL, id));
    expect(first.password).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(WEBHOOK_SECRET_PATTERN.test(first.password)).toBe(true);
    expect(await storedPassword(id)).toBe(first.password);
    expect((await rowOf(id)).webhookSecretEnc).not.toBeNull();

    const listed = await call(h, 'GET', `/scm-connections?organizationId=${h.organizationId}`);
    expect(listed.body).not.toContain(first.password);
    const connection = (listed.json() as { items: { azure: Record<string, unknown> }[] }).items[0]!;
    expect(connection.azure).toMatchObject({
      webhookSecretSet: true,
      webhookUrl: azureWebhookUrl(PUBLIC_URL, id),
    });
    expect(await auditOf('scm_connection.updated', id)).toEqual([{ changed: ['webhookSecret'] }]);
    const audit = JSON.stringify(await h.ctx.db.select().from(auditEvents));
    expect(audit).not.toContain(first.password);
    expect(h.ctx.logs.join('\n')).not.toContain(first.password);

    const second = await rotate(id);
    expect(second.password).not.toBe(first.password);
    expect(await storedPassword(id)).toBe(second.password);
  });

  it('the secret route answers url null without a public URL, and 404s for a GitHub connection', async () => {
    const noUrl = await createIngestHarness({ config: azureServerConfig(fake) });
    try {
      const other = await connect(noUrl);
      const res = await call(noUrl, 'POST', `/scm-connections/${other}/azure-hooks/secret`);
      expect(res.statusCode).toBe(200);
      expect((res.json() as { url: string | null }).url).toBeNull();
    } finally {
      await noUrl.close();
    }
    const gh = await githubConnection(h, github);
    for (const path of ['azure-hooks/secret', 'azure-hooks']) {
      expect((await call(h, 'POST', `/scm-connections/${gh}/${path}`)).statusCode).toBe(404);
    }
  });

  it('subscribes two subscriptions per Azure project of a mapped repository, with the constraints', async () => {
    const id = await connect();
    await mapRepository(h, 'hooks/api', id, api);
    await mapRepository(h, 'hooks/web', id, web);
    await mapRepository(h, 'hooks/docs', id, docs);
    const res = await subscribe(id);
    expect(res.statusCode, res.body).toBe(200);
    expect(res.body).not.toContain((await storedPassword(id))!);
    expect(outcomes(res)).toEqual(
      [api.projectId, docs.projectId]
        .sort()
        .map((projectId) => ({ projectId, comment: 'created', updated: 'created' })),
    );
    const password = (await storedPassword(id))!;
    expect(password).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(fake.subscriptions).toHaveLength(4);
    for (const s of fake.subscriptions) {
      expect(s.url).toBe(azureWebhookUrl(PUBLIC_URL, id));
      expect(s.username).toBe('qualor');
      expect(s.password).toBe(password);
      expect(s.status).toBe('enabled');
    }
    const byEvent = (event: string) => fake.subscriptions.filter((s) => s.eventType === event);
    expect(byEvent(COMMENT).map((s) => s.resourceVersion)).toEqual(['2.0', '2.0']);
    expect(byEvent(UPDATED).map((s) => s.resourceVersion)).toEqual(['1.0', '1.0']);
    const posted = fake.requests
      .filter((r) => r.method === 'POST' && r.path === '/_apis/hooks/subscriptions')
      .map((r) => JSON.parse(r.body) as Record<string, unknown>);
    expect(posted).toHaveLength(4);
    for (const body of posted) {
      expect(body).toMatchObject({
        publisherId: 'tfs',
        consumerId: 'webHooks',
        consumerActionId: 'httpRequest',
        consumerInputs: {
          url: azureWebhookUrl(PUBLIC_URL, id),
          basicAuthUsername: 'qualor',
          basicAuthPassword: password,
          resourceDetailsToSend: 'all',
          messagesToSend: 'none',
          detailedMessagesToSend: 'none',
        },
      });
      expect(Object.keys(body.publisherInputs as object)).toEqual(['projectId']);
    }
    expect(await auditOf('scm_connection.hooks_updated', id)).toEqual([{ projects: 2 }]);
    // The first call made the secret.
    expect(await auditOf('scm_connection.updated', id)).toEqual([{ changed: ['webhookSecret'] }]);
    const audit = JSON.stringify(await h.ctx.db.select().from(auditEvents));
    expect(audit).not.toContain(password);
    expect(h.ctx.logs.join('\n')).not.toContain(password);
    expect(answers.join('\n')).not.toContain(password);
  });

  it('a second call is unchanged; after a secret rotation Azure DevOps is rewritten', async () => {
    const id = await connect();
    await mapRepository(h, 'hooks/api', id, api);
    expect(outcomes(await subscribe(id))).toEqual([
      { projectId: api.projectId, comment: 'created', updated: 'created' },
    ]);
    expect(outcomes(await subscribe(id))).toEqual([
      { projectId: api.projectId, comment: 'unchanged', updated: 'unchanged' },
    ]);
    expect(fake.subscriptions).toHaveLength(2);

    const rotated = await rotate(id);
    expect(outcomes(await subscribe(id))).toEqual([
      { projectId: api.projectId, comment: 'replaced', updated: 'replaced' },
    ]);
    expect(fake.subscriptions).toHaveLength(2);
    for (const s of fake.subscriptions) expect(s.password).toBe(rotated.password);
    expect(outcomes(await subscribe(id))).toEqual([
      { projectId: api.projectId, comment: 'unchanged', updated: 'unchanged' },
    ]);
  });

  it('rewrites a subscription Azure DevOps put on probation or disabled, and one of an old version', async () => {
    const id = await connect();
    await mapRepository(h, 'hooks/api', id, api);
    await subscribe(id);
    const [comment, updated] = [COMMENT, UPDATED].map((e) =>
      fake.subscriptions.find((s) => s.eventType === e)!,
    ) as [(typeof fake.subscriptions)[number], (typeof fake.subscriptions)[number]];
    fake.setSubscriptionStatus(comment.id, 'onProbation');
    fake.setSubscriptionStatus(updated.id, 'disabledBySystem');
    expect(outcomes(await subscribe(id))).toEqual([
      { projectId: api.projectId, comment: 'replaced', updated: 'replaced' },
    ]);
    expect(fake.subscriptions.map((s) => s.status)).toEqual(['enabled', 'enabled']);
    // The same event on the old version, as an earlier Qualor or a person made it.
    (
      fake.subscriptions.find((s) => s.eventType === COMMENT) as { resourceVersion: string }
    ).resourceVersion = '1.0';
    expect(outcomes(await subscribe(id))).toEqual([
      { projectId: api.projectId, comment: 'replaced', updated: 'unchanged' },
    ]);
    expect(fake.subscriptions.find((s) => s.eventType === COMMENT)!.resourceVersion).toBe('2.0');
  });

  it('leaves the subscriptions of other targets alone', async () => {
    const id = await connect();
    await mapRepository(h, 'hooks/api', id, api);
    await subscribe(id);
    const other = await connect();
    await mapRepository(h, 'hooks/web', other, web);
    expect(outcomes(await subscribe(other))).toEqual([
      { projectId: api.projectId, comment: 'created', updated: 'created' },
    ]);
    expect(fake.subscriptions).toHaveLength(4);
    expect(outcomes(await subscribe(id))).toEqual([
      { projectId: api.projectId, comment: 'unchanged', updated: 'unchanged' },
    ]);
  });

  it('an http public URL is 409 PUBLIC_URL_NOT_HTTPS and sends nothing', async () => {
    const id = await connect(http);
    const res = await subscribe(id, http);
    expect(res.statusCode).toBe(409);
    expect(res.json()).toMatchObject({ code: 'PUBLIC_URL_NOT_HTTPS' });
    expect(fake.subscriptions).toHaveLength(0);
    // Nothing was generated either.
    const [row] = await http.ctx.db.select().from(scmConnections);
    expect(row!.webhookSecretEnc).toBeNull();
  });

  it('a project the identity cannot edit is refused; the others are still created', async () => {
    const id = await connect();
    await mapRepository(h, 'hooks/api', id, api);
    await mapRepository(h, 'hooks/docs', id, docs);
    const forbidden = {
      status: 403,
      body: { message: 'TF401027: You need the Edit subscriptions permission.' },
    };
    fake.inject('POST', /hooks\/subscriptions$/, forbidden, forbidden);
    const res = await subscribe(id);
    expect(res.statusCode, res.body).toBe(200);
    const [first, second] = [api.projectId, docs.projectId].sort();
    expect(outcomes(res)).toEqual([
      { projectId: first, comment: 'refused', updated: 'refused' },
      { projectId: second, comment: 'created', updated: 'created' },
    ]);
    expect(fake.subscriptions).toHaveLength(2);
    // A refusal leaves the next call rewriting everything it can reach.
    const again = outcomes(await subscribe(id));
    expect(again.find((p) => p.projectId === second)).toEqual({
      projectId: second,
      comment: 'replaced',
      updated: 'replaced',
    });
    expect(again.find((p) => p.projectId === first)).toEqual({
      projectId: first,
      comment: 'created',
      updated: 'created',
    });
  });

  it('a version Azure DevOps does not offer is refused', async () => {
    const id = await connect();
    await mapRepository(h, 'hooks/api', id, api);
    fake.inject('GET', /hooks\/publishers\/tfs\/eventTypes$/, {
      status: 200,
      body: {
        count: 2,
        value: [
          { id: COMMENT, supportedResourceVersions: ['1.0'] },
          { id: UPDATED, supportedResourceVersions: ['1.0'] },
        ],
      },
    });
    expect(outcomes(await subscribe(id))).toEqual([
      { projectId: api.projectId, comment: 'refused', updated: 'created' },
    ]);
  });

  it('the Test lists the hook state of each mapped project', async () => {
    const id = await connect();
    await mapRepository(h, 'hooks/api', id, api);
    await mapRepository(h, 'hooks/docs', id, docs);
    const test = async () =>
      (
        (await call(h, 'POST', `/scm-connections/${id}/test`, {})).json() as {
          ok: boolean;
          hooks: { projectId: string; state: string }[] | null;
        }
      ).hooks;
    const sorted = [api.projectId, docs.projectId].sort();
    expect(await test()).toEqual(sorted.map((projectId) => ({ projectId, state: 'missing' })));

    await subscribe(id);
    expect(await test()).toEqual(sorted.map((projectId) => ({ projectId, state: 'enabled' })));

    const ofApi = fake.subscriptions.filter((s) => s.projectId === api.projectId);
    fake.setSubscriptionStatus(ofApi[0]!.id, 'onProbation');
    const ofDocs = fake.subscriptions.filter((s) => s.projectId === docs.projectId);
    fake.setSubscriptionStatus(ofDocs[0]!.id, 'disabledByUser');
    fake.setSubscriptionStatus(ofDocs[1]!.id, 'enabled');
    const states = Object.fromEntries((await test())!.map((p) => [p.projectId, p.state]));
    expect(states).toEqual({ [api.projectId]: 'onProbation', [docs.projectId]: 'disabled' });
  });

  it('the Test reports nothing about hooks for a connection without a mapped repository', async () => {
    const id = await connect();
    const res = await call(h, 'POST', `/scm-connections/${id}/test`, {});
    expect((res.json() as { hooks: unknown }).hooks).toEqual([]);
  });

  it('a passing Test clears a credential problem but keeps a hook problem', async () => {
    const id = await connect();
    const problemOf = async () => (await rowOf(id)).problem;
    const at = '2026-11-20T10:00:00.000Z';
    await h.ctx.db
      .update(scmConnections)
      .set({ problem: { code: 'hook_probation', at } })
      .where(eq(scmConnections.id, id));
    expect((await call(h, 'POST', `/scm-connections/${id}/test`, {})).statusCode).toBe(200);
    expect(await problemOf()).toEqual({ code: 'hook_probation', at });
    await h.ctx.db
      .update(scmConnections)
      .set({ problem: { code: 'token_refused', at } })
      .where(eq(scmConnections.id, id));
    await call(h, 'POST', `/scm-connections/${id}/test`, {});
    expect(await problemOf()).toBeNull();
  });

  it('a GitHub connection answers hooks null in its Test result', async () => {
    const connection = await githubConnection(h, github);
    const res = await call(h, 'POST', `/scm-connections/${connection}/test`, {});
    expect(res.json()).toMatchObject({ ok: true, hooks: null });
    const dto = await call(h, 'GET', `/scm-connections?organizationId=${h.organizationId}`);
    const gh = (dto.json() as { items: { id: string; azure: unknown }[] }).items.find(
      (c) => c.id === connection,
    );
    expect(gh!.azure).toBeNull();
  });
  const dtoOf = async (id: string, harness: IngestHarness = h) =>
    (
      (
        await call(harness, 'GET', `/scm-connections?organizationId=${harness.organizationId}`)
      ).json() as {
        items: { id: string; azure: Record<string, unknown> }[];
      }
    ).items.find((c) => c.id === id)!.azure;
  const hooksOf = async (id: string) =>
    (
      (await call(h, 'POST', `/scm-connections/${id}/test`, {})).json() as {
        hooks: { projectId: string; state: string }[] | null;
      }
    ).hooks;

  describe('fix round 1', () => {
    it('R1: moving the address clears the hook password; the old one is refused; a subscribe makes a new one', async () => {
      const id = await connect();
      await mapRepository(h, 'hooks/api', id, api);
      await subscribe(id);
      const old = (await storedPassword(id))!;
      const delivery = (password: string) =>
        deliverAzureEvent(h.ctx.app, id, 'pr-updated', {}, { password });
      expect((await delivery(old)).statusCode).toBe(204);
      const moved = await call(h, 'PATCH', `/scm-connections/${id}`, {
        baseUrl: 'https://dev.azure.com/other-org',
        azureAuth: 'pat',
        token: fake.pat,
      });
      expect(moved.statusCode, moved.body).toBe(200);
      expect(await dtoOf(id)).toMatchObject({ webhookSecretSet: false, hooksCurrent: false });
      expect((await rowOf(id)).webhookSecretEnc).toBeNull();
      expect((await delivery(old)).statusCode).toBe(404);
      // Back at the organisation the fake serves: the next subscribe makes a new password.
      const back = await call(h, 'PATCH', `/scm-connections/${id}`, {
        baseUrl: servicesUrlOf(fake),
        azureAuth: 'pat',
        token: fake.pat,
      });
      expect(back.statusCode, back.body).toBe(200);
      expect(outcomes(await subscribe(id))).toEqual([
        { projectId: api.projectId, comment: 'replaced', updated: 'replaced' },
      ]);
      const fresh = (await storedPassword(id))!;
      expect(fresh).not.toBe(old);
      for (const sub of fake.subscriptions) expect(sub.password).toBe(fresh);
      expect(await dtoOf(id)).toMatchObject({ hooksCurrent: true });
    });

    it('R3: a move or a rotation between the pushes and the final write leaves no mark', async () => {
      for (const interference of ['move', 'rotate'] as const) {
        const id = await connect();
        await mapRepository(h, `hooks/${interference}`, id, api);
        const through = { status: 200, passThrough: true };
        const during = async () => {
          if (interference === 'rotate') {
            await h.ctx.db
              .update(scmConnections)
              .set({
                webhookSecretEnc: encryptWebhookSecret(
                  encryptionKey(h.ctx.config.secretKey),
                  'rotated-meanwhile-0123456789abcdef',
                ),
              })
              .where(eq(scmConnections.id, id));
          } else {
            await h.ctx.db
              .update(scmConnections)
              .set({ webhookSecretEnc: null, baseUrl: `${servicesUrlOf(fake)}/` })
              .where(eq(scmConnections.id, id));
          }
        };
        // A password exists, so the call writes no row until its end and the interference is not blocked.
        await rotate(id);
        fake.inject('POST', /hooks\/subscriptions$/, through, { ...through, before: during });
        const res = await subscribe(id);
        expect(res.statusCode, res.body).toBe(200);
        const stored = (await rowOf(id)).webhookSecretEnc as unknown as Record<
          string,
          unknown
        > | null;
        expect(stored?.hooksPushed, interference).toBeUndefined();
        expect((await dtoOf(id)).hooksCurrent, interference).toBe(false);
        await h.ctx.db.delete(projects);
        await h.ctx.db.delete(scmConnections);
        (fake.subscriptions as unknown[]).length = 0;
      }
    });

    it('a first password write after an address move changes nothing (sub-plan 9 carry)', async () => {
      const id = await connect();
      const key = encryptionKey(h.ctx.config.secretKey);
      // The row as the subscribe read it: no password yet.
      const read = await rowOf(id);
      expect(read.webhookSecretEnc).toBeNull();
      // A move meanwhile: another address, the password still none (nothing to clear).
      await h.ctx.db
        .update(scmConnections)
        .set({ baseUrl: 'https://dev.azure.com/moved-org' })
        .where(eq(scmConnections.id, id));
      expect(await storeNewHookPassword(h.ctx.db, key, read)).toBeNull();
      expect((await rowOf(id)).webhookSecretEnc).toBeNull();
      // The row as it is now takes the password.
      const stored = await storeNewHookPassword(h.ctx.db, key, await rowOf(id));
      expect(stored?.password).toMatch(WEBHOOK_SECRET_PATTERN);
      expect(await storedPassword(id)).toBe(stored?.password);
    });

    it('F2: hooksCurrent and stale follow the rotation and the secret key', async () => {
      const id = await connect();
      await mapRepository(h, 'hooks/api', id, api);
      expect(await dtoOf(id)).toMatchObject({ webhookSecretReadable: false, hooksCurrent: false });
      await subscribe(id);
      expect(await dtoOf(id)).toMatchObject({ webhookSecretReadable: true, hooksCurrent: true });
      expect((await hooksOf(id))![0]!.state).toBe('enabled');
      await rotate(id);
      expect(await dtoOf(id)).toMatchObject({ webhookSecretSet: true, hooksCurrent: false });
      expect((await hooksOf(id))![0]!.state).toBe('stale');
      await subscribe(id);
      expect((await hooksOf(id))![0]!.state).toBe('enabled');
      await h.ctx.db
        .update(scmConnections)
        .set({
          webhookSecretEnc: {
            ...(await rowOf(id)).webhookSecretEnc!,
            ct: Buffer.from('tampered').toString('base64'),
          },
        })
        .where(eq(scmConnections.id, id));
      expect(await dtoOf(id)).toMatchObject({ webhookSecretReadable: false, hooksCurrent: false });
    });

    it('F3: the replace sends status enabled', async () => {
      const id = await connect();
      await mapRepository(h, 'hooks/api', id, api);
      await subscribe(id);
      await rotate(id);
      fake.clearRequests();
      await subscribe(id);
      const puts = fake.requests.filter((r) => r.method === 'PUT');
      expect(puts).toHaveLength(2);
      for (const put of puts) expect(JSON.parse(put.body)).toMatchObject({ status: 'enabled' });
    });

    it('F4: two concurrent subscribe calls make one password and two subscriptions per project', async () => {
      const id = await connect();
      await mapRepository(h, 'hooks/api', id, api);
      const [a, b] = await Promise.all([subscribe(id), subscribe(id)]);
      expect([a.statusCode, b.statusCode]).toEqual([200, 200]);
      expect(fake.subscriptions).toHaveLength(2);
      const password = await storedPassword(id);
      for (const s of fake.subscriptions) expect(s.password).toBe(password);
      expect(await auditOf('scm_connection.updated', id)).toHaveLength(1);
      const seen = [a, b].map((r) => outcomes(r)[0]!.comment).sort();
      expect(seen).toEqual(['created', 'unchanged']);
    });

    it('F5: an own subscription deleted meanwhile (404 on its PUT) is created again', async () => {
      const id = await connect();
      await mapRepository(h, 'hooks/api', id, api);
      await subscribe(id);
      await rotate(id);
      fake.inject('PUT', /hooks\/subscriptions\//, {
        status: 404,
        body: { message: 'gone', typeKey: 'SubscriptionNotFoundException' },
      });
      const res = await subscribe(id);
      expect(res.statusCode, res.body).toBe(200);
      expect(outcomes(res)[0]).toMatchObject({ comment: 'created', updated: 'replaced' });
    });

    it('F5: another failure part-way is a 502, and what was written is audited', async () => {
      const id = await connect();
      await mapRepository(h, 'hooks/api', id, api);
      await mapRepository(h, 'hooks/docs', id, docs);
      const through = { status: 200, passThrough: true };
      fake.inject('POST', /hooks\/subscriptions$/, through, through, {
        status: 503,
        body: { message: 'down' },
      });
      const res = await subscribe(id);
      expect(res.statusCode, res.body).toBe(502);
      expect(res.json()).toMatchObject({ code: 'SCM_UNAVAILABLE' });
      expect(fake.subscriptions.length).toBeGreaterThanOrEqual(2);
      expect(await auditOf('scm_connection.hooks_updated', id)).toEqual([{ projects: 1 }]);
      expect((await dtoOf(id)).hooksCurrent).toBe(false);
    });

    it('F7: no public URL at all is 409, and nothing is sent', async () => {
      const noUrl = await createIngestHarness({ config: azureServerConfig(fake) });
      try {
        const other = await connect(noUrl);
        fake.clearRequests();
        const res = await subscribe(other, noUrl);
        expect(res.statusCode).toBe(409);
        expect(res.json()).toMatchObject({ code: 'PUBLIC_URL_NOT_HTTPS' });
        expect(fake.requests).toEqual([]);
      } finally {
        await noUrl.close();
      }
    });

    it('F7: an http public URL sends nothing to Azure DevOps', async () => {
      const id = await connect(http);
      fake.clearRequests();
      expect((await subscribe(id, http)).statusCode).toBe(409);
      expect(fake.requests).toEqual([]);
    });

    it('F7: a member without org.scm.manage is 403 on both routes', async () => {
      const id = await connect();
      const user = await createUser(h.ctx, { username: 'hooks-member' });
      await addMember(h.ctx, h.organizationId, user.id, 'member');
      const session = await login(h.ctx, user.username, user.password);
      for (const path of ['azure-hooks/secret', 'azure-hooks']) {
        const res = await h.ctx.app.inject({
          method: 'POST',
          url: `/api/v0/scm-connections/${id}/${path}`,
          headers: session.headers,
        });
        expect(res.statusCode).toBe(403);
      }
      expect(fake.subscriptions).toHaveLength(0);
    });

    it('F7: the Test with an unreadable subscriptions list answers hooks null', async () => {
      const id = await connect();
      await mapRepository(h, 'hooks/api', id, api);
      fake.inject('GET', /hooks\/subscriptions$/, { status: 403, body: { message: 'no' } });
      const res = await call(h, 'POST', `/scm-connections/${id}/test`, {});
      expect(res.json()).toMatchObject({ ok: true, hooks: null });
    });

    it('F7: a mapped repository the identity no longer sees is skipped', async () => {
      const id = await connect();
      await mapRepository(h, 'hooks/api', id, api);
      const project = await h.project('hooks/gone');
      await h.ctx.db
        .update(projects)
        .set({ scmConnectionId: id, scmProjectRef: 'aaaaaaaa-0000-4000-8000-000000000001' })
        .where(eq(projects.id, project.id));
      expect(outcomes(await subscribe(id))).toEqual([
        { projectId: api.projectId, comment: 'created', updated: 'created' },
      ]);
      expect(await hooksOf(id)).toEqual([{ projectId: api.projectId, state: 'enabled' }]);
    });
  });

  describe('final review', () => {
    const AT = '2026-11-20T10:00:00.000Z';
    /** `work`, or 'blocked' when it has not settled within `ms`. */
    const within = <T>(work: Promise<T>, ms = 5_000): Promise<T | 'blocked'> =>
      Promise.race([
        work,
        new Promise<'blocked'>((resolve) => setTimeout(() => resolve('blocked'), ms)),
      ]);

    it('FW1: a first subscribe holds no row or audit lock while Azure DevOps answers; a rotation waits for it', async () => {
      const id = await connect();
      await mapRepository(h, 'hooks/fw1', id, api);
      let release!: () => void;
      const gate = new Promise<void>((resolve) => (release = resolve));
      let arrived!: () => void;
      const waiting = new Promise<void>((resolve) => (arrived = resolve));
      fake.inject('GET', /hooks\/publishers\/tfs\/eventTypes$/, {
        status: 200,
        passThrough: true,
        before: async () => {
          arrived();
          await gate;
        },
      });
      const subscribing = subscribe(id);
      let rotating: Promise<unknown> | undefined;
      try {
        await waiting;
        // The call made the password, audited it and committed before it asked Azure DevOps.
        expect(await auditOf('scm_connection.updated', id)).toEqual([
          { changed: ['webhookSecret'] },
        ]);
        // A change of the same row, and another audited change, go through meanwhile.
        const patched = await within(
          call(h, 'PATCH', `/scm-connections/${id}`, { azureAuth: 'pat', token: fake.pat }),
        );
        expect(patched === 'blocked' ? patched : patched.statusCode).toBe(200);
        expect(await within(connect())).not.toBe('blocked');
        // A rotation of the same connection waits for the subscribe.
        rotating = rotate(id);
        expect(await within(rotating, 300)).toBe('blocked');
      } finally {
        release();
      }
      const res = await subscribing;
      expect(res.statusCode, res.body).toBe(200);
      expect(outcomes(res)).toEqual([
        { projectId: api.projectId, comment: 'created', updated: 'created' },
      ]);
      await rotating;
      expect(await auditOf('scm_connection.hooks_updated', id)).toEqual([{ projects: 1 }]);
      expect(await auditOf('scm_connection.updated', id)).toEqual([
        { changed: ['webhookSecret'] },
        { changed: ['token'] },
        { changed: ['webhookSecret'] },
      ]);
      // The rotation ran after the subscribe: Azure DevOps holds the older password.
      expect((await dtoOf(id)).hooksCurrent).toBe(false);
    });

    it('FW2: a delivery with the current password marks it as held by Azure DevOps; a new password clears the mark', async () => {
      const id = await connect();
      await mapRepository(h, 'hooks/fw2', id, api);
      // Subscribed by hand: the password shown, never pushed by the button.
      const { password } = await rotate(id);
      expect((await dtoOf(id)).hooksCurrent).toBe(false);
      const wrong = await deliverAzureEvent(
        h.ctx.app,
        id,
        'pr-updated',
        {},
        { password: 'not-the-password-0123456789abcdef' },
      );
      expect(wrong.statusCode).toBe(401);
      expect((await dtoOf(id)).hooksCurrent).toBe(false);
      const delivered = await deliverAzureEvent(h.ctx.app, id, 'pr-updated', {}, { password });
      expect(delivered.statusCode).toBe(204);
      await vi.waitFor(async () => expect((await dtoOf(id)).hooksCurrent).toBe(true));
      expect(await storedPassword(id)).toBe(password);
      await rotate(id);
      expect((await dtoOf(id)).hooksCurrent).toBe(false);
    });

    it('FW3, FW6: an address move clears the hook problem with the password, and its audit names the password', async () => {
      const id = await connect();
      await mapRepository(h, 'hooks/fw6', id, api);
      await subscribe(id);
      await h.ctx.db
        .update(scmConnections)
        .set({ problem: { code: 'hook_disabled', at: AT } })
        .where(eq(scmConnections.id, id));
      const moved = await call(h, 'PATCH', `/scm-connections/${id}`, {
        baseUrl: 'https://dev.azure.com/other-org',
        azureAuth: 'pat',
        token: fake.pat,
      });
      expect(moved.statusCode, moved.body).toBe(200);
      expect((await rowOf(id)).problem).toBeNull();
      expect((await auditOf('scm_connection.updated', id)).at(-1)).toEqual({
        changed: ['baseUrl', 'token', 'webhookSecret'],
      });
      // A move without a password names none, and a credential problem is not a hook problem.
      await h.ctx.db
        .update(scmConnections)
        .set({ problem: { code: 'token_refused', at: AT } })
        .where(eq(scmConnections.id, id));
      const back = await call(h, 'PATCH', `/scm-connections/${id}`, {
        baseUrl: servicesUrlOf(fake),
        azureAuth: 'pat',
        token: fake.pat,
      });
      expect(back.statusCode, back.body).toBe(200);
      expect((await auditOf('scm_connection.updated', id)).at(-1)).toEqual({
        changed: ['baseUrl', 'token'],
      });
      expect((await rowOf(id)).problem).toEqual({ code: 'token_refused', at: AT });
    });

    it('FW7: a subscribe that processed no project sets no mark', async () => {
      const id = await connect();
      const nothingMapped = await subscribe(id);
      expect(nothingMapped.statusCode, nothingMapped.body).toBe(200);
      expect(outcomes(nothingMapped)).toEqual([]);
      expect(await storedPassword(id)).not.toBeNull();
      expect((await dtoOf(id)).hooksCurrent).toBe(false);
      // A mapped repository the identity does not see: nothing processed either.
      const project = await h.project('hooks/fw7');
      await h.ctx.db
        .update(projects)
        .set({ scmConnectionId: id, scmProjectRef: 'aaaaaaaa-0000-4000-8000-000000000007' })
        .where(eq(projects.id, project.id));
      expect(outcomes(await subscribe(id))).toEqual([]);
      expect((await dtoOf(id)).hooksCurrent).toBe(false);
    });

    it('FW14: the DTO says whether the public URL is https', async () => {
      expect((await dtoOf(await connect())).publicUrlHttps).toBe(true);
      const plain = await connect(http);
      expect((await dtoOf(plain, http)).publicUrlHttps).toBe(false);
      const noUrl = await createIngestHarness({ config: azureServerConfig(fake) });
      try {
        expect((await dtoOf(await connect(noUrl), noUrl)).publicUrlHttps).toBe(false);
      } finally {
        await noUrl.close();
      }
    });

    it("FW4: the Test reads its own identity and one mapped repository's permissions, and says when it cannot", async () => {
      const id = await connect();
      const testOf = async () =>
        (await call(h, 'POST', `/scm-connections/${id}/test`, {})).json() as {
          ok: boolean;
          missingAccess: string[] | null;
        };
      const IDENTITIES = /\/_apis\/identities$/;
      const ACL = /\/_apis\/accesscontrollists\//;
      // Nothing mapped: nothing to check.
      expect(await testOf()).toMatchObject({ ok: true, missingAccess: null });
      await mapRepository(h, 'hooks/fw4', id, api);
      fake.clearRequests();
      expect(await testOf()).toMatchObject({ ok: true, missingAccess: [] });
      expect(fake.requests.filter((r) => r.path.endsWith('/_apis/identities'))).toHaveLength(1);
      expect(fake.requests.filter((r) => ACL.test(r.path))).toHaveLength(1);
      for (const [path, status] of [
        [IDENTITIES, 403],
        [IDENTITIES, 401],
        [ACL, 403],
        [ACL, 401],
      ] as const) {
        fake.inject('GET', path, { status, body: { message: 'no' } });
        expect(await testOf(), `${String(path)} ${status}`).toMatchObject({
          ok: true,
          missingAccess: ['read_permissions'],
        });
      }
      // The identities host does not know the identity itself.
      fake.inject('GET', IDENTITIES, { status: 200, body: { count: 0, value: [] } });
      expect(await testOf()).toMatchObject({ ok: true, missingAccess: ['read_permissions'] });
      // A transient failure says nothing either way.
      fake.inject('GET', IDENTITIES, { status: 503, body: {} });
      expect(await testOf()).toMatchObject({ ok: true, missingAccess: null });
    });
  });
});
