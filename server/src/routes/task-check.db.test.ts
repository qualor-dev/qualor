import { asc, eq } from 'drizzle-orm';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { addMember, createUser, login, type Session } from '../../test/app';
import { createFakeJira, type FakeJira } from '../../test/fake-jira';
import { createIngestHarness, type IngestHarness } from '../../test/ingest';
import { connectJira, jiraTestConfig, mapJira } from '../../test/jira';
import { rbacPlugins } from '../../test/rbac';
import { trustTestCa } from '../../test/tls';
import { encryptionKey, encryptSecret } from '../crypto/secrets';
import { auditEvents, scmConnections } from '../db/schema';
import {
  DEFAULT_AUTO_FIX,
  DEFAULT_LLM_SETTINGS,
  readLlmSettings,
  writeLlmSettings,
  type StoredProvider,
} from '../llm/settings';
import { DEFAULT_REVIEW, reviewSettingsOf } from '../review/settings';
import { SCM_TOKEN_AAD } from '../scm/connections';
import { taskCheckNotice } from '../taskcheck/settings';

const NOW = new Date('2027-01-01T00:00:00Z');

const PROVIDER: StoredProvider = {
  kind: 'openai',
  baseUrl: 'https://llm.example/v1',
  model: 'fake-model',
  strongModel: null,
  fastModel: null,
  auth: 'bearer',
  jsonMode: 'json_object',
  maxTokensField: 'max_tokens',
  temperature: null,
  api: 'chat_completions',
  workspaceId: null,
  timeoutSeconds: 5,
  contextWindowTokens: null,
  apiKeyEnc: null,
};
const SHOWN = { host: 'llm.example', model: 'fake-model' };
const QUAL = { id: '10000', key: 'QUAL' };

describe('Task check settings, the Jira project picker and the audit (TC-3)', () => {
  let h: IngestHarness;
  let fake: FakeJira;
  let member: Session;
  let untrust: () => void;
  let org: string;

  const call = (
    method: 'GET' | 'PUT',
    url: string,
    payload?: object,
    headers: Record<string, string> = h.orgAdmin.headers,
  ) =>
    h.ctx.app.inject({
      method,
      url: `/api/v0/organizations/${org}/ai/review${url}`,
      headers,
      ...(payload === undefined ? {} : { payload }),
    });
  const getReview = (headers?: Record<string, string>) => call('GET', '', undefined, headers);
  const putTaskCheck = (payload: object, headers?: Record<string, string>) =>
    call('PUT', '/task-check', payload, headers);
  const onBody = (over: object = {}) => ({
    enabled: true,
    jiraProjects: [],
    acknowledgeDataSharing: SHOWN,
    ...over,
  });
  const events = () =>
    h.ctx.db
      .select()
      .from(auditEvents)
      .where(eq(auditEvents.action, 'organization.task_check_changed'))
      .orderBy(asc(auditEvents.seq));
  /** The stored settings: AI review on with a consent for the provider, unless `reviewOn` is false. */
  const configure = async (reviewOn = true) => {
    await writeLlmSettings(h.ctx.db, {
      ...DEFAULT_LLM_SETTINGS,
      provider: PROVIDER,
      organizations: {
        [org]: {
          enabled: true,
          features: { explain: true, triage: false, fix: false },
          excludedProjectIds: [],
          autoFix: { ...DEFAULT_AUTO_FIX },
          autoFixDisabledProjectIds: [],
          review: { ...DEFAULT_REVIEW, projectIds: [] },
        },
      },
    });
    if (!reviewOn) return;
    const res = await h.ctx.app.inject({
      method: 'PUT',
      url: `/api/v0/organizations/${org}/ai/review`,
      headers: h.orgAdmin.headers,
      payload: {
        enabled: true,
        scope: 'all',
        projectIds: [],
        budgets: { ...DEFAULT_REVIEW.budgets },
        acknowledgeDataSharing: SHOWN,
      },
    });
    expect(res.statusCode, res.body).toBe(200);
  };

  beforeAll(async () => {
    untrust = trustTestCa();
    fake = await createFakeJira({ deployment: 'data_center' });
    fake.addProject({ id: '10000', key: 'QUAL', name: 'Qualor findings' });
    h = await createIngestHarness({
      config: jiraTestConfig(fake),
      pluginsFor: rbacPlugins({ now: () => NOW }),
    });
    org = h.organizationId;
    const user = await createUser(h.ctx, { username: 'tc-member' });
    await addMember(h.ctx, org, user.id, 'member');
    member = await login(h.ctx, user.username, user.password);
  });
  afterAll(async () => {
    await h.close();
    await fake.close();
    untrust();
  });
  beforeEach(async () => {
    await configure();
  });
  afterEach(() => {
    fake.clearRequests();
  });

  it('GET answers Task check off by default, with the notice for the configured provider', async () => {
    const res = await getReview();
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json().taskCheck).toEqual({
      enabled: false,
      active: false,
      consent: null,
      consentCurrent: false,
      notice: taskCheckNotice({
        host: 'llm.example',
        models: ['fake-model'],
        sources: [],
        organizationName: 'Default',
      }),
      jiraProjects: null,
      sources: [{ kind: 'jira', state: 'not_connected', site: null }],
    });
  });

  it('GET names the ready sources in the notice: the SCM providers, then Jira', async () => {
    const key = encryptionKey(h.ctx.config.secretKey);
    const inserted = await h.ctx.db
      .insert(scmConnections)
      .values(
        (['azure', 'github', 'gitlab'] as const).map((provider) => ({
          organizationId: org,
          provider,
          baseUrl: `https://${provider}.example.com`,
          tokenEnc: encryptSecret(key, 'x', SCM_TOKEN_AAD),
          ...(provider === 'azure' ? { azureAuth: 'pat' as const } : {}),
          ...(provider === 'github' ? { appId: '1' } : {}),
        })),
      )
      .returning({ id: scmConnections.id });
    try {
      await connectJira(h, fake);
      const answer = (await getReview()).json().taskCheck;
      expect(answer.sources).toEqual([
        { kind: 'github', state: 'ready', site: null },
        { kind: 'gitlab', state: 'ready', site: null },
        { kind: 'azure', state: 'ready', site: null },
        { kind: 'jira', state: 'ready', site: new URL(fake.url).host },
      ]);
      expect(answer.notice).toBe(
        taskCheckNotice({
          host: 'llm.example',
          models: ['fake-model'],
          sources: ['GitHub', 'GitLab', 'Azure DevOps', 'Jira'],
          organizationName: 'Default',
        }),
      );
    } finally {
      for (const row of inserted) {
        await h.ctx.db.delete(scmConnections).where(eq(scmConnections.id, row.id));
      }
      const res = await h.ctx.app.inject({
        method: 'DELETE',
        url: `/api/v0/organizations/${org}/jira`,
        headers: h.orgAdmin.headers,
      });
      expect(res.statusCode, res.body).toBe(204);
    }
  });

  it('PUT switches Task check on with the acknowledgement, stores the consent and records organization.task_check_changed', async () => {
    const before = (await events()).length;
    const res = await putTaskCheck(onBody());
    expect(res.statusCode, res.body).toBe(200);
    const taskCheck = res.json().taskCheck;
    expect(taskCheck).toMatchObject({
      enabled: true,
      active: true,
      consentCurrent: true,
      consent: { providerHost: 'llm.example', model: 'fake-model' },
      jiraProjects: [],
    });
    expect(Object.keys(taskCheck.consent).sort()).toEqual([
      'at',
      'model',
      'providerHost',
      'userId',
    ]);
    const stored = reviewSettingsOf(await readLlmSettings(h.ctx.db), org).taskCheck;
    expect(stored.consent).toMatchObject({
      providerUrl: 'https://llm.example/v1',
      providerHost: 'llm.example',
      model: 'fake-model',
      models: ['fake-model'],
    });
    const recorded = await events();
    expect(recorded).toHaveLength(before + 1);
    expect(recorded.at(-1)).toMatchObject({
      targetType: 'organization',
      targetId: org,
      details: {
        enabled: true,
        consentGiven: true,
        providerHost: 'llm.example',
        model: 'fake-model',
        jiraProjects: [],
      },
    });
  });

  it('PUT without an acknowledgement answers 409 TASK_CHECK_CONSENT_REQUIRED, and with another host 409 TASK_CHECK_PROVIDER_CHANGED', async () => {
    const before = (await events()).length;
    const missing = await putTaskCheck({ enabled: true, jiraProjects: [] });
    expect(missing.statusCode).toBe(409);
    expect(missing.json()).toMatchObject({ code: 'TASK_CHECK_CONSENT_REQUIRED' });
    const other = await putTaskCheck(
      onBody({ acknowledgeDataSharing: { host: 'other.example', model: 'fake-model' } }),
    );
    expect(other.statusCode).toBe(409);
    expect(other.json()).toMatchObject({ code: 'TASK_CHECK_PROVIDER_CHANGED' });
    expect((await getReview()).json().taskCheck.enabled).toBe(false);
    expect(await events()).toHaveLength(before);
  });

  it('PUT enabled while AI review is off answers 422 TASK_CHECK_NEEDS_REVIEW, before any provider or consent check', async () => {
    await configure(false);
    const withAck = await putTaskCheck(onBody());
    expect(withAck.statusCode).toBe(422);
    expect(withAck.json()).toMatchObject({ code: 'TASK_CHECK_NEEDS_REVIEW' });
    const without = await putTaskCheck({ enabled: true, jiraProjects: null });
    expect(without.statusCode).toBe(422);
    expect(without.json()).toMatchObject({ code: 'TASK_CHECK_NEEDS_REVIEW' });
  });

  it('PUT enabled false while AI review is off switches a paused Task check off, keeping its consent and Jira list', async () => {
    expect((await putTaskCheck(onBody({ jiraProjects: [QUAL] }))).statusCode).toBe(200);
    const { consent } = reviewSettingsOf(await readLlmSettings(h.ctx.db), org).taskCheck;
    expect(consent).not.toBeNull();
    const reviewOff = await h.ctx.app.inject({
      method: 'PUT',
      url: `/api/v0/organizations/${org}/ai/review`,
      headers: h.orgAdmin.headers,
      payload: {
        enabled: false,
        scope: 'all',
        projectIds: [],
        budgets: { ...DEFAULT_REVIEW.budgets },
      },
    });
    expect(reviewOff.statusCode, reviewOff.body).toBe(200);
    // Paused: still enabled, not active.
    expect(reviewOff.json().taskCheck).toMatchObject({ enabled: true, active: false });
    const off = await putTaskCheck({ enabled: false, jiraProjects: [QUAL] });
    expect(off.statusCode, off.body).toBe(200);
    expect(off.json().taskCheck).toMatchObject({
      enabled: false,
      active: false,
      jiraProjects: [QUAL],
    });
    expect(reviewSettingsOf(await readLlmSettings(h.ctx.db), org).taskCheck).toEqual({
      enabled: false,
      consent,
      jiraProjects: [QUAL],
    });
  });

  it('PUT stores the Jira projects once per id and audits their keys', async () => {
    const before = (await events()).length;
    const res = await putTaskCheck(
      onBody({
        jiraProjects: [QUAL, { id: '10001', key: 'OPS' }, { id: '10000', key: 'DUP' }],
      }),
    );
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json().taskCheck.jiraProjects).toEqual([QUAL, { id: '10001', key: 'OPS' }]);
    const recorded = await events();
    expect(recorded).toHaveLength(before + 1);
    expect(recorded.at(-1)?.details).toMatchObject({ jiraProjects: ['QUAL', 'OPS'] });
    // Without a consent given again: only the list changed.
    const again = await putTaskCheck(
      onBody({ jiraProjects: [QUAL], acknowledgeDataSharing: undefined }),
    );
    expect(again.statusCode, again.body).toBe(200);
    expect((await events()).at(-1)?.details).toMatchObject({
      consentGiven: false,
      jiraProjects: ['QUAL'],
    });
  });

  it('a PUT of AI review keeps the Task check settings', async () => {
    expect((await putTaskCheck(onBody({ jiraProjects: [QUAL] }))).statusCode).toBe(200);
    const res = await h.ctx.app.inject({
      method: 'PUT',
      url: `/api/v0/organizations/${org}/ai/review`,
      headers: h.orgAdmin.headers,
      payload: {
        enabled: true,
        scope: 'all',
        projectIds: [],
        budgets: { ...DEFAULT_REVIEW.budgets, tokensPerDay: 1_234_567 },
      },
    });
    expect(res.statusCode, res.body).toBe(200);
    const taskCheck = (await getReview()).json().taskCheck;
    expect(taskCheck).toMatchObject({ enabled: true, active: true, jiraProjects: [QUAL] });
    expect(res.json().taskCheck).toMatchObject({ enabled: true, jiraProjects: [QUAL] });
  });

  it('a provider change outdates the Task check consent: consentCurrent and active become false', async () => {
    expect((await putTaskCheck(onBody())).statusCode).toBe(200);
    await writeLlmSettings(h.ctx.db, {
      ...(await readLlmSettings(h.ctx.db)),
      provider: { ...PROVIDER, model: 'newer-model' },
    });
    const taskCheck = (await getReview()).json().taskCheck;
    expect(taskCheck).toMatchObject({ enabled: true, consentCurrent: false, active: false });
    const confirm = await putTaskCheck(onBody({ acknowledgeDataSharing: undefined }));
    expect(confirm.statusCode).toBe(409);
    expect(confirm.json()).toMatchObject({ code: 'TASK_CHECK_CONSENT_REQUIRED' });
  });

  it('an organisation disabled for AI after both consents keeps Task check enabled but not active', async () => {
    expect((await putTaskCheck(onBody())).statusCode).toBe(200);
    const stored = await readLlmSettings(h.ctx.db);
    await writeLlmSettings(h.ctx.db, {
      ...stored,
      organizations: {
        ...stored.organizations,
        [org]: { ...stored.organizations[org]!, enabled: false },
      },
    });
    const answer = (await getReview()).json();
    expect(answer.available).toBe(false);
    expect(answer.taskCheck).toMatchObject({ enabled: true, consentCurrent: true, active: false });
  });

  it('a member without org.ai.manage gets 403 on the GET, the PUT and the picker', async () => {
    for (const [method, url, payload] of [
      ['GET', '', undefined],
      ['PUT', '/task-check', onBody()],
      ['GET', '/jira-projects', undefined],
    ] as const) {
      const res = await call(method, url, payload, member.headers);
      expect(res.statusCode, `${method} ${url}`).toBe(403);
      expect(res.json()).toMatchObject({ code: 'FORBIDDEN' });
    }
  });

  describe('the Jira project picker', () => {
    it('answers 409 JIRA_NOT_CONNECTED without a connection', async () => {
      const res = await call('GET', '/jira-projects');
      expect(res.statusCode).toBe(409);
      expect(res.json()).toMatchObject({ code: 'JIRA_NOT_CONNECTED' });
    });

    it('answers items and the mapped projects with a connection', async () => {
      fake.addProject({ id: '10002', key: 'ABC', name: 'Alphabet' });
      await connectJira(h, fake);
      try {
        const one = await h.project('TC-ONE');
        const two = await h.project('TC-TWO');
        await mapJira(h, one.id);
        await mapJira(h, two.id, { jiraProject: { id: '10002', key: 'ABC', name: 'Alphabet' } });
        const res = await call('GET', '/jira-projects?query=QUAL');
        expect(res.statusCode, res.body).toBe(200);
        expect(res.json()).toEqual({
          items: [{ id: '10000', key: 'QUAL', name: 'Qualor findings' }],
          mapped: [
            { id: '10002', key: 'ABC', name: 'Alphabet' },
            { id: '10000', key: 'QUAL', name: 'Qualor findings' },
          ],
        });
        // The same Jira project mapped twice is listed once.
        const three = await h.project('TC-THREE');
        await mapJira(h, three.id);
        const again = await call('GET', '/jira-projects?query=ABC');
        expect(again.json().mapped).toHaveLength(2);
        expect(again.json().items.map((p: { key: string }) => p.key)).toEqual(['ABC']);
      } finally {
        await h.ctx.app.inject({
          method: 'DELETE',
          url: `/api/v0/organizations/${org}/jira`,
          headers: h.orgAdmin.headers,
        });
      }
    });

    it('lists a Jira project once when two Qualor projects stored different names for it', async () => {
      fake.addProject({ id: '10003', key: 'DEF', name: 'Delta' });
      await connectJira(h, fake);
      try {
        const four = await h.project('TC-FOUR');
        const five = await h.project('TC-FIVE');
        await mapJira(h, four.id, { jiraProject: { id: '10003', key: 'DEF', name: 'Delta' } });
        // Saved later, once the project was renamed in Jira: the latest mapping names it.
        await mapJira(h, five.id, { jiraProject: { id: '10003', key: 'DEF', name: 'Delta Ops' } });
        const res = await call('GET', '/jira-projects?query=DEF');
        expect(res.statusCode, res.body).toBe(200);
        expect(res.json().mapped).toEqual([{ id: '10003', key: 'DEF', name: 'Delta Ops' }]);
      } finally {
        await h.ctx.app.inject({
          method: 'DELETE',
          url: `/api/v0/organizations/${org}/jira`,
          headers: h.orgAdmin.headers,
        });
      }
    });
  });

  it('a PUT that changes nothing records no audit event', async () => {
    expect((await putTaskCheck(onBody({ jiraProjects: [QUAL] }))).statusCode).toBe(200);
    const before = (await events()).length;
    const same = await putTaskCheck(onBody({ jiraProjects: [QUAL] }));
    expect(same.statusCode, same.body).toBe(200);
    expect(await events()).toHaveLength(before);
    const off = await putTaskCheck({ enabled: false, jiraProjects: [QUAL] });
    expect(off.statusCode, off.body).toBe(200);
    expect(off.json().taskCheck).toMatchObject({ enabled: false, active: false });
    expect(await events()).toHaveLength(before + 1);
  });
});
