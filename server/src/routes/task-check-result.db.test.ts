import { GUARD_ENGINE, hex32, type SnapshotLine } from '@qualor/shared';
import { and, eq, sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { addMember, createUser, login, type Session } from '../../test/app';
import { createFakeGitLab, type FakeGitLab } from '../../test/fake-gitlab';
import { createFakeLlm, type FakeLlm } from '../../test/fake-llm';
import { createIngestHarness, type IngestHarness, type IngestProject } from '../../test/ingest';
import { engine, file, finding } from '../../test/reports';
import { storeTestSnapshot, switchReviewOn } from '../../test/review';
import { rbacPlugins } from '../../test/rbac';
import { mappedProject, mergeRequestReport, PUBLIC_URL } from '../../test/scm';
import { first } from '../db/rows';
import {
  auditEvents,
  branches,
  issues,
  jobs,
  organizations,
  reviewSnapshots,
  rules,
  taskChecks,
} from '../db/schema';
import { reviewRunKey } from '../scm/queue';
import { parseInternalHosts } from '../scm/url';
import { TASK_CHECK_QUEUE } from '../taskcheck/runs';
import type { StoredRequirements, StoredRow, StoredSources } from '../taskcheck/stored';
import { TASK_CHECK_AGAIN_PER_HOUR } from '../taskcheck/result';

const GITLAB_PROJECT = 731;
const HEAD = 'a'.repeat(40);
const revision = (n: number) => String(n % 10).repeat(40);

const CHANGE: SnapshotLine[] = [
  {
    type: 'change',
    path: 'src/cart.ts',
    oldPath: null,
    status: 'added',
    patch: '@@ -0,0 +1,1 @@\n+export const total = 1;\n',
    since: null,
  },
  { type: 'file', path: 'src/cart.ts', text: 'export const total = 1;\n' },
];

const SOURCES: StoredSources = {
  subject: 'tasks',
  tasks: [
    {
      source: 'gitlab',
      key: '#1',
      title: 'Cart total',
      url: 'https://gitlab.example/acme/cart/-/issues/1',
      sha256: 'a'.repeat(64),
      cut: false,
      edited: true,
    },
    {
      source: 'jira',
      key: 'QUAL-2',
      title: 'Odd link',
      url: 'javascript:alert(1)',
      sha256: 'b'.repeat(64),
      cut: true,
      edited: false,
    },
  ],
  notRead: [{ source: 'jira', key: 'QUAL-3', reason: 'restricted' }],
  problems: [{ source: 'gitlab', reason: 'timeout' }],
  description: null,
  jira: true,
};
const REQUIREMENTS: StoredRequirements = {
  items: [
    { id: 'r1', task: '#1', text: 'The total adds every item', quote: 'adds every item' },
    { id: 'r2', task: '#1', text: 'The total skips nothing', quote: 'skips nothing' },
    { id: 'r4', task: '#1', text: 'A fourth thing', quote: 'fourth' },
  ],
  more: true,
  dropped: 1,
  nextId: 5,
};
const code = (coverage: 'covered' | 'uncovered' | 'partly' | 'unknown') => ({
  path: 'src/cart.ts',
  startLine: 1,
  endLine: 1,
  inChange: true,
  coverage,
  uncovered: coverage === 'covered' ? [] : ([[1, 1]] as [number, number][]),
  excerpt: { startLine: 1, lines: ['export const total = 1;'] },
});
const ROWS: StoredRow[] = [
  {
    id: 'r1',
    status: 'tested',
    claim: { status: 'tested', code: [], tests: [], reason: null },
    code: [code('covered')],
    tests: [{ path: 'src/cart.test.ts', name: 'adds', line: 3 }],
    notes: [],
    reason: 'The loop adds every item.',
  },
  {
    id: 'r2',
    status: 'done_no_test',
    claim: { status: 'done_no_test', code: [], tests: [], reason: null },
    code: [code('unknown'), code('partly')],
    tests: [],
    notes: ['test_not_found'],
    reason: null,
  },
  {
    id: 'r4',
    status: 'cant_check',
    claim: { status: 'cant_check', code: [], tests: [], reason: null },
    code: [],
    tests: [],
    notes: [],
    reason: 'Not visible in code.',
  },
];

describe('Task check REST: read a check and Check again (TC-5 Task 4)', () => {
  let llm: FakeLlm;
  let gitlab: FakeGitLab;
  let h: IngestHarness;
  let p: IngestProject;
  let maintainer: Session;
  let viewer: Session;
  let outsider: Session;
  let iid = 100;

  const reviewOn = () =>
    switchReviewOn(h.ctx.db, {
      secretKey: h.ctx.config.secretKey,
      fake: llm,
      organizationId: h.organizationId,
      userId: h.ctx.adminId,
      taskCheck: true,
    });
  const switchOff = () =>
    h.ctx.db.execute(
      sql`UPDATE instance_settings
             SET value = jsonb_set(value, ${`{organizations,${h.organizationId},review,taskCheck,enabled}`}::text[], 'false')
           WHERE key = 'llm'`,
    );
  /** A merge request's analysis, ingested while Task check is on: its check waits for a snapshot. */
  const analysisOf = async (extra: Parameters<typeof mergeRequestReport>[2] = {}) => {
    iid += 1;
    const analysisId = await p.ingestOk(
      mergeRequestReport(iid, revision(iid), {
        projectKey: p.key,
        gitlab: { projectId: String(GITLAB_PROJECT) },
        ...extra,
      }),
    );
    const [branch] = await h.ctx.db
      .select({ id: branches.id })
      .from(branches)
      .where(eq(branches.lastAnalysisId, analysisId));
    return { analysisId, branchId: branch!.id, mr: iid };
  };
  const snapshotOf = (analysisId: string, mr: number) =>
    storeTestSnapshot(h.ctx.db, analysisId, CHANGE, {
      mergeRequest: { id: String(mr), title: 'A change', description: null },
    });
  /** Gives the analysis' check these columns. */
  const setCheck = (analysisId: string, values: Partial<typeof taskChecks.$inferInsert>) =>
    h.ctx.db.update(taskChecks).set(values).where(eq(taskChecks.analysisId, analysisId));
  const getCheck = (analysisId: string, headers: Record<string, string> = h.orgAdmin.headers) =>
    h.ctx.app.inject({ method: 'GET', url: `/api/v0/analyses/${analysisId}/task-check`, headers });
  const pressEvents = (branchId: string) =>
    h.ctx.db
      .select()
      .from(auditEvents)
      .where(
        and(eq(auditEvents.action, 'ai.task_check_requested'), eq(auditEvents.targetId, branchId)),
      );
  const again = (branchId: string, session: Session = maintainer) =>
    h.ctx.app.inject({
      method: 'POST',
      url: `/api/v0/branches/${branchId}/task-check`,
      headers: session.headers,
      payload: {},
    });

  beforeAll(async () => {
    llm = await createFakeLlm();
    gitlab = await createFakeGitLab();
    h = await createIngestHarness({
      config: {
        publicUrl: PUBLIC_URL,
        scmInternalHosts: parseInternalHosts(new URL(gitlab.url).host),
        llmInternalHosts: parseInternalHosts(llm.host),
      },
      pluginsFor: rbacPlugins({ now: () => new Date('2027-01-01T00:00:00Z') }),
    });
    gitlab.addProject({ id: GITLAB_PROJECT, path: 'acme/cart' });
    p = await mappedProject(h, gitlab, 'task-result/p', GITLAB_PROJECT);
    const member = await createUser(h.ctx, { username: 'tr-maintainer' });
    await addMember(h.ctx, h.organizationId, member.id, 'member');
    maintainer = await login(h.ctx, member.username, member.password);
    const reader = await createUser(h.ctx, { username: 'tr-viewer' });
    await addMember(h.ctx, h.organizationId, reader.id, 'viewer');
    viewer = await login(h.ctx, reader.username, reader.password);
    const otherOrg = first(
      await h.ctx.db.insert(organizations).values({ key: 'other-org', name: 'Other' }).returning(),
    ).id;
    const stranger = await createUser(h.ctx, { username: 'tr-outsider' });
    await addMember(h.ctx, otherOrg, stranger.id, 'admin');
    outsider = await login(h.ctx, stranger.username, stranger.password);
  });
  afterAll(async () => {
    await h.close();
    await gitlab.close();
    await llm.close();
  });
  beforeEach(reviewOn);

  it('a done check reads back with its rows, measured facts and counts', async () => {
    const guard = (ruleId: string) =>
      finding({
        engineId: GUARD_ENGINE,
        ruleId,
        severity: 'medium',
        path: 'src/a.ts',
        line: 3,
        message: 'This change removes a test.',
        lineHash: hex32(`guard:${ruleId}\u0000t`),
        contextHash: hex32(`guard:${ruleId}\u0000t`),
      });
    const { analysisId, branchId } = await analysisOf({
      engines: [
        engine(GUARD_ENGINE, [
          { id: 'test-removed', defaultSeverity: 'medium', quality: 'maintainability' },
          { id: 'assertions-removed', defaultSeverity: 'medium', quality: 'maintainability' },
        ]),
      ],
      files: [file('src/a.ts', { newLines: [[1, 5]] })],
      findings: [guard('test-removed'), guard('assertions-removed')],
    });
    // A guard issue a person accepted is not an open one.
    const [accepted] = await h.ctx.db
      .select({ id: issues.id })
      .from(issues)
      .innerJoin(rules, eq(rules.id, issues.ruleId))
      .where(and(eq(issues.branchId, branchId), eq(rules.key, 'guard:assertions-removed')));
    const moved = await h.ctx.app.inject({
      method: 'POST',
      url: `/api/v0/issues/${accepted!.id}/transition`,
      headers: h.orgAdmin.headers,
      payload: { to: 'wont_fix', comment: 'intended' },
    });
    expect(moved.statusCode, moved.body).toBe(200);
    const finished = new Date('2026-12-07T10:00:00Z');
    await setCheck(analysisId, {
      status: 'done',
      headSha: HEAD,
      requestedBy: 'alice',
      finishedAt: finished,
      sources: SOURCES,
      requirements: REQUIREMENTS,
      rows: ROWS,
      outside: [{ path: 'src/other.ts', text: 'Also changed' }],
      coverageKnown: true,
    });
    const res = await getCheck(analysisId, maintainer.headers);
    expect(res.statusCode, res.body).toBe(200);
    const body = res.json();
    expect(body).toMatchObject({
      status: 'done',
      reason: null,
      detail: null,
      analysisId,
      branchId,
      commit: HEAD,
      finishedAt: finished.toISOString(),
      requestedBy: 'alice',
      subject: 'tasks',
      moreRequirements: true,
      outside: [{ path: 'src/other.ts', text: 'Also changed' }],
      counts: {
        requirements: 3,
        tested: 1,
        doneNoTest: 1,
        partlyDone: 0,
        notFound: 0,
        cantCheck: 1,
      },
      coverageKnown: true,
      jira: true,
      testProtection: { openIssues: 1 },
      canCheckAgain: true,
      adminHint: false,
      provider: 'gitlab',
    });
    expect(body.notRead).toEqual([{ source: 'jira', key: 'QUAL-3', reason: 'restricted' }]);
    expect(body.problems).toEqual([{ source: 'gitlab', reason: 'timeout' }]);
    expect(
      body.rows.map((r: { id: string; text: string; quote: string }) => [r.id, r.text, r.quote]),
    ).toEqual([
      ['r1', 'The total adds every item', 'adds every item'],
      ['r2', 'The total skips nothing', 'skips nothing'],
      ['r4', 'A fourth thing', 'fourth'],
    ]);
    expect(body.rows.map((r: { measured: unknown }) => r.measured)).toEqual([
      { testFound: true, coverage: 'covered' },
      { testFound: false, coverage: 'partly' },
      { testFound: null, coverage: null },
    ]);
    expect(body.rows[0]).toMatchObject({
      status: 'tested',
      code: ROWS[0]!.code,
      tests: [{ path: 'src/cart.test.ts', name: 'adds', line: 3 }],
      notes: [],
      reason: 'The loop adds every item.',
    });
    expect(body.rows[1].notes).toEqual(['test_not_found']);
    expect(res.headers['retry-after']).toBeUndefined();
  });

  it('a task URL that is not http or https is dropped from the answer', async () => {
    const { analysisId } = await analysisOf();
    await setCheck(analysisId, {
      status: 'done',
      headSha: HEAD,
      sources: SOURCES,
      requirements: REQUIREMENTS,
      rows: ROWS,
    });
    const { tasks } = (await getCheck(analysisId)).json();
    expect(tasks).toEqual([
      {
        source: 'gitlab',
        key: '#1',
        title: 'Cart total',
        url: 'https://gitlab.example/acme/cart/-/issues/1',
        edited: true,
        cut: false,
      },
      { source: 'jira', key: 'QUAL-2', title: 'Odd link', url: null, edited: false, cut: true },
    ]);
  });

  it('no row while Task check is off: off, and adminHint only for an organisation admin', async () => {
    await switchOff();
    const { analysisId } = await analysisOf();
    const admin = (await getCheck(analysisId, h.orgAdmin.headers)).json();
    expect(admin).toMatchObject({
      status: 'off',
      reason: 'task_check_off',
      adminHint: true,
      canCheckAgain: false,
      rows: [],
      tasks: [],
      subject: null,
      commit: null,
    });
    const member = (await getCheck(analysisId, maintainer.headers)).json();
    expect(member).toMatchObject({ status: 'off', reason: 'task_check_off', adminHint: false });
    expect(member.canCheckAgain).toBe(false);
  });

  it('no row after the consent lapsed: off, and adminHint only for an organisation admin', async () => {
    await h.ctx.db.execute(
      sql`UPDATE instance_settings
             SET value = jsonb_set(value, ${`{organizations,${h.organizationId},review,taskCheck,consent}`}::text[], 'null')
           WHERE key = 'llm'`,
    );
    const { analysisId } = await analysisOf();
    const admin = (await getCheck(analysisId, h.orgAdmin.headers)).json();
    expect(admin).toMatchObject({ status: 'off', reason: 'task_check_consent', adminHint: true });
    const member = (await getCheck(analysisId, maintainer.headers)).json();
    expect(member).toMatchObject({ status: 'off', reason: 'task_check_consent', adminHint: false });
  });

  it('no row while Task check is on: none, and canCheckAgain for a maintainer', async () => {
    const { analysisId } = await analysisOf();
    await h.ctx.db.delete(taskChecks).where(eq(taskChecks.analysisId, analysisId));
    const res = await getCheck(analysisId, maintainer.headers);
    expect(res.json()).toMatchObject({
      status: 'none',
      reason: null,
      adminHint: false,
      canCheckAgain: true,
      rows: [],
      counts: { requirements: 0 },
    });
  });

  it('a project without a connection answers provider null', async () => {
    const bare = await h.project('task-result/bare');
    iid += 1;
    const analysisId = await bare.ingestOk(
      mergeRequestReport(iid, revision(iid), { projectKey: bare.key }),
    );
    const res = await getCheck(analysisId);
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toMatchObject({ provider: null });
  });

  it('a waiting check answers pending with retry-after', async () => {
    const { analysisId } = await analysisOf();
    await setCheck(analysisId, { status: 'waiting' });
    const res = await getCheck(analysisId);
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ status: 'pending', reason: null });
    expect(res.headers['retry-after']).toBe('5');
  });

  it('a superseded check reads as no check, with no retry-after', async () => {
    const { analysisId } = await analysisOf();
    await setCheck(analysisId, {
      status: 'superseded',
      requestedBy: 'alice',
      finishedAt: new Date('2026-12-07T10:00:00Z'),
    });
    const none = await getCheck(analysisId);
    expect(none.json()).toMatchObject({
      status: 'none',
      reason: null,
      finishedAt: null,
      requestedBy: null,
      rows: [],
      tasks: [],
    });
    expect(none.headers['retry-after']).toBeUndefined();
    await switchOff();
    const off = await getCheck(analysisId);
    expect(off.json()).toMatchObject({ status: 'off', reason: 'task_check_off', adminHint: true });
    expect(off.headers['retry-after']).toBeUndefined();
  });

  it('a skipped check keeps its reason and detail, and a stored check shows after Task check went off', async () => {
    const { analysisId } = await analysisOf();
    await setCheck(analysisId, {
      status: 'skipped',
      reason: 'budget_spent',
      detail: 'share_too_small',
    });
    await switchOff();
    expect((await getCheck(analysisId)).json()).toMatchObject({
      status: 'skipped',
      reason: 'budget_spent',
      detail: 'share_too_small',
      adminHint: false,
    });
  });

  it('Check again: 202, then 409 while it runs, and 429 on the seventh press in an hour', async () => {
    const { analysisId, branchId, mr } = await analysisOf();
    await snapshotOf(analysisId, mr);
    await setCheck(analysisId, { status: 'done', headSha: HEAD });
    const first202 = await again(branchId);
    expect(first202.statusCode, first202.body).toBe(202);
    expect(first202.json()).toMatchObject({
      status: 'pending',
      analysisId,
      branchId,
      requestedBy: 'tr-maintainer',
    });
    const running = await again(branchId);
    expect([running.statusCode, running.json().code]).toEqual([409, 'TASK_CHECK_RUNNING']);
    expect(running.json().title).toBe('Task check is already running for this merge request.');
    for (let press = 3; press <= TASK_CHECK_AGAIN_PER_HOUR; press++) {
      expect((await again(branchId)).statusCode).toBe(409);
    }
    const seventh = await again(branchId);
    expect([seventh.statusCode, seventh.json().code]).toEqual([429, 'RATE_LIMITED']);
    expect(Number(seventh.headers['retry-after'])).toBeGreaterThan(0);
    // The allowance is the merge request's: another one is not affected.
    const other = await analysisOf();
    expect((await again(other.branchId)).statusCode).toBe(409);
  });

  it('a 202 press records one ai.task_check_requested; a refused press records none', async () => {
    const { analysisId, branchId, mr } = await analysisOf();
    await snapshotOf(analysisId, mr);
    await setCheck(analysisId, { status: 'done', headSha: HEAD });
    expect((await again(branchId, viewer)).statusCode).toBe(403);
    expect(await pressEvents(branchId)).toHaveLength(0);
    const queued = await again(branchId);
    expect(queued.statusCode, queued.body).toBe(202);
    const [check] = await h.ctx.db
      .select({ id: taskChecks.id })
      .from(taskChecks)
      .where(eq(taskChecks.analysisId, analysisId));
    const recorded = await pressEvents(branchId);
    expect(recorded).toHaveLength(1);
    expect(recorded[0]).toMatchObject({
      action: 'ai.task_check_requested',
      actorType: 'user',
      actorUsername: 'tr-maintainer',
      projectId: p.id,
      targetType: 'branch',
      targetId: branchId,
      details: { checkId: check!.id, analysisId },
    });
    // The 409 while it runs and the 429 beyond the allowance record nothing.
    for (let n = 2; n <= TASK_CHECK_AGAIN_PER_HOUR + 1; n++) await again(branchId);
    expect(await pressEvents(branchId)).toHaveLength(1);
  });

  it('presses spelt in lower and upper case share one allowance and the stored id', async () => {
    const { analysisId, branchId, mr } = await analysisOf();
    await snapshotOf(analysisId, mr);
    await setCheck(analysisId, { status: 'done', headSha: HEAD });
    const spelt = (press: number) => (press % 2 === 0 ? branchId : branchId.toUpperCase());
    // The first press is upper-case: the one that queues the job.
    const press = (n: number) =>
      h.ctx.app.inject({
        method: 'POST',
        url: `/api/v0/branches/${spelt(n + 1)}/task-check`,
        headers: maintainer.headers,
        payload: {},
      });
    const queued = await press(0);
    expect(queued.statusCode, queued.body).toBe(202);
    expect(queued.json().branchId).toBe(branchId);
    const jobKeys = await h.ctx.db
      .select({ key: jobs.concurrencyKey })
      .from(jobs)
      .where(eq(jobs.queue, TASK_CHECK_QUEUE));
    expect(jobKeys.at(-1)?.key).toBe(reviewRunKey(branchId));
    for (let n = 1; n < TASK_CHECK_AGAIN_PER_HOUR; n++) {
      expect((await press(n)).statusCode).toBe(409);
    }
    const seventh = await press(TASK_CHECK_AGAIN_PER_HOUR);
    expect([seventh.statusCode, seventh.json().code]).toEqual([429, 'RATE_LIMITED']);
  });

  it('a viewer may read the check and may not press Check again', async () => {
    const { analysisId, branchId, mr } = await analysisOf();
    await snapshotOf(analysisId, mr);
    await setCheck(analysisId, { status: 'done', headSha: HEAD });
    const read = await getCheck(analysisId, viewer.headers);
    expect(read.statusCode).toBe(200);
    expect(read.json().canCheckAgain).toBe(false);
    // Refused calls do not use the allowance: more than the limit of them, then a maintainer's press.
    for (let press = 0; press <= TASK_CHECK_AGAIN_PER_HOUR; press++) {
      const refused = await again(branchId, viewer);
      expect([refused.statusCode, refused.json().code]).toEqual([403, 'FORBIDDEN']);
    }
    const unauthenticated = await h.ctx.app.inject({
      method: 'POST',
      url: `/api/v0/branches/${branchId}/task-check`,
      payload: {},
    });
    expect(unauthenticated.statusCode).toBe(401);
    expect((await again(branchId)).statusCode).toBe(202);
  });

  it('Check again after the snapshot is gone answers 409 TASK_CHECK_NO_SNAPSHOT', async () => {
    const { analysisId, branchId, mr } = await analysisOf();
    await snapshotOf(analysisId, mr);
    await setCheck(analysisId, { status: 'done', headSha: HEAD });
    await h.ctx.db.delete(reviewSnapshots).where(eq(reviewSnapshots.analysisId, analysisId));
    const res = await again(branchId);
    expect([res.statusCode, res.json().code]).toEqual([409, 'TASK_CHECK_NO_SNAPSHOT']);
    expect(res.json().title).toBe(
      'The code of this merge request is no longer stored. Push again to check it.',
    );
  });

  it('Check again while Task check is off answers 409 TASK_CHECK_OFF', async () => {
    const { branchId } = await analysisOf();
    await switchOff();
    const res = await again(branchId);
    expect([res.statusCode, res.json().code]).toEqual([409, 'TASK_CHECK_OFF']);
  });

  it("an analysis of another organisation's project is a 404", async () => {
    const { analysisId, branchId } = await analysisOf();
    const read = await getCheck(analysisId, outsider.headers);
    expect([read.statusCode, read.json().code]).toEqual([404, 'NOT_FOUND']);
    const press = await again(branchId, outsider);
    expect(press.statusCode).toBe(404);
  });
});
