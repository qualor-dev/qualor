import { eq, sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createFakeLlm, type FakeLlm } from '../../test/fake-llm';
import { createIngestHarness, type IngestHarness, type IngestProject } from '../../test/ingest';
import { mainBranchId, seedIssue, seedRule } from '../../test/issues';
import { switchReviewOn } from '../../test/review';
import { first } from '../db/rows';
import {
  analyses,
  branches,
  issues,
  taskChecks,
  type TaskCheckFailureReason,
  type TaskCheckSkipReason,
  type TaskCheckStatus,
} from '../db/schema';
import { DEFAULT_LLM_SETTINGS, readLlmSettings, writeLlmSettings } from '../llm/settings';
import { collectTelemetry, type TelemetryPayloadV3 } from './collect';
import { installationId } from './installation-id';
import { collectTaskCheckUsage, collectTestProtectionUsage } from './task-check';

const OLD = sql`now() - interval '31 days'`;

describe('telemetry: Task check and test protection (0.19)', () => {
  let fake: FakeLlm;
  let h: IngestHarness;
  let p: IngestProject;
  let n = 0;

  const collect = async (): Promise<TelemetryPayloadV3> => {
    const payload = await collectTelemetry({
      db: h.ctx.db,
      edition: { edition: () => 'community' },
      installationId: await installationId(h.ctx.db),
      database: 'external',
      env: {},
      dockerEnvExists: false,
    });
    if (payload.schema !== 3) throw new Error(`a report of schema ${payload.schema}`);
    return payload;
  };

  beforeAll(async () => {
    fake = await createFakeLlm();
    h = await createIngestHarness();
    p = await h.project('secret-team/secret-project');
  });
  afterAll(async () => {
    await h.close();
    await fake.close();
  });
  beforeEach(async () => {
    await h.ctx.db.delete(taskChecks);
    await h.ctx.db.delete(issues);
    await writeLlmSettings(h.ctx.db, DEFAULT_LLM_SETTINGS);
  });

  const check = async (
    status: TaskCheckStatus,
    over: Partial<typeof taskChecks.$inferInsert> = {},
    finishedAt: ReturnType<typeof sql> | null = sql`now()`,
  ) => {
    n += 1;
    const branchId = first(
      await h.ctx.db
        .insert(branches)
        .values({ projectId: p.id, kind: 'merge_request', name: `mr-${n}` })
        .returning(),
    ).id;
    const analysisId = first(
      await h.ctx.db.insert(analyses).values({ projectId: p.id }).returning(),
    ).id;
    let reason: TaskCheckSkipReason | TaskCheckFailureReason | null = null;
    if (status === 'skipped') reason = 'draft';
    if (status === 'failed') reason = 'internal';
    await h.ctx.db.insert(taskChecks).values({
      projectId: p.id,
      branchId,
      analysisId,
      status,
      reason,
      finishedAt,
      ...over,
    });
  };
  const sourcesOf = (source: string, key = 'ABC-1') => ({
    subject: 'tasks',
    tasks: [
      {
        source,
        key,
        title: 'A title',
        url: 'https://x.test/1',
        sha256: 'a',
        cut: false,
        edited: false,
      },
    ],
    notRead: [],
    problems: [],
    description: null,
    jira: false,
  });

  it('counts checks by end, subjects, rows and Check again over 30 days', async () => {
    const [org] = await h.ctx.db
      .execute<{ id: string }>(sql`SELECT id FROM organizations`)
      .then((r) => r.rows);
    await switchReviewOn(h.ctx.db, {
      secretKey: h.ctx.config.secretKey,
      fake,
      organizationId: org!.id,
      userId: h.ctx.adminId,
      taskCheck: true,
    });
    const done = (source: string, over: Partial<typeof taskChecks.$inferInsert> = {}) =>
      check('done', {
        sources: sourcesOf(source),
        tested: 2,
        doneNoTest: 1,
        notFound: 1,
        ...over,
      });
    await done('github');
    await done('github');
    await done('gitlab', { requestedBy: 'someone', partlyDone: 3, cantCheck: 1 });
    await done('jira');
    await done('azure');
    await check('done', {
      sources: { ...sourcesOf('github'), subject: 'description', tasks: [] },
      tested: 1,
    });
    await check('skipped');
    await check('failed');
    await check('failed');
    await check('superseded', { requestedBy: 'someone else' });
    // Outside the window, not ended, or never finished: none of them counts.
    await check('done', { sources: sourcesOf('github'), tested: 9 }, OLD);
    await check('waiting', {}, null);
    await check('running', {}, null);

    expect(await collectTaskCheckUsage(h.ctx.db, await readLlmSettings(h.ctx.db))).toEqual({
      organizations: 1,
      checks30d: { done: 6, skipped: 1, failed: 2, superseded: 1 },
      subjects30d: { github: 2, gitlab: 1, azure: 1, jira: 1, description: 1 },
      rows30d: { tested: 11, doneNoTest: 5, partlyDone: 3, notFound: 5, cantCheck: 1 },
      checkAgain30d: 2,
    });
  });

  it('counts an organisation only while Task check is on and its consent is current', async () => {
    const [org] = await h.ctx.db
      .execute<{ id: string }>(sql`SELECT id FROM organizations`)
      .then((r) => r.rows);
    const on = {
      secretKey: h.ctx.config.secretKey,
      fake,
      organizationId: org!.id,
      userId: h.ctx.adminId,
    };
    const count = async () =>
      (await collectTaskCheckUsage(h.ctx.db, await readLlmSettings(h.ctx.db))).organizations;
    expect(await count()).toBe(0);
    await switchReviewOn(h.ctx.db, on);
    expect(await count()).toBe(0);
    await switchReviewOn(h.ctx.db, { ...on, taskCheck: true });
    expect(await count()).toBe(1);
    // AI review off: Task check cannot run, so the organisation is not counted (V29).
    const current = await readLlmSettings(h.ctx.db);
    const organization = current.organizations[org!.id]!;
    await writeLlmSettings(h.ctx.db, {
      ...current,
      organizations: {
        [org!.id]: { ...organization, review: { ...organization.review, enabled: false } },
      },
    });
    expect(await count()).toBe(0);
    await switchReviewOn(h.ctx.db, { ...on, taskCheck: true });
    expect(await count()).toBe(1);
    const read = await readLlmSettings(h.ctx.db);
    const provider = read.provider!;
    await writeLlmSettings(h.ctx.db, {
      ...read,
      provider: { ...provider, model: 'another-model' },
    });
    expect(await count()).toBe(0);
  });

  it('counts guard findings by rule and the accepted ones', async () => {
    const branchId = await mainBranchId(h.ctx.db, p.id);
    const rule = (id: string) => seedRule(h.ctx.db, { key: `guard:${id}`, engineId: 'guard' });
    const seed = async (
      ruleId: string,
      status: 'open' | 'wont_fix' | 'false_positive' | 'resolved' = 'open',
      over: { firstSeen?: ReturnType<typeof sql>; resolved?: ReturnType<typeof sql> } = {},
    ) => {
      const id = await seedIssue(h.ctx.db, { projectId: p.id, branchId, ruleId, status });
      await h.ctx.db
        .update(issues)
        .set({
          ...(over.firstSeen === undefined ? {} : { firstSeenAt: over.firstSeen }),
          resolvedAt: over.resolved ?? (status === 'open' ? null : sql`now()`),
        })
        .where(eq(issues.id, id));
    };
    const skipped = await rule('test-skipped');
    const suppression = await rule('suppression-added');
    const config = await rule('analysis-config-changed');
    await seed(skipped);
    await seed(skipped, 'wont_fix');
    await seed(skipped, 'open', { firstSeen: OLD });
    await seed(suppression, 'false_positive');
    await seed(suppression, 'false_positive', { resolved: OLD });
    await seed(suppression, 'resolved');
    await seed(config);
    // Another engine's accepted issue is not a guard finding.
    await seed(await seedRule(h.ctx.db, { key: 'eslint:no-var' }), 'wont_fix');

    expect(await collectTestProtectionUsage(h.ctx.db)).toEqual({
      findings30d: {
        testRemoved: 0,
        testSkipped: 2,
        assertionsRemoved: 0,
        suppressionAdded: 3,
        analysisConfigChanged: 1,
      },
      accepted30d: 2,
    });
  });

  it("the payload never carries a task's key, title, requirement or path", async () => {
    await check('done', {
      requestedBy: 'canary-user',
      detail: null,
      sources: {
        ...sourcesOf('github', 'CANARY-1'),
        tasks: [
          {
            source: 'github',
            key: 'CANARY-1',
            title: 'Canary title',
            url: 'https://canary.test/CANARY-1',
            sha256: 'a',
            cut: false,
            edited: false,
          },
        ],
      },
      requirements: {
        items: [
          { id: 'r1', task: 'CANARY-1', text: 'canary requirement', quote: 'canary requirement' },
        ],
        more: false,
        dropped: 0,
        nextId: 2,
      },
      rows: [
        {
          id: 'r1',
          status: 'tested',
          claim: { status: 'tested', code: [], tests: [], reason: 'canary requirement' },
          code: [{ path: 'src/canary.ts', startLine: 1, endLine: 2 }],
          tests: [{ path: 'src/canary.test.ts', name: 'canary requirement', line: 1 }],
          notes: [],
          reason: 'canary requirement',
        },
      ],
      outside: [{ path: 'src/canary.ts', text: 'canary requirement' }],
      tested: 1,
    });
    const payload = await collect();
    expect(payload.taskCheck?.subjects30d.github).toBe(1);
    expect(payload.taskCheck?.checkAgain30d).toBe(1);
    const json = JSON.stringify(payload);
    for (const canary of [
      'CANARY-1',
      'Canary title',
      'canary requirement',
      'src/canary.ts',
      'canary-user',
      'canary',
    ]) {
      expect(json).not.toContain(canary);
    }
  });
});
