import type { SnapshotLine } from '@qualor/shared';
import { and, eq, sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  createFakeGitLab,
  type FakeClosingIssue,
  type FakeGitLab,
  type FakeMergeRequest,
} from '../../test/fake-gitlab';
import { createFakeLlm, openAiAnswer, type FakeLlm, type LlmResponder } from '../../test/fake-llm';
import { createIngestHarness, type IngestHarness, type IngestProject } from '../../test/ingest';
import {
  REVIEW_CALL_USAGE,
  reviewResponder,
  reviewRoleOf,
  storeTestSnapshot,
  switchReviewOn,
  taskCheckRoleOf,
  type ReviewScript,
} from '../../test/review';
import {
  decorationDeps,
  mappedProject,
  mergeRequestReport,
  PUBLIC_URL,
  silentLogger,
} from '../../test/scm';
import { first } from '../db/rows';
import { jobs, reviewRuns, reviewSnapshots, taskChecks } from '../db/schema';
import { createLlmRuntime } from '../llm/job';
import { excludedPathMatcher, readLlmSettings } from '../llm/settings';
import { runUntilIdle } from '../queue/worker';
import {
  analyzerFindings,
  buildReviewContext,
  priorAiFindings,
  type ContextShape,
} from '../review/context';
import { reviewHandlers, type ReviewJobDeps } from '../review/job';
import { MaskedFiles } from '../review/masked-files';
import { Masker } from '../review/masker';
import { REVIEW_OUTPUT_TOKENS, reviewFits, reviewLimits } from '../review/pipeline';
import { endRun, type RunEnd } from '../review/run-ends';
import { AI_REVIEW_QUEUE } from '../review/runs';
import { DEFAULT_REVIEW_BUDGETS, type ReviewBudgets } from '../review/settings';
import { openSnapshotReader } from '../review/snapshot-reader';
import { newToolPolicy } from '../review/tool-conversation';
import { reviewUsageToday, taskCheckAllowance } from '../review/usage';
import { SCM_QUEUE } from '../scm/queue';
import { parseInternalHosts } from '../scm/url';
import type * as Context from './context';
import type * as Runs from './runs';

/** How many times the step built a check's own context, which it still does. */
const contexts = vi.hoisted(() => ({ built: 0 }));
vi.mock('./context', async (importOriginal) => {
  const actual = await importOriginal<typeof Context>();
  return {
    ...actual,
    checkContext: (...args: Parameters<typeof actual.checkContext>) => {
      contexts.built += 1;
      return actual.checkContext(...args);
    },
  };
});
/**
 * The checks whose end queued their analysis's decoration, by id: a later decoration of the
 * branch, such as the run's end's, takes the queued one's place, so the queue alone cannot tell.
 */
const decorated = vi.hoisted(() => [] as string[]);
vi.mock('./runs', async (importOriginal) => {
  const actual = await importOriginal<typeof Runs>();
  return {
    ...actual,
    decorateCheck: (...args: Parameters<typeof actual.decorateCheck>) => {
      decorated.push(args[1].id);
      return actual.decorateCheck(...args);
    },
  };
});

const GITLAB_PROJECT = 720;
/** The head and base of `storeTestSnapshot`'s header. */
const HEAD = 'a'.repeat(40);
const BASE = 'b'.repeat(40);
const revision = (n: number) => String(n % 10).repeat(40);

/** The patch of a file the merge request adds, of these lines. */
const addedPatch = (lines: readonly string[]): string =>
  `@@ -0,0 +1,${lines.length} @@\n${lines.map((line) => `+${line}`).join('\n')}\n`;

const CART_LINES = [
  'export function total(items: number[]): number {',
  '  let sum = 0;',
  '  for (const item of items) sum += item;',
  '  return sum;',
  '}',
];
/** A merge request that adds one small file: a trivial review, which one reviewer and the judge read. */
const CHANGE: SnapshotLine[] = [
  {
    type: 'change',
    path: 'src/cart.ts',
    oldPath: null,
    status: 'added',
    patch: addedPatch(CART_LINES),
    since: null,
  },
  { type: 'file', path: 'src/cart.ts', text: `${CART_LINES.join('\n')}\n` },
];

/** The issue each merge request closes: the task its check reads. */
const ISSUE: Extract<FakeClosingIssue, { kind: 'gitlab' }> = {
  kind: 'gitlab',
  iid: 1,
  projectId: GITLAB_PROJECT,
  title: 'Cart total',
  description: 'The cart total adds every item.',
};
/** The listing of the task's one requirement, quoted from the task. */
const listing = (quote: string) =>
  JSON.stringify({ requirements: [{ text: 'The total adds every item', quote }] });
/** The trace of requirement `id`: done, in the added file, with no test. */
const tracing = (id: string) =>
  JSON.stringify({
    rows: [
      {
        id,
        status: 'done_no_test',
        code: [{ path: 'src/cart.ts', startLine: 1, endLine: 5 }],
        tests: [],
        reason: 'The loop adds every item.',
      },
    ],
    outside: [],
  });
const LISTED = listing('The cart total adds every item.');
const TRACED = tracing('r1');
/** The check's two answers; the reviewers find nothing. */
const CHECKED: ReviewScript = { 'task-requirements': LISTED, 'task-trace': TRACED };
const NOT_AN_ANSWER = 'This is not the JSON that was asked for.';

/**
 * An answer, `text`, that waits to be let go: `reached` is settled when the call arrives at the
 * provider, and `release` lets it answer.
 */
const held = (text: string) => {
  let arrived!: () => void;
  let free!: () => void;
  const reached = new Promise<void>((resolve) => {
    arrived = resolve;
  });
  const freed = new Promise<void>((resolve) => {
    free = resolve;
  });
  return {
    reached,
    release: free,
    answer: async () => {
      arrived();
      await freed;
      return text;
    },
  };
};

describe('the task check in the ai-review job (TC-4 Task 8)', () => {
  let llm: FakeLlm;
  let gitlab: FakeGitLab;
  let h: IngestHarness;
  let p: IngestProject;
  let iid = 0;
  /** Every line the job logged. */
  const logged: unknown[][] = [];
  const logger = {
    info: (...args: unknown[]) => void logged.push(['info', ...args]),
    warn: (...args: unknown[]) => void logged.push(['warn', ...args]),
    error: (...args: unknown[]) => void logged.push(['error', ...args]),
  };

  /** AI review on, and Task check on unless `taskCheck` is false, with these budgets and excluded paths. */
  const reviewOn = (
    o: { taskCheck?: boolean; budgets?: Partial<ReviewBudgets>; excludePaths?: string[] } = {},
  ) =>
    switchReviewOn(h.ctx.db, {
      secretKey: h.ctx.config.secretKey,
      fake: llm,
      organizationId: h.organizationId,
      userId: h.ctx.adminId,
      taskCheck: o.taskCheck ?? true,
      ...(o.budgets === undefined ? {} : { budgets: o.budgets }),
      ...(o.excludePaths === undefined ? {} : { over: { excludePaths: o.excludePaths } }),
    });
  /**
   * The organisation switches AI review off (and Task check with it), or only Task check;
   * everything else stays as it is.
   */
  const switchOff = (what: 'review' | 'taskCheck') => {
    const path = what === 'review' ? 'review,enabled' : 'review,taskCheck,enabled';
    return h.ctx.db.execute(
      sql`UPDATE instance_settings
             SET value = jsonb_set(value, ${`{organizations,${h.organizationId},${path}}`}::text[], 'false')
           WHERE key = 'llm'`,
    );
  };
  /** A merge request of its own that closes ISSUE: open, and no draft, unless `over` says so. */
  const mergeRequest = (over: Partial<FakeMergeRequest> = {}): number => {
    iid += 1;
    gitlab.addMergeRequest(GITLAB_PROJECT, {
      iid,
      title: 'Add the cart total',
      description: 'Closes #1.',
      closesIssues: [ISSUE],
      state: 'opened',
      sourceBranch: `feature/${iid}`,
      targetBranch: 'main',
      headSha: HEAD,
      baseSha: BASE,
      startSha: BASE,
      diffs: [],
      ...over,
    });
    return iid;
  };
  /** The merge request's analysis, ingested: its run, and its check, wait for a snapshot. */
  const analysisOf = (mr: number, n = 1) =>
    p.ingestOk(
      mergeRequestReport(mr, revision(n), {
        projectKey: p.key,
        gitlab: { projectId: String(GITLAB_PROJECT) },
        analysisDate: `2026-10-0${n}T10:00:00Z`,
      }),
    );
  const snapshotOf = (analysisId: string, mr: number) =>
    storeTestSnapshot(h.ctx.db, analysisId, CHANGE, {
      mergeRequest: { id: String(mr), title: 'Add the cart total', description: null },
    });
  const runOf = async (analysisId: string) =>
    first(await h.ctx.db.select().from(reviewRuns).where(eq(reviewRuns.analysisId, analysisId)));
  const checksOf = (analysisId: string) =>
    h.ctx.db.select().from(taskChecks).where(eq(taskChecks.analysisId, analysisId));
  const checkOf = async (analysisId: string) => first(await checksOf(analysisId));
  const jobDeps = (over: Partial<ReviewJobDeps> = {}): ReviewJobDeps => ({
    db: h.ctx.db,
    config: h.ctx.config,
    logger,
    llmCircuit: createLlmRuntime().circuit,
    scm: decorationDeps(h).scm,
    scmRuntime: decorationDeps(h).runtime,
    jira: { secretKey: h.ctx.config.secretKey, internalHosts: h.ctx.config.jiraInternalHosts },
    shutdown: new AbortController().signal,
    ...over,
  });
  /** Runs the `ai-review` jobs that are due, as its worker does. */
  const runReviews = (over: Partial<ReviewJobDeps> = {}) =>
    runUntilIdle(h.ctx.db, reviewHandlers(jobDeps(over)), silentLogger);
  /** The run's queued job is due now (as if its deadline had come). */
  const dueNow = (runId: string) =>
    h.ctx.db
      .update(jobs)
      .set({ runAt: sql`now()` })
      .where(and(eq(jobs.queue, AI_REVIEW_QUEUE), sql`${jobs.payload} ->> 'runId' = ${runId}`));
  /** The run of the analysis ends at its deadline, with no snapshot: its check ends with it (R4). */
  const deadlinePassed = async (analysisId: string) => {
    const run = await runOf(analysisId);
    await dueNow(run.id);
    const late = new Date(run.deadlineAt.getTime() + 1_000);
    expect(await runReviews({ now: () => late })).toBe(1);
    expect(await runOf(analysisId)).toMatchObject({ status: 'skipped', reason: 'no_snapshot' });
    expect(await checkOf(analysisId)).toMatchObject({ status: 'skipped', reason: 'no_snapshot' });
    return run;
  };
  /** The decorations queued for the analysis. */
  const decorationsOf = (analysisId: string) =>
    h.ctx.db
      .select({ id: jobs.id })
      .from(jobs)
      .where(
        and(
          eq(jobs.queue, SCM_QUEUE),
          eq(jobs.status, 'queued'),
          sql`${jobs.payload} ->> 'analysisId' = ${analysisId}`,
        ),
      );
  /** The lines the step logged for the check's end, once it ended the check itself. */
  const endsLogged = (checkId: string) =>
    logged.filter(
      ([, fields, message]) =>
        message === 'Task check ended' && (fields as { checkId?: unknown }).checkId === checkId,
    );
  /** Forgets the decorations ingestion queued, so that only the job's are left to see. */
  const forgetDecorations = () => h.ctx.db.delete(jobs).where(eq(jobs.queue, SCM_QUEUE));
  /** The role of each call the provider received, from the `from`-th on. */
  const rolesFrom = (from: number) =>
    llm.requests.slice(from).map((request) => reviewRoleOf(request) ?? taskCheckRoleOf(request));
  /** One answer of `script` for each of the `calls` the provider is to receive. */
  const answering = (calls: number, script: ReviewScript) =>
    llm.enqueue(...Array.from({ length: calls }, () => reviewResponder(script)));
  /** An answer of `text`, whatever the call, that reports these tokens. */
  const costly =
    (text: string, usage: { input: number; output: number }): LlmResponder =>
    () => ({
      status: 200,
      body: openAiAnswer(text, {
        usage: { prompt_tokens: usage.input, completion_tokens: usage.output },
      }),
    });
  /**
   * The least Tokens per review that the analysis' change fits, as the review job asks it: the
   * shape of the context it builds of the snapshot, the analyzer's and the prior findings, and the
   * excluded paths, and `reviewFits` (which only fits more as the budget grows) at each budget.
   */
  const leastFittingBudget = async (analysisId: string): Promise<number> => {
    const { db } = h.ctx;
    const run = await runOf(analysisId);
    const snapshot = first(
      await db
        .select({ id: reviewSnapshots.id })
        .from(reviewSnapshots)
        .where(eq(reviewSnapshots.analysisId, analysisId)),
    );
    const reader = await openSnapshotReader(db, snapshot.id);
    if (reader === null) throw new Error('the snapshot is not ready');
    const { excludePaths } = await readLlmSettings(db);
    const masker = new Masker();
    const seen: { shape?: ContextShape } = {};
    try {
      const files = new MaskedFiles(reader, { masker });
      await buildReviewContext(
        files,
        masker,
        {
          analyzer: (paths) => analyzerFindings(db, analysisId, paths),
          prior: await priorAiFindings(db, run.branchId),
        },
        {
          excluded: excludedPathMatcher(excludePaths),
          budget: newToolPolicy({ excludePaths, masked: files, masker }).budget,
          limits: (shape) => {
            seen.shape = shape;
            return reviewLimits(shape, DEFAULT_REVIEW_BUDGETS.maxTokensPerReview);
          },
        },
      );
    } finally {
      await masker.close();
    }
    const { shape } = seen;
    if (shape === undefined) throw new Error('the context was not built');
    let low = 1;
    let high = DEFAULT_REVIEW_BUDGETS.maxTokensPerReview;
    if (!reviewFits(shape, high)) throw new Error('the change does not fit the default budget');
    while (low < high) {
      const middle = Math.floor((low + high) / 2);
      if (reviewFits(shape, middle)) high = middle;
      else low = middle + 1;
    }
    return low;
  };

  beforeAll(async () => {
    llm = await createFakeLlm();
    gitlab = await createFakeGitLab();
    h = await createIngestHarness({
      config: {
        publicUrl: PUBLIC_URL,
        scmInternalHosts: parseInternalHosts(new URL(gitlab.url).host),
        llmInternalHosts: parseInternalHosts(llm.host),
      },
    });
    gitlab.addProject({ id: GITLAB_PROJECT, path: 'acme/cart' });
    p = await mappedProject(h, gitlab, 'check/p', GITLAB_PROJECT);
  });
  afterAll(async () => {
    await h.close();
    await gitlab.close();
    await llm.close();
  });
  beforeEach(async () => {
    await reviewOn();
    logged.length = 0;
  });

  it('an analysis with Task check on gets a waiting check next to its review run; off, none', async () => {
    const mr = mergeRequest();
    const older = await analysisOf(mr, 1);
    const run = await runOf(older);
    expect(await checksOf(older)).toEqual([
      expect.objectContaining({
        status: 'waiting',
        reason: null,
        runId: run.id,
        projectId: run.projectId,
        branchId: run.branchId,
        startedAt: null,
        finishedAt: null,
      }),
    ]);
    // A newer push supersedes the waiting check and gets its own, next to its own run.
    const newer = await analysisOf(mr, 2);
    const superseded = await checkOf(older);
    expect(superseded).toMatchObject({ status: 'superseded', reason: null });
    expect(superseded.finishedAt).not.toBeNull();
    expect(await checkOf(newer)).toMatchObject({
      status: 'waiting',
      runId: (await runOf(newer)).id,
    });

    // Task check off: the run is made, and no check.
    await reviewOn({ taskCheck: false });
    const unchecked = await analysisOf(mergeRequest());
    expect(await runOf(unchecked)).toMatchObject({ status: 'waiting' });
    expect(await checksOf(unchecked)).toEqual([]);
  });

  it('the review job runs the check first, stores it done and queues a decoration before the reviewers answer', async () => {
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    await forgetDecorations();
    // The check's two calls answer; the quality reviewer, the third call, is held.
    const quality = held('{"findings":[]}');
    const from = llm.requests.length;
    const built = contexts.built;
    answering(4, { ...CHECKED, quality: quality.answer });
    let job: Promise<number> | undefined;
    try {
      job = runReviews();
      await quality.reached;
      // The check built its own context, once.
      expect(contexts.built).toBe(built + 1);
      const check = await checkOf(analysisId);
      expect(check).toMatchObject({
        status: 'done',
        reason: null,
        detail: null,
        headSha: HEAD,
        carriedFrom: null,
        requirementsTotal: 1,
        doneNoTest: 1,
        tested: 0,
        notFound: 0,
        modelCalls: 2,
        inputTokens: 2 * REVIEW_CALL_USAGE.input,
        outputTokens: 2 * REVIEW_CALL_USAGE.output,
        providerHost: llm.host,
        model: 'fake-model',
      });
      expect(check.diffDigest).toMatch(/^[0-9a-f]{64}$/);
      expect(check.finishedAt).not.toBeNull();
      expect(check.sources).toMatchObject({
        subject: 'tasks',
        tasks: [{ source: 'gitlab', key: '#1', title: 'Cart total', edited: false }],
        jira: false,
      });
      expect(check.rows).toMatchObject([
        { id: 'r1', status: 'done_no_test', code: [{ path: 'src/cart.ts', inChange: true }] },
      ]);
      // Its decoration is queued while the review still waits for its reviewer.
      expect(await decorationsOf(analysisId)).toHaveLength(1);
      expect((await runOf(analysisId)).status).toBe('running');
    } finally {
      quality.release();
      await Promise.allSettled([job]);
    }
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace', 'quality', 'judge']);
    expect(await runOf(analysisId)).toMatchObject({ status: 'done', modelCalls: 2 });
  });

  it('a failed review never hides the check', async () => {
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    const from = llm.requests.length;
    // The judge's answer is not the JSON asked for, both times it is asked.
    answering(5, { ...CHECKED, judge: NOT_AN_ANSWER });
    expect(await runReviews()).toBe(1);
    expect(rolesFrom(from)).toEqual([
      'task-requirements',
      'task-trace',
      'quality',
      'judge',
      'judge',
    ]);
    expect(await runOf(analysisId)).toMatchObject({ status: 'failed', reason: 'bad_answer' });
    expect(await checkOf(analysisId)).toMatchObject({
      status: 'done',
      reason: null,
      requirementsTotal: 1,
      doneNoTest: 1,
    });
  });

  it('a citation of a path the AI settings exclude is dropped, as the tools never read it', async () => {
    await reviewOn({ excludePaths: ['src/cart.ts'] });
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    const from = llm.requests.length;
    // The trace cites the excluded file all the same.
    answering(2, CHECKED);
    expect(await runReviews()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'done',
      requirementsTotal: 1,
      notFound: 1,
      doneNoTest: 0,
    });
    expect(check.rows).toMatchObject([
      { id: 'r1', status: 'not_found', code: [], notes: ['code_not_found'] },
    ]);
    // Nothing the reviewers may read changed.
    expect(await runOf(analysisId)).toMatchObject({ status: 'skipped', reason: 'empty_diff' });
  });

  it('a failed check never touches the review', async () => {
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    const from = llm.requests.length;
    // The trace's answer is not the JSON asked for, both times it is asked.
    answering(5, { ...CHECKED, 'task-trace': NOT_AN_ANSWER });
    expect(await runReviews()).toBe(1);
    expect(rolesFrom(from)).toEqual([
      'task-requirements',
      'task-trace',
      'task-trace',
      'quality',
      'judge',
    ]);
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'failed',
      reason: 'bad_answer',
      requirements: null,
      rows: null,
      requirementsTotal: 0,
      modelCalls: 3,
    });
    expect(check.sources).toMatchObject({ subject: 'tasks', tasks: [{ key: '#1' }] });
    expect(check.finishedAt).not.toBeNull();
    expect(await runOf(analysisId)).toMatchObject({ status: 'done', modelCalls: 2 });
  });

  it('the review skipped as unchanged still runs the check when the task was edited', async () => {
    const mr = mergeRequest();
    const older = await analysisOf(mr, 1);
    await snapshotOf(older, mr);
    answering(4, CHECKED);
    expect(await runReviews()).toBe(1);
    expect(await runOf(older)).toMatchObject({ status: 'done' });
    expect(await checkOf(older)).toMatchObject({ status: 'done' });

    // A push that changes no code, after the task was edited: the requirement is another.
    const edited = 'The cart total adds every item and the tax.';
    gitlab.updateMergeRequest(GITLAB_PROJECT, mr, {
      closesIssues: [{ ...ISSUE, description: edited }],
    });
    const newer = await analysisOf(mr, 2);
    await snapshotOf(newer, mr);
    const from = llm.requests.length;
    answering(2, { 'task-requirements': listing(edited), 'task-trace': tracing('r2') });
    expect(await runReviews()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    const run = await runOf(newer);
    expect(run).toMatchObject({ status: 'skipped', reason: 'unchanged' });
    const check = await checkOf(newer);
    expect(check).toMatchObject({
      status: 'done',
      carriedFrom: null,
      requirementsTotal: 1,
      doneNoTest: 1,
      modelCalls: 2,
      diffDigest: run.diffDigest,
    });
    expect(check.sources).toMatchObject({ tasks: [{ key: '#1', edited: true }] });
    expect(check.requirements).toMatchObject({ items: [{ id: 'r2', quote: edited }] });
  });

  it('a newer analysis supersedes a running check, which stores and decorates nothing', async () => {
    const mr = mergeRequest();
    const older = await analysisOf(mr, 1);
    await snapshotOf(older, mr);
    let newer: string | undefined;
    const from = llm.requests.length;
    // The trace answers once a newer push of the merge request has been ingested.
    llm.enqueue(
      reviewResponder(CHECKED),
      reviewResponder({
        'task-trace': async () => {
          newer = await analysisOf(mr, 2);
          return TRACED;
        },
      }),
    );
    expect(await runReviews()).toBe(1);
    expect(newer).toBeDefined();
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    const check = await checkOf(older);
    expect(check).toMatchObject({
      status: 'superseded',
      reason: null,
      sources: null,
      requirements: null,
      rows: null,
      diffDigest: null,
      requirementsTotal: 0,
      // What it spent stays on it.
      modelCalls: 2,
    });
    expect(check.finishedAt).not.toBeNull();
    expect(await runOf(older)).toMatchObject({ status: 'superseded' });
    // Only the newer analysis is decorated (its ingestion queued that); the job queued nothing.
    expect(await decorationsOf(older)).toEqual([]);
    expect(await decorationsOf(newer!)).toHaveLength(1);
    expect(await checkOf(newer!)).toMatchObject({
      status: 'waiting',
      runId: (await runOf(newer!)).id,
    });
  });

  it('Task check switched off while the trace answers ends the check skipped inactive and the review goes on', async () => {
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    await forgetDecorations();
    // The trace answers once the organisation has switched Task check off, review still on: after
    // the check's last call. The quality reviewer, the next call, is held.
    const quality = held('{"findings":[]}');
    const from = llm.requests.length;
    answering(4, {
      ...CHECKED,
      'task-trace': async () => {
        await switchOff('taskCheck');
        return TRACED;
      },
      quality: quality.answer,
    });
    let job: Promise<number> | undefined;
    try {
      job = runReviews();
      await quality.reached;
      const check = await checkOf(analysisId);
      expect(check).toMatchObject({
        status: 'skipped',
        reason: 'inactive',
        detail: 'task_check_off',
        sources: null,
        requirements: null,
        rows: null,
        diffDigest: null,
        requirementsTotal: 0,
        // What it spent stays on it.
        modelCalls: 2,
        providerHost: llm.host,
      });
      expect(check.finishedAt).not.toBeNull();
      // The step ended it, and its end is decorated, as its other ends are, while the review goes on.
      expect(endsLogged(check.id)).toEqual([
        [
          'info',
          { checkId: check.id, status: 'skipped', reason: 'inactive', detail: 'task_check_off' },
          'Task check ended',
        ],
      ]);
      expect(await decorationsOf(analysisId)).toHaveLength(1);
    } finally {
      quality.release();
      await Promise.allSettled([job]);
    }
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace', 'quality', 'judge']);
    expect(await runOf(analysisId)).toMatchObject({ status: 'done', modelCalls: 2 });
  });

  it('Task check switched off while the requirements answer makes no more calls of the check', async () => {
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    const from = llm.requests.length;
    answering(3, {
      ...CHECKED,
      'task-requirements': async () => {
        await switchOff('taskCheck');
        return LISTED;
      },
    });
    expect(await runReviews()).toBe(1);
    // No trace: the check stopped before its call, and the reviewers went on.
    expect(rolesFrom(from)).toEqual(['task-requirements', 'quality', 'judge']);
    expect(await checkOf(analysisId)).toMatchObject({
      status: 'skipped',
      reason: 'inactive',
      detail: 'task_check_off',
      requirements: null,
      rows: null,
      modelCalls: 1,
    });
    expect(await runOf(analysisId)).toMatchObject({ status: 'done', modelCalls: 2 });
  });

  it('review switched off while the trace answers ends the run and the check skipped inactive', async () => {
    const mr = mergeRequest();
    const older = await analysisOf(mr, 1);
    await snapshotOf(older, mr);
    answering(4, CHECKED);
    expect(await runReviews()).toBe(1);
    expect(await runOf(older)).toMatchObject({ status: 'done' });

    // A push that changes no code, after the task was edited: had the review not stopped, its run
    // would end unchanged, which leaves the check to its step.
    const edited = 'The cart total adds every item and the tax.';
    gitlab.updateMergeRequest(GITLAB_PROJECT, mr, {
      closesIssues: [{ ...ISSUE, description: edited }],
    });
    const newer = await analysisOf(mr, 2);
    await snapshotOf(newer, mr);
    await forgetDecorations();
    const from = llm.requests.length;
    // The trace answers once the organisation has switched AI review off, and Task check with it.
    answering(2, {
      'task-requirements': listing(edited),
      'task-trace': async () => {
        await switchOff('review');
        return tracing('r2');
      },
    });
    expect(await runReviews()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    // Both stop: the review's stop wins, and the run's end ends the check (R4).
    expect(await runOf(newer)).toMatchObject({
      status: 'skipped',
      reason: 'inactive',
      detail: 'review_disabled',
    });
    const check = await checkOf(newer);
    expect(check).toMatchObject({
      status: 'skipped',
      reason: 'inactive',
      detail: 'review_disabled',
      sources: null,
      requirements: null,
      rows: null,
      modelCalls: 2,
    });
    expect(check.finishedAt).not.toBeNull();
    // The step left the check running, with what it spent, and logged no end of its own (K3).
    expect(endsLogged(check.id)).toEqual([]);
    // The run's end decorates the analysis, the check's end with it.
    expect(await decorationsOf(newer)).toHaveLength(1);
  });

  it('a closed merge request ends the run and its waiting check as skipped closed', async () => {
    const mr = mergeRequest({ state: 'merged' });
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    await forgetDecorations();
    const from = llm.requests.length;
    expect(await runReviews()).toBe(1);
    expect(llm.requests).toHaveLength(from);
    expect(await runOf(analysisId)).toMatchObject({ status: 'skipped', reason: 'closed' });
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'skipped',
      reason: 'closed',
      detail: null,
      startedAt: null,
    });
    expect(check.finishedAt).not.toBeNull();
    // The run's end decorates the analysis, the check's end with it.
    expect(await decorationsOf(analysisId)).toHaveLength(1);
  });

  it("a late snapshot starts the check again with its run: it ends done, and the reviewers get Tokens per review less the check's allowance", async () => {
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    const run = await deadlinePassed(analysisId);

    // The snapshot comes after all: the run waits again, and its check with it.
    await snapshotOf(analysisId, mr);
    expect(await runOf(analysisId)).toMatchObject({ status: 'waiting', reason: null });
    expect(await checkOf(analysisId)).toMatchObject({
      status: 'waiting',
      reason: null,
      detail: null,
      runId: run.id,
      finishedAt: null,
    });

    // Tokens per review that the change just fits: what the check's allowance leaves is too little.
    const least = await leastFittingBudget(analysisId);
    expect(taskCheckAllowance(least)).toBeGreaterThanOrEqual(
      REVIEW_OUTPUT_TOKENS['task-requirements'],
    );
    await reviewOn({ budgets: { maxTokensPerReview: least } });
    const from = llm.requests.length;
    answering(2, CHECKED);
    expect(await runReviews()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'done',
      reason: null,
      runId: run.id,
      requirementsTotal: 1,
      doneNoTest: 1,
      modelCalls: 2,
    });
    expect(check.finishedAt).not.toBeNull();
    expect(await runOf(analysisId)).toMatchObject({
      status: 'skipped',
      reason: 'budget_spent',
      detail: 'too_large',
    });
  });

  it('a late snapshot that is refused ends the check with its run as snapshot_rejected', async () => {
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    await deadlinePassed(analysisId);

    // A snapshot of another merge request comes after all, and is refused.
    await expect(
      storeTestSnapshot(h.ctx.db, analysisId, CHANGE, {
        mergeRequest: { id: String(mr + 1_000), title: null, description: null },
      }),
    ).rejects.toThrow(/did not unpack \(rejected\)/);
    const from = llm.requests.length;
    expect(await runReviews()).toBe(1);
    expect(llm.requests).toHaveLength(from);
    expect(await runOf(analysisId)).toMatchObject({
      status: 'skipped',
      reason: 'snapshot_rejected',
      detail: 'SNAPSHOT_INVALID',
    });
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'skipped',
      reason: 'snapshot_rejected',
      detail: 'SNAPSHOT_INVALID',
      startedAt: null,
    });
    expect(check.finishedAt).not.toBeNull();
  });

  it('the check spends its share, then the reviewers find the day spent', async () => {
    // Each of the check's two calls spends 3 500 tokens; the day has 100 left after them.
    const call = { input: 3_000, output: 500 };
    const used = await reviewUsageToday(h.ctx.db, h.organizationId);
    await reviewOn({
      budgets: { tokensPerDay: used.tokens + 2 * (call.input + call.output) + 100 },
    });
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    await forgetDecorations();
    const from = llm.requests.length;
    llm.enqueue(costly(LISTED, call), costly(TRACED, call));
    expect(await runReviews()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'done',
      modelCalls: 2,
      inputTokens: 2 * call.input,
      outputTokens: 2 * call.output,
    });
    // The check is posted: its end decorated the analysis, and the run's end did so again, in the
    // place of the check's decoration.
    expect(decorated.filter((id) => id === check.id)).toHaveLength(1);
    expect(await decorationsOf(analysisId)).toHaveLength(1);
    // What the check spent is gone from the day: the reviewers are left too little.
    expect(await runOf(analysisId)).toMatchObject({
      status: 'skipped',
      reason: 'budget_spent',
      detail: null,
      modelCalls: 0,
    });
  });

  it('a spent day skips the check and leaves the review to its own rules', async () => {
    const used = await reviewUsageToday(h.ctx.db, h.organizationId);
    await reviewOn({ budgets: { tokensPerDay: used.tokens } });
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    const from = llm.requests.length;
    const built = contexts.built;
    expect(await runReviews()).toBe(1);
    expect(llm.requests).toHaveLength(from);
    // Skipped before its context is built.
    expect(contexts.built).toBe(built);
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'skipped',
      reason: 'budget_spent',
      detail: null,
      modelCalls: 0,
    });
    expect(check.sources).toMatchObject({ subject: 'tasks', tasks: [{ key: '#1' }] });
    // The review ends as it ends without a check: the day is spent.
    expect(await runOf(analysisId)).toMatchObject({
      status: 'skipped',
      reason: 'budget_spent',
      detail: null,
    });
  });

  it('Tokens per review below 20 480 skips the check as budget_spent: share_too_small, before its context is built', async () => {
    // The check's share of 20 479 is below one answer, whatever the day has left.
    await reviewOn({ budgets: { maxTokensPerReview: 20_479 } });
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    const from = llm.requests.length;
    const built = contexts.built;
    expect(await runReviews()).toBe(1);
    expect(contexts.built).toBe(built);
    expect(llm.requests).toHaveLength(from);
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'skipped',
      reason: 'budget_spent',
      detail: 'share_too_small',
      modelCalls: 0,
    });
    expect(check.sources).toMatchObject({ subject: 'tasks', tasks: [{ key: '#1' }] });
    expect(endsLogged(check.id)).toEqual([
      [
        'info',
        {
          checkId: check.id,
          status: 'skipped',
          reason: 'budget_spent',
          detail: 'share_too_small',
        },
        'Task check ended',
      ],
    ]);
    // The check made no call, so the reviewers have all of Tokens per review: still too little
    // for this change.
    expect(await leastFittingBudget(analysisId)).toBeGreaterThan(20_479);
    expect(await runOf(analysisId)).toMatchObject({
      status: 'skipped',
      reason: 'budget_spent',
      detail: 'too_large',
    });
  });

  it("the reviewers' budget is maxTokensPerReview minus the check's allowance when a check ran", async () => {
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    // Tokens per review that the change just fits: less would be too large for it.
    const least = await leastFittingBudget(analysisId);
    expect(taskCheckAllowance(least)).toBeGreaterThanOrEqual(
      REVIEW_OUTPUT_TOKENS['task-requirements'],
    );
    await reviewOn({ budgets: { maxTokensPerReview: least } });
    const from = llm.requests.length;
    answering(2, CHECKED);
    expect(await runReviews()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    expect(await checkOf(analysisId)).toMatchObject({ status: 'done', modelCalls: 2 });
    // The check took its allowance: what is left of Tokens per review is too little.
    expect(await runOf(analysisId)).toMatchObject({
      status: 'skipped',
      reason: 'budget_spent',
      detail: 'too_large',
    });

    // Without a check, the same change at the same Tokens per review is reviewed.
    await reviewOn({ taskCheck: false, budgets: { maxTokensPerReview: least } });
    const plain = mergeRequest();
    const reviewed = await analysisOf(plain);
    await snapshotOf(reviewed, plain);
    answering(2, {});
    expect(await runReviews()).toBe(1);
    expect(await runOf(reviewed)).toMatchObject({ status: 'done', modelCalls: 2 });
  });

  it("a run's end ends its waiting check as R4 maps it, and never a check that ended", async () => {
    const checked = async () => {
      const analysisId = await analysisOf(mergeRequest());
      return { run: await runOf(analysisId), analysisId };
    };
    const ends: [RunEnd, Record<string, unknown>][] = [
      [
        { status: 'skipped', reason: 'inactive', detail: 'review_off' },
        { status: 'skipped', reason: 'inactive', detail: 'review_off' },
      ],
      [
        { status: 'failed', reason: 'provider_error' },
        { status: 'failed', reason: 'internal', detail: null },
      ],
      [{ status: 'superseded' }, { status: 'superseded', reason: null }],
      // An unchanged diff says nothing of the task: the check is left to its step.
      [
        { status: 'skipped', reason: 'unchanged' },
        { status: 'waiting', reason: null },
      ],
    ];
    for (const [end, expected] of ends) {
      const { run, analysisId } = await checked();
      expect(await endRun(h.ctx.db, run, ['waiting'], end)).toBe(true);
      const check = await checkOf(analysisId);
      expect(check).toMatchObject(expected);
      expect(check.finishedAt === null).toBe(expected['status'] === 'waiting');
    }
    // A check that ended keeps its end.
    const { run, analysisId } = await checked();
    await h.ctx.db
      .update(taskChecks)
      .set({ status: 'done', finishedAt: new Date() })
      .where(eq(taskChecks.analysisId, analysisId));
    await endRun(h.ctx.db, run, ['waiting'], { status: 'failed', reason: 'internal' });
    expect(await checkOf(analysisId)).toMatchObject({ status: 'done', reason: null });

    // Task check switched off before a newer push: the older check goes with its superseded run.
    const mr = mergeRequest();
    const older = await analysisOf(mr, 1);
    await reviewOn({ taskCheck: false });
    const newer = await analysisOf(mr, 2);
    expect(await checkOf(older)).toMatchObject({ status: 'superseded', reason: null });
    expect(await checksOf(newer)).toEqual([]);
  });
});
