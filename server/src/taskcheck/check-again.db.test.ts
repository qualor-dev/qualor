import type { SnapshotLine } from '@qualor/shared';
import { and, eq, inArray, sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  createFakeGitLab,
  type FakeClosingIssue,
  type FakeGitLab,
  type FakeMergeRequest,
} from '../../test/fake-gitlab';
import { createFakeLlm, type FakeLlm } from '../../test/fake-llm';
import { createIngestHarness, type IngestHarness, type IngestProject } from '../../test/ingest';
import { configuredProvider } from '../../test/llm';
import { reportWith } from '../../test/reports';
import {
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
import { analyses, jobs, reviewRuns, reviewSnapshots, taskChecks } from '../db/schema';
import { createLlmRuntime } from '../llm/job';
import { claimJob, reapExpiredLeases } from '../queue/queue';
import { runUntilIdle } from '../queue/worker';
import { reviewHandlers, type ReviewJobDeps } from '../review/job';
import { deleteBranchSnapshots } from '../review/lifecycle';
import { AI_REVIEW_QUEUE, requestReviewRun } from '../review/runs';
import { reviewUsageToday } from '../review/usage';
import { lockBranchQueue, reviewRunKey, SCM_QUEUE } from '../scm/queue';
import { parseInternalHosts } from '../scm/url';
import { reconcileStuckTaskChecks, taskCheckHandlers } from './job';
import {
  requestTaskCheck,
  startTaskCheck,
  TASK_CHECK_MAX_ATTEMPTS,
  TASK_CHECK_QUEUE,
} from './runs';

const GITLAB_PROJECT = 721;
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

/** The issue a merge request closes: the task its check reads. */
const ISSUE: Extract<FakeClosingIssue, { kind: 'gitlab' }> = {
  kind: 'gitlab',
  iid: 1,
  projectId: GITLAB_PROJECT,
  title: 'Cart total',
  description: 'The cart total adds every item.',
};
const LISTED = JSON.stringify({
  requirements: [{ text: 'The total adds every item', quote: 'The cart total adds every item.' }],
});
/** The trace of requirement r1: done, in the added file, with no test. */
const TRACED = JSON.stringify({
  rows: [
    {
      id: 'r1',
      status: 'done_no_test',
      code: [{ path: 'src/cart.ts', startLine: 1, endLine: 5 }],
      tests: [],
      reason: 'The loop adds every item.',
    },
  ],
  outside: [],
});
/** The listing the check of CHECKED leaves, which Check again keeps for the ids (K49). */
const KEPT = { items: [{ id: 'r1' }], nextId: 2 };
/** The check's two answers; the reviewers find nothing. */
const CHECKED: ReviewScript = { 'task-requirements': LISTED, 'task-trace': TRACED };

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

describe('Check again: a task check of its own job (TC-4 Task 9)', () => {
  let llm: FakeLlm;
  let gitlab: FakeGitLab;
  let h: IngestHarness;
  let p: IngestProject;
  let iid = 0;
  /** Every line the jobs and the sweep logged. */
  const logged: unknown[][] = [];
  const logger = {
    info: (...args: unknown[]) => void logged.push(['info', ...args]),
    warn: (...args: unknown[]) => void logged.push(['warn', ...args]),
    error: (...args: unknown[]) => void logged.push(['error', ...args]),
  };

  /** AI review and Task check on for the organisation, against the fake provider. */
  const reviewOn = () =>
    switchReviewOn(h.ctx.db, {
      secretKey: h.ctx.config.secretKey,
      fake: llm,
      organizationId: h.organizationId,
      userId: h.ctx.adminId,
      taskCheck: true,
    });
  /** The organisation switches AI review off (and Task check with it), or only Task check. */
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
  const checkOf = async (analysisId: string) =>
    first(await h.ctx.db.select().from(taskChecks).where(eq(taskChecks.analysisId, analysisId)));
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
  /**
   * Runs the review worker's check-only and review jobs that are due, as its worker does. The
   * check's queue is tried first: only the jobs' shared key puts a review queued before it first.
   */
  const runJobs = (over: Partial<ReviewJobDeps> = {}) => {
    const deps = jobDeps(over);
    return runUntilIdle(
      h.ctx.db,
      { ...taskCheckHandlers(deps), ...reviewHandlers(deps) },
      silentLogger,
    );
  };
  /** "Check again" on the merge request's branch, as alice asks for it. */
  const checkAgain = (branchId: string) =>
    h.ctx.db.transaction((tx) =>
      requestTaskCheck(tx, { branchId, requestedBy: 'alice' }, silentLogger),
    );
  /** The check-only jobs of the check. */
  const checkJobsOf = (checkId: string) =>
    h.ctx.db
      .select()
      .from(jobs)
      .where(
        and(eq(jobs.queue, TASK_CHECK_QUEUE), sql`${jobs.payload} ->> 'checkId' = ${checkId}`),
      );
  /** The check's queued jobs: whether each comes later than now, with its key and its tries. */
  const queuedCheckJobsOf = (checkId: string) =>
    h.ctx.db
      .select({
        later: sql<boolean>`${jobs.runAt} > now()`,
        concurrencyKey: jobs.concurrencyKey,
        maxAttempts: jobs.maxAttempts,
      })
      .from(jobs)
      .where(
        and(
          eq(jobs.queue, TASK_CHECK_QUEUE),
          eq(jobs.status, 'queued'),
          sql`${jobs.payload} ->> 'checkId' = ${checkId}`,
        ),
      );
  /** Makes the check's queued job due now, as the seconds it waits would. */
  const checkJobDueNow = (checkId: string) =>
    h.ctx.db
      .update(jobs)
      .set({ runAt: sql`now()` })
      .where(
        and(
          eq(jobs.queue, TASK_CHECK_QUEUE),
          eq(jobs.status, 'queued'),
          sql`${jobs.payload} ->> 'checkId' = ${checkId}`,
        ),
      );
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
  /** Forgets the decorations queued so far, so that only the ones to come are left to see. */
  const forgetDecorations = () => h.ctx.db.delete(jobs).where(eq(jobs.queue, SCM_QUEUE));
  /** The role of each call the provider received, from the `from`-th on. */
  const rolesFrom = (from: number) =>
    llm.requests.slice(from).map((request) => reviewRoleOf(request) ?? taskCheckRoleOf(request));
  /** One answer of `script` for each of the `calls` the provider is to receive. */
  const answering = (calls: number, script: ReviewScript) =>
    llm.enqueue(...Array.from({ length: calls }, () => reviewResponder(script)));
  /** The lines logged with `message` for one check. */
  const loggedFor = (message: string, checkId: string) =>
    logged.filter(
      ([, fields, said]) =>
        said === message && (fields as { checkId?: unknown }).checkId === checkId,
    );
  /**
   * A merge request whose review job ran its check to `done`, and its reviewers. What that job
   * logged is forgotten: "Check again" checks the same row again.
   */
  const reviewed = async () => {
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    answering(4, CHECKED);
    expect(await runJobs()).toBe(1);
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({ status: 'done' });
    logged.length = 0;
    return { mr, analysisId, check, branchId: check.branchId };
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
    p = await mappedProject(h, gitlab, 'check-again/p', GITLAB_PROJECT);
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

  it("Check again resets the newest analysis's check and runs it alone", async () => {
    const mr = mergeRequest();
    const older = await analysisOf(mr, 1);
    await snapshotOf(older, mr);
    answering(4, CHECKED);
    expect(await runJobs()).toBe(1);
    const olderCheck = await checkOf(older);
    expect(olderCheck).toMatchObject({ status: 'done' });
    // A push that changes no code: its check is carried over from the older one (N7), and its
    // review is skipped as unchanged.
    const newer = await analysisOf(mr, 2);
    await snapshotOf(newer, mr);
    let from = llm.requests.length;
    expect(await runJobs()).toBe(1);
    expect(llm.requests).toHaveLength(from);
    const carried = await checkOf(newer);
    expect(carried).toMatchObject({ status: 'done', carriedFrom: olderCheck.id, modelCalls: 0 });
    const run = await runOf(newer);
    expect(run).toMatchObject({ status: 'skipped', reason: 'unchanged' });
    await forgetDecorations();
    logged.length = 0;

    expect(await checkAgain(run.branchId)).toBe('queued');
    // The newest analysis' row, reset (R2, K36): waiting, of no run, every result and end cleared, but the requirements kept (K49).
    const reset = await checkOf(newer);
    expect(reset).toMatchObject({
      id: carried.id,
      status: 'waiting',
      runId: null,
      carriedFrom: null,
      requestedBy: 'alice',
      reason: null,
      detail: null,
      headSha: null,
      diffDigest: null,
      sources: null,
      requirements: KEPT,
      rows: null,
      outside: null,
      requirementsTotal: 0,
      doneNoTest: 0,
      coverageKnown: false,
      providerHost: null,
      model: null,
      modelCalls: 0,
      inputTokens: 0,
      outputTokens: 0,
      costMicroUsd: null,
      startedAt: null,
      finishedAt: null,
    });
    // Its job, with the merge request's review key, tried twice at most.
    expect(await checkJobsOf(reset.id)).toEqual([
      expect.objectContaining({
        status: 'queued',
        payload: { checkId: reset.id },
        concurrencyKey: reviewRunKey(run.branchId),
        maxAttempts: TASK_CHECK_MAX_ATTEMPTS,
      }),
    ]);
    // The summary is decorated again, to say the check is in progress.
    expect(await decorationsOf(newer)).toHaveLength(1);
    await forgetDecorations();
    // Asked again while it waits: in progress, and nothing more is queued.
    expect(await checkAgain(run.branchId)).toBe('in_progress');
    expect(await checkJobsOf(reset.id)).toHaveLength(1);
    expect(await decorationsOf(newer)).toEqual([]);

    from = llm.requests.length;
    answering(1, CHECKED);
    expect(await runJobs()).toBe(1);
    // Alone, and a fresh trace: the requirements of the task, unchanged since the older check that
    // was done, are kept whole (R5); its trace is not reused (K38). No reviewer is called.
    expect(rolesFrom(from)).toEqual(['task-trace']);
    const again = await checkOf(newer);
    expect(again).toMatchObject({
      status: 'done',
      runId: null,
      requestedBy: 'alice',
      carriedFrom: null,
      headSha: HEAD,
      requirementsTotal: 1,
      doneNoTest: 1,
      modelCalls: 1,
      providerHost: llm.host,
    });
    expect(again.requirements).toMatchObject({ items: [{ id: 'r1' }] });
    expect(again.finishedAt).not.toBeNull();
    expect(loggedFor('Task check ended', again.id)).toEqual([
      ['info', { checkId: again.id, status: 'done', reason: null }, 'Task check ended'],
    ]);
    // The review run is as it was; the check's end is decorated.
    expect(await runOf(newer)).toEqual(run);
    expect(await decorationsOf(newer)).toHaveLength(1);
  });

  /** An issue of three sentences, each of which a requirement quotes, and what a listing of them says. */
  const SENTENCES = {
    a: 'Alpha rule applies.',
    b: 'Bravo rule applies.',
    c: 'Charlie rule applies.',
    d: 'Delta rule applies.',
  };
  const listingOf = (...keys: (keyof typeof SENTENCES)[]) =>
    JSON.stringify({
      requirements: keys.map((key) => ({ text: `The ${key} rule`, quote: SENTENCES[key] })),
    });
  /** The trace of requirements r1 to r<count>: each done in the added file, with no test. */
  const tracedTo = (count: number) =>
    JSON.stringify({
      rows: Array.from({ length: count }, (_, index) => ({
        id: `r${index + 1}`,
        status: 'done_no_test',
        code: [{ path: 'src/cart.ts', startLine: 1, endLine: 5 }],
        tests: [],
        reason: 'The loop adds every item.',
      })),
      outside: [],
    });
  const issueSaying = (...keys: (keyof typeof SENTENCES)[]): typeof ISSUE => ({
    ...ISSUE,
    description: keys.map((key) => SENTENCES[key]).join(' '),
  });
  const idsByQuote = (check: { requirements: unknown }) =>
    Object.fromEntries(
      (check.requirements as { items: { id: string; quote: string }[] }).items.map((item) => [
        item.quote,
        item.id,
      ]),
    );

  it("Check again keeps the requirement ids when the reset check was the merge request's only done check", async () => {
    const mr = mergeRequest({ closesIssues: [issueSaying('a', 'b', 'c')] });
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    answering(4, {
      'task-requirements': listingOf('a', 'b', 'c'),
      'task-trace': tracedTo(3),
    });
    expect(await runJobs()).toBe(1);
    const done = await checkOf(analysisId);
    expect(done).toMatchObject({ status: 'done' });
    expect(done.requirements).toMatchObject({ nextId: 4 });
    expect(idsByQuote(done)).toEqual({
      [SENTENCES.a]: 'r1',
      [SENTENCES.b]: 'r2',
      [SENTENCES.c]: 'r3',
    });

    // The task changes, and the model lists the three quotes in another order and a new one.
    gitlab.updateMergeRequest(GITLAB_PROJECT, mr, {
      closesIssues: [issueSaying('a', 'b', 'c', 'd')],
    });
    expect(await checkAgain(done.branchId)).toBe('queued');
    // The reset keeps the listing for the ids; the card never shows it.
    expect(idsByQuote(await checkOf(analysisId))).toEqual(idsByQuote(done));
    const from = llm.requests.length;
    answering(2, {
      'task-requirements': listingOf('c', 'a', 'd', 'b'),
      'task-trace': tracedTo(4),
    });
    expect(await runJobs()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    const again = await checkOf(analysisId);
    expect(again).toMatchObject({ status: 'done', requirementsTotal: 4 });
    expect(idsByQuote(again)).toEqual({
      [SENTENCES.a]: 'r1',
      [SENTENCES.b]: 'r2',
      [SENTENCES.c]: 'r3',
      [SENTENCES.d]: 'r4',
    });
    expect(again.requirements).toMatchObject({ nextId: 5 });
  });

  it('a push after Check again, before its check ran, keeps the ids', async () => {
    const mr = mergeRequest({ closesIssues: [issueSaying('a', 'b', 'c')] });
    const older = await analysisOf(mr, 1);
    await snapshotOf(older, mr);
    answering(4, {
      'task-requirements': listingOf('a', 'b', 'c'),
      'task-trace': tracedTo(3),
    });
    expect(await runJobs()).toBe(1);
    const done = await checkOf(older);
    expect(done).toMatchObject({ status: 'done' });

    // Check again resets the check, and a push supersedes it before it ran.
    expect(await checkAgain(done.branchId)).toBe('queued');
    const newer = await analysisOf(mr, 2);
    await snapshotOf(newer, mr);
    const from = llm.requests.length;
    // The review of an unchanged change is skipped: the check's two calls are all.
    answering(2, {
      'task-requirements': listingOf('c', 'a', 'b'),
      'task-trace': tracedTo(3),
    });
    await runJobs();
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    expect(await checkOf(older)).toMatchObject({ status: 'superseded' });
    const next = await checkOf(newer);
    expect(next).toMatchObject({ status: 'done', requirementsTotal: 3 });
    expect(idsByQuote(next)).toEqual({
      [SENTENCES.a]: 'r1',
      [SENTENCES.b]: 'r2',
      [SENTENCES.c]: 'r3',
    });
    expect(next.requirements).toMatchObject({ nextId: 4 });
  });

  it('Check again on an analysis reviewed while Task check was off makes its check, of no run', async () => {
    await switchOff('taskCheck');
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    let from = llm.requests.length;
    answering(2, {});
    expect(await runJobs()).toBe(1);
    expect(rolesFrom(from)).toEqual(['quality', 'judge']);
    expect(
      await h.ctx.db.select().from(taskChecks).where(eq(taskChecks.analysisId, analysisId)),
    ).toEqual([]);

    await reviewOn();
    const run = await runOf(analysisId);
    expect(await checkAgain(run.branchId)).toBe('queued');
    const made = await checkOf(analysisId);
    expect(made).toMatchObject({
      status: 'waiting',
      projectId: p.id,
      branchId: run.branchId,
      runId: null,
      requestedBy: 'alice',
    });
    expect(await checkJobsOf(made.id)).toHaveLength(1);
    from = llm.requests.length;
    answering(2, CHECKED);
    expect(await runJobs()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    expect(await checkOf(analysisId)).toMatchObject({
      id: made.id,
      status: 'done',
      runId: null,
      requestedBy: 'alice',
      requirementsTotal: 1,
    });
  });

  it('Check again while the check runs answers in_progress', async () => {
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    const { branchId } = await runOf(analysisId);
    // Waiting next to its review run, for the snapshot: in progress.
    expect(await checkAgain(branchId)).toBe('in_progress');
    await snapshotOf(analysisId, mr);
    const trace = held(TRACED);
    answering(4, { ...CHECKED, 'task-trace': trace.answer });
    let job: Promise<number> | undefined;
    try {
      job = runJobs();
      await trace.reached;
      expect(await checkOf(analysisId)).toMatchObject({ status: 'running' });
      expect(await checkAgain(branchId)).toBe('in_progress');
    } finally {
      trace.release();
      await Promise.allSettled([job]);
    }
    // Nothing was reset, and nothing queued.
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'done',
      requestedBy: null,
      runId: (await runOf(analysisId)).id,
    });
    expect(await checkJobsOf(check.id)).toEqual([]);
  });

  it('Check again after the snapshot is gone answers no_snapshot', async () => {
    const { analysisId, check, branchId } = await reviewed();
    // The merge request was merged, say: it keeps no copy of its repository (R16).
    await deleteBranchSnapshots(h.ctx.db, branchId);
    expect(await checkAgain(branchId)).toBe('no_snapshot');
    expect(await checkOf(analysisId)).toEqual(check);
    expect(await checkJobsOf(check.id)).toEqual([]);
  });

  it('Check again answers inactive while Task check is off, and not_merge_request for a branch that is none', async () => {
    const { analysisId, check, branchId } = await reviewed();
    await switchOff('taskCheck');
    expect(await checkAgain(branchId)).toBe('inactive');
    expect(await checkOf(analysisId)).toEqual(check);
    expect(await checkJobsOf(check.id)).toEqual([]);
    // A branch that is no merge request's, asked before whether Task check is on.
    const analysisOfMain = await p.ingestOk(
      reportWith({ projectKey: p.key, branch: 'main', revision: revision(7) }),
    );
    const [main] = await h.ctx.db
      .select({ branchId: analyses.branchId })
      .from(analyses)
      .where(eq(analyses.id, analysisOfMain));
    expect(await checkAgain(main!.branchId!)).toBe('not_merge_request');
  });

  it("Check again runs after the merge request's review job, not beside it", async () => {
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    const run = await runOf(analysisId);
    await snapshotOf(analysisId, mr);
    // The review job runs the check to its end; then its quality reviewer is held.
    const quality = held('{"findings":[]}');
    const from = llm.requests.length;
    answering(6, { ...CHECKED, quality: quality.answer });
    let worker: Promise<number> | undefined;
    try {
      worker = runJobs();
      await quality.reached;
      expect(await checkOf(analysisId)).toMatchObject({ status: 'done', runId: run.id });
      // Check again while the reviewers still run: the check's job is queued behind the review's,
      // which holds the merge request's key.
      expect(await checkAgain(run.branchId)).toBe('queued');
      const keyed = await h.ctx.db
        .select({ queue: jobs.queue, status: jobs.status })
        .from(jobs)
        .where(
          and(
            eq(jobs.concurrencyKey, reviewRunKey(run.branchId)),
            inArray(jobs.status, ['queued', 'running']),
          ),
        )
        .orderBy(jobs.id);
      expect(keyed).toEqual([
        { queue: AI_REVIEW_QUEUE, status: 'running' },
        { queue: TASK_CHECK_QUEUE, status: 'queued' },
      ]);
      // While the review runs, a second worker finds nothing it may take: the check waits.
      expect(await runJobs()).toBe(0);
      expect(await checkOf(analysisId)).toMatchObject({ status: 'waiting', runId: null });
    } finally {
      quality.release();
      await Promise.allSettled([worker]);
    }
    expect(await worker).toBe(2);
    expect(rolesFrom(from)).toEqual([
      'task-requirements',
      'task-trace',
      'quality',
      'judge',
      'task-requirements',
      'task-trace',
    ]);
    expect(await runOf(analysisId)).toMatchObject({ status: 'done' });
    expect(await checkOf(analysisId)).toMatchObject({
      status: 'done',
      runId: null,
      requestedBy: 'alice',
      requirementsTotal: 1,
    });
  });

  it('Check again after linking an issue reads the new task', async () => {
    // A merge request that links no issue and has no description: nothing to check.
    const mr = mergeRequest({ closesIssues: [], description: '' });
    const analysisId = await analysisOf(mr);
    await snapshotOf(analysisId, mr);
    let from = llm.requests.length;
    answering(2, {});
    expect(await runJobs()).toBe(1);
    expect(rolesFrom(from)).toEqual(['quality', 'judge']);
    const before = await checkOf(analysisId);
    expect(before).toMatchObject({ status: 'skipped', reason: 'nothing_to_check', modelCalls: 0 });

    // The issue is linked since: Check again reads it.
    gitlab.updateMergeRequest(GITLAB_PROJECT, mr, {
      closesIssues: [ISSUE],
      description: 'Closes #1.',
    });
    expect(await checkAgain(before.branchId)).toBe('queued');
    from = llm.requests.length;
    answering(2, CHECKED);
    expect(await runJobs()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({ status: 'done', reason: null, requirementsTotal: 1 });
    expect(check.sources).toMatchObject({
      subject: 'tasks',
      tasks: [{ source: 'gitlab', key: '#1', title: 'Cart total' }],
    });
    expect(check.requirements).toMatchObject({
      items: [{ id: 'r1', quote: 'The cart total adds every item.' }],
    });
  });

  it('a spent day skips the check of Check again, which makes no call', async () => {
    const { analysisId, check, branchId } = await reviewed();
    const used = await reviewUsageToday(h.ctx.db, h.organizationId);
    await switchReviewOn(h.ctx.db, {
      secretKey: h.ctx.config.secretKey,
      fake: llm,
      organizationId: h.organizationId,
      userId: h.ctx.adminId,
      taskCheck: true,
      budgets: { tokensPerDay: used.tokens },
    });
    expect(await checkAgain(branchId)).toBe('queued');
    await forgetDecorations();
    const from = llm.requests.length;
    expect(await runJobs()).toBe(1);
    expect(llm.requests).toHaveLength(from);
    const skipped = await checkOf(analysisId);
    expect(skipped).toMatchObject({
      id: check.id,
      status: 'skipped',
      reason: 'budget_spent',
      detail: null,
      runId: null,
      requestedBy: 'alice',
      modelCalls: 0,
    });
    expect(skipped.sources).toMatchObject({ subject: 'tasks', tasks: [{ key: '#1' }] });
    expect(skipped.finishedAt).not.toBeNull();
    expect(loggedFor('Task check ended', check.id)).toEqual([
      [
        'info',
        { checkId: check.id, status: 'skipped', reason: 'budget_spent' },
        'Task check ended',
      ],
    ]);
    expect(await decorationsOf(analysisId)).toHaveLength(1);
  });

  it('a check-only job that dies is ended by the sweep', async () => {
    const { analysisId, branchId } = await reviewed();
    expect(await checkAgain(branchId)).toBe('queued');
    const { id: checkId } = await checkOf(analysisId);
    // Waiting for its queued job: the sweep leaves it.
    await reconcileStuckTaskChecks(h.ctx.db, logger);
    expect(await checkOf(analysisId)).toMatchObject({ status: 'waiting' });
    await forgetDecorations();
    const from = llm.requests.length;
    // The requirements answer is held: the trace call would come after it.
    const listed = held(LISTED);
    answering(1, { ...CHECKED, 'task-requirements': listed.answer });
    let job: Promise<number> | undefined;
    try {
      job = runJobs();
      await listed.reached;
      // Running in its job: the sweep leaves it.
      await reconcileStuckTaskChecks(h.ctx.db, logger);
      expect(await checkOf(analysisId)).toMatchObject({ status: 'running' });
      // Its lease is lost on both tries: the job is gone for the queue.
      await h.ctx.db
        .update(jobs)
        .set({ status: 'dead', lastError: 'lease expired' })
        .where(
          and(eq(jobs.queue, TASK_CHECK_QUEUE), sql`${jobs.payload} ->> 'checkId' = ${checkId}`),
        );
      expect(await reconcileStuckTaskChecks(h.ctx.db, logger)).toBe(1);
      const check = await checkOf(analysisId);
      expect(check).toMatchObject({ status: 'failed', reason: 'internal', detail: null });
      expect(check.finishedAt).not.toBeNull();
      expect(loggedFor('Task check ended without its job', checkId)).toEqual([
        [
          'warn',
          { checkId, status: 'failed', reason: 'internal' },
          'Task check ended without its job',
        ],
      ]);
      expect(await decorationsOf(analysisId)).toHaveLength(1);
    } finally {
      listed.release();
      await Promise.allSettled([job]);
    }
    // The job, still alive, finds the check no longer running at its next stop check (K46): it
    // makes no further call, and stores nothing over the sweep's end, only what it spent.
    expect(rolesFrom(from)).toEqual(['task-requirements']);
    expect(await checkOf(analysisId)).toMatchObject({
      status: 'failed',
      reason: 'internal',
      requirements: KEPT,
      rows: null,
      modelCalls: 1,
    });
  });

  it('the sweep ends a running check whose run was superseded outside the stage as superseded', async () => {
    const mr = mergeRequest();
    const older = await analysisOf(mr, 1);
    await snapshotOf(older, mr);
    const run = await runOf(older);
    let newer: string | undefined;
    // While the review job's check traces, a push is ingested with review off (it gets no run),
    // and a person then asks for its review: requestReviewRun supersedes the older run outside the
    // stage, and leaves its check running.
    answering(2, {
      ...CHECKED,
      'task-trace': async () => {
        await switchOff('review');
        newer = await analysisOf(mr, 2);
        await reviewOn();
        await h.ctx.db.transaction(async (tx) => {
          await lockBranchQueue(tx, run.branchId);
          await requestReviewRun(
            tx,
            { analysisId: newer!, projectId: p.id, branchId: run.branchId, requestedBy: 'alice' },
            silentLogger,
          );
        });
        return TRACED;
      },
    });
    // The older run's job, and the newer run's, which waits for its snapshot.
    expect(await runJobs()).toBe(2);
    expect(await runOf(older)).toMatchObject({ status: 'superseded' });
    const check = await checkOf(older);
    expect(check).toMatchObject({ status: 'running', modelCalls: 2 });
    await forgetDecorations();

    await reconcileStuckTaskChecks(h.ctx.db, logger);
    // As its run ended (K14), and decorated nothing.
    expect(await checkOf(older)).toMatchObject({
      status: 'superseded',
      reason: null,
      detail: null,
    });
    expect(loggedFor('Task check ended without its job', check.id)).toEqual([
      [
        'warn',
        { checkId: check.id, status: 'superseded', reason: null },
        'Task check ended without its job',
      ],
    ]);
    expect(await decorationsOf(older)).toEqual([]);
  });

  it('the sweep ends a waiting check whose run ended done without it, and has no job, failed internal', async () => {
    // A database failure in the step can leave the check waiting while its run goes on to its end.
    const mr = mergeRequest();
    const analysisId = await analysisOf(mr);
    const run = await runOf(analysisId);
    await h.ctx.db
      .update(reviewRuns)
      .set({ status: 'done', startedAt: sql`now()`, finishedAt: sql`now()` })
      .where(eq(reviewRuns.id, run.id));
    await forgetDecorations();
    // A job of its run still queued keeps it: that job will look at it.
    await reconcileStuckTaskChecks(h.ctx.db, logger);
    expect(await checkOf(analysisId)).toMatchObject({ status: 'waiting' });

    await h.ctx.db
      .delete(jobs)
      .where(and(eq(jobs.queue, AI_REVIEW_QUEUE), sql`${jobs.payload} ->> 'runId' = ${run.id}`));
    await reconcileStuckTaskChecks(h.ctx.db, logger);
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({ status: 'failed', reason: 'internal', detail: null });
    expect(check.finishedAt).not.toBeNull();
    expect(loggedFor('Task check ended without its job', check.id)).toEqual([
      [
        'warn',
        { checkId: check.id, status: 'failed', reason: 'internal' },
        'Task check ended without its job',
      ],
    ]);
    expect(await decorationsOf(analysisId)).toHaveLength(1);
  });

  it('a check left running by a dead try of its job is ended failed internal by the next try', async () => {
    const { analysisId, branchId } = await reviewed();
    expect(await checkAgain(branchId)).toBe('queued');
    const { id: checkId } = await checkOf(analysisId);
    await forgetDecorations();
    // The first try starts the check and dies: its lease expires and the queue gives the job back.
    const claimed = await claimJob(h.ctx.db, TASK_CHECK_QUEUE, 'a-worker-that-dies', 60_000);
    expect(claimed).toMatchObject({ payload: { checkId }, attempts: 1 });
    await startTaskCheck(h.ctx.db, checkId, HEAD);
    await h.ctx.db
      .update(jobs)
      .set({ lockedUntil: sql`now() - interval '1 second'` })
      .where(eq(jobs.id, claimed!.id));
    await reapExpiredLeases(h.ctx.db);

    const from = llm.requests.length;
    expect(await runJobs()).toBe(1);
    expect(llm.requests).toHaveLength(from);
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({ status: 'failed', reason: 'internal', detail: null });
    expect(check.finishedAt).not.toBeNull();
    expect(loggedFor('Task check ended', checkId)).toEqual([
      ['info', { checkId, status: 'failed', reason: 'internal' }, 'Task check ended'],
    ]);
    expect(await decorationsOf(analysisId)).toHaveLength(1);
  });

  it('a Check again claimed while the server stops leaves the check waiting for its retry', async () => {
    const { analysisId, branchId } = await reviewed();
    expect(await checkAgain(branchId)).toBe('queued');
    const { id: checkId } = await checkOf(analysisId);
    await forgetDecorations();
    // The server is stopping when its worker takes the job (K43): the check is not started, and
    // the job asks its provider nothing.
    const from = llm.requests.length;
    gitlab.clearRequests();
    expect(await runJobs({ shutdown: AbortSignal.abort() })).toBe(1);
    expect(llm.requests).toHaveLength(from);
    expect(gitlab.requests).toEqual([]);
    expect(await checkOf(analysisId)).toMatchObject({
      status: 'waiting',
      requestedBy: 'alice',
      startedAt: null,
      finishedAt: null,
    });
    expect(loggedFor('Task check ended', checkId)).toEqual([]);
    expect(await decorationsOf(analysisId)).toEqual([]);
    // Its job comes again a few seconds on, for the server that is up then, and checks it.
    expect(await queuedCheckJobsOf(checkId)).toEqual([
      { later: true, concurrencyKey: reviewRunKey(branchId), maxAttempts: TASK_CHECK_MAX_ATTEMPTS },
    ]);
    await checkJobDueNow(checkId);
    answering(2, CHECKED);
    expect(await runJobs()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    expect(await checkOf(analysisId)).toMatchObject({ status: 'done', requestedBy: 'alice' });
  });

  it('a server that starts stopping after the job took its check, before it started, gives it back too', async () => {
    const { analysisId, branchId } = await reviewed();
    expect(await checkAgain(branchId)).toBe('queued');
    const { id: checkId } = await checkOf(analysisId);
    // The stop comes while the job reads the merge request's state: the job took the check, and
    // has not started it.
    const stop = new AbortController();
    gitlab.inject('GET', /\/merge_requests\/\d+$/, {
      status: 200,
      passThrough: true,
      before: () => Promise.resolve(stop.abort()),
    });
    const from = llm.requests.length;
    expect(await runJobs({ shutdown: stop.signal })).toBe(1);
    expect(llm.requests).toHaveLength(from);
    expect(await checkOf(analysisId)).toMatchObject({ status: 'waiting', startedAt: null });
    expect(await queuedCheckJobsOf(checkId)).toEqual([
      { later: true, concurrencyKey: reviewRunKey(branchId), maxAttempts: TASK_CHECK_MAX_ATTEMPTS },
    ]);
    await checkJobDueNow(checkId);
    answering(2, CHECKED);
    expect(await runJobs()).toBe(1);
    expect(await checkOf(analysisId)).toMatchObject({ status: 'done', requestedBy: 'alice' });
  });

  it('a closed merge request skips a check-only job as closed; a draft is checked, as a person asked', async () => {
    // A draft: its review is skipped, and its check with it (R4). Check again checks it.
    const draft = mergeRequest({ draft: true });
    const drafted = await analysisOf(draft);
    await snapshotOf(drafted, draft);
    expect(await runJobs()).toBe(1);
    const skipped = await checkOf(drafted);
    expect(skipped).toMatchObject({ status: 'skipped', reason: 'draft' });
    expect(await checkAgain(skipped.branchId)).toBe('queued');
    let from = llm.requests.length;
    answering(2, CHECKED);
    expect(await runJobs()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    expect(await checkOf(drafted)).toMatchObject({ status: 'done', requestedBy: 'alice' });

    // Merged after Check again: no call, and the merge request keeps no copy of its repository.
    const { mr, analysisId, branchId } = await reviewed();
    expect(await checkAgain(branchId)).toBe('queued');
    gitlab.updateMergeRequest(GITLAB_PROJECT, mr, { state: 'merged' });
    from = llm.requests.length;
    expect(await runJobs()).toBe(1);
    expect(llm.requests).toHaveLength(from);
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'skipped',
      reason: 'closed',
      detail: null,
      startedAt: null,
    });
    expect(check.finishedAt).not.toBeNull();
    expect(
      await h.ctx.db
        .select({ id: reviewSnapshots.id })
        .from(reviewSnapshots)
        .where(eq(reviewSnapshots.analysisId, analysisId)),
    ).toEqual([]);
  });

  it('a check-only job whose snapshot is deleted while it traces ends skipped no_snapshot and stores nothing', async () => {
    const { analysisId, branchId } = await reviewed();
    expect(await checkAgain(branchId)).toBe('queued');
    await forgetDecorations();
    const from = llm.requests.length;
    answering(2, {
      ...CHECKED,
      'task-trace': async () => {
        await deleteBranchSnapshots(h.ctx.db, branchId);
        return TRACED;
      },
    });
    expect(await runJobs()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    // The job's stop check sees the snapshot gone, and the job ends the check by that (K3).
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'skipped',
      reason: 'no_snapshot',
      detail: null,
      sources: null,
      requirements: KEPT,
      rows: null,
      modelCalls: 2,
    });
    expect(check.finishedAt).not.toBeNull();
    expect(loggedFor('Task check ended', check.id)).toEqual([
      ['info', { checkId: check.id, status: 'skipped', reason: 'no_snapshot' }, 'Task check ended'],
    ]);
    expect(await decorationsOf(analysisId)).toHaveLength(1);
  });

  it('Task check switched off while a check-only job traces ends it skipped inactive', async () => {
    const { analysisId, branchId } = await reviewed();
    expect(await checkAgain(branchId)).toBe('queued');
    const from = llm.requests.length;
    answering(2, {
      ...CHECKED,
      'task-trace': async () => {
        await switchOff('taskCheck');
        return TRACED;
      },
    });
    expect(await runJobs()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    // The step's own stop (K42), which the job gets through the step.
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'skipped',
      reason: 'inactive',
      detail: 'task_check_off',
      requirements: KEPT,
      rows: null,
      modelCalls: 2,
    });
    expect(loggedFor('Task check ended', check.id)).toEqual([
      [
        'info',
        { checkId: check.id, status: 'skipped', reason: 'inactive', detail: 'task_check_off' },
        'Task check ended',
      ],
    ]);
  });

  it('a newer analysis while Check again traces ends the check superseded', async () => {
    const { mr, analysisId, branchId } = await reviewed();
    expect(await checkAgain(branchId)).toBe('queued');
    const { id: checkId } = await checkOf(analysisId);
    await forgetDecorations();
    const from = llm.requests.length;
    // A push while the trace answers: its ingestion supersedes the check and deletes the snapshot
    // the job opened (R16), and the newer analysis gets a run of its own.
    answering(2, {
      ...CHECKED,
      'task-trace': async () => {
        await analysisOf(mr, 2);
        return TRACED;
      },
    });
    // The newer run's job is not due: it waits for the newer snapshot.
    expect(await runJobs()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    // Nothing of its outcome is stored, and what it spent stays on it (K3).
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'superseded',
      reason: null,
      detail: null,
      sources: null,
      requirements: KEPT,
      rows: null,
      modelCalls: 2,
    });
    expect(check.finishedAt).not.toBeNull();
    expect(loggedFor('Task check ended', checkId)).toEqual([]);
    expect(await decorationsOf(analysisId)).toEqual([]);
  });

  it('review switched off while Check again traces ends the check skipped inactive', async () => {
    const { analysisId, branchId } = await reviewed();
    expect(await checkAgain(branchId)).toBe('queued');
    const { id: checkId } = await checkOf(analysisId);
    await forgetDecorations();
    const from = llm.requests.length;
    answering(2, {
      ...CHECKED,
      'task-trace': async () => {
        await switchOff('review');
        return TRACED;
      },
    });
    expect(await runJobs()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    // The job's stop check (K3), asked before Task check's own (K42), gives review's reason.
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'skipped',
      reason: 'inactive',
      detail: 'review_disabled',
      requirements: KEPT,
      rows: null,
      modelCalls: 2,
    });
    expect(check.finishedAt).not.toBeNull();
    expect(loggedFor('Task check ended', checkId)).toEqual([
      [
        'info',
        { checkId, status: 'skipped', reason: 'inactive', detail: 'review_disabled' },
        'Task check ended',
      ],
    ]);
    expect(await decorationsOf(analysisId)).toHaveLength(1);
  });

  it('a provider changed while Check again traces ends the check skipped inactive', async () => {
    const { analysisId, branchId } = await reviewed();
    expect(await checkAgain(branchId)).toBe('queued');
    const { id: checkId } = await checkOf(analysisId);
    await forgetDecorations();
    const from = llm.requests.length;
    // The instance moves to another model while the trace answers, with consents that name it:
    // review and Task check are still on, but not with the provider the job began with (R10).
    answering(2, {
      ...CHECKED,
      'task-trace': async () => {
        await switchReviewOn(h.ctx.db, {
          secretKey: h.ctx.config.secretKey,
          fake: llm,
          organizationId: h.organizationId,
          userId: h.ctx.adminId,
          taskCheck: true,
          over: {
            pricing: null,
            provider: { ...configuredProvider(h.ctx.config.secretKey, llm), model: 'other-model' },
          },
        });
        return TRACED;
      },
    });
    expect(await runJobs()).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'skipped',
      reason: 'inactive',
      detail: 'provider_changed',
      requirements: KEPT,
      rows: null,
      modelCalls: 2,
    });
    expect(loggedFor('Task check ended', checkId)).toEqual([
      [
        'info',
        { checkId, status: 'skipped', reason: 'inactive', detail: 'provider_changed' },
        'Task check ended',
      ],
    ]);
  });

  it('a server stop after Check again started ends the check failed internal', async () => {
    const { analysisId, branchId } = await reviewed();
    expect(await checkAgain(branchId)).toBe('queued');
    const { id: checkId } = await checkOf(analysisId);
    await forgetDecorations();
    const from = llm.requests.length;
    // The server starts stopping while the trace answers, once the check has started (K43).
    const stop = new AbortController();
    answering(2, {
      ...CHECKED,
      'task-trace': () => {
        stop.abort();
        return TRACED;
      },
    });
    expect(await runJobs({ shutdown: stop.signal })).toBe(1);
    expect(rolesFrom(from)).toEqual(['task-requirements', 'task-trace']);
    // The check did not finish (K3): it is not left running, and no job comes again for it.
    const check = await checkOf(analysisId);
    expect(check).toMatchObject({
      status: 'failed',
      reason: 'internal',
      detail: null,
      requirements: KEPT,
      rows: null,
    });
    expect(check.startedAt).not.toBeNull();
    expect(check.finishedAt).not.toBeNull();
    expect(loggedFor('Task check ended', checkId)).toEqual([
      ['info', { checkId, status: 'failed', reason: 'internal' }, 'Task check ended'],
    ]);
    // The stop's end, not an error's.
    expect(loggedFor('Task check failed', checkId)).toEqual([]);
    expect(await queuedCheckJobsOf(checkId)).toEqual([]);
    expect(await decorationsOf(analysisId)).toHaveLength(1);
  });
});
