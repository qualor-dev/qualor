import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createFakeForgejo, type FakeForgejo } from '../../../test/fake-forgejo';
import {
  forgejoConnection,
  forgejoPullRequestReport,
  forgejoTestConfig,
  mappedForgejoProject,
} from '../../../test/forgejo';
import { createIngestHarness, type IngestHarness } from '../../../test/ingest';
import { engine, file, finding, reportWith } from '../../../test/reports';
import { PUBLIC_URL, decorationDeps, queuedDecorations, runDecorations } from '../../../test/scm';
import { analyses, branches, issues } from '../../db/schema';
import { issueMarker, markerOf, reviewMarker } from '../markdown';
import { enqueueDecoration } from '../queue';
import { statusName } from '../render';
import { pullRequestSlotKey } from '../runtime';
import { MAX_OTHER_REVIEWS } from './threads';

const HEAD = '1'.repeat(40);
/** src/a.ts: lines 1-2 are context, lines 3-5 are added. */
const DIFF = [
  'diff --git a/src/a.ts b/src/a.ts',
  '--- a/src/a.ts',
  '+++ b/src/a.ts',
  '@@ -1,2 +1,5 @@',
  ' a',
  ' b',
  '+c',
  '+d',
  '+e',
  '',
].join('\n');
/** The same file after a later commit removed lines 4 and 5: only line 3 is added. */
const SHORT_DIFF = [
  'diff --git a/src/a.ts b/src/a.ts',
  '--- a/src/a.ts',
  '+++ b/src/a.ts',
  '@@ -1,2 +1,3 @@',
  ' a',
  ' b',
  '+c',
  '',
].join('\n');
const CHECKOUT_OTHER = 'the workflow analysed a commit other than the pull request’s head';
const PENDING = 'has a review on this pull request that was never submitted';
const STALE = 'Inline comments wait for the analysis of the pull request’s latest commit.';

describe('Forgejo decoration (docs/guide/forgejo.md)', () => {
  let h: IngestHarness;
  let fake: FakeForgejo;
  let connectionId: string;
  let nextRepo = 1;
  let day = 1;

  /** A mapped project on its own repository with an open pull request #7 at HEAD. */
  const setup = async (key: string) => {
    const name = `repo-${nextRepo++}`;
    const full = `acme/${name}`;
    fake.addRepository(full);
    fake.addPull(full, { number: 7, headSha: HEAD, diff: DIFF });
    const { project, ingest } = await projectOn(key, full);
    return { project, full, name, ingest };
  };
  /** A project mapped to `full`, and the ingest of its analyses of pull request #7. */
  const projectOn = async (key: string, full: string) => {
    const project = await mappedForgejoProject(h, key, full, connectionId);
    const ingest = (
      lines: number[],
      forgejo: { runId: string; checkout?: 'head' | 'other' } = { runId: '5', checkout: 'head' },
      revision = HEAD,
    ) =>
      project.ingestOk(
        forgejoPullRequestReport(7, revision, {
          projectKey: project.key,
          analysisDate: new Date(Date.UTC(2026, 11, 1, 10) + 86_400_000 * day++).toISOString(),
          engines: [engine('eslint')],
          files: [file('src/a.ts', { newLines: [[1, 60]] })],
          findings: lines.map((line) => finding({ path: 'src/a.ts', line })),
          forgejo,
        }),
      );
    return { project, ingest };
  };
  const statusesOf = (full: string) => fake.statuses.filter((s) => s.repo === full);
  const summaries = (full: string) =>
    fake.comments.filter((c) => c.repo === full && markerOf(c.body)?.kind === 'summary');
  const threadsOf = (full: string) => fake.reviewComments.filter((c) => c.repo === full);
  const reviewsOf = (full: string) => fake.reviews.filter((r) => r.repo === full);
  const run = () => runDecorations(h, decorationDeps(h));

  let nextPerson = 90_000;
  /** A person's review of their own with one comment on `line` of src/a.ts: a reply in its thread. */
  const personReplies = (full: string, line: number, commitId = HEAD) => {
    const reviewId = nextPerson++;
    const commentId = nextPerson++;
    fake.reviews.push({
      id: reviewId,
      repo: full,
      number: 7,
      body: 'A question.',
      commitId,
      userId: 9,
      commentIds: [commentId],
    });
    fake.reviewComments.push({
      id: commentId,
      repo: full,
      number: 7,
      reviewId,
      path: 'src/a.ts',
      position: line,
      body: 'Why is this a problem?',
      commitId,
      userId: 9,
    });
  };

  /** An unsubmitted review of the token user, with a comment of each text on line 3 of src/a.ts. */
  const leaveReview = (full: string, texts: string[], body = '') => {
    const id = nextPerson++;
    const common = { repo: full, number: 7, commitId: HEAD, userId: fake.botId };
    const commentIds = texts.map((text) => {
      const commentId = nextPerson++;
      fake.reviewComments.push({
        ...common,
        id: commentId,
        reviewId: id,
        path: 'src/a.ts',
        position: 3,
        body: text,
      });
      return commentId;
    });
    fake.reviews.push({ ...common, id, body, commentIds, pending: true });
    return id;
  };
  const leaveDraft = (full: string, text: string) => leaveReview(full, [text]);
  const firstIssueOf = async (projectId: string) => {
    const [issue] = await h.ctx.db
      .select({ id: issues.id })
      .from(issues)
      .where(eq(issues.projectId, projectId));
    return issue!.id;
  };

  /** Enqueues the decoration of `analysisId` again, as its ingestion did: the same job. */
  const enqueueAgain = async (analysisId: string) => {
    const [analysis] = await h.ctx.db
      .select({ branchId: analyses.branchId })
      .from(analyses)
      .where(eq(analyses.id, analysisId));
    await enqueueDecoration(h.ctx.db, {
      analysisId,
      branchId: analysis!.branchId!,
      gitlab: null,
      forgejo: { runId: '5', checkout: 'head' },
    });
  };

  beforeAll(async () => {
    fake = await createFakeForgejo();
    h = await createIngestHarness({ config: forgejoTestConfig(fake) });
    connectionId = await forgejoConnection(h, fake);
  });
  afterAll(async () => {
    await h.close();
    await fake.close();
  });
  beforeEach(() => {
    fake.clearRequests();
    fake.clearInjections();
  });

  it('sets a commit status on a main-branch analysis, with its name, state and link', async () => {
    fake.addRepository('acme/main-only');
    const project = await mappedForgejoProject(h, 'fj/main', 'acme/main-only', connectionId);
    const report = reportWith({ projectKey: project.key, revision: 'c'.repeat(40) });
    await project.ingestOk({
      ...report,
      scm: { ...report.scm, provider: 'forgejo', forgejo: { runId: '5' } },
    });
    expect(await run()).toBe(1);
    const [main] = await h.ctx.db.select().from(branches).where(eq(branches.projectId, project.id));
    expect(statusesOf('acme/main-only')).toEqual([
      expect.objectContaining({
        context: statusName(project.key),
        sha: 'c'.repeat(40),
        status: 'failure',
        targetUrl: `${PUBLIC_URL}/projects/${project.id}/branches/${main!.id}`,
      }),
    ]);
    expect(statusesOf('acme/main-only')[0]?.description).toMatch(
      /^Quality gate failed: new_issues \d+ > 0$/,
    );
    expect(fake.comments.filter((c) => c.repo === 'acme/main-only')).toEqual([]);
    expect(reviewsOf('acme/main-only')).toEqual([]);
  });

  it('a pull request’s new issues become one review of comments, then one summary', async () => {
    const { project, full, name, ingest } = await setup('fj/pr');
    await ingest([1, 3, 4]); // line 1 is new code for Qualor, but not an added line of the diff
    await run();
    expect(fake.writes()).toEqual([
      `POST /repos/acme/${name}/statuses/${HEAD}`,
      `POST /repos/acme/${name}/pulls/7/reviews`,
      `POST /repos/acme/${name}/issues/7/comments`,
    ]);
    expect(statusesOf(full)).toHaveLength(1);
    expect(reviewsOf(full)).toHaveLength(1);
    const comments = threadsOf(full);
    expect(comments.map((c) => c.position).sort()).toEqual([3, 4]);
    for (const comment of comments) {
      expect(comment).toMatchObject({ path: 'src/a.ts', commitId: HEAD, userId: fake.botId });
      expect(markerOf(comment.body)?.kind).toBe('issue');
    }
    const sentence = '2 new issues are commented inline; 1 could not be placed on the diff.';
    expect(summaries(full)).toHaveLength(1);
    expect(summaries(full)[0]?.body).toContain(sentence);
    expect(statusesOf(full)[0]?.context).toBe(statusName(project.key));
  });

  it('a second decoration of the same analysis writes nothing', async () => {
    const { full, ingest } = await setup('fj/rerun');
    const analysisId = await ingest([1, 3, 4]);
    await run();
    const counts = [statusesOf(full).length, threadsOf(full).length, summaries(full).length];
    expect(counts).toEqual([1, 2, 1]);
    fake.clearRequests();
    await enqueueAgain(analysisId);
    await run();
    // It read the status, the reviews and the comments, and changed none of them.
    expect(fake.requests.some((r) => r.method === 'GET')).toBe(true);
    expect(fake.writes()).toEqual([]);
    expect([statusesOf(full).length, threadsOf(full).length, summaries(full).length]).toEqual(
      counts,
    );
  });

  it('a new analysis with the same result adds no status, review or thread', async () => {
    const { full, name, ingest } = await setup('fj/same');
    await ingest([3, 4]);
    await run();
    const summaryId = summaries(full)[0]!.id;
    const threads = threadsOf(full).map((c) => c.id);
    fake.clearRequests();
    await ingest([3, 4]);
    await run();
    expect(fake.writes().filter((w) => w.includes('/statuses/'))).toEqual([]);
    expect(fake.writes().filter((w) => w.includes('/reviews'))).toEqual([]);
    expect(threadsOf(full).map((c) => c.id)).toEqual(threads);
    expect(summaries(full).map((c) => c.id)).toEqual([summaryId]);
    // At most the summary is edited, in place.
    const edits = fake.writes().filter((w) => !w.startsWith(`PATCH /repos/acme/${name}/issues/`));
    expect(edits).toEqual([]);
  });

  it('notes a fixed issue beside its thread, once, with no second thread', async () => {
    const { full, ingest } = await setup('fj/fixed');
    await ingest([3, 4]);
    await run();
    expect(threadsOf(full)).toHaveLength(2);
    // Line 4 is fixed: Forgejo cannot resolve a conversation, so a note joins its thread.
    await ingest([3]);
    await run();
    const notes = threadsOf(full).filter((c) => markerOf(c.body)?.kind === 'fixed');
    expect(notes).toHaveLength(1);
    expect(notes[0]).toMatchObject({ path: 'src/a.ts', position: 4 });
    expect(notes[0]).toMatchObject({ commitId: HEAD });
    expect(notes[0]?.body).toContain('is no longer open in the analysis of');
    expect(threadsOf(full).filter((c) => markerOf(c.body)?.kind === 'issue')).toHaveLength(2);
    // The same fix is not noted again.
    fake.clearRequests();
    await ingest([3]);
    await run();
    expect(threadsOf(full).filter((c) => markerOf(c.body)?.kind === 'fixed')).toHaveLength(1);
    expect(fake.writes().filter((w) => w.endsWith('/reviews'))).toEqual([]);
  });

  it('notes a fixed issue on the commit its thread was made on when a later commit removed the line', async () => {
    const { full, ingest } = await setup('fj/outdated');
    await ingest([3, 4]);
    await run();
    const next = '2'.repeat(40);
    fake.addPull(full, { number: 7, headSha: next, diff: SHORT_DIFF });
    fake.clearRequests();
    // Line 4 is fixed, and is no longer in the diff of the new head.
    await ingest([3], undefined, next);
    await run();
    const notes = threadsOf(full).filter((c) => markerOf(c.body)?.kind === 'fixed');
    expect(notes).toHaveLength(1);
    // The note joins the thread where it was made: on its own commit and line, not on the head.
    expect(notes[0]).toMatchObject({ path: 'src/a.ts', position: 4, commitId: HEAD });
    expect(markerOf(notes[0]!.body)).toMatchObject({ kind: 'fixed', sha: next });
    expect(reviewsOf(full).at(-1)).toMatchObject({ commitId: HEAD });
    // One review carries it: Forgejo never refuses a position, so there is no retry.
    expect(fake.writes().filter((w) => w.endsWith('/reviews'))).toHaveLength(1);
  });

  it('keeps one thread, and notes it there, for a line an earlier commit wrote', async () => {
    const { full, ingest } = await setup('fj/blamed');
    const first = '3'.repeat(40);
    const blame = { 'src/a.ts:4': { commitId: first, line: 9 } };
    fake.addPull(full, { number: 7, headSha: HEAD, diff: DIFF, blame });
    await ingest([3, 4]);
    await run();
    // Forgejo keeps the thread of line 4 on the first commit: it is found by its marker.
    fake.clearRequests();
    await ingest([3, 4]);
    await run();
    expect(fake.writes().filter((w) => w.endsWith('/reviews'))).toEqual([]);
    await ingest([3]);
    await run();
    const notes = threadsOf(full).filter((c) => markerOf(c.body)?.kind === 'fixed');
    expect(notes).toHaveLength(1);
    expect(notes[0]).toMatchObject({ path: 'src/a.ts', position: 9, commitId: first });
  });

  it('notes an issue that is open again, once, in its thread', async () => {
    const { full, ingest } = await setup('fj/reopened');
    await ingest([3, 4]);
    await run();
    await ingest([3]);
    await run();
    await ingest([3, 4]);
    await run();
    const reopened = threadsOf(full).filter((c) => /qualor:reopened/.test(c.body));
    expect(reopened).toHaveLength(1);
    expect(reopened[0]).toMatchObject({ path: 'src/a.ts', position: 4, commitId: HEAD });
    expect(reopened[0]?.body.split('\n')[0]).toMatch(/^<!-- qualor:reopened [0-9a-f-]{36} -->$/);
    // Neither note is written again, and no thread is made for the issue that came back.
    fake.clearRequests();
    await ingest([3, 4]);
    await run();
    expect(fake.writes().filter((w) => w.endsWith('/reviews'))).toEqual([]);
    expect(threadsOf(full).filter((c) => markerOf(c.body)?.kind === 'issue')).toHaveLength(2);
  });

  it('notes an issue a person decided on, unless a person replied in its thread', async () => {
    const { project, full, ingest } = await setup('fj/decided');
    const analysisId = await ingest([3, 4]);
    await run();
    personReplies(full, 3);
    await h.ctx.db
      .update(issues)
      .set({ status: 'false_positive' })
      .where(eq(issues.projectId, project.id));
    await enqueueAgain(analysisId);
    await run();
    const notes = threadsOf(full).filter((c) => markerOf(c.body)?.kind === 'fixed');
    expect(notes.map((c) => c.position)).toEqual([4]);
    // The same status is not noted again.
    fake.clearRequests();
    await enqueueAgain(analysisId);
    await run();
    expect(fake.writes().filter((w) => w.endsWith('/reviews'))).toEqual([]);
  });

  it('notes a fixed issue with the fixed note when a person replied in its thread', async () => {
    const { full, ingest } = await setup('fj/fixed-replied');
    await ingest([3, 4]);
    await run();
    personReplies(full, 4);
    // Both issues are fixed: line 3 has no reply, line 4 has one.
    await ingest([]);
    await run();
    const notes = threadsOf(full).filter((c) => markerOf(c.body)?.kind === 'fixed');
    const bodyAt = (line: number) => notes.find((c) => c.position === line)?.body ?? '';
    expect(notes).toHaveLength(2);
    expect(bodyAt(3)).toContain('is no longer open in the analysis of');
    expect(bodyAt(4)).toContain('Qualor leaves this thread open because someone replied');
    expect(bodyAt(3)).not.toContain('someone replied');
    // Neither is written again.
    fake.clearRequests();
    await ingest([]);
    await run();
    expect(fake.writes().filter((w) => w.endsWith('/reviews'))).toEqual([]);
  });

  it('writes no note for a fixed issue when it cannot tell whether a person replied', async () => {
    const { full, ingest } = await setup('fj/fixed-unknown');
    await ingest([3, 4]);
    await run();
    // More reviews of other people than one job reads the comments of.
    for (let i = 0; i <= MAX_OTHER_REVIEWS; i++) personReplies(full, 5);
    await ingest([3]);
    await run();
    expect(threadsOf(full).filter((c) => markerOf(c.body)?.kind === 'fixed')).toEqual([]);
  });

  it('never shows the GitHub warning about unresolved conversations: fixed notes are its path', async () => {
    const { full, ingest } = await setup('fj/no-unresolved');
    await ingest([3, 4]);
    await run();
    const from = h.ctx.logs.length;
    await ingest([3]);
    await run();
    // GitHub's `mayResolveThreads = false` fallback logs that conversations were not resolved and
    // asks for a permission; Forgejo has neither the permission nor the warning.
    const log = h.ctx.logs.slice(from).join('\n');
    expect(log).not.toMatch(/not resolved or reopened|resolve the conversation|Contents: Read/);
    const summary = summaries(full).at(-1)?.body ?? '';
    expect(summary).not.toMatch(/unresolved|not resolved|permission/i);
    // The fixed note, with its marker, is what stands for the resolution.
    expect(threadsOf(full).filter((c) => markerOf(c.body)?.kind === 'fixed')).toHaveLength(1);
  });

  it('checkout other: no review, and the summary says why', async () => {
    const { full, ingest } = await setup('fj/merge');
    await ingest([3], { runId: '5', checkout: 'other' });
    await run();
    expect(reviewsOf(full)).toEqual([]);
    expect(summaries(full)[0]?.body).toContain(CHECKOUT_OTHER);
  });

  it('a stale head: no review, and the summary says the pull request moved', async () => {
    const { full, ingest } = await setup('fj/stale');
    fake.addPull(full, { number: 7, headSha: '2'.repeat(40), diff: DIFF });
    await ingest([3]);
    await run();
    expect(reviewsOf(full)).toEqual([]);
    expect(summaries(full)[0]?.body).toContain(STALE);
  });

  it('holds its comments back while the account has a review a person never submitted', async () => {
    const { full, name, ingest } = await setup('fj/draft');
    const draft = leaveDraft(full, 'Not sure about this yet.');
    const analysisId = await ingest([3]);
    await run();
    expect(reviewsOf(full)).toMatchObject([{ id: draft, pending: true }]);
    expect(threadsOf(full).map((c) => c.body)).toEqual(['Not sure about this yet.']);
    expect(summaries(full)[0]?.body).toContain(PENDING);
    // Another project's comment is not this project's to delete either.
    const other = await setup('fj/draft-other');
    await other.ingest([3]);
    const [foreign] = await h.ctx.db
      .select({ id: issues.id })
      .from(issues)
      .where(eq(issues.projectId, other.project.id));
    fake.reviewComments.find((c) => c.reviewId === draft)!.body = issueMarker(foreign!.id);
    await enqueueAgain(analysisId);
    await run();
    expect(reviewsOf(full)).toMatchObject([{ id: draft, pending: true }]);
    // Once it is gone, the comments are written and the summary says so.
    fake.reviews.splice(
      fake.reviews.findIndex((r) => r.id === draft),
      1,
    );
    fake.reviewComments.splice(
      fake.reviewComments.findIndex((c) => c.reviewId === draft),
      1,
    );
    fake.clearRequests();
    await enqueueAgain(analysisId);
    await run();
    expect(fake.writes()).toContain(`POST /repos/acme/${name}/pulls/7/reviews`);
    expect(threadsOf(full)).toHaveLength(1);
    expect(summaries(full)[0]?.body).not.toContain(PENDING);
  });

  it('deletes the review an interrupted decoration left, then writes its comments once', async () => {
    const { project, full, name, ingest } = await setup('fj/leftover');
    await ingest([3]);
    const [issue] = await h.ctx.db
      .select({ id: issues.id })
      .from(issues)
      .where(eq(issues.projectId, project.id));
    const draft = leaveDraft(full, `${issueMarker(issue!.id)}\nleft behind`);
    await run();
    expect(fake.writes()).toEqual([
      `POST /repos/acme/${name}/statuses/${HEAD}`,
      `DELETE /repos/acme/${name}/pulls/7/reviews/${draft}`,
      `POST /repos/acme/${name}/pulls/7/reviews`,
      `POST /repos/acme/${name}/issues/7/comments`,
    ]);
    expect(threadsOf(full)).toHaveLength(1);
    expect(threadsOf(full)[0]?.body).not.toContain('left behind');
  });

  it('leaves an unsubmitted review alone when it has nothing to write', async () => {
    const { full, ingest } = await setup('fj/draft-idle');
    await ingest([]);
    const draft = leaveDraft(full, 'Not sure about this yet.');
    await run();
    expect(reviewsOf(full)).toMatchObject([{ id: draft, pending: true }]);
    expect(summaries(full)[0]?.body).not.toContain(PENDING);
  });

  it('a closed pull request: the status is set, no review and no summary', async () => {
    const { full, ingest } = await setup('fj/closed');
    fake.addPull(full, { number: 7, state: 'closed', headSha: HEAD, diff: DIFF });
    await ingest([3]);
    await run();
    expect(statusesOf(full)).toHaveLength(1);
    expect(reviewsOf(full)).toEqual([]);
    expect(summaries(full)).toEqual([]);
  });

  it('a diff without the line leaves its issue unplaced', async () => {
    const { full, ingest } = await setup('fj/unplaced');
    const short = ['--- a/src/a.ts', '+++ b/src/a.ts', '@@ -1,2 +1,3 @@', ' a', ' b', '+c', ''];
    fake.addPull(full, { number: 7, headSha: HEAD, diff: short.join('\n') });
    await ingest([3, 4]);
    await run();
    expect(threadsOf(full).map((c) => c.position)).toEqual([3]);
    expect(summaries(full)[0]?.body).toContain(
      '1 new issue is commented inline; 1 could not be placed on the diff.',
    );
  });

  it.each([
    { what: 'a text', key: 'fj/draft-text', body: 'My own notes.', extra: [] as string[] },
    { what: 'a comment', key: 'fj/draft-mixed', body: '', extra: ['Not sure about this yet.'] },
  ])('holds back for its comment in a review with $what of a person’s', async (row) => {
    const { key, body, extra } = row;
    const { project, full, ingest } = await setup(key);
    await ingest([3]);
    const own = issueMarker(await firstIssueOf(project.id));
    const draft = leaveReview(full, [own, ...extra], body);
    await run();
    expect(fake.writes().filter((w) => w.includes('/reviews'))).toEqual([]);
    expect(reviewsOf(full)).toMatchObject([{ id: draft, pending: true }]);
    expect(threadsOf(full)).toHaveLength(1 + extra.length);
    expect(summaries(full)[0]?.body).toContain(PENDING);
  });

  it('neither deletes nor waits for an empty unsubmitted review, which its own takes over', async () => {
    const { full, ingest } = await setup('fj/draft-empty');
    const draft = leaveReview(full, []);
    await ingest([3]);
    await run();
    expect(fake.writes().filter((w) => w.startsWith('DELETE '))).toEqual([]);
    // As on Forgejo, the pending review is the one submitted: same id, the decoration's text.
    expect(reviewsOf(full)).toMatchObject([{ id: draft, pending: false }]);
    expect(threadsOf(full)).toHaveLength(1);
    expect(summaries(full)[0]?.body).not.toContain(PENDING);
  });

  it('deletes an unsubmitted review that holds its marker and no comment', async () => {
    const { project, full, name, ingest } = await setup('fj/draft-marker');
    const draft = leaveReview(full, [], reviewMarker(project.id));
    await ingest([3]);
    await run();
    expect(fake.writes()).toContain(`DELETE /repos/acme/${name}/pulls/7/reviews/${draft}`);
    expect(reviewsOf(full)).toHaveLength(1);
    expect(reviewsOf(full)[0]?.id).not.toBe(draft);
  });

  it('deletes the review it left even when it has nothing to write', async () => {
    const { project, full, name, ingest } = await setup('fj/leftover-idle');
    const analysisId = await ingest([3]);
    await run();
    const draft = leaveDraft(full, issueMarker(await firstIssueOf(project.id)));
    fake.clearRequests();
    await enqueueAgain(analysisId);
    await run();
    expect(fake.writes()).toEqual([`DELETE /repos/acme/${name}/pulls/7/reviews/${draft}`]);
    expect(threadsOf(full)).toHaveLength(1);
  });

  it('keeps commenting while another user has a review they never submitted', async () => {
    const { full, ingest } = await setup('fj/draft-other-user');
    const draft = leaveDraft(full, 'Mine, not finished.');
    fake.reviews.find((r) => r.id === draft)!.userId = 9;
    await ingest([3]);
    await run();
    expect(reviewsOf(full)).toMatchObject([{ id: draft, pending: true }, { pending: false }]);
    expect(fake.writes().filter((w) => w.startsWith('DELETE '))).toEqual([]);
    expect(summaries(full)[0]?.body).not.toContain(PENDING);
  });

  it('writes nothing over a review a person started after the first listing', async () => {
    const { full, name, ingest } = await setup('fj/draft-late');
    await ingest([3]);
    let draft = 0;
    fake.after(`GET /repos/acme/${name}/pulls/7/reviews`, () => {
      draft = leaveDraft(full, 'Not sure about this yet.');
    });
    await run();
    expect(fake.writes().filter((w) => w.includes('/reviews'))).toEqual([]);
    expect(reviewsOf(full)).toMatchObject([{ id: draft, pending: true }]);
    expect(summaries(full)[0]?.body).toContain(PENDING);
  });

  it('writes its comments when the review to delete is already gone', async () => {
    const { project, full, name, ingest } = await setup('fj/leftover-gone');
    await ingest([3]);
    const draft = leaveDraft(full, issueMarker(await firstIssueOf(project.id)));
    fake.inject(`DELETE /repos/acme/${name}/pulls/7/reviews/${draft}`, 404);
    await run();
    expect(fake.writes()).toContain(`POST /repos/acme/${name}/pulls/7/reviews`);
    expect(summaries(full)[0]?.body).toContain('1 new issue is commented inline.');
  });

  it('after a review stopped half way, deletes what is there and writes each comment once', async () => {
    const { full, name, ingest } = await setup('fj/interrupted');
    await ingest([3, 4]);
    fake.interruptReview(1);
    await run();
    const [left] = reviewsOf(full);
    expect(left).toMatchObject({ pending: true, body: '' });
    expect(threadsOf(full)).toHaveLength(1);
    fake.clearRequests();
    await run(); // the retry, made due now
    expect(fake.writes()).toContain(`DELETE /repos/acme/${name}/pulls/7/reviews/${left!.id}`);
    expect(reviewsOf(full)).toHaveLength(1);
    expect(
      threadsOf(full)
        .map((c) => c.position)
        .sort(),
    ).toEqual([3, 4]);
    expect(summaries(full)[0]?.body).toContain('2 new issues are commented inline.');
  });

  it('decorates a pull request for one project of its repository at a time', async () => {
    const { full, ingest } = await setup('fj/twin-a');
    const twin = await projectOn('fj/twin-b', full);
    await ingest([3]);
    await run();
    await twin.ingest([4]);
    const deps = decorationDeps(h);
    const slot = pullRequestSlotKey(fake.url, full.toUpperCase(), '7');
    expect(deps.runtime.pullRequestSlots.tryTake(slot)).toBe(true);
    fake.clearRequests();
    await runDecorations(h, deps);
    // Busy: nothing of the pull request is read or written, and the job waits.
    expect(fake.requests.filter((r) => r.path.includes('/pulls/'))).toEqual([]);
    expect(reviewsOf(full)).toHaveLength(1);
    expect(await queuedDecorations(h)).toHaveLength(1);
    deps.runtime.pullRequestSlots.release(slot);
    await runDecorations(h, deps);
    expect(reviewsOf(full)).toHaveLength(2);
    expect(
      threadsOf(full)
        .map((c) => c.position)
        .sort(),
    ).toEqual([3, 4]);
    expect(summaries(full)).toHaveLength(2);
    // The slot is free again.
    expect(deps.runtime.pullRequestSlots.tryTake(slot)).toBe(true);
  });

  it('sees a person’s reply that Forgejo filed in Qualor’s own review', async () => {
    const { full, ingest } = await setup('fj/reply-inside');
    await ingest([3, 4]);
    await run();
    const thread = threadsOf(full).find((c) => c.position === 4)!;
    const reply = { ...thread, id: nextPerson++, userId: 9, body: 'Why is this a problem?' };
    fake.reviewComments.push(reply);
    fake.reviews.find((r) => r.id === thread.reviewId)!.commentIds.push(reply.id);
    await ingest([]);
    await run();
    const notes = threadsOf(full).filter((c) => markerOf(c.body)?.kind === 'fixed');
    const bodyAt = (line: number) => notes.find((c) => c.position === line)?.body ?? '';
    expect(bodyAt(4)).toContain('someone replied');
    expect(bodyAt(3)).not.toContain('someone replied');
  });

  it('does not take a comment on the same line of another commit for a reply', async () => {
    const { full, ingest } = await setup('fj/reply-other-commit');
    await ingest([3, 4]);
    await run();
    personReplies(full, 4, '3'.repeat(40));
    await ingest([3]);
    await run();
    const notes = threadsOf(full).filter((c) => markerOf(c.body)?.kind === 'fixed');
    expect(notes).toHaveLength(1);
    expect(notes[0]?.body).toContain('is no longer open in the analysis of');
  });
});
