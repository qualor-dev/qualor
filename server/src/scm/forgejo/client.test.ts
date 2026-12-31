import { readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createFakeForgejo, forgejoShape, type FakeForgejo } from '../../../test/fake-forgejo';
import { ScmError } from '../provider';
import { ForgejoClient, MAX_FORGEJO_DIFF_BYTES, MAX_FORGEJO_RESPONSE_BYTES } from './client';
import { FORGEJO_TEXT, forgejoMessage } from './errors';
import { FORGEJO_SHAPES } from './shapes';

const SHAPES_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../../test/forgejo-shapes',
);
const HEAD = 'a'.repeat(40);
const REPO = { owner: 'acme', repo: 'payments' };
/** src/a.ts: line 1 is context, lines 2 and 3 are added. */
const DIFF = [
  'diff --git a/src/a.ts b/src/a.ts',
  '--- a/src/a.ts',
  '+++ b/src/a.ts',
  '@@ -1,1 +1,3 @@',
  ' one',
  '+two',
  '+three',
  '',
].join('\n');
/** The added lines of DIFF, where a review comment may go. */
const PLACEABLE = new Map([['src/a.ts', new Set([2, 3])]]);

async function failure(promise: Promise<unknown>): Promise<ScmError> {
  try {
    await promise;
  } catch (err) {
    if (err instanceof ScmError) return err;
    throw err;
  }
  throw new Error('expected a ScmError');
}

describe('Forgejo client against the fake Forgejo', () => {
  let fake: FakeForgejo;
  const client = (
    overrides: { token?: string; allowInternalHosts?: boolean; maxRequests?: number } = {},
  ) =>
    new ForgejoClient(
      {
        baseUrl: fake.url,
        token: overrides.token ?? fake.token,
        allowInternalHosts: overrides.allowInternalHosts ?? true,
      },
      {
        timeoutMs: 2_000,
        ...(overrides.maxRequests ? { maxRequests: overrides.maxRequests } : {}),
      },
    );

  beforeAll(async () => {
    fake = await createFakeForgejo();
    fake.addRepository('acme/payments');
    fake.addPull('acme/payments', { number: 12, headSha: HEAD, diff: DIFF });
  });
  afterAll(() => fake.close());
  beforeEach(() => {
    fake.clearRequests();
    fake.clearInjections();
  });

  it('parses every recorded shape with the schema the client uses', () => {
    const schemaOf: Record<string, keyof typeof FORGEJO_SHAPES> = {
      'user.json': 'user',
      'repository.json': 'repository',
      'pull_request.json': 'pullRequest',
      'comment.json': 'comment',
      'commit_status.json': 'commitStatus',
      'combined_status.json': 'combinedStatus',
      'review.json': 'review',
      'review_comment.json': 'reviewComment',
      'review_comment_original_commit.json': 'reviewComment',
    };
    const files = readdirSync(SHAPES_DIR).filter((f) => f.endsWith('.json'));
    expect(files.sort()).toEqual(Object.keys(schemaOf).sort());
    for (const file of files) {
      const parsed = FORGEJO_SHAPES[schemaOf[file]!].safeParse(forgejoShape(file.slice(0, -5)));
      expect(parsed.success, file).toBe(true);
    }
  });

  it('reads a recorded comment at the commit and line that wrote its line', () => {
    // Recorded on Forgejo 17.0.4, on a pull request of two commits. The note was sent for the head
    // (b94021bb…), line 6; that line was written by the first commit, where it is line 7.
    const comment = FORGEJO_SHAPES.reviewComment.parse(forgejoShape('review_comment'));
    expect(comment).toMatchObject({
      commit_id: '187eee19b8d9d33b899e47d1970e3238e7f02b08',
      position: 7,
      original_commit_id: '',
      original_position: 0,
    });
  });

  it('reads a note posted on an earlier commit after a later commit changed its line', () => {
    // Recorded on Forgejo 17.0.4: POST …/reviews with the original commit_id answered 200, and the
    // comment is stored on that commit and line (its hunk is the earlier commit's), as the comment
    // it answers is: the note joins that thread.
    const parsed = FORGEJO_SHAPES.reviewComment.parse(
      forgejoShape('review_comment_original_commit'),
    );
    expect(parsed).toMatchObject({
      commit_id: '48eb9ec35028aa17d95e35256331f687b6ed22ab',
      original_commit_id: '',
      position: 3,
      original_position: 0,
    });
  });

  it('ignores fields it does not name, and reads a missing flag as false', () => {
    const pull = { ...forgejoShape('pull_request'), extra: { a: 1 }, draft: undefined };
    delete (pull as Record<string, unknown>)['merged'];
    const parsed = FORGEJO_SHAPES.pullRequest.safeParse(pull);
    expect(parsed.success).toBe(true);
    expect(parsed.data).toMatchObject({ number: 1, merged: false, draft: false });
  });

  it('reads the empty base SHA of a deleted base branch as null, and still refuses an empty head', async () => {
    fake.addPull('acme/payments', { number: 14, headSha: HEAD, baseSha: '', diff: DIFF });
    const pull = await client().pullRequest(REPO, '14');
    expect(pull).toMatchObject({ head: { sha: HEAD }, base: { sha: null } });
    fake.addPull('acme/payments', { number: 15, headSha: '', diff: DIFF });
    expect(await failure(client().pullRequest(REPO, '15'))).toMatchObject({ kind: 'bad_answer' });
    fake.addPull('acme/payments', { number: 16, headSha: HEAD, baseSha: 'main', diff: DIFF });
    expect(await failure(client().pullRequest(REPO, '16'))).toMatchObject({ kind: 'bad_answer' });
  });

  it('reads the token user', async () => {
    const user = await client().currentUser();
    expect(user).toMatchObject({ id: fake.botId, login: 'qualor-bot' });
    expect(fake.requests).toEqual([{ method: 'GET', path: '/user', query: '', body: '' }]);
  });

  it('reads the repository with the token user’s rights', async () => {
    const repo = await client().repository(REPO);
    expect(repo).toMatchObject({ full_name: 'acme/payments', permissions: { push: true } });
  });

  it('refuses a wrong token as auth, a missing repository as not found', async () => {
    const wrong = await failure(client({ token: 'nope' }).currentUser());
    expect(wrong).toMatchObject({ kind: 'auth', status: 401 });
    expect(wrong.message).not.toContain('nope');
    const missing = await failure(client().repository({ owner: 'acme', repo: 'absent' }));
    expect(missing).toMatchObject({ kind: 'not_found', message: FORGEJO_TEXT.notFound });
  });

  it('maps 403, 429 with its Retry-After, and 5xx to fixed texts', async () => {
    fake.inject('GET /user', 403);
    expect(await failure(client().currentUser())).toMatchObject({
      kind: 'auth',
      reason: 'permission_missing',
      message: FORGEJO_TEXT.permission,
    });
    fake.inject('GET /user', 429, { 'retry-after': '7' });
    expect(await failure(client().currentUser())).toMatchObject({
      kind: 'rate_limited',
      retryAfterSeconds: 7,
      status: 429,
    });
    fake.inject('GET /user', 502);
    expect(await failure(client().currentUser())).toMatchObject({ kind: 'transient', status: 502 });
  });

  it('refuses a loopback Forgejo unless its host is listed (SSRF)', async () => {
    const err = await failure(client({ allowInternalHosts: false }).currentUser());
    expect(err).toMatchObject({ kind: 'refused', reason: 'not_public' });
    expect(fake.requests).toHaveLength(0);
  });

  it('stops at its request budget', async () => {
    const small = client({ maxRequests: 2 });
    await small.currentUser();
    await small.currentUser();
    expect(await failure(small.currentUser())).toMatchObject({ kind: 'budget' });
    expect(small.requests).toBe(2);
  });

  it('refuses what is not an index, a SHA or an id before any request', async () => {
    const c = client();
    expect(await failure(c.pullRequest(REPO, 'feature/x'))).toMatchObject({
      reason: 'invalid_input',
    });
    expect(await failure(c.pullRequest(REPO, '../12'))).toMatchObject({ reason: 'invalid_input' });
    expect(await failure(c.latestStatuses(REPO, 'abc', 1))).toMatchObject({
      reason: 'invalid_input',
    });
    expect(await failure(c.latestStatuses(REPO, 'a'.repeat(41), 1))).toMatchObject({
      reason: 'invalid_input',
    });
    expect(await failure(c.updateIssueComment(REPO, 0, 'x'))).toMatchObject({
      reason: 'invalid_input',
    });
    expect(fake.requests).toHaveLength(0);
  });

  it('reads the pull request and its diff', async () => {
    const c = client();
    const pull = await c.pullRequest(REPO, '12');
    expect(pull).toMatchObject({ number: 12, state: 'open', head: { sha: HEAD } });
    expect(await c.pullRequestDiff(REPO, '12')).toBe(DIFF);
    expect(fake.requests.map((r) => r.path)).toEqual([
      '/repos/acme/payments/pulls/12',
      '/repos/acme/payments/pulls/12.diff',
    ]);
  });

  it('answers null for a diff over its bound', async () => {
    fake.addPull('acme/payments', {
      number: 13,
      headSha: HEAD,
      diff: `@@ -0,0 +1 @@\n+${'x'.repeat(MAX_FORGEJO_DIFF_BYTES)}\n`,
    });
    expect(await client().pullRequestDiff(REPO, '13')).toBeNull();
  });

  it('creates a comment, lists it with the others in one request, and edits it', async () => {
    const c = client();
    const first = await c.createIssueComment(REPO, '12', 'first');
    for (let n = 0; n < 60; n++) await c.createIssueComment(REPO, '12', `more ${n}`);
    fake.clearRequests();
    const all = await c.issueComments(REPO, '12', 5);
    expect(all.complete).toBe(true);
    expect(new Set(all.items.map((x) => x.id)).size).toBe(61);
    expect(all.items).toHaveLength(61);
    expect(fake.requests.map((r) => r.query)).toEqual(['limit=50&page=1']);
    const edited = await c.updateIssueComment(REPO, first.id, 'changed');
    expect(edited).toMatchObject({ id: first.id, body: 'changed' });
    expect(fake.comments.find((x) => x.id === first.id)?.body).toBe('changed');
  });

  it('posts a status as a new row each time and reads only the newest of each context', async () => {
    const c = client();
    const post = (state: 'pending' | 'failure' | 'success', context = 'qualor/api') =>
      c.createCommitStatus(REPO, HEAD, {
        state,
        context,
        description: `gate ${state}`,
        targetUrl: 'https://quality.example/p',
      });
    await post('pending');
    await post('failure');
    await post('success', 'qualor/web');
    await post('success');
    expect(fake.statuses.filter((s) => s.sha === HEAD)).toHaveLength(4);
    const listed = await c.latestStatuses(REPO, HEAD, 2);
    expect(listed.complete).toBe(true);
    expect(listed.items.map((s) => [s.context, s.status]).sort()).toEqual([
      ['qualor/api', 'success'],
      ['qualor/web', 'success'],
    ]);
    const sent = JSON.parse(fake.requests.find((r) => r.method === 'POST')!.body) as unknown;
    expect(sent).toEqual({
      state: 'pending',
      context: 'qualor/api',
      description: 'gate pending',
      target_url: 'https://quality.example/p',
    });
  });

  it('sends a review of event COMMENT with new_position, and reads it back', async () => {
    const c = client();
    const review = await c.createReview(REPO, '12', {
      commitId: HEAD,
      body: 'marker\nQualor: 2 new issues on changed lines.',
      comments: [
        { path: 'src/a.ts', line: 2, body: 'first' },
        { path: 'src/a.ts', line: 3, body: 'second' },
      ],
      placeable: PLACEABLE,
    });
    if (review === 'position_rejected') throw new Error('the fake placed both lines');
    expect(review).toMatchObject({ state: 'COMMENT', comments_count: 2 });
    const sent = JSON.parse(fake.requests.find((r) => r.method === 'POST')!.body) as unknown;
    expect(sent).toEqual({
      commit_id: HEAD,
      event: 'COMMENT',
      body: 'marker\nQualor: 2 new issues on changed lines.',
      comments: [
        { path: 'src/a.ts', body: 'first', new_position: 2 },
        { path: 'src/a.ts', body: 'second', new_position: 3 },
      ],
    });
    const listed = await c.reviews(REPO, '12', 2);
    expect(listed.items.map((r) => r.id)).toContain(review.id);
    const comments = await c.reviewComments(REPO, '12', review.id);
    expect(comments.map((x) => [x.path, x.position, x.body])).toEqual([
      ['src/a.ts', 2, 'first'],
      ['src/a.ts', 3, 'second'],
    ]);
  });

  it('deletes a review with its comments', async () => {
    fake.addPull('acme/payments', { number: 19, headSha: HEAD, diff: DIFF });
    const c = client();
    const review = await c.createReview(REPO, '19', {
      commitId: HEAD,
      body: 'gone soon',
      comments: [{ path: 'src/a.ts', line: 2, body: 'note' }],
      placeable: PLACEABLE,
    });
    if (review === 'position_rejected') throw new Error('line 2 is an added line');
    await c.deleteReview(REPO, '19', review.id);
    expect((await c.reviews(REPO, '19', 1)).items).toEqual([]);
    expect(fake.reviewComments.some((x) => x.reviewId === review.id)).toBe(false);
    await expect(c.deleteReview(REPO, '19', 0)).rejects.toMatchObject({ kind: 'refused' });
  });

  it('reads more than 50 reviews page by page with X-Total-Count, the oldest first', async () => {
    fake.addPull('acme/payments', { number: 17, headSha: HEAD, diff: DIFF });
    const c = client();
    for (let n = 0; n < 55; n++) {
      await c.createReview(REPO, '17', {
        commitId: HEAD,
        body: `review ${n}`,
        comments: [],
        placeable: PLACEABLE,
      });
    }
    fake.clearRequests();
    const all = await c.reviews(REPO, '17', 3);
    expect(all.complete).toBe(true);
    expect(all.items.map((r) => r.body)).toEqual(
      Array.from({ length: 55 }, (_, n) => `review ${n}`),
    );
    expect(fake.requests.map((r) => r.query)).toEqual(['limit=50&page=1', 'limit=50&page=2']);
    const cut = await c.reviews(REPO, '17', 1);
    expect(cut).toMatchObject({ complete: false });
    expect(cut.items).toHaveLength(50);
  });

  // The total also counts the draft, which is not listed: only an empty page tells the end.
  it.each([
    { sent: 1, number: 19, pages: 2 },
    { sent: 60, number: 20, pages: 3 },
  ])('lists all $sent reviews when another user has a draft', async ({ sent, number, pages }) => {
    fake.addPull('acme/payments', { number, headSha: HEAD, diff: DIFF });
    const review = (n: number) => ({
      id: number * 1000 + n,
      repo: 'acme/payments',
      number,
      body: `review ${n}`,
      commitId: HEAD,
      userId: fake.botId,
      commentIds: [],
    });
    fake.reviews.push(...Array.from({ length: sent }, (_, n) => review(n)));
    fake.reviews.push({ ...review(sent), body: 'draft', userId: fake.botId + 1, pending: true });
    fake.clearRequests();
    const all = await client().reviews(REPO, String(number), 5);
    expect(all.complete).toBe(true);
    expect(all.items.map((r) => r.body)).toEqual(
      Array.from({ length: sent }, (_, n) => `review ${n}`),
    );
    expect(fake.requests.map((r) => r.query)).toEqual(
      Array.from({ length: pages }, (_, n) => `limit=50&page=${n + 1}`),
    );
  });

  it('reads all the comments of a review in one request', async () => {
    const c = client();
    const review = await c.createReview(REPO, '12', {
      commitId: HEAD,
      body: 'many',
      comments: Array.from({ length: 55 }, (_, n) => ({
        path: 'src/a.ts',
        line: 2,
        body: `note ${n}`,
      })),
      placeable: PLACEABLE,
    });
    if (review === 'position_rejected') throw new Error('line 2 is an added line');
    fake.clearRequests();
    const comments = await c.reviewComments(REPO, '12', review.id);
    expect(comments.map((x) => x.body)).toEqual(Array.from({ length: 55 }, (_, n) => `note ${n}`));
    expect(fake.requests.map((r) => r.query)).toEqual(['']);
  });

  it('reads a comment back at the commit and line that wrote its line, not at the ones sent', async () => {
    const first = 'd'.repeat(40);
    fake.addPull('acme/payments', {
      number: 18,
      headSha: HEAD,
      diff: DIFF,
      blame: { 'src/a.ts:3': { commitId: first, line: 7 } },
    });
    const c = client();
    const review = await c.createReview(REPO, '18', {
      commitId: HEAD,
      body: 'marker',
      comments: [
        { path: 'src/a.ts', line: 2, body: 'written by the head' },
        { path: 'src/a.ts', line: 3, body: 'written by the first commit' },
      ],
      placeable: PLACEABLE,
    });
    if (review === 'position_rejected') throw new Error('both lines are added ones');
    const comments = await c.reviewComments(REPO, '18', review.id);
    expect(comments.map((x) => [x.body, x.commit_id, x.position])).toEqual([
      ['written by the head', HEAD, 2],
      ['written by the first commit', first, 7],
    ]);
  });

  it('answers position_rejected, with no request, for a line that is not an added one', async () => {
    const before = fake.reviewComments.length;
    for (const comment of [
      { path: 'src/a.ts', line: 1, body: 'a context line is no added line' },
      { path: 'src/a.ts', line: 999, body: 'past the end: Forgejo would place it' },
      { path: 'src/other.ts', line: 2, body: 'a file the diff does not change' },
    ]) {
      const answer = await client().createReview(REPO, '12', {
        commitId: HEAD,
        body: 'x',
        comments: [{ path: 'src/a.ts', line: 3, body: 'placed' }, comment],
        placeable: PLACEABLE,
      });
      expect(answer, JSON.stringify(comment)).toBe('position_rejected');
    }
    expect(fake.requests).toHaveLength(0);
    expect(fake.reviewComments).toHaveLength(before);
  });

  it('reads the statuses page by page with X-Total-Count, as Forgejo sends no Link', async () => {
    const c = client();
    const sha = 'c'.repeat(40);
    for (let n = 0; n < 60; n++) {
      await c.createCommitStatus(REPO, sha, {
        state: 'success',
        context: `qualor/c${n}`,
        description: 'd',
        targetUrl: null,
      });
    }
    fake.clearRequests();
    const all = await c.latestStatuses(REPO, sha, 3);
    expect(all.complete).toBe(true);
    expect(all.items).toHaveLength(60);
    expect(fake.requests.map((r) => r.query)).toEqual(['limit=50&page=1', 'limit=50&page=2']);
    const cut = await c.latestStatuses(REPO, sha, 1);
    expect(cut).toMatchObject({ complete: false });
    expect(cut.items).toHaveLength(50);
  });

  it('never puts the token in an error', async () => {
    const err = await failure(client({ token: 'secret-token-value' }).currentUser());
    expect(JSON.stringify({ message: err.message, request: err.request })).not.toContain(
      'secret-token-value',
    );
    expect(err.request).toBe('GET /user');
  });

  it('refuses . or .. as an owner or a repository before any request', async () => {
    const c = client();
    for (const repo of [
      { owner: '..', repo: 'payments' },
      { owner: 'acme', repo: '..' },
      { owner: '.', repo: 'payments' },
      { owner: 'acme/..', repo: 'x' },
    ]) {
      expect(await failure(c.repository(repo)), JSON.stringify(repo)).toMatchObject({
        kind: 'refused',
        reason: 'invalid_input',
      });
    }
    expect(fake.requests).toHaveLength(0);
  });

  it('names the request of a malformed answer and of one of another shape', async () => {
    fake.inject('GET /user', 200, {}, '{"id": 7, "login":');
    expect(await failure(client().currentUser())).toMatchObject({
      kind: 'bad_answer',
      message: FORGEJO_TEXT.badAnswer,
      request: 'GET /user',
    });
    fake.inject('GET /repos/acme/payments', 200, {}, '{"id": "seven"}');
    expect(await failure(client().repository(REPO))).toMatchObject({
      kind: 'bad_answer',
      message: FORGEJO_TEXT.badAnswer,
      request: 'GET /repos/{repo}',
    });
  });

  it('takes a JSON answer over its bound for one not understood, not for a large diff', async () => {
    const huge = `[${'"x",'.repeat(MAX_FORGEJO_RESPONSE_BYTES / 4)}"x"]`;
    fake.inject('GET /repos/acme/payments/issues/12/comments', 200, {}, huge);
    expect(await failure(client().issueComments(REPO, '12', 1))).toMatchObject({
      kind: 'bad_answer',
      message: FORGEJO_TEXT.badAnswer,
      request: 'GET /repos/{repo}/issues/{id}/comments',
    });
  });

  it('takes a list that ends before its X-Total-Count for an incomplete one', async () => {
    const list = 'GET /repos/acme/payments/issues/12/comments';
    fake.inject(list, 200, { 'x-total-count': '2' }, '[{"id": 1, "body": "only one"}]');
    const listed = await client().issueComments(REPO, '12', 5);
    expect(listed).toEqual({ items: [{ id: 1, body: 'only one' }], complete: false });
    expect(fake.requests).toHaveLength(2);
  });

  it('keeps an item once when a list has no X-Total-Count and answers the same page again', async () => {
    const page = Array.from({ length: 50 }, (_, n) => ({ id: n + 1, body: 'x' }));
    const list = 'GET /repos/acme/payments/issues/12/comments';
    fake.inject(list, 200, {}, JSON.stringify(page));
    const listed = await client().issueComments(REPO, '12', 5);
    expect(listed.complete).toBe(true);
    expect(listed.items).toHaveLength(50);
    expect(fake.requests).toHaveLength(2);
  });

  it('refuses a review line that is not a line number, before any request', async () => {
    for (const line of [0, -2, 1.5, Number.MAX_SAFE_INTEGER + 2]) {
      const err = await failure(
        client().createReview(REPO, '12', {
          commitId: HEAD,
          body: 'x',
          comments: [{ path: 'src/a.ts', line, body: 'bad line' }],
          placeable: PLACEABLE,
        }),
      );
      expect(err, String(line)).toMatchObject({ reason: 'invalid_input' });
    }
    expect(fake.requests).toHaveLength(0);
  });

  it('takes an error Forgejo answers on a review for an error, never for a refused position', async () => {
    for (const status of [400, 422, 500]) {
      fake.inject('POST /repos/acme/payments/pulls/12/reviews', status);
      const err = await failure(
        client().createReview(REPO, '12', {
          commitId: HEAD,
          body: 'x',
          comments: [{ path: 'src/a.ts', line: 2, body: 'placed' }],
          placeable: PLACEABLE,
        }),
      );
      expect(err, String(status)).toMatchObject({ status });
    }
  });

  it('cuts the token out of Forgejo’s message, and leaves the message whole for an empty one', () => {
    const body = Buffer.from(JSON.stringify({ message: 'bad token fj-123 here' }));
    expect(forgejoMessage(body, 'fj-123')).toBe('bad token [token] here');
    expect(forgejoMessage(body, '')).toBe('bad token fj-123 here');
  });
});

describe('Forgejo client under a base URL with a path', () => {
  let fake: FakeForgejo;

  beforeAll(async () => {
    fake = await createFakeForgejo({ subpath: '/forgejo' });
    fake.addRepository('acme/payments');
    fake.addPull('acme/payments', { number: 12, headSha: HEAD, diff: DIFF });
  });
  afterAll(() => fake.close());

  it('sends every request under <base>/api/v1', async () => {
    expect(fake.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/forgejo$/);
    const c = new ForgejoClient(
      { baseUrl: fake.url, token: fake.token, allowInternalHosts: true },
      { timeoutMs: 2_000 },
    );
    expect(await c.currentUser()).toMatchObject({ id: fake.botId });
    expect(await c.pullRequest(REPO, '12')).toMatchObject({ number: 12 });
    expect(await c.pullRequestDiff(REPO, '12')).toBe(DIFF);
    expect(fake.requests.map((r) => r.path)).toEqual([
      '/user',
      '/repos/acme/payments/pulls/12',
      '/repos/acme/payments/pulls/12.diff',
    ]);
  });
});
