import { readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createFakeForgejo, forgejoShape, type FakeForgejo } from '../../../test/fake-forgejo';
import { ScmError } from '../provider';
import { ForgejoClient, MAX_FORGEJO_DIFF_BYTES } from './client';
import { FORGEJO_TEXT } from './errors';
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
    };
    const files = readdirSync(SHAPES_DIR).filter((f) => f.endsWith('.json'));
    expect(files.sort()).toEqual(Object.keys(schemaOf).sort());
    for (const file of files) {
      const parsed = FORGEJO_SHAPES[schemaOf[file]!].safeParse(forgejoShape(file.slice(0, -5)));
      expect(parsed.success, file).toBe(true);
    }
  });

  it('ignores fields it does not name, and reads a missing flag as false', () => {
    const pull = { ...forgejoShape('pull_request'), extra: { a: 1 }, draft: undefined };
    delete (pull as Record<string, unknown>)['merged'];
    const parsed = FORGEJO_SHAPES.pullRequest.safeParse(pull);
    expect(parsed.success).toBe(true);
    expect(parsed.data).toMatchObject({ number: 12, merged: false, draft: false });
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

  it('creates a comment, lists it over pages by the Link header, and edits it', async () => {
    const c = client();
    const first = await c.createIssueComment(REPO, '12', 'first');
    for (let n = 0; n < 60; n++) await c.createIssueComment(REPO, '12', `more ${n}`);
    fake.clearRequests();
    const all = await c.issueComments(REPO, '12', 5);
    expect(all.complete).toBe(true);
    expect(all.items).toHaveLength(61);
    expect(fake.requests.map((r) => r.query)).toEqual(['limit=50&page=1', 'limit=50&page=2']);
    const cut = await c.issueComments(REPO, '12', 1);
    expect(cut).toMatchObject({ complete: false });
    expect(cut.items).toHaveLength(50);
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
    const comments = await c.reviewComments(REPO, '12', review.id, 2);
    expect(comments.items.map((x) => [x.path, x.position, x.body])).toEqual([
      ['src/a.ts', 2, 'first'],
      ['src/a.ts', 3, 'second'],
    ]);
  });

  it('answers position_rejected when Forgejo refuses a line, and makes no comment', async () => {
    const before = fake.reviewComments.length;
    const answer = await client().createReview(REPO, '12', {
      commitId: HEAD,
      body: 'x',
      comments: [
        { path: 'src/a.ts', line: 3, body: 'placed' },
        { path: 'src/a.ts', line: 1, body: 'a context line is no added line' },
      ],
    });
    expect(answer).toBe('position_rejected');
    expect(fake.reviewComments).toHaveLength(before);
  });

  it('never puts the token in an error', async () => {
    const err = await failure(client({ token: 'secret-token-value' }).currentUser());
    expect(JSON.stringify({ message: err.message, request: err.request })).not.toContain(
      'secret-token-value',
    );
    expect(err.request).toBe('GET /user');
  });
});
