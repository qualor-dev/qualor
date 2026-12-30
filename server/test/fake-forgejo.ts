import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * A local fake of the Forgejo REST v1 endpoints Qualor uses (docs/guide/forgejo.md), for tests:
 * nothing in `pnpm test` contacts a real Forgejo. Answers are built from the shapes in
 * `forgejo-shapes/`, captured from a Forgejo v17.0.4 instance and anonymised (host replaced by
 * `https://forgejo.example`), with the fake's own ids and values laid over them. It behaves as that
 * instance did where Qualor depends on it:
 * - the `Authorization: token` header is checked;
 * - a commit status is a new row on every post, and the combined status lists only the newest row
 *   of each context; it is paged by `limit` (30 by default, 50 at most) and `page` with an
 *   `X-Total-Count` header and no `Link` header, and its `total_count` is the length of the page;
 * - a review comment is placed on any positive `new_position`, whether or not that line is in the
 *   diff (200), and a `new_position` of 0 is answered 500 with an empty message;
 * - a review comment is stored at the commit and line `git blame` answers for its line
 *   ({@link FakePull.blame}), not at the ones sent;
 * - a review sent without an `event` stays `PENDING`; the next review the same user submits takes it
 *   over: the id stays, the text is replaced, the comments add up;
 * - a review is deleted with its comments (204);
 * - the reviews are paged by `limit` and `page`, the oldest first, with `X-Total-Count`; that total
 *   also counts the unsent reviews of other users, which are left out of the page they fall on;
 * - the issue comments are not paged: every page holds them all, with `X-Total-Count`;
 * - the comments of a review are not paged either, and come without `X-Total-Count`;
 * - none of these lists has a `Link` header.
 */

const SHAPES = path.join(path.dirname(fileURLToPath(import.meta.url)), 'forgejo-shapes');

/** A recorded Forgejo answer (`forgejo-shapes/<name>.json`). */
export function forgejoShape<T = Record<string, unknown>>(name: string): T {
  return JSON.parse(readFileSync(path.join(SHAPES, `${name}.json`), 'utf8')) as T;
}

export interface FakePull {
  number: number;
  title?: string;
  state?: 'open' | 'closed';
  headSha: string;
  /** Empty once the base branch is deleted, as Forgejo answers it. */
  baseSha?: string;
  /**
   * The commit that last wrote a line of the head, and the line's number there, by `path:line`; a
   * line it does not name was written by the commit a review is sent for, where it has that number.
   */
  blame?: Record<string, { commitId: string; line: number }>;
  /** The pull request's unified diff, as `GET …/pulls/{n}.diff` answers it. */
  diff: string;
}

export interface FakeStatusRow {
  id: number;
  repo: string;
  sha: string;
  status: string;
  context: string;
  description: string;
  targetUrl: string | null;
}
export interface FakeComment {
  id: number;
  repo: string;
  number: number;
  body: string;
  userId: number;
}
export interface FakeReview {
  id: number;
  repo: string;
  number: number;
  body: string;
  commitId: string;
  userId: number;
  commentIds: number[];
  /** A draft its author has not sent: listed for its author only, but counted for everyone. */
  pending?: boolean;
}
export interface FakeReviewComment {
  id: number;
  repo: string;
  number: number;
  reviewId: number;
  path: string;
  position: number;
  body: string;
  commitId: string;
  userId: number;
}
export interface RecordedRequest {
  method: string;
  /** The path under /api/v1, without its query. */
  path: string;
  query: string;
  body: string;
}

export interface FakeForgejo {
  url: string;
  token: string;
  botId: number;
  requests: RecordedRequest[];
  statuses: FakeStatusRow[];
  comments: FakeComment[];
  reviews: FakeReview[];
  reviewComments: FakeReviewComment[];
  addRepository(fullName: string, options?: { push?: boolean }): void;
  addPull(fullName: string, pull: FakePull): void;
  /**
   * Answers the next requests matching `method path` with `status` (sticky until cleared), and
   * with `body` as it is when given (malformed JSON, an answer of another shape, an oversized one).
   */
  inject(match: string, status: number, headers?: Record<string, string>, body?: string): void;
  /**
   * Runs `callback` once, after the next request matching `method path` is answered: what someone
   * else does between two requests of a job.
   */
  after(match: string, callback: () => void): void;
  /**
   * Stops the next review posted after `written` of its comments, answering 500: as Forgejo, which
   * writes a review comment by comment, it leaves the review unsubmitted, with no text.
   */
  interruptReview(written: number): void;
  clearInjections(): void;
  clearRequests(): void;
  /** The requests that changed something, as `METHOD path`. */
  writes(): string[];
  close(): Promise<void>;
}

interface Repo {
  id: number;
  push: boolean;
  pulls: Map<number, FakePull>;
}

/**
 * `subpath` serves the instance under a path (`/forgejo`): its API is then at
 * `<subpath>/api/v1`, and a request outside it is not found.
 */
export async function createFakeForgejo(
  options: { token?: string; botId?: number; subpath?: string } = {},
): Promise<FakeForgejo> {
  const token = options.token ?? `fj-${randomBytes(12).toString('hex')}`;
  const botId = options.botId ?? 7;
  const apiRoot = `${options.subpath ?? ''}/api/v1`;
  const repos = new Map<string, Repo>();
  const requests: RecordedRequest[] = [];
  const injections = new Map<
    string,
    { status: number; headers: Record<string, string>; body: string | undefined }
  >();
  const hooks = new Map<string, () => void>();
  let interrupted: number | null = null;
  const statuses: FakeStatusRow[] = [];
  const comments: FakeComment[] = [];
  const reviews: FakeReview[] = [];
  const reviewComments: FakeReviewComment[] = [];
  let nextId = 1000;
  const userShape = forgejoShape('user');
  const repoShape = forgejoShape('repository');
  const pullShape = forgejoShape<{
    head: Record<string, unknown>;
    base: Record<string, unknown>;
  }>('pull_request');
  const commentShape = forgejoShape('comment');
  const statusShape = forgejoShape('commit_status');
  const combinedShape = forgejoShape('combined_status');
  const reviewShape = forgejoShape('review');
  const reviewCommentShape = forgejoShape('review_comment');
  const userOf = (id: number) => ({
    ...userShape,
    id,
    login: id === botId ? 'qualor-bot' : `user${id}`,
  });

  const statusJson = (s: FakeStatusRow) => ({
    ...statusShape,
    id: s.id,
    status: s.status,
    context: s.context,
    description: s.description,
    target_url: s.targetUrl,
  });
  const commentJson = (c: FakeComment) => ({
    ...commentShape,
    id: c.id,
    body: c.body,
    user: userOf(c.userId),
  });
  const reviewJson = (r: FakeReview) => ({
    ...reviewShape,
    id: r.id,
    body: r.body,
    state: r.pending === true ? 'PENDING' : 'COMMENT',
    commit_id: r.commitId,
    user: userOf(r.userId),
    comments_count: r.commentIds.length,
  });
  const reviewCommentJson = (c: FakeReviewComment) => ({
    ...reviewCommentShape,
    id: c.id,
    body: c.body,
    path: c.path,
    position: c.position,
    commit_id: c.commitId,
    pull_request_review_id: c.reviewId,
    user: userOf(c.userId),
  });

  function send(
    res: ServerResponse,
    status: number,
    body: unknown,
    headers: Record<string, string> = {},
  ): void {
    const text = typeof body === 'string' ? body : JSON.stringify(body);
    res.writeHead(status, {
      'content-type': typeof body === 'string' ? 'text/plain' : 'application/json',
      ...headers,
    });
    res.end(text);
  }

  /** The page of `items` that `limit` (30 by default, 50 at most) and `page` ask for. */
  function pageOf<T>(query: URLSearchParams, items: T[]): T[] {
    const limit = Math.min(Number(query.get('limit') ?? 30), 50);
    const page = Number(query.get('page') ?? 1);
    return items.slice((page - 1) * limit, page * limit);
  }
  const totalOf = (items: readonly unknown[]) => ({ 'x-total-count': String(items.length) });

  function handle(req: IncomingMessage, res: ServerResponse, body: string): void {
    const parsed = new URL(req.url ?? '/', 'http://fake');
    const method = req.method ?? 'GET';
    const underApi = parsed.pathname.startsWith(`${apiRoot}/`);
    const route = underApi ? parsed.pathname.slice(apiRoot.length) : parsed.pathname;
    requests.push({ method, path: route, query: parsed.search.slice(1), body });
    if (!underApi) return send(res, 404, { message: 'not found' });
    if (req.headers.authorization !== `token ${token}`) {
      return send(res, 401, { message: 'user does not exist [uid: 0, name: ]' });
    }
    const injected = injections.get(`${method} ${route}`);
    if (injected) {
      if (injected.body === undefined) {
        return send(res, injected.status, { message: 'injected' }, injected.headers);
      }
      res.writeHead(injected.status, { 'content-type': 'application/json', ...injected.headers });
      res.end(injected.body);
      return;
    }
    if (route === '/user') return send(res, 200, userOf(botId));
    const m = /^\/repos\/([^/]+)\/([^/]+)(\/.*)?$/.exec(route);
    const repo = m ? repos.get(`${m[1]}/${m[2]}`) : undefined;
    if (!m || !repo) return send(res, 404, { message: 'The target couldn’t be found.' });
    const full = `${m[1]}/${m[2]}`;
    const rest = m[3] ?? '';
    const json = body === '' ? {} : (JSON.parse(body) as Record<string, unknown>);
    const pullOf = (n: string) => repo.pulls.get(Number(n));
    let r: RegExpExecArray | null;
    if (rest === '') {
      return send(res, 200, {
        ...repoShape,
        id: repo.id,
        full_name: full,
        permissions: { admin: false, push: repo.push, pull: true },
      });
    }
    if ((r = /^\/pulls\/(\d+)\.diff$/.exec(rest))) {
      const pull = pullOf(r[1]!);
      return pull ? send(res, 200, pull.diff) : send(res, 404, { message: 'not found' });
    }
    if ((r = /^\/pulls\/(\d+)$/.exec(rest))) {
      const pull = pullOf(r[1]!);
      if (!pull) return send(res, 404, { message: 'not found' });
      return send(res, 200, {
        ...pullShape,
        number: pull.number,
        title: pull.title ?? 'Refund limits',
        state: pull.state ?? 'open',
        html_url: `${url}/${full}/pulls/${pull.number}`,
        head: { ...pullShape.head, sha: pull.headSha },
        base: { ...pullShape.base, sha: pull.baseSha ?? 'b'.repeat(40) },
      });
    }
    if ((r = /^\/issues\/(\d+)\/comments$/.exec(rest))) {
      const number = Number(r[1]);
      if (method === 'GET') {
        const own = comments.filter((c) => c.repo === full && c.number === number);
        return send(res, 200, own.map(commentJson), totalOf(own));
      }
      const c = { id: nextId++, repo: full, number, body: String(json['body']), userId: botId };
      comments.push(c);
      return send(res, 201, commentJson(c));
    }
    if ((r = /^\/issues\/comments\/(\d+)$/.exec(rest)) && method === 'PATCH') {
      const c = comments.find((x) => x.id === Number(r![1]) && x.repo === full);
      if (!c) return send(res, 404, { message: 'not found' });
      if (c.userId !== botId) return send(res, 403, { message: 'not your comment' });
      c.body = String(json['body']);
      return send(res, 200, commentJson(c));
    }
    if ((r = /^\/commits\/([0-9a-f]+)\/status$/.exec(rest))) {
      const newest = new Map<string, FakeStatusRow>();
      for (const s of statuses) if (s.repo === full && s.sha === r[1]) newest.set(s.context, s);
      const rows = [...newest.values()].map(statusJson);
      const slice = pageOf(parsed.searchParams, rows);
      const combined = { ...combinedShape, sha: r[1], statuses: slice, total_count: slice.length };
      return send(res, 200, combined, totalOf(rows));
    }
    if ((r = /^\/statuses\/([0-9a-f]+)$/.exec(rest)) && method === 'POST') {
      const row = {
        id: nextId++,
        repo: full,
        sha: r[1]!,
        status: String(json['state']),
        context: String(json['context']),
        description: String(json['description'] ?? ''),
        targetUrl: typeof json['target_url'] === 'string' ? json['target_url'] : null,
      };
      statuses.push(row);
      return send(res, 201, statusJson(row));
    }
    if ((r = /^\/pulls\/(\d+)\/reviews$/.exec(rest))) {
      const number = Number(r[1]);
      const pull = pullOf(r[1]!);
      if (!pull) return send(res, 404, { message: 'not found' });
      if (method === 'GET') {
        const own = reviews.filter((x) => x.repo === full && x.number === number);
        const listed = pageOf(parsed.searchParams, own).filter(
          (x) => !x.pending || x.userId === botId,
        );
        return send(res, 200, listed.map(reviewJson), totalOf(own));
      }
      const sent = (json['comments'] ?? []) as {
        path: string;
        body: string;
        new_position: number;
      }[];
      if (sent.some((c) => c.new_position === 0)) {
        return send(res, 500, { message: '', url: `${url}/api/swagger` });
      }
      const draft = reviews.find(
        (x) => x.repo === full && x.number === number && x.userId === botId && x.pending === true,
      );
      const review: FakeReview = draft ?? {
        id: nextId++,
        repo: full,
        number,
        body: '',
        commitId: '',
        userId: botId,
        commentIds: [],
      };
      const stopAt = interrupted;
      interrupted = null;
      const commitId = String(json['commit_id']);
      review.body = stopAt === null ? String(json['body'] ?? '') : '';
      review.commitId = commitId;
      review.pending = stopAt !== null || json['event'] === undefined;
      for (const c of sent.slice(0, stopAt ?? sent.length)) {
        const blamed = pull.blame?.[`${c.path}:${c.new_position}`];
        const made = {
          id: nextId++,
          repo: full,
          number,
          reviewId: review.id,
          path: c.path,
          position: blamed?.line ?? c.new_position,
          body: c.body,
          commitId: blamed?.commitId ?? review.commitId,
          userId: botId,
        };
        reviewComments.push(made);
        review.commentIds.push(made.id);
      }
      if (draft === undefined) reviews.push(review);
      if (stopAt !== null) return send(res, 500, { message: '' });
      return send(res, 200, reviewJson(review));
    }
    if (method === 'DELETE' && (r = /^\/pulls\/(\d+)\/reviews\/(\d+)$/.exec(rest))) {
      const at = reviews.findIndex(
        (x) => x.repo === full && x.number === Number(r![1]) && x.id === Number(r![2]),
      );
      if (at < 0) return send(res, 404, { message: 'not found' });
      const [gone] = reviews.splice(at, 1);
      const kept = reviewComments.filter((c) => c.reviewId !== gone!.id);
      reviewComments.splice(0, reviewComments.length, ...kept);
      return send(res, 204, '');
    }
    if ((r = /^\/pulls\/(\d+)\/reviews\/(\d+)\/comments$/.exec(rest))) {
      const own = reviewComments.filter(
        (c) => c.repo === full && c.number === Number(r![1]) && c.reviewId === Number(r![2]),
      );
      return send(res, 200, own.map(reviewCommentJson));
    }
    return send(res, 404, { message: 'no such route in the fake' });
  }

  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      handle(req, res, Buffer.concat(chunks).toString('utf8'));
      const route = new URL(req.url ?? '/', 'http://fake').pathname.slice(apiRoot.length);
      const match = `${req.method ?? 'GET'} ${route}`;
      const callback = hooks.get(match);
      hooks.delete(match);
      callback?.();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}${options.subpath ?? ''}`;

  return {
    url,
    token,
    botId,
    requests,
    statuses,
    comments,
    reviews,
    reviewComments,
    addRepository(fullName, opts = {}) {
      repos.set(fullName, { id: nextId++, push: opts.push ?? true, pulls: new Map() });
    },
    addPull(fullName, pull) {
      const repo = repos.get(fullName);
      if (!repo) throw new Error(`fake Forgejo: no repository ${fullName}`);
      repo.pulls.set(pull.number, pull);
    },
    inject(match, status, headers = {}, body) {
      injections.set(match, { status, headers, body });
    },
    after(match, callback) {
      hooks.set(match, callback);
    },
    interruptReview(written) {
      interrupted = written;
    },
    clearInjections() {
      injections.clear();
      hooks.clear();
      interrupted = null;
    },
    clearRequests: () => {
      requests.length = 0;
    },
    writes: () => requests.filter((q) => q.method !== 'GET').map((q) => `${q.method} ${q.path}`),
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}
