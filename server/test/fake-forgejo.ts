import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * A local fake of the Forgejo REST v1 endpoints Qualor uses (docs/guide/forgejo.md), for tests:
 * nothing in `pnpm test` contacts a real Forgejo. Answers are built from the recorded shapes in
 * `forgejo-shapes/` (written from the Forgejo 17 swagger definitions, not captured from a live
 * instance) with the fake's own ids and values laid over them. It checks what a real Forgejo checks
 * where Qualor depends on it: the `Authorization: token` header; a commit status is a new row on
 * every post, and the combined status lists only the newest row of each context; a review comment
 * must name an added line of the pull request's diff (else 422, and no comment is made); a list
 * answers with `Link: rel="next"` while a next page exists.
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
  baseSha?: string;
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
  /** Answers the next requests matching `method path` with `status` (sticky until cleared). */
  inject(match: string, status: number, headers?: Record<string, string>): void;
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

/** The added lines of a unified diff, by file path: new line number -> text. */
function addedLines(diff: string): Map<string, Set<number>> {
  const files = new Map<string, Set<number>>();
  let lines: Set<number> | null = null;
  let next = 0;
  for (const line of diff.split('\n')) {
    if (line.startsWith('+++ b/')) {
      lines = new Set();
      files.set(line.slice(6), lines);
    } else if (line.startsWith('@@')) {
      next = Number(/\+(\d+)/.exec(line)?.[1] ?? 1);
    } else if (lines !== null && line.startsWith('+')) {
      lines.add(next++);
    } else if (lines !== null && !line.startsWith('-') && !line.startsWith('\\') && line !== '') {
      next += 1;
    }
  }
  return files;
}

export async function createFakeForgejo(
  options: { token?: string; botId?: number } = {},
): Promise<FakeForgejo> {
  const token = options.token ?? `fj-${randomBytes(12).toString('hex')}`;
  const botId = options.botId ?? 7;
  const repos = new Map<string, Repo>();
  const requests: RecordedRequest[] = [];
  const injections = new Map<string, { status: number; headers: Record<string, string> }>();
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

  /** One page of `items`, `Link: rel="next"` while more follow. */
  function paged<T>(res: ServerResponse, query: URLSearchParams, items: T[], url: string): void {
    const limit = Math.min(Number(query.get('limit') ?? 30), 50);
    const page = Number(query.get('page') ?? 1);
    const slice = items.slice((page - 1) * limit, page * limit);
    const more = page * limit < items.length;
    send(res, 200, slice, more ? { link: `<${url}?page=${page + 1}>; rel="next"` } : {});
  }

  function handle(req: IncomingMessage, res: ServerResponse, body: string): void {
    const parsed = new URL(req.url ?? '/', 'http://fake');
    const method = req.method ?? 'GET';
    const route = parsed.pathname.replace(/^\/api\/v1/, '');
    requests.push({ method, path: route, query: parsed.search.slice(1), body });
    if (req.headers.authorization !== `token ${token}`) {
      return send(res, 401, { message: 'user does not exist [uid: 0, name: ]' });
    }
    const injected = injections.get(`${method} ${route}`);
    if (injected) return send(res, injected.status, { message: 'injected' }, injected.headers);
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
        return paged(res, parsed.searchParams, own.map(commentJson), `${url}${route}`);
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
      const combined = { ...combinedShape, sha: r[1], statuses: rows, total_count: rows.length };
      return send(res, 200, combined);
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
        return paged(res, parsed.searchParams, own.map(reviewJson), `${url}${route}`);
      }
      const added = addedLines(pull.diff);
      const sent = (json['comments'] ?? []) as {
        path: string;
        body: string;
        new_position: number;
      }[];
      for (const c of sent) {
        if (!added.get(c.path)?.has(c.new_position)) {
          return send(res, 422, { message: 'the line is not part of the diff' });
        }
      }
      const review: FakeReview = {
        id: nextId++,
        repo: full,
        number,
        body: String(json['body'] ?? ''),
        commitId: String(json['commit_id']),
        userId: botId,
        commentIds: [],
      };
      for (const c of sent) {
        const made = {
          id: nextId++,
          repo: full,
          number,
          reviewId: review.id,
          path: c.path,
          position: c.new_position,
          body: c.body,
          commitId: review.commitId,
          userId: botId,
        };
        reviewComments.push(made);
        review.commentIds.push(made.id);
      }
      reviews.push(review);
      return send(res, 200, reviewJson(review));
    }
    if ((r = /^\/pulls\/(\d+)\/reviews\/(\d+)\/comments$/.exec(rest))) {
      const own = reviewComments.filter(
        (c) => c.repo === full && c.number === Number(r![1]) && c.reviewId === Number(r![2]),
      );
      return paged(res, parsed.searchParams, own.map(reviewCommentJson), `${url}${route}`);
    }
    return send(res, 404, { message: 'no such route in the fake' });
  }

  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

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
    inject(match, status, headers = {}) {
      injections.set(match, { status, headers });
    },
    clearInjections: () => injections.clear(),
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
