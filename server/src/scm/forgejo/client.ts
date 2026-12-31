import type { IncomingHttpHeaders } from 'node:http';
import type { z } from 'zod';
import { outboundRequest, type OutboundResult, type Resolver } from '../../http/outbound';
import { VERSION } from '../../index';
import { namedRequest, ScmError, type Paged } from '../provider';
import { retryAfterSeconds } from '../retry-after';
import { scmRefusedAddress } from '../url';
import {
  FORGEJO_TEXT,
  forgejoMessage,
  forgejoRoute,
  totalCount,
  transportError,
  type ForgejoMethod,
} from './errors';
import {
  FORGEJO_SHAPES,
  type ForgejoComment,
  type ForgejoCommitStatus,
  type ForgejoPullRequest,
  type ForgejoRepository,
  type ForgejoReview,
  type ForgejoReviewComment,
  type ForgejoUser,
} from './shapes';
import {
  forgejoApiRoot,
  FORGEJO_PR_NUMBER,
  FORGEJO_REPO_PATTERN,
  type ForgejoRepoRef,
} from './url';

export type {
  ForgejoComment,
  ForgejoCommitStatus,
  ForgejoPullRequest,
  ForgejoRepository,
  ForgejoReview,
  ForgejoReviewComment,
  ForgejoUser,
};

/** Every request has 10 s in all, answers over 8 MiB are refused, and pages hold 50 items. */
export const FORGEJO_TIMEOUT_MS = 10_000;
export const MAX_FORGEJO_RESPONSE_BYTES = 8 * 1024 * 1024;
/** Forgejo's default cap on a page is 50 (`MAX_RESPONSE_ITEMS`); a larger `limit` is cut to it. */
export const FORGEJO_PAGE_SIZE = 50;
/** One job makes at most this many requests. */
export const MAX_FORGEJO_REQUESTS = 400;
/** The pull request's diff is read up to this size; a larger one places no comment. */
export const MAX_FORGEJO_DIFF_BYTES = 4 * 1024 * 1024;

export interface ForgejoConnectionInput {
  /** Normalised, without a trailing slash (scm/url.ts). */
  baseUrl: string;
  token: string;
  /** The host is in `QUALOR_SCM_INTERNAL_HOSTS` (scm.md §2.1). */
  allowInternalHosts: boolean;
}

export interface ForgejoClientOptions {
  timeoutMs?: number;
  connectTimeoutMs?: number;
  resolve?: Resolver;
  maxRequests?: number;
  signal?: AbortSignal;
}

export interface CommitStatusPost {
  /** Forgejo's own words for a state. */
  state: 'pending' | 'success' | 'failure' | 'error' | 'warning' | 'skipped';
  context: string;
  description: string;
  targetUrl: string | null;
}

/** A comment of a new review: `line` is the line's number in the new file. */
export interface ReviewCommentInput {
  path: string;
  line: number;
  body: string;
}

export interface ReviewInput {
  commitId: string;
  body: string;
  comments: readonly ReviewCommentInput[];
  /**
   * The lines a comment may go on: the added lines of each file of the pull request's diff, by
   * path. Forgejo itself places a comment on any line number, even one past the end of the file.
   */
  placeable: ReadonlyMap<string, { has(line: number): boolean }>;
}

/**
 * Forgejo's REST API v1 (`<base>/api/v1`), through {@link outboundRequest}: the connection's base
 * URL only, the SSRF rules of scm.md §2.1 unless the host is listed in
 * `QUALOR_SCM_INTERNAL_HOSTS`, 10 s per request, bounded answers and pages, and a request budget
 * per client (one client per job). The token goes only into `Authorization`; no error, return
 * value or log line carries it.
 */
export class ForgejoClient {
  private requestCount = 0;
  private readonly maxRequests: number;
  /** A true private field: the token is not an own enumerable property a logger could print. */
  readonly #connection: ForgejoConnectionInput;

  constructor(
    connection: ForgejoConnectionInput,
    private readonly options: ForgejoClientOptions = {},
  ) {
    this.#connection = connection;
    this.maxRequests = options.maxRequests ?? MAX_FORGEJO_REQUESTS;
  }

  /** Requests made so far. */
  get requests(): number {
    return this.requestCount;
  }

  /** `/repos/{owner}/{repo}`; the names are checked here, so `.` or `..` never climbs the path. */
  private repoPath(repo: ForgejoRepoRef): string {
    if (!FORGEJO_REPO_PATTERN.test(`${repo.owner}/${repo.repo}`)) {
      throw new ScmError('refused', 'The repository is not a Forgejo owner/repo name', {
        reason: 'invalid_input',
      });
    }
    return `/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}`;
  }

  /** `/repos/{owner}/{repo}/pulls/{index}`; an index is 1-10 digits, checked here. */
  private pullPath(repo: ForgejoRepoRef, number: string): string {
    if (!FORGEJO_PR_NUMBER.test(number)) {
      throw new ScmError('refused', 'The pull request number is not a Forgejo pull request index', {
        reason: 'invalid_input',
      });
    }
    return `${this.repoPath(repo)}/pulls/${number}`;
  }

  /** The pull request's issue comments: its conversation shares the pull request's index. */
  private commentsPath(repo: ForgejoRepoRef, number: string): string {
    this.pullPath(repo, number);
    return `${this.repoPath(repo)}/issues/${number}/comments`;
  }

  private checkRevision(revision: string): void {
    if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(revision)) {
      throw new ScmError('refused', 'The revision is not a full commit SHA', {
        reason: 'invalid_input',
      });
    }
  }

  private checkId(id: number): void {
    if (!Number.isSafeInteger(id) || id < 1) {
      throw new ScmError('refused', 'The id is not a Forgejo id', { reason: 'invalid_input' });
    }
  }

  private send(method: ForgejoMethod, path: string, body?: unknown, maxResponseBytes?: number) {
    if (this.requestCount >= this.maxRequests) {
      throw new ScmError('budget', `More than ${this.maxRequests} Forgejo requests in one job`);
    }
    this.requestCount += 1;
    return outboundRequest(
      {
        url: `${forgejoApiRoot(this.#connection.baseUrl)}${path}`,
        method,
        headers: {
          authorization: `token ${this.#connection.token}`,
          accept: 'application/json',
          'user-agent': `Qualor/${VERSION}`,
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      },
      {
        allowInternalHosts: this.#connection.allowInternalHosts,
        refuseAddress: scmRefusedAddress(new URL(this.#connection.baseUrl)),
        timeoutMs: this.options.timeoutMs ?? FORGEJO_TIMEOUT_MS,
        ...(this.options.connectTimeoutMs === undefined
          ? {}
          : { connectTimeoutMs: this.options.connectTimeoutMs }),
        ...(this.options.resolve ? { resolve: this.options.resolve } : {}),
        maxResponseBytes: maxResponseBytes ?? MAX_FORGEJO_RESPONSE_BYTES,
        overflow: 'fail',
        names: { noun: 'Forgejo', target: 'Forgejo' },
        ...(this.options.signal ? { signal: this.options.signal } : {}),
      },
    );
  }

  /** A request whose answer is JSON (an empty answer is `null`); its error names it. */
  private async call(
    method: ForgejoMethod,
    path: string,
    body?: unknown,
  ): Promise<{ status: number; headers: IncomingHttpHeaders; json: unknown; route: string }> {
    const route = forgejoRoute(method, path);
    const { status, headers, body: answer } = await this.callRaw(method, path, body);
    if (answer.length === 0) return { status, headers, json: null, route };
    try {
      return { status, headers, json: JSON.parse(answer.toString('utf8')), route };
    } catch {
      throw namedRequest(new ScmError('bad_answer', FORGEJO_TEXT.badAnswer, { status }), route);
    }
  }

  /** The same request with the answer's body as it came (a diff is not JSON). */
  private async callRaw(
    method: ForgejoMethod,
    path: string,
    body?: unknown,
    maxResponseBytes?: number,
  ): Promise<{ status: number; headers: IncomingHttpHeaders; body: Buffer }> {
    try {
      return await this.callRawOnce(method, path, body, maxResponseBytes);
    } catch (err) {
      throw namedRequest(err, forgejoRoute(method, path));
    }
  }

  private async callRawOnce(
    method: ForgejoMethod,
    path: string,
    body: unknown,
    maxResponseBytes?: number,
  ): Promise<{ status: number; headers: IncomingHttpHeaders; body: Buffer }> {
    return this.answered(await this.send(method, path, body, maxResponseBytes));
  }

  /** A 2xx answer as it came; any other outcome as its error. */
  private answered(result: OutboundResult): {
    status: number;
    headers: IncomingHttpHeaders;
    body: Buffer;
  } {
    if (result.kind === 'failed') throw transportError(result);
    const { status, headers } = result;
    if (status >= 200 && status < 300) return { status, headers, body: result.body };
    const message = forgejoMessage(result.body, this.#connection.token);
    if (status === 429) {
      throw new ScmError('rate_limited', 'Forgejo answered HTTP 429', {
        reason: 'http',
        status,
        retryAfterSeconds: retryAfterSeconds(headers),
        providerMessage: message,
      });
    }
    if (status === 401) {
      throw new ScmError('auth', 'Forgejo refused the token (HTTP 401)', {
        status,
        reason: 'http',
      });
    }
    if (status === 403) {
      throw new ScmError('auth', FORGEJO_TEXT.permission, {
        status,
        reason: 'permission_missing',
        providerMessage: message,
      });
    }
    if (status === 404) {
      throw new ScmError('not_found', FORGEJO_TEXT.notFound, {
        status,
        reason: 'http',
        providerMessage: message,
      });
    }
    throw new ScmError(status >= 500 ? 'transient' : 'refused', `Forgejo answered HTTP ${status}`, {
      status,
      reason: 'http',
      providerMessage: message,
    });
  }

  /** An answer read with its schema: one that does not fit is not understood, named by request. */
  private parse<T>(schema: z.ZodType<T>, answer: { json: unknown; route: string }): T {
    const parsed = schema.safeParse(answer.json);
    if (!parsed.success) {
      throw namedRequest(new ScmError('bad_answer', FORGEJO_TEXT.badAnswer), answer.route);
    }
    return parsed.data;
  }

  /**
   * A list read page by page, at most `maxPages`. Forgejo 17 sends no `Link` header with the lists
   * Qualor reads: `X-Total-Count` says how many items there are in all, and the list ends once that
   * many are read. Without that header, a page of any other length than asked for is the last.
   * The total may never be reached: for the reviews it also counts the unsent (`PENDING`) ones of
   * other users, which are not listed. An empty page is therefore the end of the list too.
   * Forgejo may ignore `page` and answer the whole list each time (the issue comments), so an item
   * is kept once, by id, and a page that repeats items and brings nothing new ends the reading: the
   * list is then complete only if no larger total was announced.
   */
  private async pages<T extends { id: number }>(
    path: string,
    read: (answer: { json: unknown; route: string }) => T[],
    maxPages: number,
  ): Promise<Paged<T>> {
    const items = new Map<number, T>();
    for (let page = 1; page <= maxPages; page++) {
      const answer = await this.call('GET', `${path}?limit=${FORGEJO_PAGE_SIZE}&page=${page}`);
      const listed = read(answer);
      const before = items.size;
      for (const item of listed) if (!items.has(item.id)) items.set(item.id, item);
      const total = totalCount(answer.headers);
      const complete =
        listed.length === 0 ||
        (total === null ? listed.length !== FORGEJO_PAGE_SIZE : items.size >= total);
      if (complete || items.size === before) {
        return { items: [...items.values()], complete: complete || total === null };
      }
    }
    return { items: [...items.values()], complete: false };
  }

  currentUser(): Promise<ForgejoUser> {
    return this.call('GET', '/user').then((answer) => this.parse(FORGEJO_SHAPES.user, answer));
  }

  async repository(repo: ForgejoRepoRef): Promise<ForgejoRepository> {
    const answer = await this.call('GET', this.repoPath(repo));
    return this.parse(FORGEJO_SHAPES.repository, answer);
  }

  async pullRequest(repo: ForgejoRepoRef, number: string): Promise<ForgejoPullRequest> {
    const answer = await this.call('GET', this.pullPath(repo, number));
    return this.parse(FORGEJO_SHAPES.pullRequest, answer);
  }

  /**
   * The pull request's diff as one unified text, or null when it is larger than
   * {@link MAX_FORGEJO_DIFF_BYTES}: no line of it is then known, so none is commented.
   */
  async pullRequestDiff(repo: ForgejoRepoRef, number: string): Promise<string | null> {
    const path = `${this.pullPath(repo, number)}.diff`;
    try {
      const result = await this.send('GET', path, undefined, MAX_FORGEJO_DIFF_BYTES);
      if (result.kind === 'failed' && result.cause === 'too_large') return null;
      return this.answered(result).body.toString('utf8');
    } catch (err) {
      throw namedRequest(err, forgejoRoute('GET', path));
    }
  }

  /**
   * The pull request's issue comments (the conversation, not the review comments). Forgejo 17 does
   * not page them: its first answer holds them all.
   */
  async issueComments(
    repo: ForgejoRepoRef,
    number: string,
    maxPages: number,
  ): Promise<Paged<ForgejoComment>> {
    return this.pages(
      this.commentsPath(repo, number),
      (answer) => this.parse(FORGEJO_SHAPES.comments, answer),
      maxPages,
    );
  }

  async createIssueComment(
    repo: ForgejoRepoRef,
    number: string,
    body: string,
  ): Promise<ForgejoComment> {
    const answer = await this.call('POST', this.commentsPath(repo, number), { body });
    return this.parse(FORGEJO_SHAPES.comment, answer);
  }

  async updateIssueComment(
    repo: ForgejoRepoRef,
    commentId: number,
    body: string,
  ): Promise<ForgejoComment> {
    this.checkId(commentId);
    const path = `${this.repoPath(repo)}/issues/comments/${commentId}`;
    const answer = await this.call('PATCH', path, { body });
    return this.parse(FORGEJO_SHAPES.comment, answer);
  }

  /**
   * The newest status of each context of a commit (`GET …/commits/{sha}/status`, Forgejo's
   * combined status), which holds one row per context however many Qualor posted. The body's
   * `total_count` is the length of the page, so only the header tells how many there are.
   */
  async latestStatuses(
    repo: ForgejoRepoRef,
    revision: string,
    maxPages: number,
  ): Promise<Paged<ForgejoCommitStatus>> {
    this.checkRevision(revision);
    return this.pages(
      `${this.repoPath(repo)}/commits/${revision}/status`,
      (answer) => this.parse(FORGEJO_SHAPES.combinedStatus, answer).statuses ?? [],
      maxPages,
    );
  }

  /** Posts a commit status: Forgejo adds a row for every post, so callers read before they write. */
  async createCommitStatus(
    repo: ForgejoRepoRef,
    revision: string,
    status: CommitStatusPost,
  ): Promise<ForgejoCommitStatus> {
    this.checkRevision(revision);
    const answer = await this.call('POST', `${this.repoPath(repo)}/statuses/${revision}`, {
      state: status.state,
      context: status.context,
      description: status.description,
      ...(status.targetUrl === null ? {} : { target_url: status.targetUrl }),
    });
    return this.parse(FORGEJO_SHAPES.commitStatus, answer);
  }

  /** The pull request's reviews, the oldest first. */
  async reviews(
    repo: ForgejoRepoRef,
    number: string,
    maxPages: number,
  ): Promise<Paged<ForgejoReview>> {
    return this.pages(
      `${this.pullPath(repo, number)}/reviews`,
      (answer) => this.parse(FORGEJO_SHAPES.reviews, answer),
      maxPages,
    );
  }

  /**
   * All the comments of a review, in one request: Forgejo 17 reads no paging parameter there and
   * sends neither `X-Total-Count` nor `Link`.
   */
  async reviewComments(
    repo: ForgejoRepoRef,
    number: string,
    reviewId: number,
  ): Promise<ForgejoReviewComment[]> {
    this.checkId(reviewId);
    const path = `${this.pullPath(repo, number)}/reviews/${reviewId}/comments`;
    return this.parse(FORGEJO_SHAPES.reviewComments, await this.call('GET', path));
  }

  /** Deletes a review with its comments. Callers only delete one that was never submitted. */
  async deleteReview(repo: ForgejoRepoRef, number: string, reviewId: number): Promise<void> {
    this.checkId(reviewId);
    await this.call('DELETE', `${this.pullPath(repo, number)}/reviews/${reviewId}`);
  }

  /**
   * A review of event `COMMENT` that carries `comments` on lines of the new file, or
   * `position_rejected`, with no request, when a comment is not on an added line of the diff
   * (`review.placeable`). Forgejo 17 does not check a position: it answers 200 for a line that is
   * not in the diff, or past the end of the file, and 500 for line 0. So the lines are checked
   * here, and any error Forgejo answers is an error, never a refused position.
   *
   * Forgejo does not create a review in one transaction: it writes each comment into a pending
   * review of the token user, then submits it. So:
   * - after an error or a timeout, part of the comments may be there already, and sending the same
   *   review again may write them twice: read the reviews back before a retry;
   * - a review the token user had left pending is taken over: it keeps its id, its text is replaced
   *   by this one's, and its comments are published with these. Callers look for one first.
   */
  async createReview(
    repo: ForgejoRepoRef,
    number: string,
    review: ReviewInput,
  ): Promise<ForgejoReview | 'position_rejected'> {
    this.checkRevision(review.commitId);
    for (const c of review.comments) {
      if (!Number.isSafeInteger(c.line) || c.line < 1) {
        throw new ScmError('refused', 'A review comment line is not a line number', {
          reason: 'invalid_input',
        });
      }
    }
    const path = `${this.pullPath(repo, number)}/reviews`;
    if (!review.comments.every((c) => review.placeable.get(c.path)?.has(c.line) === true)) {
      return 'position_rejected';
    }
    const answer = await this.call('POST', path, {
      commit_id: review.commitId,
      event: 'COMMENT',
      body: review.body,
      comments: review.comments.map((c) => ({ path: c.path, body: c.body, new_position: c.line })),
    });
    return this.parse(FORGEJO_SHAPES.review, answer);
  }
}
