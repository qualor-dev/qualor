import { blake2b } from 'blakejs';
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  verify,
  type KeyObject,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import nacl from 'tweetnacl';

/**
 * A local fake of the GitHub REST endpoints Qualor uses (github.md §4–§6, §13), served under
 * `/api/v3` as GitHub Enterprise Server serves them, and of the GraphQL endpoint beside them
 * (`/api/graphql`, the same layout) for review threads and their resolution, for tests: nothing in
 * `pnpm test` contacts a real GitHub. Answers are built from `github-shapes/`, written from
 * GitHub's REST and GraphQL documentation (API version 2022-11-28), NOT captured from a live
 * GitHub: a behaviour listed here is what the documentation says, and plan 2C lists the ones no
 * real answer confirmed (6I-1 adds one: that a thread resolved with an installation token names
 * the App's own `<slug>[bot]` as `resolvedBy`, as github.com does for other Apps, ruling R6).
 *
 * What it checks where Qualor depends on it: the App JWT (RS256 with the App's public key, `iss`
 * the App id, `iat` not in the fake's future, at most 10 minutes); installation tokens (issued
 * only for repositories and permissions the installation has, a 422 for any other, expiring after
 * an hour, revocable); each endpoint's permission; at most 50 annotations per request (appended on
 * PATCH, as GitHub does: Qualor sends none now, but a check run of 0.11 carries some, and GitHub
 * never removes them); `filter=latest` and `app_id` of the check-run listing; `Link` headers with
 * `rel="next"`.
 *
 * An installation's answer names the permissions it grants and the events the App subscribes to,
 * the documented App's unless a test gives its own. Resolving or reopening a review thread takes a
 * token with `contents: write`, as github.com showed on 2026-10-26: a token without it gets
 * GraphQL's `FORBIDDEN` whatever else it carries, `pull_requests: write` included, and (as a
 * public probe found) one with it needs nothing more.
 *
 * A pull request review (`POST /pulls/{n}/reviews`) is all or nothing, as GitHub's: one comment
 * GitHub would not place refuses it (422) and makes none of its comments. GitHub requires a body
 * with `event: COMMENT`; a review without an event would stay pending, which Qualor never makes
 * and the fake does not model (a 422 too). A review's body is no review comment.
 *
 * A review comment over several lines (`start_line` and `line`, both on the RIGHT side with
 * `start_side: 'RIGHT'`) is placed only when the patch shows each of its lines, in a review or
 * posted alone, and keeps its range (`start_line`, `original_start_line`, `start_side`) in the
 * listing, as GitHub lists it; a comment on one line lists them as `null`.
 *
 * Review comment ids are past 2^31, as github.com's are (from 3 000 000 001), and each comment has
 * a node id of its own (`PRRC_` and its id in base 62, {@link reviewCommentNodeId}), which REST
 * lists as `node_id` and GraphQL as the comment's `id`. GraphQL offers neither `databaseId`
 * (deprecated by GitHub: it cannot hold such ids) nor `fullDatabaseId` (an older GitHub Enterprise
 * Server has none): a query asking for either fails as a query of an unknown field does.
 *
 * A reply to a review comment (`POST /pulls/{n}/comments/{id}/replies`) is taken for the first
 * comment of a thread only: GitHub documents no reply to a reply, and the fake answers one, like a
 * comment it has none of, with the 404 that endpoint lists. Every issue comment and review comment
 * carries `created_at` and `updated_at` read from the fake's clock (`now`) when it was made.
 *
 * A user's permission on a repository (`GET /repos/{owner}/{repo}/collaborators/{user}/permission`,
 * under the Metadata (read) permission) is what a test set with `setPermission`; anyone else has
 * none, which GitHub answers with a 404.
 */

const SHAPES = path.join(path.dirname(fileURLToPath(import.meta.url)), 'github-shapes');

export function githubShape(name: string): Record<string, unknown>;
export function githubShape<T>(name: string): T;
export function githubShape(name: string): unknown {
  return JSON.parse(readFileSync(path.join(SHAPES, `${name}.json`), 'utf8'));
}

type Access = 'read' | 'write';
export interface FakeRepository {
  id: number;
  owner: string;
  /**
   * The kind of account that owns it (`Organization` by default). A user's repository has no
   * organisation secrets: `GET /actions/organization-secrets` is a 422 there, as on github.com.
   */
  ownerType?: 'Organization' | 'User';
  name: string;
  /** Null: the App is not installed on it. */
  installationId: number | null;
  /**
   * What the installation was granted, the documented App's by default ({@link DEFAULT_PERMISSIONS}).
   * An installation is all of its repositories: the first one added speaks for it, in the token
   * request and in the installation's answer. The object is kept as given, so a test may change
   * it later (an owner who grants a permission, or takes one away).
   */
  permissions?: Record<string, Access>;
  /** The events the App subscribes to, which the installation's answer lists ({@link DEFAULT_EVENTS}). */
  events?: string[];
  /**
   * Renamed or transferred to this `owner/name`: a 301 which, as GitHub's, points to
   * `/repositories/{id}` rather than to the new name.
   */
  movedTo?: string;
  /** The installation is suspended: a 403 on the token request. */
  suspended?: boolean;
  /** The default branch (`main`), main language (none), archived (false) and private (true). */
  defaultBranch?: string;
  language?: string | null;
  archived?: boolean;
  private?: boolean;
  /** `GET /languages`: bytes per language. */
  languages?: Record<string, number>;
}
/** A pull request opened through `POST /pulls` (the onboarding's setup pull request). */
export interface FakeOpenedPull {
  repoId: number;
  number: number;
  head: string;
  base: string;
  title: string;
  body: string;
  state: 'open' | 'closed';
  /** A closed pull request that was merged (`setPull`); false when left out. */
  merged?: boolean;
  /** GitHub's `mergeable` (`false`: a conflict, `null`: not computed yet); true when left out. */
  mergeable?: boolean | null;
  /** The last head the fake knew of the head branch: what a read gives once the branch is deleted. */
  headSha?: string;
  baseSha?: string;
  /**
   * The repository the head branch is in (`head.repo`): a fork's for a pull request from a fork,
   * whose head is then `headSha` and never this repository's branch of that name; this repository
   * when left out.
   */
  headRepo?: { id: number; owner: string; name: string };
}
export interface FakeFile {
  filename: string;
  status?: string;
  /** Absent for a binary or too-large file. */
  patch?: string;
}
/** An issue a pull request closes (`closingIssuesReferences`), of the pull request's repository unless said. */
export interface FakeClosingIssue {
  number: number;
  title: string;
  body: string;
  /** Another repository's issue: its database id and `owner/name`. */
  repository?: { id: number; nameWithOwner: string };
  /**
   * An issue the token cannot see (of a private repository outside its grant): its node is null,
   * with a FORBIDDEN error whose `path` names it, next to the other nodes.
   */
  hidden?: boolean;
}
export interface FakePull {
  number: number;
  title: string;
  /** What `GET /pulls/{n}` says as `body`: the recorded one when left out, null for none. */
  body?: string | null;
  /** The issues the pull request closes, in the order GitHub lists them; none when left out. */
  closingIssues?: FakeClosingIssue[];
  state: 'open' | 'closed';
  /** A draft pull request; false when left out. */
  draft?: boolean;
  /** A closed pull request that was merged; false when left out. */
  merged?: boolean;
  headSha: string;
  baseSha: string;
  files: FakeFile[];
}
export interface FakeComment {
  id: number;
  repoId: number;
  issue: number;
  body: string;
  user: { login: string; id: number; type: 'Bot' | 'User' };
  /**
   * When the comment was made, as GitHub writes it (ISO 8601, UTC, to the second): the fake's
   * clock when it made it. A comment built by hand says when, so that no test depends on a date it
   * never chose.
   */
  createdAt: string;
}
/** A pull request review comment: a comment on RIGHT-side lines of one file's diff. */
export interface FakeReviewComment {
  /** The REST id, past 2^31 as github.com's are; its node id is {@link reviewCommentNodeId}. */
  id: number;
  repoId: number;
  pull: number;
  body: string;
  path: string;
  line: number;
  startLine: number | null;
  side: string;
  commitId: string;
  user: { login: string; id: number; type: 'Bot' | 'User' };
  /** The thread's first comment, for a reply (REST's `in_reply_to_id`); null for a first comment. */
  inReplyToId: number | null;
  /** As {@link FakeComment.createdAt}. */
  createdAt: string;
}
/** A review thread: a first review comment and the replies to it (GraphQL's `PullRequestReviewThread`). */
export interface FakeReviewThread {
  /** The GraphQL node id (`PRRT_…`). */
  id: string;
  repoId: number;
  pull: number;
  /** The REST ids of its comments, the first comment's first. */
  commentIds: number[];
  resolved: boolean;
  /**
   * The login of whoever resolved it, which GraphQL's `resolvedBy` names: a person's, or an App's
   * `<slug>[bot]` (ruling R6), this fake App's own when the thread was resolved through the API
   * with an installation token. Null while the thread is open.
   */
  resolvedBy: string | null;
}
/**
 * A pull request review (`POST /pulls/{n}/reviews`): a body of its own, which is no review
 * comment and starts no thread, and the review comments it made, each the first of a thread.
 */
export interface FakeReview {
  id: number;
  repoId: number;
  pull: number;
  body: string;
  /** `COMMENT`, `APPROVE` or `REQUEST_CHANGES`: a pending review (no event) is not modelled. */
  event: string;
  commitId: string;
  /** The REST ids of the review comments it made. */
  commentIds: number[];
}
export interface FakeCheckRun {
  id: number;
  repoId: number;
  appId: number;
  name: string;
  headSha: string;
  conclusion: string | null;
  externalId: string | null;
  detailsUrl: string | null;
  title: string | null;
  summary: string | null;
  annotations: Record<string, unknown>[];
}
export interface RecordedRequest {
  method: string;
  /** Without the `/api/v3` prefix, with the query (GraphQL: `/api/graphql`). */
  path: string;
  auth: 'jwt' | 'token' | 'none';
  body: string;
  headers: Record<string, string | string[] | undefined>;
}
export interface InjectedAnswer {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
  /**
   * Runs before the answer, once the request is in `requests`: a test's change in the middle of a
   * job, such as storing what a request sent whose answer then never arrives.
   */
  before?: () => void;
  /** After `before`, answer as the fake normally would (`status` is then ignored). */
  passThrough?: boolean;
}
export interface FakeGitHub {
  /** The API base URL (`http://127.0.0.1:<port>/api/v3`); GraphQL is beside it, at `/api/graphql`. */
  url: string;
  appId: number;
  slug: string;
  privateKeyPem: string;
  requests: RecordedRequest[];
  comments: FakeComment[];
  /** Pull request review comments (`/pulls/{n}/comments`). */
  reviewComments: FakeReviewComment[];
  /**
   * One thread per first review comment, which `POST /pulls/{n}/comments` starts, and each
   * comment of a `POST /pulls/{n}/reviews`.
   */
  reviewThreads: FakeReviewThread[];
  /** Pull request reviews (`POST /pulls/{n}/reviews`), with their own bodies. */
  reviews: FakeReview[];
  checkRuns: FakeCheckRun[];
  /** Issued installation tokens and their scope. */
  tokens: Map<
    string,
    {
      installationId: number;
      repositories: string[];
      permissions: Record<string, Access>;
      expiresAt: number;
    }
  >;
  /** Pull requests opened with `POST /pulls`. */
  openedPulls: FakeOpenedPull[];
  /**
   * The key of the repositories' Actions secrets (`GET /actions/secrets/public-key`): the fake opens
   * every secret that is put with its secret key, so a wrongly sealed value is a 422 as on GitHub.
   */
  actionsKey: { keyId: string; publicKey: string };
  /** The Actions secrets as opened, `<repoId>|<name>` to the plain value. */
  actionsSecrets: Map<string, string>;
  /**
   * The names of the organisation's Actions secrets a repository can read, by repository id
   * (`GET /actions/organization-secrets`).
   */
  organizationSecrets: Map<number, string[]>;
  /** A file on a branch (the default branch unless given), as a commit made it. */
  addFile(repoId: number, filePath: string, text: string, branch?: string): void;
  /** The text of a file on a branch (the default branch unless given), or null. */
  fileText(repoId: number, filePath: string, branch?: string): string | null;
  /** The head sha of a branch, or null. */
  branchSha(repoId: number, branch: string): string | null;
  /** The head sha of a branch (the same as `branchSha`), or null. */
  headOf(repoId: number, branch: string): string | null;
  /** The text of a file as of a commit, or null. */
  fileAt(repoId: number, sha: string, filePath: string): string | null;
  /**
   * A person's push: one commit on `branch` (made on the default branch's head if it is missing)
   * with `files` laid over the head's files; `sha` names the commit (a test mirrors a real local
   * commit), else one is made. A `sha` the repository already has is refused: a commit is never
   * overwritten.
   */
  pushAs(
    repoId: number,
    branch: string,
    files: Record<string, string>,
    options?: { author?: string; sha?: string },
  ): string;
  /** Sets a pull request opened through the API, as people would on GitHub. */
  setPull(
    repoId: number,
    number: number,
    changes: { state?: 'open' | 'closed'; merged?: boolean; mergeable?: boolean | null },
  ): void;
  /** The pull requests opened through the API in the repository. */
  pullsOf(repoId: number): FakeOpenedPull[];
  /**
   * An open pull request into the repository that someone else opened (from a fork when it has a
   * `headRepo`), with the next number; it is answered as one opened through the API.
   */
  openPullAs(
    repoId: number,
    pull: Omit<FakeOpenedPull, 'repoId' | 'number' | 'state'>,
  ): FakeOpenedPull;
  addRepository(repo: FakeRepository): void;
  addPull(repoId: number, pull: FakePull): void;
  updatePull(repoId: number, number: number, changes: Partial<FakePull>): void;
  addComment(
    repoId: number,
    issue: number,
    comment: { body: string; login: string; type?: 'Bot' | 'User' },
  ): FakeComment;
  /**
   * A check run of this App as an earlier request made it (a version of Qualor before this one,
   * say), with the next id: older than any check run made after it, as GitHub's ids grow.
   */
  addCheckRun(
    repoId: number,
    run: Pick<FakeCheckRun, 'name' | 'headSha' | 'externalId'> &
      Partial<
        Pick<FakeCheckRun, 'conclusion' | 'detailsUrl' | 'title' | 'summary' | 'annotations'>
      >,
  ): FakeCheckRun;
  /**
   * A reply to the thread's first review comment `commentId` (GitHub takes no reply to a reply),
   * by `login`; the thread keeps its first comment and gains the reply.
   */
  replyToReviewComment(
    repoId: number,
    pull: number,
    commentId: number,
    reply: { body: string; login: string; type?: 'Bot' | 'User' },
  ): FakeReviewComment;
  /**
   * The user's permission on the repository, as GitHub's permission endpoint answers it: its legacy
   * `permission` (`admin`, `write`, `read` or `none`) and its `roleName` (`admin`, `maintain`,
   * `write`, `triage`, `read` or a custom role's name; null: no `role_name` at all, as an older
   * GitHub Enterprise Server answers). Null: none (a 404). Logins are compared without case, as
   * GitHub's are.
   */
  setPermission(
    repoId: number,
    login: string,
    permission: { permission: string; roleName: string | null } | null,
  ): void;
  /** The thread is resolved by someone else: a person's `login`, or another App's `<slug>[bot]`. */
  resolveThreadAs(threadId: string, login: string): void;
  /** Every issued token stops working (an uninstall, a revocation). */
  revokeTokens(): void;
  inject(method: string, path: RegExp, ...answers: InjectedAnswer[]): void;
  clearRequests(): void;
  close(): Promise<void>;
}

/** A check run's request body as a client may send it (types unchecked until validated). */
interface CheckRunBody {
  name?: string;
  head_sha?: string;
  status?: string;
  conclusion?: string;
  external_id?: string;
  details_url?: string;
  output?: { title?: string; summary?: string; annotations?: Record<string, unknown>[] };
}
/** A review comment as a client may send it, alone or in a review (types unchecked). */
interface ReviewCommentBody {
  body?: unknown;
  path?: unknown;
  side?: unknown;
  line?: unknown;
  start_line?: unknown;
  start_side?: unknown;
}
/** A pull request review as a client may send it (types unchecked). */
interface ReviewBody {
  commit_id?: unknown;
  event?: unknown;
  body?: unknown;
  comments?: unknown;
}
/** What a review's `event` makes of it; without one it would stay pending (not modelled). */
const REVIEW_STATES: Readonly<Record<string, string>> = {
  COMMENT: 'COMMENTED',
  APPROVE: 'APPROVED',
  REQUEST_CHANGES: 'CHANGES_REQUESTED',
};

/** The permissions of the App the guide documents (docs/guide/github.md, Create it). */
const DEFAULT_PERMISSIONS: Record<string, Access> = {
  checks: 'write',
  contents: 'write',
  issues: 'read',
  metadata: 'read',
  pull_requests: 'write',
};
/** The events of the App the guide documents. */
const DEFAULT_EVENTS: readonly string[] = [
  'check_run',
  'issue_comment',
  'pull_request_review_comment',
];
const PREFIX = '/api/v3';
/** Where GitHub Enterprise Server serves GraphQL: beside `/api/v3`, not under it. */
const GRAPHQL_PATH = '/api/graphql';
/** GraphQL's `Int`: a signed 32-bit integer. */
const GRAPHQL_MAX_INT = 2_147_483_647;

type TokenGrant = NonNullable<ReturnType<FakeGitHub['tokens']['get']>>;

const isText = (value: unknown): value is string => typeof value === 'string';
const isInt = (value: unknown): value is number =>
  Number.isInteger(value) && Math.abs(value as number) <= GRAPHQL_MAX_INT;

/** The first review comment id: past GraphQL's `Int`, as github.com's ids are. */
const FIRST_REVIEW_COMMENT_ID = 3_000_000_001;
const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
/** Comment fields GitHub's GraphQL schema lacks here (`fullDatabaseId`: an older GHES). */
const UNKNOWN_COMMENT_FIELD = /\b(fullDatabaseId|databaseId)\b/;

/**
 * The node id of the review comment `id`, as the fake makes them: `PRRC_` and the id in base 62.
 * REST lists it as `node_id`, GraphQL as the comment's `id`.
 */
export function reviewCommentNodeId(id: number): string {
  let rest = id;
  let digits = '';
  do {
    digits = BASE62.charAt(rest % 62) + digits;
    rest = Math.floor(rest / 62);
  } while (rest > 0);
  return `PRRC_${digits}`;
}
const LEVELS = new Set(['notice', 'warning', 'failure']);
const CONCLUSIONS = new Set([
  'success',
  'failure',
  'neutral',
  'cancelled',
  'skipped',
  'timed_out',
  'action_required',
]);

/**
 * The new-file lines a patch shows (added and context lines of its hunks): where GitHub places a
 * RIGHT-side review comment. Written apart from the server's diff reader, so the two check each
 * other.
 */
function rightSideLines(patch: string): Set<number> {
  const lines = new Set<number>();
  let next = 0;
  for (const text of patch.split('\n')) {
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(text);
    if (hunk) next = Number(hunk[1]);
    else if (next > 0 && (text.startsWith('+') || text.startsWith(' '))) lines.add(next++);
  }
  return lines;
}

/**
 * What a list of requests changed on GitHub, as `METHOD path` in the order sent: every request but
 * a GET, an installation token request (it changes nothing) and a GraphQL query (a POST that only
 * reads). A GraphQL mutation is listed with its operation, `POST /api/graphql QualorResolveThread`;
 * one this function cannot read counts as a change, so a test never passes on what it did not see.
 */
export function githubWrites(requests: readonly RecordedRequest[]): string[] {
  const writes: string[] = [];
  for (const r of requests) {
    if (r.method === 'GET' || r.path.endsWith('/access_tokens')) continue;
    if (r.path !== GRAPHQL_PATH) {
      writes.push(`${r.method} ${r.path}`);
      continue;
    }
    let document = '';
    try {
      const sent = JSON.parse(r.body) as { query?: unknown };
      if (typeof sent.query === 'string') document = sent.query;
    } catch {
      // Not JSON: left unread, so it is listed below.
    }
    const operation = /^\s*(query|mutation)\s+(\w+)/.exec(document);
    if (operation?.[1] !== 'query')
      writes.push(`${r.method} ${r.path} ${operation?.[2] ?? ''}`.trim());
  }
  return writes;
}

let sharedKey: { privateKey: KeyObject; pem: string } | null = null;
/** One 2048-bit key per test process (generating one takes ~100 ms). */
function appKey(): { privateKey: KeyObject; pem: string } {
  if (!sharedKey) {
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    sharedKey = { privateKey, pem: privateKey.export({ type: 'pkcs1', format: 'pem' }).toString() };
  }
  return sharedKey;
}

export async function createFakeGitHub(
  options: { appId?: number; slug?: string; now?: () => number } = {},
): Promise<FakeGitHub> {
  const appId = options.appId ?? 123456;
  const slug = options.slug ?? 'qualor-acme';
  const now = options.now ?? Date.now;
  /** The fake's clock as GitHub writes it in `created_at`: ISO 8601 in UTC, to the second. */
  const stamp = () => new Date(now()).toISOString().replace(/\.\d{3}Z$/, 'Z');
  const key = appKey();
  const publicKey = createPublicKey(key.privateKey);
  const repos = new Map<string, FakeRepository>();
  const pulls = new Map<string, FakePull>();
  /** The users' permissions on repositories (`setPermission`), by repository id and login. */
  const permissions = new Map<string, { permission: string; roleName: string | null }>();
  const permissionKey = (repoId: number, login: string) => `${repoId}|${login.toLowerCase()}`;
  const permissionShape = githubShape('collaborator_permission');
  const injections: { method: string; path: RegExp; answers: InjectedAnswer[] }[] = [];
  /** What an installation grants and subscribes to: its first repository's, else the documented App's. */
  const installationOf = (installationId: number) => {
    const first = [...repos.values()].find((r) => r.installationId === installationId);
    return {
      permissions: first?.permissions ?? DEFAULT_PERMISSIONS,
      events: first?.events ?? DEFAULT_EVENTS,
    };
  };
  let nextId = 1;
  let nextPullNumber = 1000;
  let nextCommit = 1;
  const newSha = () => createHash('sha1').update(`commit ${nextCommit++}`).digest('hex');
  const gitSha = (kind: string, content: string) =>
    createHash('sha1')
      .update(`${kind} ${Buffer.byteLength(content)}\0${content}`)
      .digest('hex');
  /** A repository's Git objects: commits (with their tree), trees (path to blob), blobs, branch heads. */
  interface RepoGit {
    commits: Map<string, { parent: string | null; tree: string; author: string }>;
    trees: Map<string, Map<string, string>>;
    blobs: Map<string, string>;
    heads: Map<string, string>;
  }
  const gitByRepo = new Map<number, RepoGit>();
  const putBlob = (git: RepoGit, text: string): string => {
    const sha = gitSha('blob', text);
    git.blobs.set(sha, text);
    return sha;
  };
  const putTree = (git: RepoGit, files: Map<string, string>): string => {
    const listing = [...files].sort(([a], [b]) => a.localeCompare(b));
    const sha = gitSha('tree', listing.map(([name, blob]) => `${name}\0${blob}`).join('\n'));
    git.trees.set(sha, new Map(files));
    return sha;
  };
  const putCommit = (
    git: RepoGit,
    parent: string | null,
    files: Map<string, string>,
    author: string,
    sha = newSha(),
  ): string => {
    git.commits.set(sha, { parent, tree: putTree(git, files), author });
    return sha;
  };
  const gitOf = (repo: { id: number; defaultBranch?: string }): RepoGit => {
    let git = gitByRepo.get(repo.id);
    if (!git) {
      git = { commits: new Map(), trees: new Map(), blobs: new Map(), heads: new Map() };
      git.heads.set(repo.defaultBranch ?? 'main', putCommit(git, null, new Map(), 'fake'));
      gitByRepo.set(repo.id, git);
    }
    return git;
  };
  /** A branch name or a commit sha, as a commit sha; undefined when the repository knows neither. */
  const resolveRef = (git: RepoGit, ref: string): string | undefined => {
    const head = git.heads.get(ref);
    if (head !== undefined) return head;
    return git.commits.has(ref) ? ref : undefined;
  };
  /** The files (path to blob sha) of a commit. */
  const filesOfCommit = (git: RepoGit, sha: string): Map<string, string> =>
    git.trees.get(git.commits.get(sha)?.tree ?? '') ?? new Map();
  const textAt = (git: RepoGit, sha: string, filePath: string): string | null => {
    const blob = filesOfCommit(git, sha).get(filePath);
    return blob === undefined ? null : (git.blobs.get(blob) ?? null);
  };
  /** The shas from `sha` back to its root, nearest first. */
  const ancestry = (git: RepoGit, sha: string): string[] => {
    const chain: string[] = [];
    for (let at: string | null = sha; at !== null && !chain.includes(at);) {
      chain.push(at);
      at = git.commits.get(at)?.parent ?? null;
    }
    return chain;
  };
  /** One new commit on the head of `branch` with `changes` laid over its files; moves the head. */
  const commitOnBranch = (
    git: RepoGit,
    branch: string,
    changes: Map<string, string>,
    author: string,
    sha?: string,
  ): string => {
    const head = git.heads.get(branch) ?? null;
    const files = new Map(head === null ? [] : filesOfCommit(git, head));
    for (const [filePath, blob] of changes) files.set(filePath, blob);
    const made = putCommit(git, head, files, author, sha);
    git.heads.set(branch, made);
    return made;
  };
  const repoById = (id: number) => [...repos.values()].find((r) => r.id === id);
  const actionsKeyPair = nacl.box.keyPair();
  let nextThread = 1;
  let nextReviewComment = FIRST_REVIEW_COMMENT_ID;

  /**
   * The reply `body` by `user` to `first`, the first comment of `thread`: the thread keeps its first
   * comment and gains the reply. The reply is on the lines of the first comment, with a date and an
   * id of its own.
   */
  const addReply = (
    first: FakeReviewComment,
    thread: FakeReviewThread,
    user: FakeReviewComment['user'],
    body: string,
  ): FakeReviewComment => {
    const reply: FakeReviewComment = {
      ...first,
      id: nextReviewComment++,
      body,
      user,
      inReplyToId: first.id,
      createdAt: stamp(),
    };
    fake.reviewComments.push(reply);
    thread.commentIds.push(reply.id);
    return reply;
  };

  const fake: FakeGitHub = {
    url: '',
    appId,
    slug,
    privateKeyPem: key.pem,
    requests: [],
    comments: [],
    reviewComments: [],
    reviewThreads: [],
    reviews: [],
    checkRuns: [],
    tokens: new Map(),
    openedPulls: [],
    actionsKey: {
      keyId: '568250167242549743',
      publicKey: Buffer.from(actionsKeyPair.publicKey).toString('base64'),
    },
    actionsSecrets: new Map(),
    organizationSecrets: new Map(),
    addFile: (repoId, filePath, text, branch) => {
      const repo = repoById(repoId);
      if (!repo) throw new Error(`no repository ${repoId}`);
      const git = gitOf(repo);
      const name = branch ?? repo.defaultBranch ?? 'main';
      if (!git.heads.has(name)) throw new Error(`no branch ${branch}`);
      commitOnBranch(git, name, new Map([[filePath, putBlob(git, text)]]), 'fake');
    },
    fileText: (repoId, filePath, branch) => {
      const repo = repoById(repoId);
      if (!repo) return null;
      const git = gitOf(repo);
      const head = git.heads.get(branch ?? repo.defaultBranch ?? 'main');
      return head === undefined ? null : textAt(git, head, filePath);
    },
    branchSha: (repoId, branch) => {
      const repo = repoById(repoId);
      return repo ? (gitOf(repo).heads.get(branch) ?? null) : null;
    },
    headOf: (repoId, branch) => fake.branchSha(repoId, branch),
    fileAt: (repoId, sha, filePath) => {
      const repo = repoById(repoId);
      return repo ? textAt(gitOf(repo), sha, filePath) : null;
    },
    pushAs: (repoId, branch, pushed, pushOptions = {}) => {
      const repo = repoById(repoId);
      if (!repo) throw new Error(`no repository ${repoId}`);
      const git = gitOf(repo);
      if (pushOptions.sha !== undefined && git.commits.has(pushOptions.sha))
        throw new Error(`fake GitHub: commit ${pushOptions.sha} exists already`);
      if (!git.heads.has(branch)) {
        git.heads.set(branch, git.heads.get(repo.defaultBranch ?? 'main')!);
      }
      const changes = new Map(
        Object.entries(pushed).map(([filePath, text]) => [filePath, putBlob(git, text)]),
      );
      return commitOnBranch(git, branch, changes, pushOptions.author ?? 'person', pushOptions.sha);
    },
    setPull: (repoId, number, changes) => {
      const opened = fake.openedPulls.find((o) => o.repoId === repoId && o.number === number);
      if (!opened) throw new Error(`fake GitHub: no pull request #${number}`);
      if (changes.merged === true) {
        opened.merged = true;
        opened.state = 'closed';
      }
      if (changes.state !== undefined) opened.state = changes.state;
      if (changes.mergeable !== undefined) opened.mergeable = changes.mergeable;
    },
    pullsOf: (repoId) => fake.openedPulls.filter((o) => o.repoId === repoId),
    openPullAs: (repoId, pull) => {
      const opened: FakeOpenedPull = {
        ...pull,
        repoId,
        number: nextPullNumber++,
        state: 'open',
      };
      fake.openedPulls.push(opened);
      return opened;
    },
    addRepository: (repo) => repos.set(`${repo.owner}/${repo.name}`.toLowerCase(), repo),
    addPull: (repoId, pull) => pulls.set(`${repoId}#${pull.number}`, structuredClone(pull)),
    updatePull: (repoId, number, changes) => {
      const pull = pulls.get(`${repoId}#${number}`);
      if (pull) Object.assign(pull, changes);
    },
    addComment: (repoId, issue, c) => {
      const comment: FakeComment = {
        id: nextId++,
        repoId,
        issue,
        body: c.body,
        user: { login: c.login, id: c.type === 'Bot' ? 41898282 : 5, type: c.type ?? 'User' },
        createdAt: stamp(),
      };
      fake.comments.push(comment);
      return comment;
    },
    addCheckRun: (repoId, run) => {
      const created: FakeCheckRun = {
        conclusion: null,
        detailsUrl: null,
        title: null,
        summary: null,
        annotations: [],
        ...run,
        id: nextId++,
        repoId,
        appId,
      };
      fake.checkRuns.push(created);
      return created;
    },
    replyToReviewComment: (repoId, pull, commentId, reply) => {
      const first = fake.reviewComments.find(
        (c) => c.id === commentId && c.repoId === repoId && c.pull === pull,
      );
      const thread = fake.reviewThreads.find((t) => t.commentIds[0] === commentId);
      if (!first || !thread || first.inReplyToId !== null) {
        throw new Error(`no first review comment ${commentId} on pull request ${pull}`);
      }
      return addReply(
        first,
        thread,
        { login: reply.login, id: reply.type === 'Bot' ? 41898282 : 5, type: reply.type ?? 'User' },
        reply.body,
      );
    },
    setPermission: (repoId, login, permission) => {
      const key = permissionKey(repoId, login);
      if (permission === null) permissions.delete(key);
      else permissions.set(key, permission);
    },
    resolveThreadAs: (threadId, login) => {
      const thread = fake.reviewThreads.find((t) => t.id === threadId);
      if (!thread) throw new Error(`no review thread ${threadId}`);
      thread.resolved = true;
      thread.resolvedBy = login;
    },
    revokeTokens: () => fake.tokens.clear(),
    inject: (method, p, ...answers) => injections.push({ method, path: p, answers }),
    clearRequests: () => {
      fake.requests.length = 0;
    },
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };

  const send = (
    res: ServerResponse,
    status: number,
    body?: unknown,
    headers: Record<string, string> = {},
  ) => {
    const text = body === undefined ? '' : JSON.stringify(body);
    res
      .writeHead(status, { 'content-type': 'application/json; charset=utf-8', ...headers })
      .end(text);
  };
  /** A 200 whose body is the file itself (the raw media type), not JSON. */
  const sendText = (res: ServerResponse, text: string) =>
    res
      .writeHead(200, { 'content-type': 'application/vnd.github.raw+json; charset=utf-8' })
      .end(text);
  const deny = (res: ServerResponse, status: number, message: string) =>
    send(res, status, {
      message,
      documentation_url: 'https://docs.github.com/rest',
      status: String(status),
    });

  const jwtOk = (token: string): boolean => {
    const [h, p, s] = token.split('.');
    if (!h || !p || !s) return false;
    if (!verify('sha256', Buffer.from(`${h}.${p}`), publicKey, Buffer.from(s, 'base64url')))
      return false;
    try {
      const header = JSON.parse(Buffer.from(h, 'base64url').toString()) as { alg?: string };
      const claims = JSON.parse(Buffer.from(p, 'base64url').toString()) as {
        iat: number;
        exp: number;
        iss: unknown;
      };
      const t = Math.floor(now() / 1000);
      return (
        header.alg === 'RS256' &&
        String(claims.iss) === String(appId) &&
        claims.iat <= t &&
        claims.exp > t &&
        claims.exp - claims.iat <= 600
      );
    } catch {
      return false;
    }
  };

  const page = <T>(
    req: URL,
    res: ServerResponse,
    items: T[],
    wrap: (slice: T[], total: number) => unknown = (slice) => slice,
  ) => {
    const per = Math.min(Number(req.searchParams.get('per_page') ?? '30'), 100);
    const n = Number(req.searchParams.get('page') ?? '1');
    const slice = items.slice((n - 1) * per, n * per);
    const headers: Record<string, string> = {};
    if (n * per < items.length) {
      const next = new URL(req.href);
      next.searchParams.set('page', String(n + 1));
      headers.link = `<${next.href}>; rel="next", <${next.href}>; rel="last"`;
    }
    send(res, 200, wrap(slice, items.length), headers);
  };

  const repositoryJson = (repo: FakeRepository) => ({
    ...githubShape('repository'),
    id: repo.id,
    name: repo.name,
    full_name: `${repo.owner}/${repo.name}`,
    html_url: `${webBase()}/${repo.owner}/${repo.name}`,
    private: repo.private ?? true,
    archived: repo.archived ?? false,
    default_branch: repo.defaultBranch ?? 'main',
    language: repo.language ?? null,
  });

  /** Where the fake's own links live, as GitHub Enterprise Server's are: the API URL without `/api/v3`. */
  const webBase = () => fake.url.slice(0, -PREFIX.length);

  const checkRunJson = (run: FakeCheckRun) => ({
    ...githubShape('check_run'),
    id: run.id,
    name: run.name,
    head_sha: run.headSha,
    status: 'completed',
    conclusion: run.conclusion,
    external_id: run.externalId,
    details_url: run.detailsUrl,
    output: {
      title: run.title,
      summary: run.summary,
      text: null,
      annotations_count: run.annotations.length,
      annotations_url: '',
    },
    app: { id: run.appId, slug, name: 'Qualor' },
  });

  const commentJson = (c: FakeComment) => ({
    ...githubShape('issue_comment'),
    id: c.id,
    body: c.body,
    user: c.user,
    created_at: c.createdAt,
    // A comment not edited since it was made: `updated_at` is `created_at`, as GitHub has it.
    updated_at: c.createdAt,
    performed_via_github_app: c.user.type === 'Bot' ? { id: appId, slug } : null,
  });

  const reviewCommentJson = (repo: FakeRepository) => (c: FakeReviewComment) => {
    const shape = githubShape(
      c.inReplyToId === null ? 'pull_request_review_comment' : 'pull_request_review_comment_reply',
    );
    return {
      ...shape,
      id: c.id,
      node_id: reviewCommentNodeId(c.id),
      body: c.body,
      path: c.path,
      commit_id: c.commitId,
      original_commit_id: c.commitId,
      line: c.line,
      original_line: c.line,
      start_line: c.startLine,
      original_start_line: c.startLine,
      start_side: c.startLine === null ? null : 'RIGHT',
      side: c.side,
      user: c.user,
      created_at: c.createdAt,
      updated_at: c.createdAt,
      html_url: `${webBase()}/${repo.owner}/${repo.name}/pull/${c.pull}#discussion_r${c.id}`,
      performed_via_github_app: c.user.type === 'Bot' ? { id: appId, slug } : null,
      // GitHub names the thread's first comment on a reply, and has no such field on a first one.
      ...(c.inReplyToId === null ? {} : { in_reply_to_id: c.inReplyToId }),
    };
  };

  /** GitHub requires `title` and `summary` in a check run's `output`, when it is sent. */
  const badCheckRunOutput = (output: CheckRunBody['output']): string | null => {
    if (output === undefined) return null;
    if (typeof output.title !== 'string' || typeof output.summary !== 'string')
      return 'Invalid request.\n\n"title" and "summary" are required keys of "output".';
    return null;
  };

  /** Validates a check run's output annotations as GitHub documents them; null when valid. */
  const badAnnotations = (annotations: unknown): string | null => {
    if (annotations === undefined) return null;
    if (!Array.isArray(annotations) || annotations.length > 50)
      return 'Invalid request.\n\nOnly 50 annotations are allowed per request.';
    for (const a of annotations as Record<string, unknown>[]) {
      if (typeof a.path !== 'string' || a.path === '') return 'Invalid request.';
      if (!Number.isInteger(a.start_line) || (a.start_line as number) < 1)
        return 'Invalid request.';
      if (!Number.isInteger(a.end_line) || (a.end_line as number) < (a.start_line as number))
        return 'Invalid request.';
      if (!LEVELS.has(String(a.annotation_level))) return 'Invalid request.';
      if (
        typeof a.message !== 'string' ||
        a.message === '' ||
        Buffer.byteLength(a.message) > 64 * 1024
      )
        return 'Invalid request.';
      if (a.title !== undefined && (typeof a.title !== 'string' || a.title.length > 255))
        return 'Invalid request.';
    }
    return null;
  };

  /**
   * Whether GitHub places a review comment as its body asks: a body of at most 65 536 characters
   * on RIGHT-side lines (one, or `start_line`..`line`) that the file's patch shows.
   */
  const placeable = (pull: FakePull, b: ReviewCommentBody): boolean => {
    const line = Number(b.line);
    const start = b.start_line === undefined ? line : Number(b.start_line);
    const patch = pull.files.find((f) => f.filename === b.path)?.patch;
    const lines = patch === undefined ? new Set<number>() : rightSideLines(patch);
    const placed = Array.from({ length: Math.max(0, line - start + 1) }, (_, i) => start + i);
    return (
      typeof b.body === 'string' &&
      b.body !== '' &&
      b.body.length <= 65_536 &&
      b.side === 'RIGHT' &&
      Number.isInteger(line) &&
      Number.isInteger(start) &&
      start <= line &&
      (b.start_line === undefined || b.start_side === 'RIGHT') &&
      placed.length > 0 &&
      placed.every((n) => lines.has(n))
    );
  };

  /** A review comment of the App at the pull request's head, the first of a new thread. */
  const startThread = (
    repo: FakeRepository,
    pull: FakePull,
    b: ReviewCommentBody,
  ): FakeReviewComment => {
    const created: FakeReviewComment = {
      id: nextReviewComment++,
      repoId: repo.id,
      pull: pull.number,
      body: String(b.body),
      path: String(b.path),
      line: Number(b.line),
      startLine: b.start_line === undefined ? null : Number(b.start_line),
      side: 'RIGHT',
      commitId: pull.headSha,
      user: { login: `${slug}[bot]`, id: 41898282, type: 'Bot' },
      inReplyToId: null,
      createdAt: stamp(),
    };
    fake.reviewComments.push(created);
    fake.reviewThreads.push({
      id: `PRRT_kwDOFake${nextThread++}`,
      repoId: repo.id,
      pull: pull.number,
      commentIds: [created.id],
      resolved: false,
      resolvedBy: null,
    });
    return created;
  };

  /**
   * Whether GitHub refuses a review (a 422), which then makes none of its comments: an event that
   * is not one of the three (none would leave it pending, which the fake does not model), no body
   * with `COMMENT` or `REQUEST_CHANGES` (GitHub requires one), a commit other than the head, or a
   * comment GitHub would not place.
   */
  const reviewRefused = (pull: FakePull, b: ReviewBody): boolean => {
    const event = typeof b.event === 'string' ? b.event : '';
    const bodyNeeded = event !== 'APPROVE';
    const body = typeof b.body === 'string' ? b.body : undefined;
    const comments: unknown[] = Array.isArray(b.comments) ? b.comments : [];
    return (
      !Object.hasOwn(REVIEW_STATES, event) ||
      (bodyNeeded && (body === undefined || body === '')) ||
      (body !== undefined && body.length > 65_536) ||
      (b.body !== undefined && body === undefined) ||
      (b.commit_id !== undefined && b.commit_id !== pull.headSha) ||
      (b.comments !== undefined && !Array.isArray(b.comments)) ||
      !comments.every(
        (c) => typeof c === 'object' && c !== null && placeable(pull, c as ReviewCommentBody),
      )
    );
  };

  const reviewJson = (repo: FakeRepository, r: FakeReview) => ({
    ...githubShape('pull_request_review'),
    id: r.id,
    node_id: `PRR_kwDOFake${r.id}`,
    user: { login: `${slug}[bot]`, id: 41898282, type: 'Bot' },
    body: r.body,
    state: REVIEW_STATES[r.event],
    html_url: `${webBase()}/${repo.owner}/${repo.name}/pull/${r.pull}#pullrequestreview-${r.id}`,
    pull_request_url: `${fake.url}/repos/${repo.owner}/${repo.name}/pulls/${r.pull}`,
    commit_id: r.commitId,
    submitted_at: new Date(now()).toISOString().replace(/\.\d{3}Z$/, 'Z'),
  });

  /** The replies of the GraphQL endpoint: a refused request (REST-shaped), an answer, an invalid variable. */
  const graphqlReplies = (res: ServerResponse) => {
    const refuse = (status: number, message: string) =>
      send(res, status, {
        message,
        documentation_url: 'https://docs.github.com/graphql',
        status: String(status),
      });
    const answer = (data: unknown, ...errors: Record<string, unknown>[]) =>
      send(res, 200, {
        ...(data === undefined ? {} : { data }),
        ...(errors.length > 0 ? { errors } : {}),
      });
    const invalid = (name: string, type: string, value: unknown) =>
      answer(undefined, {
        message: `Variable $${name} of type ${type} was provided invalid value`,
        extensions: {
          value,
          problems: [
            {
              path: [],
              explanation: `Could not coerce value ${JSON.stringify(value)} to ${type.replace('!', '')}`,
            },
          ],
        },
      });
    return { refuse, answer, invalid };
  };

  /** What the token's grant lets an operation see and do. */
  const graphqlAccess = (grant: TokenGrant) => {
    const visible = (repo: FakeRepository | undefined): repo is FakeRepository =>
      repo !== undefined &&
      repo.installationId === grant.installationId &&
      grant.repositories.includes(repo.name.toLowerCase());
    const may = (permission: string, access: Access) => {
      const has = grant.permissions[permission];
      return has !== undefined && (access === 'read' || has === 'write');
    };
    const forbidden = (path: (string | number)[]) => ({
      type: 'FORBIDDEN',
      path,
      message: 'Resource not accessible by integration',
    });

    return { visible, may, forbidden };
  };

  /** The `QualorReviewThreads` operation: one page of a pull request's review threads. */
  const reviewThreadsOperation = (
    { answer, invalid }: ReturnType<typeof graphqlReplies>,
    { visible, may, forbidden }: ReturnType<typeof graphqlAccess>,
    query: string,
    variables: Record<string, unknown>,
  ) => {
    const { owner, name, number, after } = variables;
    if (!isText(owner)) return invalid('owner', 'String!', owner);
    if (!isText(name)) return invalid('name', 'String!', name);
    if (!isInt(number)) return invalid('number', 'Int!', number);
    if (after !== undefined && after !== null && !isText(after))
      return invalid('after', 'String', after);
    const repo = repos.get(`${owner}/${name}`.toLowerCase());
    if (!visible(repo))
      return answer(
        { repository: null },
        {
          type: 'NOT_FOUND',
          path: ['repository'],
          message: `Could not resolve to a Repository with the name '${owner}/${name}'.`,
        },
      );
    if (!may('pull_requests', 'read'))
      return answer({ repository: null }, forbidden(['repository']));
    const pull = pulls.get(`${repo.id}#${number}`);
    if (!pull)
      return answer(
        { repository: { pullRequest: null } },
        {
          type: 'NOT_FOUND',
          path: ['repository', 'pullRequest'],
          message: `Could not resolve to a PullRequest with the number of ${number}.`,
        },
      );
    const first = Number(/reviewThreads\(first:\s*(\d+)/.exec(query)?.[1] ?? '0');
    if (first < 1 || first > 100)
      return answer(undefined, {
        message:
          first === 0
            ? 'You must provide a `first` or `last` value to properly paginate the `reviewThreads` connection.'
            : `Requesting ${first} records on the \`reviewThreads\` connection exceeds the \`first\` limit of 100 records.`,
      });
    const threads = fake.reviewThreads.filter(
      (t) => t.repoId === repo.id && t.pull === pull.number,
    );
    // A cursor is the number of threads before it, as an opaque string.
    const offset =
      after === undefined || after === null
        ? 0
        : Number(/^cursor:(\d{1,9})$/.exec(Buffer.from(after, 'base64').toString())?.[1] ?? NaN);
    if (!Number.isInteger(offset) || offset > threads.length)
      return answer(undefined, { message: '`after` is not a cursor of this connection' });
    const page = threads.slice(offset, offset + first);
    return answer({
      repository: {
        pullRequest: {
          reviewThreads: {
            pageInfo: {
              hasNextPage: offset + first < threads.length,
              endCursor:
                page.length === 0
                  ? null
                  : Buffer.from(`cursor:${offset + page.length}`).toString('base64'),
            },
            nodes: page.map((t) => ({
              id: t.id,
              isResolved: t.resolved,
              resolvedBy: t.resolvedBy === null ? null : { login: t.resolvedBy },
              comments: { nodes: [{ id: reviewCommentNodeId(t.commentIds[0]!) }] },
            })),
          },
        },
      },
    });
  };

  /**
   * The `QualorClosingIssues` operation: the issues a pull request closes. Needs `pull_requests`
   * and `issues` read, as GitHub's, which answers FORBIDDEN without either. A `hidden` issue's node
   * is null, with a FORBIDDEN error at its path, and the other nodes are answered as they are.
   */
  const closingIssuesOperation = (
    { answer, invalid }: ReturnType<typeof graphqlReplies>,
    { visible, may, forbidden }: ReturnType<typeof graphqlAccess>,
    variables: Record<string, unknown>,
  ) => {
    const { owner, name, number, first } = variables;
    if (!isText(owner)) return invalid('owner', 'String!', owner);
    if (!isText(name)) return invalid('name', 'String!', name);
    if (!isInt(number)) return invalid('number', 'Int!', number);
    if (!isInt(first)) return invalid('first', 'Int!', first);
    const repo = repos.get(`${owner}/${name}`.toLowerCase());
    if (!visible(repo))
      return answer(
        { repository: null },
        {
          type: 'NOT_FOUND',
          path: ['repository'],
          message: `Could not resolve to a Repository with the name '${owner}/${name}'.`,
        },
      );
    if (!may('pull_requests', 'read') || !may('issues', 'read'))
      return answer({ repository: null }, forbidden(['repository']));
    const pull = pulls.get(`${repo.id}#${number}`);
    if (!pull)
      return answer(
        { repository: { databaseId: repo.id, pullRequest: null } },
        {
          type: 'NOT_FOUND',
          path: ['repository', 'pullRequest'],
          message: `Could not resolve to a PullRequest with the number of ${number}.`,
        },
      );
    if (first < 1 || first > 100)
      return answer(undefined, {
        message: `Requesting ${first} records on the closingIssuesReferences connection is not allowed.`,
      });
    const listed = (pull.closingIssues ?? []).slice(0, first);
    const hidden = listed.flatMap((i, index) =>
      i.hidden === true
        ? [forbidden(['repository', 'pullRequest', 'closingIssuesReferences', 'nodes', index])]
        : [],
    );
    return answer(
      {
        repository: {
          databaseId: repo.id,
          pullRequest: {
            closingIssuesReferences: {
              nodes: listed.map((i) => {
                if (i.hidden === true) return null;
                const where = i.repository ?? {
                  id: repo.id,
                  nameWithOwner: `${repo.owner}/${repo.name}`,
                };
                return {
                  number: i.number,
                  title: i.title,
                  body: i.body,
                  url: `${webBase()}/${where.nameWithOwner}/issues/${i.number}`,
                  repository: { databaseId: where.id, nameWithOwner: where.nameWithOwner },
                };
              }),
            },
          },
        },
      },
      ...hidden,
    );
  };

  /** The `QualorResolveThread` and `QualorUnresolveThread` operations. */
  const threadResolutionOperation = (
    { answer, invalid }: ReturnType<typeof graphqlReplies>,
    { visible, may, forbidden }: ReturnType<typeof graphqlAccess>,
    operation: string,
    variables: Record<string, unknown>,
  ) => {
    const field =
      operation === 'QualorResolveThread' ? 'resolveReviewThread' : 'unresolveReviewThread';
    const { id } = variables;
    if (!isText(id)) return invalid('id', 'ID!', id);
    const thread = fake.reviewThreads.find((t) => t.id === id);
    const repo = [...repos.values()].find((r) => r.id === thread?.repoId);
    if (!thread || !visible(repo))
      return answer(
        { [field]: null },
        {
          type: 'NOT_FOUND',
          path: [field],
          message: `Could not resolve to a node with the global id of '${id}'.`,
        },
      );
    // Measured on github.com: Contents (write) is what it takes, and Pull requests does not.
    if (!may('contents', 'write')) return answer({ [field]: null }, forbidden([field]));
    thread.resolved = field === 'resolveReviewThread';
    // An installation token is this App's: GitHub names its `<slug>[bot]` as the resolver, and
    // nobody once the thread is open again (ruling R6).
    thread.resolvedBy = thread.resolved ? `${slug}[bot]` : null;
    return answer({ [field]: { thread: { id: thread.id, isResolved: thread.resolved } } });
  };

  /**
   * GraphQL (the operations 6I-1 sends, picked by the name in the document): review threads and
   * their resolution. As GitHub's, it answers a failed operation with HTTP 200 and `errors` (typed:
   * `NOT_FOUND` for a repository, pull request or thread the token cannot see, `FORBIDDEN` for a
   * missing permission), a variable of the wrong type with errors and no `data`, and a bad
   * credential or request body with an HTTP status. The token must belong to an installation that
   * has the repository, with `pull_requests` read for the query, and `contents: write` to resolve
   * or reopen a thread: GitHub refuses a token without it, whatever else it carries.
   */
  const graphql = (
    req: IncomingMessage,
    res: ServerResponse,
    auth: RecordedRequest['auth'],
    bearer: string,
    body: string,
  ) => {
    const replies = graphqlReplies(res);
    const { refuse, answer } = replies;
    if (typeof req.headers['user-agent'] !== 'string')
      return refuse(
        403,
        'Request forbidden by administrative rules. Please make sure your request has a User-Agent header',
      );
    const grant = fake.tokens.get(bearer);
    if (auth !== 'token' || !grant || grant.expiresAt <= now())
      return refuse(401, 'Bad credentials');
    let request: { query?: unknown; variables?: unknown } | null;
    try {
      request = JSON.parse(body) as typeof request;
    } catch {
      return refuse(400, 'Problems parsing JSON');
    }
    if (typeof request !== 'object' || request === null || typeof request.query !== 'string')
      return answer(undefined, {
        message: 'A query attribute must be specified and must be a string.',
      });
    const query = request.query;
    const variables =
      typeof request.variables === 'object' && request.variables !== null
        ? (request.variables as Record<string, unknown>)
        : {};
    const access = graphqlAccess(grant);
    const operation = /^\s*(?:query|mutation)\s+(\w+)/.exec(query)?.[1];
    // GitHub validates the whole document first: a field the schema lacks fails it, with no data.
    // (A comment's id fields: the closing issues document asks for a repository's `databaseId`.)
    const unknownField =
      operation === 'QualorClosingIssues' ? undefined : UNKNOWN_COMMENT_FIELD.exec(query)?.[1];
    if (unknownField !== undefined)
      return answer(undefined, {
        message: `Field '${unknownField}' doesn't exist on type 'PullRequestReviewComment'`,
        extensions: {
          code: 'undefinedField',
          typeName: 'PullRequestReviewComment',
          fieldName: unknownField,
        },
      });
    if (operation === 'QualorReviewThreads') {
      return reviewThreadsOperation(replies, access, query, variables);
    }
    if (operation === 'QualorClosingIssues') {
      return closingIssuesOperation(replies, access, variables);
    }
    if (operation === 'QualorResolveThread' || operation === 'QualorUnresolveThread') {
      return threadResolutionOperation(replies, access, operation, variables);
    }
    return answer(undefined, { message: `Unknown operation ${operation ?? '(none)'}` });
  };

  const handle = (req: IncomingMessage, res: ServerResponse, body: string) => {
    const url = new URL(req.url ?? '/', 'http://fake');
    const method = req.method ?? 'GET';
    const authorization = req.headers.authorization ?? '';
    const bearer = authorization.startsWith('Bearer ') ? authorization.slice(7) : '';
    const auth: RecordedRequest['auth'] =
      bearer.split('.').length === 3 ? 'jwt' : bearer ? 'token' : 'none';
    const p = url.pathname.startsWith(PREFIX) ? url.pathname.slice(PREFIX.length) : url.pathname;
    fake.requests.push({ method, path: p + url.search, auth, body, headers: { ...req.headers } });
    for (const injection of injections) {
      if (injection.method === method && injection.path.test(p) && injection.answers.length > 0) {
        const answer = injection.answers.shift()!;
        answer.before?.();
        if (answer.passThrough !== true)
          return send(res, answer.status, answer.body, answer.headers);
        break;
      }
    }
    if (url.pathname === GRAPHQL_PATH && method === 'POST') {
      return graphql(req, res, auth, bearer, body);
    }
    if (!url.pathname.startsWith(PREFIX)) return deny(res, 404, 'Not Found');
    if (typeof req.headers['user-agent'] !== 'string')
      return deny(
        res,
        403,
        'Request forbidden by administrative rules. Please make sure your request has a User-Agent header',
      );
    let parsedBody: Record<string, unknown> = {};
    if (body !== '') {
      try {
        parsedBody = JSON.parse(body) as Record<string, unknown>;
      } catch {
        return deny(res, 400, 'Problems parsing JSON');
      }
    }
    const json = (): Record<string, unknown> => parsedBody;

    // App-level endpoints (JWT).
    if (auth === 'jwt' && !jwtOk(bearer))
      return deny(
        res,
        401,
        "'Issued at' claim ('iat') must be an Integer representing the time that the assertion was issued",
      );
    if (method === 'GET' && p === '/app') {
      if (auth !== 'jwt') return deny(res, 401, 'A JSON web token could not be decoded');
      return send(res, 200, { ...githubShape('app'), id: appId, slug });
    }
    if (method === 'GET' && p === '/app/installations') {
      if (auth !== 'jwt') return deny(res, 401, 'A JSON web token could not be decoded');
      const ids = [
        ...new Set(
          [...repos.values()].flatMap((r) => (r.installationId === null ? [] : [r.installationId])),
        ),
      ];
      return page(
        url,
        res,
        ids.map((id) => {
          const first = [...repos.values()].find((r) => r.installationId === id)!;
          return {
            ...githubShape('installation'),
            id,
            app_id: appId,
            app_slug: slug,
            account: { login: first.owner, id: 9001, type: first.ownerType ?? 'Organization' },
            suspended_at: [...repos.values()].some((r) => r.installationId === id && r.suspended)
              ? '2026-10-01T00:00:00Z'
              : null,
            ...installationOf(id),
          };
        }),
      );
    }
    const tokenMatch = /^\/app\/installations\/(\d+)\/access_tokens$/.exec(p);
    if (method === 'POST' && tokenMatch) {
      if (auth !== 'jwt') return deny(res, 401, 'A JSON web token could not be decoded');
      const installationId = Number(tokenMatch[1]);
      const installed = [...repos.values()].filter((r) => r.installationId === installationId);
      const request = json() as { repositories?: string[]; permissions?: Record<string, Access> };
      const names = request.repositories ?? installed.map((r) => r.name);
      if (!names.every((n) => installed.some((r) => r.name.toLowerCase() === n.toLowerCase()))) {
        return deny(
          res,
          422,
          'There is at least one repository that does not exist or is not accessible to the parent installation.',
        );
      }
      if (installed.some((r) => r.suspended))
        return deny(res, 403, 'This installation has been suspended');
      const granted = installationOf(installationId).permissions;
      const wanted = request.permissions ?? granted;
      for (const [name, access] of Object.entries(wanted)) {
        const has = granted[name];
        if (!has || (access === 'write' && has !== 'write'))
          return deny(res, 422, 'The permissions requested are not granted to this installation.');
      }
      const token = `ghs_${randomBytes(18).toString('hex')}`;
      const expiresAt = now() + 60 * 60_000;
      fake.tokens.set(token, {
        installationId,
        repositories: names.map((n) => n.toLowerCase()),
        permissions: wanted,
        expiresAt,
      });
      return send(res, 201, {
        ...githubShape('installation_token'),
        token,
        expires_at: new Date(expiresAt).toISOString().replace(/\.\d{3}Z$/, 'Z'),
        permissions: wanted,
      });
    }

    if (method === 'GET' && p === '/installation/repositories') {
      const held = fake.tokens.get(bearer);
      if (auth !== 'token' || !held || held.expiresAt <= now())
        return deny(res, 401, 'Bad credentials');
      if (held.permissions['metadata'] === undefined)
        return deny(res, 403, 'Resource not accessible by integration');
      return page(
        url,
        res,
        [...repos.values()].filter(
          (r) =>
            r.installationId === held.installationId &&
            held.repositories.includes(r.name.toLowerCase()),
        ),
        (slice, total) => ({ total_count: total, repositories: slice.map(repositoryJson) }),
      );
    }

    const repoMatch = /^\/repos\/([^/]+)\/([^/]+)(\/.*)?$/.exec(p);
    if (!repoMatch) return deny(res, 404, 'Not Found');
    const repo = repos.get(
      `${decodeURIComponent(repoMatch[1]!)}/${decodeURIComponent(repoMatch[2]!)}`.toLowerCase(),
    );
    const rest = repoMatch[3] ?? '';
    if (repo?.movedTo) {
      return send(
        res,
        301,
        {
          message: 'Moved Permanently',
          url: `${fake.url}/repositories/${repo.id}${rest}`,
          documentation_url:
            'https://docs.github.com/rest/guides/best-practices-for-using-the-rest-api#follow-redirects',
        },
        { location: `${fake.url}/repositories/${repo.id}${rest}` },
      );
    }
    if (method === 'GET' && rest === '/installation') {
      if (auth !== 'jwt') return deny(res, 401, 'A JSON web token could not be decoded');
      if (!repo?.installationId) return deny(res, 404, 'Not Found');
      const { permissions: granted, events } = installationOf(repo.installationId);
      return send(res, 200, {
        ...githubShape('installation'),
        id: repo.installationId,
        app_id: appId,
        app_slug: slug,
        permissions: granted,
        events,
      });
    }
    // Repository endpoints (installation token).
    const grant = fake.tokens.get(bearer);
    if (auth !== 'token' || !grant || grant.expiresAt <= now())
      return deny(res, 401, 'Bad credentials');
    if (
      !repo ||
      repo.installationId !== grant.installationId ||
      !grant.repositories.includes(repo.name.toLowerCase())
    )
      return deny(res, 404, 'Not Found');
    const need = (permission: string, access: Access) => {
      const has = grant.permissions[permission];
      return has !== undefined && (access === 'read' || has === 'write');
    };
    const forbidden = () => deny(res, 403, 'Resource not accessible by integration');

    if (method === 'GET' && rest === '') {
      if (!need('metadata', 'read')) return forbidden();
      return send(res, 200, repositoryJson(repo));
    }
    if (method === 'GET' && rest === '/languages') {
      if (!need('metadata', 'read')) return forbidden();
      return send(res, 200, repo.languages ?? {});
    }
    const git = gitOf(repo);
    const defaultBranch = repo.defaultBranch ?? 'main';
    const decodePath = (value: string) => value.split('/').map(decodeURIComponent).join('/');
    const contentPath = /^\/contents(?:\/(.*))?$/.exec(rest);
    if (contentPath) {
      const filePath = decodePath(contentPath[1] ?? '');
      if (method === 'GET') {
        if (!need('contents', 'read')) return forbidden();
        const commit = resolveRef(git, url.searchParams.get('ref') ?? defaultBranch);
        if (commit === undefined) return deny(res, 404, 'No commit found for the ref');
        const files = filesOfCommit(git, commit);
        const blob = files.get(filePath);
        const raw = String(req.headers.accept ?? '').includes('application/vnd.github.raw');
        if (blob !== undefined) {
          const text = git.blobs.get(blob)!;
          if (raw) return sendText(res, text);
          const size = Buffer.byteLength(text);
          // GitHub gives no content for a file over 1 MB (`encoding: "none"`): only the raw media
          // type reads it.
          const large = size > 1_000_000;
          return send(res, 200, {
            type: 'file',
            name: filePath.split('/').pop(),
            path: filePath,
            sha: blob,
            size,
            encoding: large ? 'none' : 'base64',
            content: large
              ? ''
              : (
                  Buffer.from(text)
                    .toString('base64')
                    .match(/.{1,60}/g) ?? []
                ).join('\n'),
          });
        }
        if (raw) return deny(res, 404, 'Not Found');
        const prefix = filePath === '' ? '' : `${filePath}/`;
        const entries = new Map<string, 'file' | 'dir'>();
        for (const name of files.keys()) {
          if (!name.startsWith(prefix)) continue;
          const [head, ...tail] = name.slice(prefix.length).split('/');
          entries.set(head!, tail.length === 0 ? 'file' : 'dir');
        }
        if (entries.size === 0) return deny(res, 404, 'Not Found');
        return send(
          res,
          200,
          [...entries].map(([name, type]) => ({ type, name, path: `${prefix}${name}` })),
        );
      }
      if (method === 'PUT') {
        if (!need('contents', 'write')) return forbidden();
        // Writing a workflow file takes the Workflows permission, whatever else a token holds.
        if (filePath.startsWith('.github/workflows/') && !need('workflows', 'write'))
          return forbidden();
        const b = json() as {
          message?: unknown;
          content?: unknown;
          branch?: unknown;
          sha?: unknown;
        };
        if (
          typeof b.message !== 'string' ||
          b.message === '' ||
          typeof b.content !== 'string' ||
          (b.branch !== undefined && typeof b.branch !== 'string') ||
          (b.sha !== undefined && typeof b.sha !== 'string')
        )
          return deny(res, 422, 'Invalid request.');
        const branchName = b.branch ?? defaultBranch;
        const head = git.heads.get(branchName);
        if (head === undefined) return deny(res, 404, 'Branch not found');
        const existing = filesOfCommit(git, head).get(filePath);
        if (existing !== undefined && b.sha === undefined)
          return deny(res, 422, 'Invalid request.\n\n"sha" wasn\'t supplied.');
        if (existing !== undefined && b.sha !== existing)
          return deny(res, 409, `${filePath} does not match ${b.sha}`);
        const blobSha = putBlob(git, Buffer.from(b.content, 'base64').toString('utf8'));
        const made = commitOnBranch(git, branchName, new Map([[filePath, blobSha]]), 'qualor');
        return send(res, existing === undefined ? 201 : 200, {
          content: { path: filePath, sha: blobSha },
          commit: { sha: made, message: b.message },
        });
      }
    }
    const refMatch = /^\/git\/ref\/heads\/(.+)$/.exec(rest);
    if (method === 'GET' && refMatch) {
      if (!need('contents', 'read')) return forbidden();
      const name = decodePath(refMatch[1]!);
      const head = git.heads.get(name);
      if (head === undefined) return deny(res, 404, 'Not Found');
      return send(res, 200, { ref: `refs/heads/${name}`, object: { type: 'commit', sha: head } });
    }
    if (method === 'POST' && rest === '/git/refs') {
      if (!need('contents', 'write')) return forbidden();
      const b = json() as { ref?: unknown; sha?: unknown };
      const name = typeof b.ref === 'string' ? /^refs\/heads\/(.+)$/.exec(b.ref)?.[1] : undefined;
      if (name === undefined || typeof b.sha !== 'string')
        return deny(res, 422, 'Invalid request.');
      if (git.heads.has(name)) return deny(res, 422, 'Reference already exists');
      if (!git.commits.has(b.sha)) return deny(res, 422, 'Object does not exist');
      git.heads.set(name, b.sha);
      return send(res, 201, { ref: `refs/heads/${name}`, object: { type: 'commit', sha: b.sha } });
    }
    const gitRefMatch = /^\/git\/refs\/heads\/(.+)$/.exec(rest);
    if (method === 'PATCH' && gitRefMatch) {
      if (!need('contents', 'write')) return forbidden();
      const name = decodePath(gitRefMatch[1]!);
      const b = json() as { sha?: unknown; force?: unknown };
      if (typeof b.sha !== 'string' || (b.force !== undefined && typeof b.force !== 'boolean'))
        return deny(res, 422, 'Invalid request.');
      const current = git.heads.get(name);
      if (current === undefined) return deny(res, 422, 'Reference does not exist');
      // A branch name is no sha: only a commit the repository has.
      if (!/^[0-9a-f]{40}$/.test(b.sha) || !git.commits.has(b.sha))
        return deny(res, 422, 'Object does not exist');
      if (b.force !== true && !ancestry(git, b.sha).includes(current))
        return deny(res, 422, 'Update is not a fast forward');
      git.heads.set(name, b.sha);
      return send(res, 200, { ref: `refs/heads/${name}`, object: { type: 'commit', sha: b.sha } });
    }
    if (method === 'DELETE' && gitRefMatch) {
      if (!need('contents', 'write')) return forbidden();
      const name = decodePath(gitRefMatch[1]!);
      if (!git.heads.delete(name)) return deny(res, 422, 'Reference does not exist');
      return send(res, 204);
    }
    if (method === 'POST' && rest === '/git/blobs') {
      if (!need('contents', 'write')) return forbidden();
      const b = json() as { content?: unknown; encoding?: unknown };
      if (
        typeof b.content !== 'string' ||
        (b.encoding !== undefined && b.encoding !== 'base64' && b.encoding !== 'utf-8') ||
        (b.encoding === 'base64' && !/^[A-Za-z0-9+/=\s]*$/.test(b.content))
      )
        return deny(res, 422, 'Invalid request.');
      const text =
        b.encoding === 'base64' ? Buffer.from(b.content, 'base64').toString('utf8') : b.content;
      return send(res, 201, { sha: putBlob(git, text) });
    }
    if (method === 'POST' && rest === '/git/trees') {
      if (!need('contents', 'write')) return forbidden();
      const b = json() as { base_tree?: unknown; tree?: unknown };
      const base = typeof b.base_tree === 'string' ? git.trees.get(b.base_tree) : undefined;
      if (
        !Array.isArray(b.tree) ||
        (b.base_tree !== undefined && (typeof b.base_tree !== 'string' || base === undefined))
      )
        return deny(res, 422, 'Invalid request.');
      const files = new Map(base);
      for (const entry of b.tree as Record<string, unknown>[]) {
        const entryPath = entry['path'];
        if (
          typeof entryPath !== 'string' ||
          entryPath === '' ||
          entryPath.startsWith('/') ||
          entryPath.split('/').some((s) => s === '' || s === '.' || s === '..') ||
          !['100644', '100755'].includes(String(entry['mode'])) ||
          entry['type'] !== 'blob' ||
          typeof entry['sha'] !== 'string' ||
          !git.blobs.has(entry['sha'])
        )
          return deny(res, 422, 'Invalid request.');
        if (entryPath.startsWith('.github/workflows/') && !need('workflows', 'write'))
          return forbidden();
        files.set(entryPath, entry['sha']);
      }
      return send(res, 201, { sha: putTree(git, files) });
    }
    if (method === 'POST' && rest === '/git/commits') {
      if (!need('contents', 'write')) return forbidden();
      const b = json() as { message?: unknown; tree?: unknown; parents?: unknown };
      const parents = Array.isArray(b.parents) ? (b.parents as unknown[]) : [];
      if (
        typeof b.message !== 'string' ||
        b.message === '' ||
        typeof b.tree !== 'string' ||
        !git.trees.has(b.tree) ||
        parents.length > 1 ||
        !parents.every((p) => typeof p === 'string' && git.commits.has(p))
      )
        return deny(res, 422, 'Invalid request.');
      const sha = newSha();
      git.commits.set(sha, {
        parent: (parents[0] as string | undefined) ?? null,
        tree: b.tree,
        author: 'qualor',
      });
      return send(res, 201, {
        sha,
        tree: { sha: b.tree },
        parents: parents.map((p) => ({ sha: p })),
        message: b.message,
      });
    }
    const commitMatch = /^\/git\/commits\/([0-9a-f]{40})$/.exec(rest);
    if (method === 'GET' && commitMatch) {
      if (!need('contents', 'read')) return forbidden();
      const found = git.commits.get(commitMatch[1]!);
      if (!found) return deny(res, 404, 'Not Found');
      return send(res, 200, {
        sha: commitMatch[1],
        tree: { sha: found.tree },
        parents: found.parent === null ? [] : [{ sha: found.parent }],
      });
    }
    const compareMatch = /^\/compare\/(.+)$/.exec(rest);
    if (method === 'GET' && compareMatch) {
      if (!need('contents', 'read')) return forbidden();
      const [baseRef, headRef, ...more] = decodePath(compareMatch[1]!).split('...');
      const base = baseRef === undefined ? undefined : resolveRef(git, baseRef);
      const head = headRef === undefined ? undefined : resolveRef(git, headRef);
      if (more.length > 0 || base === undefined || head === undefined)
        return deny(res, 404, 'Not Found');
      const baseChain = ancestry(git, base);
      const headChain = ancestry(git, head);
      const aheadBy = headChain.filter((s) => !baseChain.includes(s)).length;
      const behindBy = baseChain.filter((s) => !headChain.includes(s)).length;
      let status = 'diverged';
      if (aheadBy === 0 && behindBy === 0) status = 'identical';
      else if (behindBy === 0) status = 'ahead';
      else if (aheadBy === 0) status = 'behind';
      return send(res, 200, { status, ahead_by: aheadBy, behind_by: behindBy });
    }
    /** A branch's head, or the last one seen while it was there (a deleted branch keeps its sha). */
    const lastKnown = (o: FakeOpenedPull, field: 'headSha' | 'baseSha', branch: string) => {
      const sha = git.heads.get(branch) ?? o[field] ?? newSha();
      o[field] = sha;
      return sha;
    };
    /** A repository as a pull request's `head.repo` and `base.repo` name it. */
    const repoOf = (r: { id: number; owner: string; name: string }) => ({
      id: r.id,
      name: r.name,
      full_name: `${r.owner}/${r.name}`,
      owner: { login: r.owner },
    });
    /** The head of a fork's pull request is its own; any other follows this repository's branch. */
    const headOf = (o: FakeOpenedPull) => {
      if (o.headRepo === undefined) return lastKnown(o, 'headSha', o.head);
      o.headSha ??= newSha();
      return o.headSha;
    };
    const openedPullJson = (o: FakeOpenedPull) => ({
      ...githubShape('pull_request'),
      number: o.number,
      title: o.title,
      body: o.body,
      state: o.state,
      html_url: `${webBase()}/${repo.owner}/${repo.name}/pull/${o.number}`,
      head: { ref: o.head, sha: headOf(o), label: o.head, repo: repoOf(o.headRepo ?? repo) },
      base: {
        ref: o.base,
        sha: lastKnown(o, 'baseSha', o.base),
        label: o.base,
        repo: repoOf(repo),
      },
    });
    /** `GET /pulls/{n}`: the list's shape plus what only a single read has. */
    const openedPullDetail = (o: FakeOpenedPull) => {
      const mergeable = o.mergeable === undefined ? true : o.mergeable;
      let mergeableState = 'clean';
      if (mergeable === null) mergeableState = 'unknown';
      else if (!mergeable) mergeableState = 'dirty';
      return {
        ...openedPullJson(o),
        draft: false,
        merged: o.merged ?? false,
        mergeable,
        mergeable_state: mergeableState,
      };
    };
    if (method === 'GET' && rest === '/pulls') {
      if (!need('pull_requests', 'read')) return forbidden();
      const head = url.searchParams.get('head');
      const base = url.searchParams.get('base');
      const state = url.searchParams.get('state') ?? 'open';
      return page(
        url,
        res,
        fake.openedPulls
          .filter(
            (o) =>
              o.repoId === repo.id &&
              (state === 'all' || o.state === state) &&
              // GitHub's `head` filter is `<owner of the head repository>:<branch>`.
              (head === null || head === `${(o.headRepo ?? repo).owner}:${o.head}`) &&
              (base === null || base === o.base),
          )
          .map(openedPullJson),
      );
    }
    if (method === 'POST' && rest === '/pulls') {
      if (!need('pull_requests', 'write')) return forbidden();
      const b = json() as { head?: unknown; base?: unknown; title?: unknown; body?: unknown };
      if (
        typeof b.head !== 'string' ||
        typeof b.base !== 'string' ||
        typeof b.title !== 'string' ||
        b.title === '' ||
        (b.body !== undefined && typeof b.body !== 'string')
      )
        return deny(res, 422, 'Validation Failed');
      if (!git.heads.has(b.head) || !git.heads.has(b.base))
        return deny(res, 422, 'Validation Failed');
      if (
        fake.openedPulls.some(
          (o) =>
            o.repoId === repo.id &&
            o.headRepo === undefined &&
            o.head === b.head &&
            o.state === 'open',
        )
      )
        return deny(res, 422, 'A pull request already exists');
      const opened: FakeOpenedPull = {
        repoId: repo.id,
        number: nextPullNumber++,
        head: b.head,
        base: b.base,
        title: b.title,
        body: b.body ?? '',
        state: 'open',
      };
      fake.openedPulls.push(opened);
      // The pull request is known to `GET /pulls/{n}` and its files, comments and reviews too.
      pulls.set(`${repo.id}#${opened.number}`, {
        number: opened.number,
        title: opened.title,
        state: 'open',
        headSha: git.heads.get(opened.head)!,
        baseSha: git.heads.get(opened.base)!,
        files: [],
      });
      return send(res, 201, openedPullJson(opened));
    }
    const patchPull = /^\/pulls\/(\d+)$/.exec(rest);
    if (method === 'PATCH' && patchPull) {
      if (!need('pull_requests', 'write')) return forbidden();
      const opened = fake.openedPulls.find(
        (o) => o.repoId === repo.id && o.number === Number(patchPull[1]),
      );
      if (!opened) return deny(res, 404, 'Not Found');
      const b = json() as { title?: unknown; body?: unknown; state?: unknown };
      if (
        (b.title !== undefined && (typeof b.title !== 'string' || b.title === '')) ||
        (b.body !== undefined && typeof b.body !== 'string') ||
        (b.state !== undefined && b.state !== 'open' && b.state !== 'closed')
      )
        return deny(res, 422, 'Validation Failed');
      // A merged pull request is neither closed nor reopened.
      if (opened.merged === true && b.state !== undefined)
        return deny(res, 422, 'Validation Failed: the pull request is merged');
      if (b.title !== undefined) opened.title = b.title as string;
      if (b.body !== undefined) opened.body = b.body as string;
      if (b.state !== undefined) opened.state = b.state as 'open' | 'closed';
      const registered = pulls.get(`${repo.id}#${opened.number}`);
      if (registered) Object.assign(registered, { title: opened.title, state: opened.state });
      return send(res, 200, openedPullDetail(opened));
    }
    if (method === 'GET' && rest === '/actions/secrets/public-key') {
      if (!need('secrets', 'read')) return forbidden();
      return send(res, 200, { key_id: fake.actionsKey.keyId, key: fake.actionsKey.publicKey });
    }
    if (method === 'GET' && rest === '/actions/organization-secrets') {
      if (!need('secrets', 'read')) return forbidden();
      // github.com, 2026-11-13: a repository a user owns answers so.
      if (repo.ownerType === 'User') return deny(res, 422, 'Validation Failed');
      return page(
        url,
        res,
        (fake.organizationSecrets.get(repo.id) ?? []).map((name) => ({
          name,
          created_at: stamp(),
          updated_at: stamp(),
          visibility: 'all',
        })),
        (slice, total) => ({ total_count: total, secrets: slice }),
      );
    }
    const secretMatch = /^\/actions\/secrets\/([A-Za-z0-9_]+)$/.exec(rest);
    if (method === 'GET' && secretMatch) {
      if (!need('secrets', 'read')) return forbidden();
      if (!fake.actionsSecrets.has(`${repo.id}|${secretMatch[1]}`))
        return deny(res, 404, 'Not Found');
      return send(res, 200, { name: secretMatch[1], created_at: stamp(), updated_at: stamp() });
    }
    if (method === 'PUT' && secretMatch) {
      if (!need('secrets', 'write')) return forbidden();
      const b = json() as { encrypted_value?: unknown; key_id?: unknown };
      if (typeof b.encrypted_value !== 'string' || b.key_id !== fake.actionsKey.keyId)
        return deny(res, 422, 'Validation Failed');
      const sealed = Buffer.from(b.encrypted_value, 'base64');
      const ephemeral = sealed.subarray(0, 32);
      const nonce = blake2b(Buffer.concat([ephemeral, actionsKeyPair.publicKey]), undefined, 24);
      const opened = nacl.box.open(sealed.subarray(32), nonce, ephemeral, actionsKeyPair.secretKey);
      if (opened === null) return deny(res, 422, 'Bad encrypted_value');
      const key = `${repo.id}|${secretMatch[1]}`;
      const created = !fake.actionsSecrets.has(key);
      fake.actionsSecrets.set(key, Buffer.from(opened).toString('utf8'));
      return send(res, created ? 201 : 204);
    }
    const permissionOf = /^\/collaborators\/([^/]+)\/permission$/.exec(rest);
    if (method === 'GET' && permissionOf) {
      if (!need('metadata', 'read')) return forbidden();
      const login = decodeURIComponent(permissionOf[1]!);
      const found = permissions.get(permissionKey(repo.id, login));
      if (found === undefined) return deny(res, 404, 'Not Found');
      // No role name: the answer has no `role_name`, nor has its user.
      const withRole = (o: Record<string, unknown>) =>
        found.roleName === null
          ? Object.fromEntries(Object.entries(o).filter(([key]) => key !== 'role_name'))
          : { ...o, role_name: found.roleName };
      const user = permissionShape['user'] as Record<string, unknown>;
      return send(res, 200, {
        ...withRole(permissionShape),
        permission: found.permission,
        user: withRole({ ...user, login }),
      });
    }
    const listRuns = /^\/commits\/([0-9a-f]{40,64})\/check-runs$/.exec(rest);
    if (method === 'GET' && listRuns) {
      if (!need('checks', 'read')) return forbidden();
      const name = url.searchParams.get('check_name');
      const app = url.searchParams.get('app_id');
      let runs = fake.checkRuns.filter(
        (r) =>
          r.repoId === repo.id &&
          r.headSha === listRuns[1] &&
          (name === null || r.name === name) &&
          (app === null || String(r.appId) === app),
      );
      if (url.searchParams.get('filter') !== 'all') {
        const newest = new Map<string, FakeCheckRun>();
        for (const r of runs) if ((newest.get(r.name)?.id ?? -1) < r.id) newest.set(r.name, r);
        runs = [...newest.values()];
      }
      return send(res, 200, { total_count: runs.length, check_runs: runs.map(checkRunJson) });
    }
    if (method === 'POST' && rest === '/check-runs') {
      if (!need('checks', 'write')) return forbidden();
      const b = json() as CheckRunBody;
      if (
        typeof b.name !== 'string' ||
        b.name === '' ||
        !/^[0-9a-f]{40,64}$/.test(String(b.head_sha))
      )
        return deny(res, 422, 'Invalid request.');
      if (b.status === 'completed' && !CONCLUSIONS.has(String(b.conclusion)))
        return deny(res, 422, 'Invalid request.');
      const badOutput = badCheckRunOutput(b.output);
      if (badOutput) return deny(res, 422, badOutput);
      const bad = badAnnotations(b.output?.annotations);
      if (bad) return deny(res, 422, bad);
      const run: FakeCheckRun = {
        id: nextId++,
        repoId: repo.id,
        appId,
        name: b.name,
        headSha: String(b.head_sha),
        conclusion: b.conclusion ?? null,
        externalId: b.external_id ?? null,
        detailsUrl: b.details_url ?? null,
        title: b.output?.title ?? null,
        summary: b.output?.summary ?? null,
        annotations: b.output?.annotations ?? [],
      };
      fake.checkRuns.push(run);
      return send(res, 201, checkRunJson(run));
    }
    const patchRun = /^\/check-runs\/(\d+)$/.exec(rest);
    if (method === 'PATCH' && patchRun) {
      if (!need('checks', 'write')) return forbidden();
      const run = fake.checkRuns.find((r) => r.id === Number(patchRun[1]) && r.repoId === repo.id);
      if (!run) return deny(res, 404, 'Not Found');
      if (run.appId !== appId) return forbidden();
      const b = json() as CheckRunBody;
      const badOutput = badCheckRunOutput(b.output);
      if (badOutput) return deny(res, 422, badOutput);
      const bad = badAnnotations(b.output?.annotations);
      if (bad) return deny(res, 422, bad);
      if (b.conclusion !== undefined) run.conclusion = b.conclusion;
      if (b.external_id !== undefined) run.externalId = b.external_id;
      if (b.details_url !== undefined) run.detailsUrl = b.details_url;
      if (b.output?.title !== undefined) run.title = b.output.title;
      if (b.output?.summary !== undefined) run.summary = b.output.summary;
      // GitHub appends annotations on an update; it never removes one.
      if (Array.isArray(b.output?.annotations)) run.annotations.push(...b.output.annotations);
      return send(res, 200, checkRunJson(run));
    }
    const pullMatch = /^\/pulls\/(\d+)(\/files)?$/.exec(rest);
    if (method === 'GET' && pullMatch) {
      if (!need('pull_requests', 'read')) return forbidden();
      const opened = fake.openedPulls.find(
        (o) => o.repoId === repo.id && o.number === Number(pullMatch[1]),
      );
      if (opened && !pullMatch[2]) return send(res, 200, openedPullDetail(opened));
      const pull = pulls.get(`${repo.id}#${pullMatch[1]}`);
      if (!pull) return deny(res, 404, 'Not Found');
      if (pullMatch[2]) {
        return page(
          url,
          res,
          pull.files.map((f) => ({
            ...(githubShape<unknown[]>('pull_request_files')[0] as object),
            filename: f.filename,
            status: f.status ?? 'modified',
            ...(f.patch === undefined ? { patch: undefined } : { patch: f.patch }),
          })),
        );
      }
      return send(res, 200, {
        ...githubShape('pull_request'),
        number: pull.number,
        title: pull.title,
        ...(pull.body === undefined ? {} : { body: pull.body }),
        state: pull.state,
        draft: pull.draft ?? false,
        merged: pull.merged ?? false,
        html_url: `${webBase()}/${repo.owner}/${repo.name}/pull/${pull.number}`,
        head: { ref: 'feature/x', sha: pull.headSha, label: 'x' },
        base: { ref: 'main', sha: pull.baseSha, label: 'y' },
      });
    }
    const reviewComments = /^\/pulls\/(\d+)\/comments$/.exec(rest);
    if (reviewComments && method === 'GET') {
      if (!need('pull_requests', 'read')) return forbidden();
      return page(
        url,
        res,
        fake.reviewComments
          .filter((c) => c.repoId === repo.id && c.pull === Number(reviewComments[1]))
          .map(reviewCommentJson(repo)),
      );
    }
    if (reviewComments && method === 'POST') {
      if (!need('pull_requests', 'write')) return forbidden();
      const pull = pulls.get(`${repo.id}#${reviewComments[1]}`);
      if (!pull) return deny(res, 404, 'Not Found');
      const b = json() as ReviewCommentBody & { commit_id?: unknown };
      if (b.commit_id !== pull.headSha || !placeable(pull, b)) {
        return deny(res, 422, 'Validation Failed');
      }
      return send(res, 201, reviewCommentJson(repo)(startThread(repo, pull, b)));
    }
    const reviewReplies = /^\/pulls\/(\d+)\/comments\/(\d+)\/replies$/.exec(rest);
    if (reviewReplies && method === 'POST') {
      if (!need('pull_requests', 'write')) return forbidden();
      const first = fake.reviewComments.find(
        (c) =>
          c.id === Number(reviewReplies[2]) &&
          c.repoId === repo.id &&
          c.pull === Number(reviewReplies[1]),
      );
      const thread = fake.reviewThreads.find((t) => t.commentIds[0] === first?.id);
      // A reply is no first comment: a thread takes no reply to it, as for a comment GitHub lacks.
      if (!first || !thread || first.inReplyToId !== null) return deny(res, 404, 'Not Found');
      const b = json() as { body?: unknown };
      if (typeof b.body !== 'string' || b.body === '' || b.body.length > 65_536)
        return deny(res, 422, 'Validation Failed');
      const bot = { login: `${slug}[bot]`, id: 41898282, type: 'Bot' } as const;
      return send(res, 201, reviewCommentJson(repo)(addReply(first, thread, bot, b.body)));
    }
    const pullReviews = /^\/pulls\/(\d+)\/reviews$/.exec(rest);
    if (pullReviews && method === 'POST') {
      if (!need('pull_requests', 'write')) return forbidden();
      const pull = pulls.get(`${repo.id}#${pullReviews[1]}`);
      if (!pull) return deny(res, 404, 'Not Found');
      const b = json() as ReviewBody;
      // All or nothing: a comment GitHub would not place refuses the review and makes none.
      if (reviewRefused(pull, b)) return deny(res, 422, 'Unprocessable Entity');
      const comments = (Array.isArray(b.comments) ? b.comments : []) as ReviewCommentBody[];
      const made = comments.map((c) => startThread(repo, pull, c));
      const review: FakeReview = {
        id: nextId++,
        repoId: repo.id,
        pull: pull.number,
        body: typeof b.body === 'string' ? b.body : '',
        event: String(b.event),
        commitId: pull.headSha,
        commentIds: made.map((c) => c.id),
      };
      fake.reviews.push(review);
      return send(res, 200, reviewJson(repo, review));
    }
    const issueComments = /^\/issues\/(\d+)\/comments$/.exec(rest);
    if (issueComments && method === 'GET') {
      if (!need('pull_requests', 'read')) return forbidden();
      return page(
        url,
        res,
        fake.comments
          .filter((c) => c.repoId === repo.id && c.issue === Number(issueComments[1]))
          .map(commentJson),
      );
    }
    if (issueComments && method === 'POST') {
      if (!need('pull_requests', 'write')) return forbidden();
      const b = json() as { body?: unknown };
      if (typeof b.body !== 'string' || b.body.length > 65_536)
        return deny(res, 422, 'Validation Failed');
      const created = fake.addComment(repo.id, Number(issueComments[1]), {
        body: b.body,
        login: `${slug}[bot]`,
        type: 'Bot',
      });
      return send(res, 201, commentJson(created));
    }
    const editComment = /^\/issues\/comments\/(\d+)$/.exec(rest);
    if (editComment && method === 'PATCH') {
      if (!need('pull_requests', 'write')) return forbidden();
      const comment = fake.comments.find(
        (c) => c.id === Number(editComment[1]) && c.repoId === repo.id,
      );
      if (!comment) return deny(res, 404, 'Not Found');
      if (comment.user.login !== `${slug}[bot]`) return forbidden();
      const b = json() as { body?: unknown };
      if (typeof b.body !== 'string') return deny(res, 422, 'Validation Failed');
      comment.body = b.body;
      return send(res, 200, commentJson(comment));
    }
    return deny(res, 404, 'Not Found');
  };

  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  fake.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}${PREFIX}`;
  return fake;
}
