import type { KeyObject } from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';
import { z } from 'zod';
import { outboundRequest, type OutboundResult, type Resolver } from '../../http/outbound';
import { VERSION } from '../../index';
import { namedRequest, ScmError, type Paged } from '../provider';
import { MAX_RETRY_AFTER_SECONDS } from '../retry-after';
import { scmRefusedAddress } from '../url';
import {
  appJwt,
  InstallationTokenCache,
  isGitHubAppId,
  MutationPacer,
  tokenCacheKey,
} from './app-auth';
import { sealSecret } from './sealed-box';
import { githubGraphqlUrl, GITHUB_REPO_PATTERN, type GitHubRepoRef } from './url';

/** github.md §5.3. */
export const GITHUB_TIMEOUT_MS = 10_000;
export const MAX_GITHUB_RESPONSE_BYTES = 8 * 1024 * 1024;
export const GITHUB_PAGE_SIZE = 100;
/**
 * Requests one job (one client) may make (ruling R7). The most a decoration asks for besides its
 * thread work is `REQUESTS_OUTSIDE_THREADS` (decorate.ts); with the creations (one review, and
 * each comment alone after a 422, the analyzers' and the AI review's) and the updates of threads
 * the sum is 322, a token refreshed after a 401 included, so the check run and the summary are
 * always written.
 */
export const MAX_GITHUB_REQUESTS = 350;
/** Pages of an organisation's secrets read at most (100 to a page). */
const MAX_SECRET_PAGES = 5;
/** Ruling T6: pages of 100 review threads one job reads at most. */
export const MAX_THREAD_PAGES = 10;
/** GraphQL's `Int` is a signed 32-bit integer: the largest pull request number a query can carry. */
const GRAPHQL_MAX_INT = 2_147_483_647;
/** A node id as GitHub makes them (`PRRT_kwDO…`): printable ASCII, no space. */
const NODE_ID = /^[\x21-\x7e]{1,255}$/;
/** GitHub's advice for a secondary rate limit without `Retry-After`: wait at least a minute. */
export const SECONDARY_LIMIT_SECONDS = 60;
export const GITHUB_API_VERSION = '2022-11-28';
/** A pull request number, 1–10 digits (the only form sent in a path). */
export const GITHUB_PR_NUMBER = /^\d{1,10}$/;
const SHA = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
/**
 * github.md §4: what an installation token may do, and nothing more. Every token asks for these;
 * one for an installation that grants Contents (write) asks for that too ({@link CONTENTS_WRITE}).
 */
export const INSTALLATION_PERMISSIONS = {
  checks: 'write',
  pull_requests: 'write',
  metadata: 'read',
} as const;
/**
 * What GitHub needs of a token to resolve or reopen a review thread, and all Qualor uses it for:
 * github.com refused a token without it (2026-10-26), its Pull requests (write) notwithstanding. It
 * is asked only where the installation grants it: GitHub refuses a token request (a 422) that asks
 * for a permission the installation lacks.
 */
const CONTENTS_WRITE = { contents: 'write' } as const;
/**
 * What CI setup adds to a token (`useRepository(ref, { ciSetup: true })`): Workflows (write) to
 * put `.github/workflows/qualor.yml` on a branch, Secrets (write) to store `QUALOR_TOKEN`. Each is
 * asked only where the installation grants it, like Contents.
 */
const CI_PERMISSIONS = ['workflows', 'secrets'] as const;
/**
 * What the task read asks for (`useRepository(ref, { taskRead: true })`): read access to a pull
 * request and to the issues it closes, and nothing else. It is a token of its own, never merged
 * with {@link INSTALLATION_PERMISSIONS}, which never asks for `issues`: an App installed before
 * the guide asked for Issues: read keeps decorating, and only the task read answers 422.
 */
export const TASK_READ_PERMISSIONS = {
  metadata: 'read',
  pull_requests: 'read',
  issues: 'read',
} as const;
/** What a token needs to list the repositories of an installation. */
const LISTING_PERMISSIONS = { metadata: 'read' } as const;

/** github.md §5.4: the fixed texts; GitHub's own words are never shown or logged. */
export const GITHUB_TEXT = {
  path: 'The path is not a path inside the repository',
  branch: 'The branch name is not a Git branch name',
  secretName: 'The name is not a GitHub Actions secret name',
  appRefused:
    "GitHub refused the App's credentials (HTTP 401); check the App id, the private key and the server's clock",
  tokenRefused: 'GitHub refused the installation token (HTTP 401)',
  notInstalled: 'The GitHub App is not installed on the repository',
  permission:
    'The GitHub App lacks a permission Qualor needs (checks: write, contents: write, pull requests: write)',
  /** A 403 on the token request: GitHub answers so for a suspended installation too. */
  permissionOrSuspended:
    'The GitHub App lacks a permission Qualor needs (checks: write, contents: write, pull requests: write), or its installation is suspended',
  notFound: 'The GitHub repository was not found, or the App cannot see it',
  badAnswer: "GitHub's answer was not understood",
  budget: `More than ${MAX_GITHUB_REQUESTS} GitHub requests in one job`,
  prNumber: 'The pull request id is not a GitHub pull request number',
  revision: 'The revision is not a full commit SHA',
  id: 'The id is not a GitHub id',
  line: 'The line is not a line number of the file',
  appId: 'The App id is not a GitHub App id (a positive integer)',
  repo: 'The repository is not a GitHub owner/repo',
  notPublic:
    'The GitHub host resolves to a private, loopback or otherwise non-public address; list it in QUALOR_SCM_INTERNAL_HOSTS',
  refusedAddress: 'The GitHub host resolves to a link-local, cloud metadata or loopback address',
  unresolved: 'The GitHub host could not be resolved',
  timeout: 'GitHub did not answer within 10 s',
  /** A GraphQL `RATE_LIMITED` error comes with HTTP 200: there is no status to quote. */
  graphqlRateLimit: "GitHub's GraphQL API rate limit was reached",
} as const;

/**
 * The GraphQL documents (github.md §6.4, ruling R6): a pull request's review threads, 100 to a
 * page, with who resolved each and the node id of its first comment (REST's `node_id` of that
 * comment); and the two mutations that resolve and reopen a thread (REST cannot). Never the
 * comment's `databaseId`, which GitHub deprecated because it cannot hold its 64-bit ids, nor
 * `fullDatabaseId`, which an older GitHub Enterprise Server does not have: a field the server
 * lacks fails the whole query. The operation names are what the fake picks by.
 */
export const REVIEW_THREADS_QUERY = `query QualorReviewThreads($owner: String!, $name: String!, $number: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      reviewThreads(first: 100, after: $after) {
        pageInfo { hasNextPage endCursor }
        nodes { id isResolved resolvedBy { login } comments(first: 1) { nodes { id } } }
      }
    }
  }
}`;
/**
 * The issues a pull request closes, first `$first` of them, each with the database id and name of
 * its repository (the caller keeps only those of the pull request's own repository) and the
 * repository's own id. `closingIssuesReferences` is missing on an older GitHub Enterprise Server:
 * its answer is an `undefinedField` error (`graphqlFailure`). An issue the token cannot see is a
 * null node with an error at its path (`hiddenClosingIssue`).
 */
export const CLOSING_ISSUES_QUERY = `query QualorClosingIssues($owner: String!, $name: String!, $number: Int!, $first: Int!) {
  repository(owner: $owner, name: $name) {
    databaseId
    pullRequest(number: $number) {
      closingIssuesReferences(first: $first) {
        nodes { number title body url repository { databaseId nameWithOwner } }
      }
    }
  }
}`;
export const RESOLVE_THREAD_MUTATION =
  'mutation QualorResolveThread($id: ID!) { resolveReviewThread(input: { threadId: $id }) { thread { id isResolved } } }';
export const UNRESOLVE_THREAD_MUTATION =
  'mutation QualorUnresolveThread($id: ID!) { unresolveReviewThread(input: { threadId: $id }) { thread { id isResolved } } }';

// ─── Response shapes (the fields Qualor reads; server/test/github-shapes/ holds recorded ones) ──

const sha = z.string().regex(SHA);
const app = z.looseObject({ id: z.number().int(), slug: z.string().min(1).max(100) });
export type GitHubApp = z.infer<typeof app>;
/**
 * A repository's installation: its id, its App's, and what it grants the App (`permissions`, such
 * as `{ "checks": "write", "issues": "read" }`) with the events the App subscribes to, which are
 * read leniently ({@link installationAccessOf}): no failure of theirs fails the job.
 */
const installation = z.looseObject({
  id: z.number().int(),
  app_id: z.number().int(),
  permissions: z.unknown().optional(),
  events: z.unknown().optional(),
});
const installationToken = z.looseObject({
  token: z.string().regex(/^[\x21-\x7e]{1,512}$/),
  expires_at: z.iso.datetime(),
});
const repository = z.looseObject({
  id: z.number().int(),
  full_name: z.string(),
  html_url: z.string(),
  default_branch: z.string().default('main'),
  language: z.string().nullish().default(null),
  archived: z.boolean().default(false),
  private: z.boolean().default(true),
});
export type GitHubRepository = z.infer<typeof repository>;
const installationSummary = z.looseObject({
  id: z.number().int(),
  account: z.looseObject({ login: z.string().optional() }).nullish(),
  permissions: z.unknown().optional(),
  /** Set (an ISO date) while GitHub has the installation suspended. */
  suspended_at: z.string().nullish(),
});
const installationRepositoriesAnswer = z.looseObject({
  repositories: z.array(
    z.looseObject({
      full_name: z.string(),
      default_branch: z.string().default('main'),
      language: z.string().nullish().default(null),
      archived: z.boolean().default(false),
    }),
  ),
});
const contentsFile = z.looseObject({
  type: z.string(),
  sha: z.string(),
  content: z.string().optional(),
  encoding: z.string().optional(),
});
const contentsEntries = z.array(z.looseObject({ name: z.string() }));
const gitRef = z.looseObject({ object: z.looseObject({ sha: z.string() }) });
const createdPullRequest = z.looseObject({ html_url: z.string(), number: z.number().int() });
/**
 * A row of `GET /pulls`: with the repository of its head branch (null once a fork is deleted) and
 * its base branch (ruling T10a).
 */
const listedPullRequest = createdPullRequest.extend({
  head: z.looseObject({ repo: z.looseObject({ id: z.number().int() }).nullish() }),
  base: z.looseObject({ ref: z.string() }),
});
const blobAnswer = z.looseObject({ sha });
const gitCommitAnswer = z.looseObject({ sha, tree: z.looseObject({ sha }) });
const compareAnswer = z.looseObject({
  status: z.enum(['ahead', 'behind', 'identical', 'diverged']),
});
const secretsPublicKey = z.looseObject({ key_id: z.string(), key: z.string() });
const secretsList = z.looseObject({ secrets: z.array(z.looseObject({ name: z.string() })) });
const languagesAnswer = z.record(z.string(), z.number());
const checkRun = z.looseObject({
  id: z.number().int(),
  name: z.string(),
  head_sha: sha,
  status: z.string(),
  conclusion: z.string().nullable(),
  external_id: z.string().nullable(),
  details_url: z.string().nullable(),
  output: z.looseObject({
    title: z.string().nullable(),
    summary: z.string().nullable(),
    annotations_count: z.number().int(),
  }),
  app: z.looseObject({ id: z.number().int() }).nullable(),
});
export type GitHubCheckRun = z.infer<typeof checkRun>;
const checkRuns = z.looseObject({ total_count: z.number().int(), check_runs: z.array(checkRun) });
const pullRequest = z.looseObject({
  number: z.number().int(),
  state: z.string(),
  title: z.string(),
  /** The description; null when the pull request has none. */
  body: z.string().nullable().default(null),
  html_url: z.string(),
  head: z.looseObject({ sha, ref: z.string() }),
  base: z.looseObject({ ref: z.string() }),
  /** A draft pull request, which AI review skips. */
  draft: z.boolean().default(false),
  /** A `closed` pull request that was merged. */
  merged: z.boolean().default(false),
  /** `false`: a conflict with the base; `null`: GitHub has not computed it yet. */
  mergeable: z.boolean().nullish(),
  mergeable_state: z.string().optional(),
});
export type GitHubPullRequest = z.infer<typeof pullRequest>;

/** A pull request as a fix reads it: its state, whether it conflicts, and its head. */
export interface GitHubPullState {
  number: number;
  url: string;
  state: 'open' | 'closed';
  merged: boolean;
  /** `mergeable === false` or `mergeable_state === 'dirty'`. */
  conflict: boolean;
  headSha: string;
}
const file = z.looseObject({
  filename: z.string(),
  status: z.string(),
  patch: z.string().optional(),
});
export type GitHubFile = z.infer<typeof file>;
const comment = z.looseObject({
  id: z.number().int(),
  body: z.string().nullable(),
  user: z.looseObject({ login: z.string(), type: z.string() }).nullable(),
  /** When GitHub made the comment (ISO 8601): commands count by their age. */
  created_at: z.string(),
});
export type GitHubComment = z.infer<typeof comment>;
/**
 * A pull request review comment (llm.md §8.4): a comment on lines of the diff. `node_id` is the
 * comment's GraphQL id, which ties it to its thread (github.md §6.4); `in_reply_to_id` (the
 * thread's first comment) is a number on a reply only, and absent or null on a first comment
 * (ruling R6). `created_at` (ISO 8601) is what replies count by their age.
 */
const reviewComment = z.looseObject({
  id: z.number().int(),
  node_id: z.string(),
  body: z.string(),
  user: z.looseObject({ login: z.string(), type: z.string() }).nullable(),
  html_url: z.string().optional(),
  in_reply_to_id: z.number().int().nullish(),
  path: z.string().optional(),
  created_at: z.string(),
});
export type GitHubReviewComment = z.infer<typeof reviewComment>;
/** A pull request review (github.md §6.4): only that GitHub made one is read. */
const review = z.looseObject({ id: z.number().int(), state: z.string() });
/**
 * A user's permission on a repository: the legacy `permission` (`admin`, `write`, `read`, `none`)
 * and the role it comes from (`role_name`: `admin`, `maintain`, `write`, `triage`, `read`, or a
 * custom role's name), which an older GitHub Enterprise Server does not send.
 */
const collaboratorPermission = z.looseObject({
  permission: z.string().max(255),
  role_name: z.string().max(255).optional(),
});
/**
 * A GitHub login: at most 39 letters and digits, single hyphens between them, and for an
 * Enterprise Managed User one underscore before its enterprise's short code (`<handle>_<code>`,
 * the setup user's `<code>_admin`). A bot's `<slug>[bot]` is none.
 */
const GITHUB_LOGIN = /^[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*(?:_[A-Za-z0-9]+)?$/;
const MAX_LOGIN_CHARS = 39;
export type GitHubReview = z.infer<typeof review>;
const errorBody = z.looseObject({ message: z.unknown().optional() });

// GraphQL answers (github.md §5.3): `data` and, when it fails, `errors` around it. Each document
// above asks for exactly the fields its schema reads.
const graphqlAnswer = z.looseObject({
  data: z.unknown().optional(),
  errors: z
    .array(
      z.looseObject({
        type: z.string().optional(),
        message: z.unknown().optional(),
        /** GitHub's validation errors name their kind here (`undefinedField`), with no `type`. */
        extensions: z.looseObject({ code: z.unknown().optional() }).nullish(),
        /** Where in `data` the error is (fields and list indexes); one in another shape is none. */
        path: z
          .array(z.union([z.string(), z.number()]))
          .optional()
          .catch(undefined),
      }),
    )
    .optional(),
});
/** One entry of a GraphQL answer's `errors`. */
type GraphqlError = NonNullable<z.infer<typeof graphqlAnswer>['errors']>[number];
const closingIssueNode = z.looseObject({
  number: z.number().int(),
  title: z.string(),
  body: z.string().nullable(),
  url: z.string(),
  repository: z.looseObject({
    databaseId: z.number().int().nullish(),
    nameWithOwner: z.string(),
  }),
});
const closingIssuesData = z.looseObject({
  repository: z
    .looseObject({
      databaseId: z.number().int().nullish(),
      pullRequest: z
        .looseObject({
          closingIssuesReferences: z.looseObject({ nodes: z.array(closingIssueNode.nullable()) }),
        })
        .nullable(),
    })
    .nullable(),
});
/** An answer's closing-issue nodes, unread: whether the answer has them, and how many. */
const closingIssuesNodes = z.looseObject({
  repository: z.looseObject({
    pullRequest: z.looseObject({
      closingIssuesReferences: z.looseObject({ nodes: z.array(z.unknown()) }),
    }),
  }),
});
/** The `path` of the closing-issue nodes in `CLOSING_ISSUES_QUERY`'s answer. */
const CLOSING_ISSUE_NODES_PATH = ['repository', 'pullRequest', 'closingIssuesReferences', 'nodes'];
const reviewThreadNode = z.looseObject({
  id: z.string().min(1),
  isResolved: z.boolean(),
  /** Whoever resolved it, an App as `<slug>[bot]` (ruling R6); null while the thread is open. */
  resolvedBy: z.looseObject({ login: z.string() }).nullable(),
  /** Its first comment's node id (GraphQL's `ID!`): a comment without one is not understood. */
  comments: z.looseObject({
    nodes: z.array(z.looseObject({ id: z.string().min(1) }).nullable()),
  }),
});
const reviewThreadsData = z.looseObject({
  repository: z
    .looseObject({
      pullRequest: z
        .looseObject({
          reviewThreads: z.looseObject({
            pageInfo: z.looseObject({
              hasNextPage: z.boolean(),
              endCursor: z.string().nullable(),
            }),
            nodes: z.array(reviewThreadNode.nullable()),
          }),
        })
        .nullable(),
    })
    .nullable(),
});
const threadPayload = z.looseObject({
  thread: z.looseObject({ id: z.string().min(1), isResolved: z.boolean() }),
});
const resolveThreadData = z.looseObject({ resolveReviewThread: threadPayload });
const unresolveThreadData = z.looseObject({ unresolveReviewThread: threadPayload });

/** Every recorded shape the client parses, for the shape tests (server/test/github-shapes/). */
export const GITHUB_SHAPES = {
  app,
  installation,
  installationToken,
  repository,
  checkRun,
  checkRuns,
  pullRequest,
  pullRequestFiles: z.array(file),
  issueComment: comment,
  issueComments: z.array(comment),
  reviewComment,
  /** What a reply answers with: a review comment, naming the first comment of its thread. */
  reviewCommentReply: reviewComment,
  reviewComments: z.array(reviewComment),
  review,
  reviewThreads: z.looseObject({ data: reviewThreadsData }),
  resolveThread: z.looseObject({ data: resolveThreadData }),
  closingIssues: z.looseObject({ data: closingIssuesData }),
  collaboratorPermission,
} as const;

/** An issue a pull request closes, as the task read has it. */
export interface GitHubClosingIssue {
  number: number;
  title: string;
  /** Empty when GitHub has none. */
  body: string;
  url: string;
  /** The database id of the issue's repository; null when GitHub names none. */
  repositoryId: number | null;
  /** The issue's repository as `owner/name`. */
  repository: string;
}

/** A pull request's review thread as Qualor reads it (ruling R6). */
export interface GitHubReviewThread {
  /** The GraphQL node id (`PRRT_…`), what {@link GitHubClient.setThreadResolved} takes. */
  id: string;
  isResolved: boolean;
  /**
   * The login GitHub names as the thread's resolver; null while it is open. An App is named like
   * any other user, as `<slug>[bot]` (ruling R6), so a resolution is Qualor's own when this equals
   * its App's `<slug>[bot]` (github.md §6.3), which the caller compares. Anyone else's, a person's
   * or another App's, is never reopened (ruling G3), and neither is a resolved thread that GitHub
   * names nobody for.
   */
  resolvedByLogin: string | null;
  /**
   * The node id of the thread's first comment, which `reviewComments` lists as its `node_id`;
   * null when GitHub shows the thread without a comment.
   */
  firstCommentNodeId: string | null;
}

/** What a repository's installation grants the App, as GitHub answered it for `useRepository`. */
export interface InstallationAccess {
  /**
   * Each permission it grants by GitHub's name (`contents`, `issues`, …), at the level GitHub
   * names (`read`, `write`).
   */
  permissions: Readonly<Record<string, string>>;
  /** The webhook events the App subscribes to (`check_run`, `issue_comment`, …). */
  events: readonly string[];
}

/**
 * The installation's permissions and events, read leniently: a field that is absent or malformed
 * (not an object of names, not a list of them) is none, and so is an entry that is not text. A
 * permission or an event the answer does not name is not granted.
 */
function installationAccessOf(found: {
  permissions?: unknown;
  events?: unknown;
}): InstallationAccess {
  const granted = found.permissions;
  const permissions =
    typeof granted === 'object' && granted !== null && !Array.isArray(granted)
      ? Object.fromEntries(
          Object.entries(granted).filter(
            (entry): entry is [string, string] => typeof entry[1] === 'string',
          ),
        )
      : {};
  const events = Array.isArray(found.events)
    ? found.events.filter((event): event is string => typeof event === 'string')
    : [];
  return { permissions, events };
}

/** An installation of the App as `GET /app/installations` lists it (installations.ts). */
export interface GitHubInstallationAccess {
  installationId: number;
  account: string;
  contentsWrite: boolean;
  workflowsWrite: boolean;
  secretsWrite: boolean;
}
/** A repository an installation can see (installations.ts). */
export interface GitHubRepoSummary {
  /** The installation the repository was listed under: its `contentsWrite`, `workflowsWrite` and `secretsWrite` apply. */
  installationId: number;
  /** `owner/repo`. */
  ref: string;
  defaultBranch: string;
  language: string | null;
  archived: boolean;
}

export interface CheckRunUpdate {
  conclusion: 'success' | 'failure';
  title: string;
  summary: string;
  detailsUrl: string | null;
  externalId: string;
}
export interface CheckRunInput extends CheckRunUpdate {
  name: string;
  headSha: string;
}

export interface GitHubConnectionInput {
  connectionId: string;
  /** Normalised, without a trailing slash (scm/url.ts), allowed by github/url.ts. */
  baseUrl: string;
  appId: string;
  privateKey: KeyObject;
  /** `credentialsId(appId, pkcs8)`: keys the token cache. */
  credentials: string;
  /** The host is in `QUALOR_SCM_INTERNAL_HOSTS` (scm.md §2.1). */
  allowInternalHosts: boolean;
}

export interface GitHubClientOptions {
  timeoutMs?: number;
  connectTimeoutMs?: number;
  resolve?: Resolver;
  maxRequests?: number;
  now?: () => number;
  /** The worker's per-process cache and pacer (scm/runtime.ts); fresh ones otherwise. */
  tokens?: InstallationTokenCache;
  pacer?: MutationPacer;
  /**
   * Gives up every request of this client once it aborts: one in flight is cut, a later one is
   * not sent (0.16 fix MRs, ruling T9k: the upload check's read deadline).
   */
  signal?: AbortSignal;
}

/**
 * When an answer's headers say to try again, in seconds (clamped to 1 s – 15 min): `Retry-After`
 * wins, then an exhausted primary limit's `x-ratelimit-reset`. Null for an exhausted primary limit
 * whose reset is unreadable; undefined when the headers name no wait.
 */
function headerWait(headers: IncomingHttpHeaders, nowMs: number): number | null | undefined {
  const clamp = (s: number) => Math.min(MAX_RETRY_AFTER_SECONDS, Math.max(1, Math.ceil(s)));
  const retryAfter = headers['retry-after'];
  if (typeof retryAfter === 'string' && /^\d{1,9}$/.test(retryAfter.trim())) {
    return clamp(Number(retryAfter));
  }
  if (headers['x-ratelimit-remaining'] !== '0') return undefined;
  const reset = headers['x-ratelimit-reset'];
  return typeof reset === 'string' && /^\d{1,12}$/.test(reset)
    ? clamp(Number(reset) - nowMs / 1000)
    : null;
}

/**
 * github.md §5.3: whether a 403 or 429 is a rate limit, and when to try again (`null`: the
 * backoff). `Retry-After` wins, then an exhausted primary limit's reset, then a secondary limit
 * named only in the message (60 s); a 429 is always a rate limit; any other 403 is not.
 */
export function githubRateLimit(
  status: number,
  headers: IncomingHttpHeaders,
  message: string | null,
  nowMs: number = Date.now(),
): { retryAfterSeconds: number | null } | null {
  if (status !== 403 && status !== 429) return null;
  const wait = headerWait(headers, nowMs);
  if (wait !== undefined) return { retryAfterSeconds: wait };
  if (message !== null && /secondary rate limit/i.test(message)) {
    return { retryAfterSeconds: SECONDARY_LIMIT_SECONDS };
  }
  return status === 429 ? { retryAfterSeconds: null } : null;
}

/** Longer than any `Link` header GitHub sends (at most four relations of one URL each). */
const MAX_LINK_HEADER_CHARS = 4_096;

/** A line number of a file, as a review comment's `line` or `start_line` takes it. */
const lineNumber = (n: number) => Number.isSafeInteger(n) && n > 0;

/**
 * The lines of a review comment on the RIGHT side as GitHub takes them: its `line`, which is the
 * last line of a comment over several, and for those `start_line` too. A range of one line is that
 * line: GitHub refuses a `start_line` equal to `line`. Null when they are no lines of a file.
 */
function commentLines(c: { line: number; startLine?: number }): Record<string, unknown> | null {
  if (!lineNumber(c.line)) return null;
  const { line, startLine } = c;
  if (startLine === undefined || startLine === line) return { line, side: 'RIGHT' };
  if (!lineNumber(startLine) || startLine > line) return null;
  return { line, side: 'RIGHT', start_line: startLine, start_side: 'RIGHT' };
}

/** github.md §5.3: a 422 on a review comment or review is a position GitHub will not place. */
function positionRefused(err: unknown): boolean {
  return err instanceof ScmError && err.kind === 'refused' && err.status === 422;
}

/**
 * Whether a `Link` header has a `rel="next"` entry; null when it is too long to read, which the
 * caller must not take for the last page. Its URL is never used (github.md §5.3).
 */
export function hasNextPage(link: string | string[] | undefined): boolean | null {
  if (typeof link !== 'string') return false;
  if (link.length > MAX_LINK_HEADER_CHARS) return null;
  return link.split(',').some((part) => /;\s*rel="?next"?\s*$/.test(part.trim()));
}

/** A message of GitHub's, cut to 1 000 characters, with every credential cut out should it echo one. */
function scrubbed(message: unknown, secrets: readonly string[]): string | null {
  if (typeof message !== 'string') return null;
  let text = message;
  for (const secret of secrets) if (secret !== '') text = text.split(secret).join('[secret]');
  return text.slice(0, 1_000);
}

/** GitHub's `message`, for decisions only, with every credential cut out should it echo one. */
function githubMessage(body: Buffer, secrets: readonly string[]): string | null {
  try {
    const parsed = errorBody.safeParse(JSON.parse(body.toString('utf8')));
    return parsed.success ? scrubbed(parsed.data.message, secrets) : null;
  } catch {
    return null;
  }
}

/**
 * github.md §5.3: GraphQL answers a failed operation with HTTP 200 and an `errors` array, whose
 * first entry's `type` (GitHub's own: `NOT_FOUND`, `FORBIDDEN`, `RATE_LIMITED`, …) says which. The
 * status is 200 as GitHub did answer: the circuit breaker (scm.md §4.2) counts that as GitHub
 * being up. A rate limit waits as long as the answer's headers say, as a REST one does
 * (`Retry-After`, then an exhausted limit's `x-ratelimit-reset`), and GitHub's advice of a minute
 * when they say nothing. The provider's words are kept for decisions only, as everywhere
 * (`providerMessage`).
 */
function graphqlFailure(
  error: { type?: string; message?: unknown; extensions?: { code?: unknown } | null },
  secrets: readonly string[],
  headers: IncomingHttpHeaders,
  nowMs: number,
): ScmError {
  const providerMessage = scrubbed(error.message, secrets);
  switch (error.type) {
    case 'NOT_FOUND':
      return new ScmError('not_found', GITHUB_TEXT.notFound, {
        status: 200,
        reason: 'http',
        providerMessage,
      });
    case 'FORBIDDEN':
      return new ScmError('auth', GITHUB_TEXT.permission, {
        status: 200,
        reason: 'permission_missing',
        providerMessage,
      });
    case 'RATE_LIMITED':
      return new ScmError('rate_limited', GITHUB_TEXT.graphqlRateLimit, {
        status: 200,
        reason: 'http',
        retryAfterSeconds: headerWait(headers, nowMs) ?? SECONDARY_LIMIT_SECONDS,
        providerMessage,
      });
    default:
      return new ScmError('bad_answer', GITHUB_TEXT.badAnswer, {
        status: 200,
        ...(undefinedField(error) ? { reason: 'unsupported' as const } : {}),
        providerMessage,
      });
  }
}

/**
 * A field the GraphQL schema lacks (an older GitHub Enterprise Server without
 * `closingIssuesReferences`): HTTP 200 and an error with no `type` but `extensions.code`
 * `undefinedField`, or, without `extensions`, the message "Field 'x' doesn't exist on type 'Y'".
 */
function undefinedField(error: { message?: unknown; extensions?: { code?: unknown } | null }) {
  if (error.extensions?.code !== undefined) return error.extensions.code === 'undefinedField';
  return typeof error.message === 'string' && UNDEFINED_FIELD_MESSAGE.test(error.message);
}
const UNDEFINED_FIELD_MESSAGE = /^Field '[^']{1,100}' doesn't exist on type '[^']{1,100}'/;

/**
 * Ruling S17: the index of the closing issue `error` hides from the token, or null. GitHub answers
 * an issue the token cannot see (one of a private repository outside the token's grant) as a null
 * node, with a FORBIDDEN or NOT_FOUND error whose `path` names that node or a field under it, next
 * to the other nodes. Only such an error, in an answer that has the nodes, hides a node; any other
 * error fails the operation (`graphqlFailure`).
 */
function hiddenClosingIssue(error: GraphqlError, data: unknown): number | null {
  if (error.type !== 'FORBIDDEN' && error.type !== 'NOT_FOUND') return null;
  const path = error.path ?? [];
  if (CLOSING_ISSUE_NODES_PATH.some((name, i) => path[i] !== name)) return null;
  const index = path[CLOSING_ISSUE_NODES_PATH.length];
  const answer = closingIssuesNodes.safeParse(data);
  if (typeof index !== 'number' || !answer.success) return null;
  const { nodes } = answer.data.repository.pullRequest.closingIssuesReferences;
  return Number.isInteger(index) && index >= 0 && index < nodes.length ? index : null;
}

/**
 * Whether `err` is GraphQL's FORBIDDEN (`graphqlFailure`): the one `auth` failure that comes with
 * HTTP 200. An HTTP 401 or 403 carries its own status.
 */
function graphqlForbidden(err: unknown): boolean {
  return err instanceof ScmError && err.kind === 'auth' && err.status === 200;
}

/** GitHub's 422 for a ref it does not have (a delete of a branch that is gone). */
function missingReference(err: ScmError): boolean {
  return err.status === 422 && /reference does not exist/i.test(err.providerMessage ?? '');
}

function transportError(result: Extract<OutboundResult, { kind: 'failed' }>): ScmError {
  switch (result.cause) {
    case 'not_public':
      return new ScmError('refused', GITHUB_TEXT.notPublic, { reason: 'not_public' });
    case 'refused_address':
      return new ScmError('refused', GITHUB_TEXT.refusedAddress, { reason: 'not_public' });
    case 'unresolved':
      return new ScmError('transient', GITHUB_TEXT.unresolved, { reason: 'unresolved' });
    case 'too_large':
      return new ScmError('bad_answer', GITHUB_TEXT.badAnswer);
    case 'timeout':
    case 'connect_timeout':
      return new ScmError('transient', GITHUB_TEXT.timeout, { reason: 'timeout' });
    default:
      return new ScmError(
        'transient',
        result.code
          ? `GitHub could not be reached (${result.code})`
          : 'GitHub could not be reached',
        { reason: 'unreachable' },
      );
  }
}

/** Whether `value` has a character up to `last` (a control character; 0x20 adds the space) or DEL. */
function hasControl(value: string, last: number): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= last || code === 0x7f) return true;
  }
  return false;
}

type Auth = 'app' | 'installation';
type Method = 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
/** A path under the connection's base URL (REST), or an absolute URL beside it (GraphQL). */
type Target = string | URL;

/**
 * A request as a fixed text for the logs ({@link ScmError.request}): the method and the path
 * without its query, each value Qualor put in it replaced by its name (the repository, a file's
 * path, a branch, a secret's name, a login, a sha, an id).
 */
export function githubRoute(method: Method, target: Target): string {
  const [path = ''] = (typeof target === 'string' ? target : target.pathname).split('?');
  const route = path
    .replace(/^\/repos\/[^/]+\/[^/]+/, '/repos/{owner}/{repo}')
    .replace(/\/contents\/.+$/, '/contents/{path}')
    .replace(/\/git\/ref\/heads\/.+$/, '/git/ref/heads/{branch}')
    .replace(/\/git\/refs\/heads\/.+$/, '/git/refs/heads/{branch}')
    .replace(/\/compare\/.+$/, '/compare/{basehead}')
    .replace(/\/collaborators\/[^/]+/, '/collaborators/{login}')
    .replace(/\/actions\/secrets\/(?!public-key$)[^/]+$/, '/actions/secrets/{name}')
    .replace(/\/(?:[0-9a-f]{64}|[0-9a-f]{40})(?=\/|$)/g, '/{sha}')
    .replace(/\/\d+(?=\/|$)/g, '/{id}');
  return `${method} ${route}`;
}

interface CallOptions {
  /**
   * Paced as a mutation. By default every method but GET is one; a GraphQL query is a POST that
   * is not.
   */
  mutation?: boolean;
  /** A larger answer than the {@link MAX_GITHUB_RESPONSE_BYTES} default (a fix reads lockfiles, R15). */
  maxResponseBytes?: number;
  /**
   * Another media type than the JSON one (`application/vnd.github.raw+json`): the answer is the
   * body as text, not JSON.
   */
  accept?: string;
}

/** A 2xx answer's JSON, null for an empty body; a body that is not JSON is a bad answer. */
function answerJson(body: Buffer, status: number): unknown {
  if (body.length === 0) return null;
  try {
    return JSON.parse(body.toString('utf8'));
  } catch {
    throw new ScmError('bad_answer', GITHUB_TEXT.badAnswer, { status });
  }
}

/**
 * The error of an answer that is not a 2xx: a redirect, a rate limit (§5.3, read at `now()`), the
 * credential or a permission refused, a missing resource, or another status.
 */
function httpError(
  status: number,
  headers: IncomingHttpHeaders,
  message: string | null,
  auth: Auth,
  now: () => number,
): ScmError {
  if (status >= 300 && status < 400) {
    return new ScmError('not_found', GITHUB_TEXT.notFound, { status, reason: 'http' });
  }
  const limit = githubRateLimit(status, headers, message, now());
  if (limit) {
    return new ScmError('rate_limited', `GitHub answered HTTP ${status}`, {
      status,
      reason: 'http',
      retryAfterSeconds: limit.retryAfterSeconds,
      providerMessage: message,
    });
  }
  if (status === 401) {
    return new ScmError(
      'auth',
      auth === 'app' ? GITHUB_TEXT.appRefused : GITHUB_TEXT.tokenRefused,
      {
        status,
        reason: 'http',
      },
    );
  }
  if (status === 403) {
    return new ScmError('auth', GITHUB_TEXT.permission, { status, reason: 'permission_missing' });
  }
  if (status === 404) {
    return new ScmError('not_found', GITHUB_TEXT.notFound, {
      status,
      reason: 'http',
      providerMessage: message,
    });
  }
  return new ScmError(status >= 500 ? 'transient' : 'refused', `GitHub answered HTTP ${status}`, {
    status,
    reason: 'http',
    providerMessage: message,
  });
}

/**
 * The GitHub REST API (github.md §4–§6), through {@link outboundRequest}: the connection's base
 * URL only, no redirect, 10 s per request, bounded answers, pages built by number, a budget of
 * {@link MAX_GITHUB_REQUESTS} per client (one client per job), mutations paced per installation.
 * Review threads, which REST cannot list with their state or resolve, go through the GraphQL
 * endpoint beside the base URL, under the same rules and the same budget (ruling R6). The private
 * key, the JWT and the installation token live in `#private` fields; no error, return value or log
 * line carries them.
 */
export class GitHubClient {
  private requestCount = 0;
  private readonly maxRequests: number;
  private readonly now: () => number;
  private readonly tokens: InstallationTokenCache;
  private readonly pacer: MutationPacer;
  readonly #connection: GitHubConnectionInput;
  #token: string | null = null;
  #jwt: string | null = null;
  #tokenKey: string | null = null;
  #installationId: number | null = null;
  /** What the repository's installation grants, read by `useRepository`. */
  #access: InstallationAccess | null = null;
  /** Whether the token is asked for Contents (write) too: the installation grants it. */
  #contents = false;
  /** The permissions the current token is asked for, and whether the cache key holds them whole. */
  #permissions: Record<string, string> = { ...INSTALLATION_PERMISSIONS };
  #repo: GitHubRepoRef | null = null;
  /** The repository's id, read by `useRepository`: what a pull request's `head.repo` is checked against. */
  #repoId: number | null = null;
  #refreshed = false;

  constructor(
    connection: GitHubConnectionInput,
    private readonly options: GitHubClientOptions = {},
  ) {
    if (!isGitHubAppId(connection.appId)) {
      throw new ScmError('refused', GITHUB_TEXT.appId, { reason: 'invalid_input' });
    }
    this.#connection = connection;
    this.maxRequests = options.maxRequests ?? MAX_GITHUB_REQUESTS;
    this.now = options.now ?? Date.now;
    this.tokens = options.tokens ?? new InstallationTokenCache(this.now);
    this.pacer = options.pacer ?? new MutationPacer(this.now);
  }

  get requests(): number {
    return this.requestCount;
  }

  /**
   * What the repository's installation grants the App and the events it subscribes to, as
   * `useRepository` read them (what the connection Test lists as missing); null before.
   */
  get installationAccess(): InstallationAccess | null {
    return this.#access;
  }

  /**
   * Whether this client may resolve and reopen review threads: the installation grants Contents
   * (write), so its token carries it. False before `useRepository`.
   */
  get mayResolveThreads(): boolean {
    return this.#contents;
  }

  toJSON(): { baseUrl: string; requests: number } {
    return { baseUrl: this.#connection.baseUrl, requests: this.requestCount };
  }

  private invalid(text: string): ScmError {
    return new ScmError('refused', text, { reason: 'invalid_input' });
  }

  private repoRef(): GitHubRepoRef {
    if (!this.#repo) throw new Error('useRepository first');
    return this.#repo;
  }

  private repoPath(): string {
    const { owner, repo } = this.repoRef();
    return `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  }

  private number(value: string): string {
    if (!GITHUB_PR_NUMBER.test(value)) throw this.invalid(GITHUB_TEXT.prNumber);
    return value;
  }

  private sha(value: string): string {
    if (!SHA.test(value)) throw this.invalid(GITHUB_TEXT.revision);
    return value;
  }

  /** An id of GitHub's (a check run's, a comment's): a positive whole number it can hold. */
  private checkId(id: number): number {
    if (!Number.isSafeInteger(id) || id <= 0) throw this.invalid(GITHUB_TEXT.id);
    return id;
  }

  private parse<T>(schema: z.ZodType<T>, value: unknown): T {
    const parsed = schema.safeParse(value);
    if (!parsed.success) throw new ScmError('bad_answer', GITHUB_TEXT.badAnswer);
    return parsed.data;
  }

  /** The bearer of a call: a fresh app JWT (kept, so a message never shows it), or the token. */
  private credentialFor(auth: Auth): string {
    const credential =
      auth === 'app'
        ? appJwt(this.#connection.appId, this.#connection.privateKey, Math.floor(this.now() / 1000))
        : this.#token;
    if (credential === null) throw new Error('no installation token');
    if (auth === 'app') this.#jwt = credential;
    return credential;
  }

  /** One request to GitHub through the outbound guard (addresses, timeouts, response size). */
  private send(
    method: Method,
    target: Target,
    credential: string,
    body: unknown,
    options: CallOptions = {},
  ): Promise<OutboundResult> {
    return outboundRequest(
      {
        url: typeof target === 'string' ? `${this.#connection.baseUrl}${target}` : target.href,
        method,
        headers: {
          authorization: `Bearer ${credential}`,
          accept: options.accept ?? 'application/vnd.github+json',
          'x-github-api-version': GITHUB_API_VERSION,
          'user-agent': `Qualor/${VERSION}`,
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      },
      {
        allowInternalHosts: this.#connection.allowInternalHosts,
        refuseAddress: scmRefusedAddress(new URL(this.#connection.baseUrl)),
        timeoutMs: this.options.timeoutMs ?? GITHUB_TIMEOUT_MS,
        ...(this.options.connectTimeoutMs === undefined
          ? {}
          : { connectTimeoutMs: this.options.connectTimeoutMs }),
        ...(this.options.resolve ? { resolve: this.options.resolve } : {}),
        maxResponseBytes: options.maxResponseBytes ?? MAX_GITHUB_RESPONSE_BYTES,
        overflow: 'fail',
        names: { noun: 'GitHub', target: 'GitHub' },
        ...(this.options.signal ? { signal: this.options.signal } : {}),
      },
    );
  }

  /** One request; its error names it ({@link githubRoute}). */
  private async call(
    method: Method,
    target: Target,
    auth: Auth,
    body?: unknown,
    options: CallOptions = {},
  ): Promise<{ headers: IncomingHttpHeaders; json: unknown }> {
    try {
      return await this.callOnce(method, target, auth, body, options);
    } catch (err) {
      throw namedRequest(err, githubRoute(method, target));
    }
  }

  private async callOnce(
    method: Method,
    target: Target,
    auth: Auth,
    body: unknown,
    options: CallOptions,
  ): Promise<{ headers: IncomingHttpHeaders; json: unknown }> {
    if (this.requestCount >= this.maxRequests) {
      throw new ScmError('budget', GITHUB_TEXT.budget, { reason: 'budget' });
    }
    this.requestCount += 1;
    const credential = this.credentialFor(auth);
    if (options.mutation ?? method !== 'GET') {
      await this.pacer.wait(`${this.#connection.baseUrl}|${this.#installationId ?? 'app'}`);
    }
    const result = await this.send(method, target, credential, body, options);
    if (result.kind === 'failed') throw transportError(result);
    const { status, headers } = result;
    if (status >= 200 && status < 300) {
      const text = options.accept !== undefined;
      return {
        headers,
        json: text ? result.body.toString('utf8') : answerJson(result.body, status),
      };
    }
    const message = githubMessage(result.body, [credential, this.#token ?? '', this.#jwt ?? '']);
    throw httpError(status, headers, message, auth, () => this.now());
  }

  /** A repository call; after a 401, one fresh installation token and one more try (§4). */
  private async repoCall(
    method: Method,
    target: Target,
    body?: unknown,
    options: CallOptions = {},
  ): Promise<{ headers: IncomingHttpHeaders; json: unknown }> {
    try {
      return await this.call(method, target, 'installation', body, options);
    } catch (err) {
      if (!(err instanceof ScmError) || err.status !== 401 || this.#refreshed) throw err;
      this.#refreshed = true;
      if (this.#tokenKey !== null) this.tokens.drop(this.#tokenKey);
      await this.issueToken();
      return this.call(method, target, 'installation', body, options);
    }
  }

  /**
   * One GraphQL operation on the endpoint beside the base URL (ruling T5), as a repository call:
   * the budget, the pacing (a mutation only), the headers, the outbound rules, the HTTP errors and
   * the one token refresh are `call`'s and `repoCall`'s. A failed operation is HTTP 200 with
   * `errors` (`graphqlFailure`, by the first error); `data` next to an error is never used, so a
   * failure is never read as an empty result. The one exception is an error the caller
   * `tolerates` (asked with the answer's raw `data`): it fails nothing, the first other error
   * decides, and leaving out what it names in `data` is the caller's part.
   */
  private async graphql<T>(
    document: string,
    variables: Record<string, unknown>,
    schema: z.ZodType<T>,
    mutation: boolean,
    tolerates?: (error: GraphqlError, data: unknown) => boolean,
  ): Promise<T> {
    const { headers, json } = await this.repoCall(
      'POST',
      new URL(githubGraphqlUrl(this.#connection.baseUrl)),
      { query: document, variables },
      { mutation },
    );
    const answer = this.parse(graphqlAnswer, json);
    const [failure] = (answer.errors ?? []).filter(
      (error) => tolerates?.(error, answer.data) !== true,
    );
    if (failure !== undefined) {
      throw graphqlFailure(failure, [this.#token ?? '', this.#jwt ?? ''], headers, this.now());
    }
    if (answer.data === null || answer.data === undefined) {
      throw new ScmError('bad_answer', GITHUB_TEXT.badAnswer, { status: 200 });
    }
    return this.parse(schema, answer.data);
  }

  private async pages<T>(path: string, schema: z.ZodType<T>, maxPages: number): Promise<Paged<T>> {
    const items: T[] = [];
    for (let page = 1; page <= maxPages; page++) {
      const separator = path.includes('?') ? '&' : '?';
      const { headers, json } = await this.repoCall(
        'GET',
        `${path}${separator}per_page=${GITHUB_PAGE_SIZE}&page=${page}`,
      );
      items.push(...this.parse(z.array(schema), json));
      const next = hasNextPage(headers.link);
      // An unreadable Link header is not understood, never "the last page": a list taken as
      // complete would let the caller post a second summary comment (github.md §6.3).
      if (next === null) throw new ScmError('bad_answer', GITHUB_TEXT.badAnswer);
      if (!next) return { items, complete: true };
    }
    return { items, complete: false };
  }

  /** `GET /app` with the JWT: the App's id (checked) and slug (github.md §6.3). */
  async app(): Promise<GitHubApp> {
    const { json } = await this.call('GET', '/app', 'app');
    const found = this.parse(app, json);
    if (String(found.id) !== this.#connection.appId) {
      throw new ScmError('bad_answer', GITHUB_TEXT.badAnswer);
    }
    return found;
  }

  /** The installation of the repository `useRepository` found, or null before it. */
  get installationId(): number | null {
    return this.#installationId;
  }

  /**
   * github.md §4: the repository's installation (JWT) and what it grants, a token scoped to it
   * (cached), then `GET /repos/{owner}/{repo}`. The token asks for Contents (write) too where the
   * installation grants it, never elsewhere: GitHub would refuse the token. Every later call of
   * this client is on this repository. With `ciSetup` it asks for Workflows and Secrets (write)
   * too, where the installation grants them; without it the request is as it always was. With
   * `taskRead` the token asks for exactly {@link TASK_READ_PERMISSIONS}, never merged with the
   * rest and cached under its own key: an installation without Issues refuses it (a 422, reason
   * `permission_missing`), and the client cannot resolve threads.
   */
  async useRepository(
    ref: GitHubRepoRef,
    options: { ciSetup?: boolean; taskRead?: boolean } = {},
  ): Promise<GitHubRepository> {
    // Checked here too, not only where the mapping is saved: no dot segment or slash reaches a path.
    const dotSegment = (part: string) => part === '.' || part === '..';
    if (
      dotSegment(ref.owner) ||
      dotSegment(ref.repo) ||
      !GITHUB_REPO_PATTERN.test(`${ref.owner}/${ref.repo}`)
    ) {
      throw this.invalid(GITHUB_TEXT.repo);
    }
    this.#repo = { owner: ref.owner, repo: ref.repo };
    let found: z.infer<typeof installation>;
    try {
      const { json } = await this.call('GET', `${this.repoPath()}/installation`, 'app');
      found = this.parse(installation, json);
    } catch (err) {
      if (err instanceof ScmError && err.status === 404) {
        throw new ScmError('not_found', GITHUB_TEXT.notInstalled, {
          status: 404,
          reason: 'not_installed',
        });
      }
      throw err;
    }
    if (String(found.app_id) !== this.#connection.appId) {
      throw new ScmError('bad_answer', GITHUB_TEXT.badAnswer);
    }
    this.#installationId = found.id;
    this.#access = installationAccessOf(found);
    this.#contents = options.taskRead !== true && this.#access.permissions['contents'] === 'write';
    const granted = this.#access.permissions;
    this.#permissions = options.taskRead
      ? { ...TASK_READ_PERMISSIONS }
      : {
          ...INSTALLATION_PERMISSIONS,
          ...(this.#contents ? CONTENTS_WRITE : {}),
          ...(options.ciSetup
            ? Object.fromEntries(
                CI_PERMISSIONS.filter((name) => granted[name] === 'write').map((name) => [
                  name,
                  'write',
                ]),
              )
            : {}),
        };
    this.#tokenKey = tokenCacheKey({
      connectionId: this.#connection.connectionId,
      credentials: this.#connection.credentials,
      installationId: found.id,
      repo: `${ref.owner}/${ref.repo}`,
      contents: this.#contents,
      ...(options.ciSetup || options.taskRead ? { permissions: this.#permissions } : {}),
    });
    this.#token = this.tokens.get(this.#tokenKey);
    if (this.#token === null) await this.issueToken();
    const { json } = await this.repoCall('GET', this.repoPath());
    const bound = this.parse(repository, json);
    this.#repoId = bound.id;
    return bound;
  }

  private async issueToken(): Promise<void> {
    if (this.#installationId === null || this.#tokenKey === null) {
      throw new Error('useRepository first');
    }
    const permissions = this.#permissions;
    let json: unknown;
    try {
      ({ json } = await this.call(
        'POST',
        `/app/installations/${this.#installationId}/access_tokens`,
        'app',
        this.#repo === null ? { permissions } : { repositories: [this.#repo.repo], permissions },
      ));
    } catch (err) {
      if (
        err instanceof ScmError &&
        err.kind !== 'rate_limited' &&
        (err.status === 422 || err.status === 403)
      ) {
        // 422: a permission or the repository is not granted to the installation; 403: the same,
        // or the installation is suspended (GitHub's message tells them apart; it is never shown).
        throw new ScmError(
          'auth',
          err.status === 403 ? GITHUB_TEXT.permissionOrSuspended : GITHUB_TEXT.permission,
          {
            status: err.status,
            reason: 'permission_missing',
            request: err.request,
          },
        );
      }
      throw err;
    }
    const issued = this.parse(installationToken, json);
    this.#token = issued.token;
    this.tokens.set(this.#tokenKey, issued.token, Date.parse(issued.expires_at));
  }

  // ─── Installations (the App's whole reach, for onboarding) ───────────────────────────────

  /**
   * One page of `GET /app/installations` (the App's JWT): who installed the App and what each
   * installation grants. `hasMore` follows the `Link` header.
   */
  async installations(
    page: number,
  ): Promise<{ items: GitHubInstallationAccess[]; hasMore: boolean }> {
    const { headers, json } = await this.call(
      'GET',
      `/app/installations?per_page=${GITHUB_PAGE_SIZE}&page=${this.pageNumber(page)}`,
      'app',
    );
    const items = this.parse(z.array(installationSummary), json)
      .filter((found) => !found.suspended_at)
      .map((found) => {
        const { permissions } = installationAccessOf(found);
        return {
          installationId: found.id,
          account: found.account?.login ?? '',
          contentsWrite: permissions['contents'] === 'write',
          workflowsWrite: permissions['workflows'] === 'write',
          secretsWrite: permissions['secrets'] === 'write',
        };
      });
    return { items, hasMore: this.more(headers) };
  }

  /**
   * One page of `GET /installation/repositories` for `installationId`, with a token that asks for
   * Metadata (read) only and no single repository. It replaces the repository of this client: use a
   * client for listing, not for a repository.
   */
  async installationRepositories(
    installationId: number,
    page: number,
  ): Promise<{ items: GitHubRepoSummary[]; hasMore: boolean }> {
    if (!Number.isSafeInteger(installationId) || installationId <= 0) {
      throw this.invalid(GITHUB_TEXT.id);
    }
    this.#repo = null;
    this.#installationId = installationId;
    this.#permissions = { ...LISTING_PERMISSIONS };
    this.#contents = false;
    this.#tokenKey = tokenCacheKey({
      connectionId: this.#connection.connectionId,
      credentials: this.#connection.credentials,
      installationId,
      repo: '*',
      contents: false,
      permissions: this.#permissions,
    });
    this.#token = this.tokens.get(this.#tokenKey);
    if (this.#token === null) await this.issueToken();
    const { headers, json } = await this.repoCall(
      'GET',
      `/installation/repositories?per_page=${GITHUB_PAGE_SIZE}&page=${this.pageNumber(page)}`,
    );
    const items = this.parse(installationRepositoriesAnswer, json).repositories.map((r) => ({
      installationId,
      ref: r.full_name,
      defaultBranch: r.default_branch,
      language: r.language ?? null,
      archived: r.archived,
    }));
    return { items, hasMore: this.more(headers) };
  }

  private pageNumber(page: number): number {
    if (!Number.isSafeInteger(page) || page < 1 || page > 100_000) {
      throw this.invalid(GITHUB_TEXT.id);
    }
    return page;
  }

  /** Whether the `Link` header names a next page; one that is not understood is an error. */
  private more(headers: IncomingHttpHeaders): boolean {
    const next = hasNextPage(headers.link);
    if (next === null) throw new ScmError('bad_answer', GITHUB_TEXT.badAnswer);
    return next;
  }

  // ─── Files, branches, pull requests and secrets of the repository (CI setup) ─────────────

  /** A path of the repository, each segment encoded; no empty, dot or backslash segment. */
  private contentPath(value: string): string {
    const segments = value.split('/');
    if (
      segments.some((s) => s === '' || s === '.' || s === '..') ||
      hasControl(value, 0x1f) ||
      value.includes('\\') ||
      value.length > 1_000
    ) {
      throw this.invalid(GITHUB_TEXT.path);
    }
    return segments.map(encodeURIComponent).join('/');
  }

  /** A branch name, as segments of a path (`qualor/setup`). */
  private branchPath(name: string): string {
    if (
      name === '' ||
      name.length > 255 ||
      name.startsWith('/') ||
      name.endsWith('/') ||
      name.includes('//') ||
      name.includes('..') ||
      hasControl(name, 0x20) ||
      /[\\~^:?*[]/.test(name)
    ) {
      throw this.invalid(GITHUB_TEXT.branch);
    }
    return name.split('/').map(encodeURIComponent).join('/');
  }

  private secretName(name: string): string {
    if (!/^[A-Za-z_]\w{0,99}$/.test(name)) throw this.invalid(GITHUB_TEXT.secretName);
    return name;
  }

  /**
   * `GET /contents/{path}` (on `ref`), or null when there is nothing there; a null `path` is the
   * repository's root directory.
   */
  private async contents(path: string | null, ref?: string): Promise<unknown> {
    if (ref !== undefined) this.branchPath(ref);
    const query = ref === undefined ? '' : `?ref=${encodeURIComponent(ref)}`;
    const target = path === null ? '' : `/${this.contentPath(path)}`;
    try {
      const { json } = await this.repoCall('GET', `${this.repoPath()}/contents${target}${query}`);
      return json;
    } catch (err) {
      if (err instanceof ScmError && err.status === 404) return null;
      throw err;
    }
  }

  /** The text of the file at `path` (on `ref`, the default branch otherwise), or null. */
  async fileText(path: string, ref?: string): Promise<string | null> {
    const json = await this.contents(path, ref);
    if (json === null || Array.isArray(json)) return null;
    const file = this.parse(contentsFile, json);
    if (file.type !== 'file') return null;
    // A file over 1 MB comes without its content (`encoding: "none"`): not read here.
    if (file.encoding !== 'base64' || file.content === undefined) {
      throw new ScmError('bad_answer', GITHUB_TEXT.badAnswer);
    }
    return Buffer.from(file.content, 'base64').toString('utf8');
  }

  /** The blob sha of the file at `path` (on `ref`), which replacing it takes; null if none. */
  async fileSha(path: string, ref?: string): Promise<string | null> {
    const json = await this.contents(path, ref);
    if (json === null || Array.isArray(json)) return null;
    const file = this.parse(contentsFile, json);
    return file.type === 'file' ? file.sha : null;
  }

  /**
   * The names of the entries of the directory at `path` on the default branch (`''`: the root);
   * [] if none.
   */
  async listDirectory(path: string): Promise<string[]> {
    const json = await this.contents(path === '' ? null : path);
    if (!Array.isArray(json)) return [];
    return this.parse(contentsEntries, json).map((entry) => entry.name);
  }

  /** The commit sha a branch points to, or null when there is no such branch. */
  async branchSha(name: string): Promise<string | null> {
    try {
      const { json } = await this.repoCall(
        'GET',
        `${this.repoPath()}/git/ref/heads/${this.branchPath(name)}`,
      );
      return this.parse(gitRef, json).object.sha;
    } catch (err) {
      if (err instanceof ScmError && err.status === 404) return null;
      throw err;
    }
  }

  /** A new branch `name` at the commit `fromSha`. */
  async createBranch(name: string, fromSha: string): Promise<void> {
    this.branchPath(name);
    await this.repoCall('POST', `${this.repoPath()}/git/refs`, {
      ref: `refs/heads/${name}`,
      sha: this.sha(fromSha),
    });
  }

  /** Creates the file on `branch`, or replaces it (then `sha` is the blob sha it has now). */
  async putFile(input: {
    path: string;
    branch: string;
    content: string;
    message: string;
    sha?: string;
  }): Promise<void> {
    this.branchPath(input.branch);
    await this.repoCall('PUT', `${this.repoPath()}/contents/${this.contentPath(input.path)}`, {
      message: input.message,
      content: Buffer.from(input.content, 'utf8').toString('base64'),
      branch: input.branch,
      ...(input.sha === undefined ? {} : { sha: input.sha }),
    });
  }

  /** A pull request from `head` into `base`; its web address and number. */
  async openPullRequest(input: {
    head: string;
    base: string;
    title: string;
    body: string;
  }): Promise<{ url: string; number: number }> {
    this.branchPath(input.head);
    this.branchPath(input.base);
    const { json } = await this.repoCall('POST', `${this.repoPath()}/pulls`, {
      head: input.head,
      base: input.base,
      title: input.title,
      body: input.body,
    });
    const created = this.parse(createdPullRequest, json);
    return { url: created.html_url, number: created.number };
  }

  /**
   * The open pull request whose head is the branch `head` of this repository (into `base` when
   * given), or null. Ruling T10a: GitHub's `owner:branch` filter is checked again by the head's
   * repository id, so a fork whose owner came to have this owner's login (a rename) is never it.
   */
  async findOpenPullRequest(
    head: string,
    base?: string,
  ): Promise<{ url: string; number: number } | null> {
    this.branchPath(head);
    if (base !== undefined) this.branchPath(base);
    const { owner } = this.repoRef();
    const query = new URLSearchParams({ state: 'open', head: `${owner}:${head}` });
    if (base !== undefined) query.set('base', base);
    query.set('per_page', '100');
    const { json } = await this.repoCall('GET', `${this.repoPath()}/pulls?${query.toString()}`);
    const found = this.parse(z.array(listedPullRequest), json).find(
      (pull) =>
        this.#repoId !== null &&
        pull.head.repo?.id === this.#repoId &&
        (base === undefined || pull.base.ref === base),
    );
    return found ? { url: found.html_url, number: found.number } : null;
  }

  /** A pull request's state, whether it conflicts with its base, and its head sha. */
  async pullRequestState(number: number): Promise<GitHubPullState> {
    const found = await this.pullRequest(String(number));
    return {
      number: found.number,
      url: found.html_url,
      state: found.state === 'open' ? 'open' : 'closed',
      merged: found.merged,
      conflict: found.mergeable === false || found.mergeable_state === 'dirty',
      headSha: found.head.sha,
    };
  }

  /** The open pull request from the branch `head` of this repository into `base`, in full, or null. */
  async openPullRequestFrom(head: string, base: string): Promise<GitHubPullState | null> {
    const found = await this.findOpenPullRequest(head, base);
    return found === null ? null : this.pullRequestState(found.number);
  }

  /** Changes a pull request's title or body, or closes it. */
  async updatePullRequest(
    number: number,
    input: { title?: string; body?: string; state?: 'closed' },
  ): Promise<void> {
    await this.repoCall('PATCH', `${this.repoPath()}/pulls/${this.number(String(number))}`, {
      ...(input.title === undefined ? {} : { title: input.title }),
      ...(input.body === undefined ? {} : { body: input.body }),
      ...(input.state === undefined ? {} : { state: input.state }),
    });
  }

  /** A blob with `content` (sent as base64); its sha. */
  async createBlob(content: string): Promise<string> {
    const { json } = await this.repoCall('POST', `${this.repoPath()}/git/blobs`, {
      content: Buffer.from(content, 'utf8').toString('base64'),
      encoding: 'base64',
    });
    return this.parse(blobAnswer, json).sha;
  }

  /** The sha of the tree a commit holds. */
  async commitTreeSha(commitSha: string): Promise<string> {
    const { json } = await this.repoCall(
      'GET',
      `${this.repoPath()}/git/commits/${this.sha(commitSha)}`,
    );
    return this.parse(gitCommitAnswer, json).tree.sha;
  }

  /**
   * A tree on `baseTree` with the files of `entries` (a blob each, mode `100644`, R14); its
   * sha. The paths go in the body, not in a URL.
   */
  async createTree(
    baseTree: string,
    entries: readonly { path: string; blobSha: string }[],
  ): Promise<string> {
    // The path only goes in the body, but it is checked as a path of the repository all the same.
    for (const e of entries) this.contentPath(e.path);
    const { json } = await this.repoCall('POST', `${this.repoPath()}/git/trees`, {
      base_tree: this.sha(baseTree),
      tree: entries.map((e) => ({
        path: e.path,
        mode: '100644',
        type: 'blob',
        sha: this.sha(e.blobSha),
      })),
    });
    return this.parse(blobAnswer, json).sha;
  }

  /** A commit of `tree` on `parents` (shas); its sha. */
  async createCommit(input: { message: string; tree: string; parents: string[] }): Promise<string> {
    const { json } = await this.repoCall('POST', `${this.repoPath()}/git/commits`, {
      message: input.message,
      tree: this.sha(input.tree),
      parents: input.parents.map((p) => this.sha(p)),
    });
    return this.parse(blobAnswer, json).sha;
  }

  /**
   * Moves the branch `name` to the commit `sha` (`PATCH /git/refs/heads/{name}`, the name's
   * slashes kept). Without `force` GitHub refuses a move that is not a fast-forward (422).
   */
  async updateBranch(name: string, sha: string, force: boolean): Promise<void> {
    await this.repoCall('PATCH', `${this.repoPath()}/git/refs/heads/${this.branchPath(name)}`, {
      sha: this.sha(sha),
      force,
    });
  }

  /** Deletes the branch `name`; false when it was not there. */
  async deleteBranch(name: string): Promise<boolean> {
    try {
      await this.repoCall('DELETE', `${this.repoPath()}/git/refs/heads/${this.branchPath(name)}`);
      return true;
    } catch (err) {
      // GitHub answers 422 "Reference does not exist" for a ref that is gone; a 404 means the same.
      if (err instanceof ScmError && (err.status === 404 || missingReference(err))) return false;
      throw err;
    }
  }

  /**
   * How `head` stands to `base` (`GET /compare/{base}...{head}`): `ahead` when `base` is an
   * ancestor of `head`; null when either is unknown.
   */
  async compareStatus(
    base: string,
    head: string,
  ): Promise<'ahead' | 'behind' | 'identical' | 'diverged' | null> {
    try {
      const { json } = await this.repoCall(
        'GET',
        `${this.repoPath()}/compare/${this.branchPath(base)}...${this.branchPath(head)}`,
      );
      return this.parse(compareAnswer, json).status;
    } catch (err) {
      if (err instanceof ScmError && err.status === 404) return null;
      throw err;
    }
  }

  /**
   * The raw text of the file at `path` on `ref` (a branch or a sha), or null when it is not
   * there. It reads up to `maxBytes` where `fileText` stops at 1 MB (a fix reads lockfiles, R15).
   */
  async rawFileText(path: string, ref: string, maxBytes: number): Promise<string | null> {
    this.branchPath(ref);
    try {
      const { json } = await this.repoCall(
        'GET',
        `${this.repoPath()}/contents/${this.contentPath(path)}?ref=${encodeURIComponent(ref)}`,
        undefined,
        { accept: 'application/vnd.github.raw+json', maxResponseBytes: maxBytes },
      );
      return typeof json === 'string' ? json : null;
    } catch (err) {
      if (err instanceof ScmError && err.status === 404) return null;
      throw err;
    }
  }

  /** Whether the repository has an Actions secret called `name` (its value is never readable). */
  async hasActionsSecret(name: string): Promise<boolean> {
    try {
      await this.repoCall('GET', `${this.repoPath()}/actions/secrets/${this.secretName(name)}`);
      return true;
    } catch (err) {
      if (err instanceof ScmError && err.status === 404) return false;
      throw err;
    }
  }

  /**
   * Whether the organisation shares an Actions secret called `name` with the repository
   * (`GET /actions/organization-secrets`, Secrets read). GitHub compares secret names without case.
   * At most {@link MAX_SECRET_PAGES} pages are read. A 404 is none, and so is a 422: github.com
   * answers `Validation Failed` for a repository a user account owns, which has no organisation.
   */
  async hasOrganizationSecret(name: string): Promise<boolean> {
    const wanted = this.secretName(name).toUpperCase();
    for (let page = 1; page <= MAX_SECRET_PAGES; page++) {
      let answer: { headers: IncomingHttpHeaders; json: unknown };
      try {
        answer = await this.repoCall(
          'GET',
          `${this.repoPath()}/actions/organization-secrets?per_page=${GITHUB_PAGE_SIZE}&page=${page}`,
        );
      } catch (err) {
        if (err instanceof ScmError && (err.status === 404 || err.status === 422)) return false;
        throw err;
      }
      const { secrets } = this.parse(secretsList, answer.json);
      if (secrets.some((s) => s.name.toUpperCase() === wanted)) return true;
      if (!this.more(answer.headers)) return false;
    }
    return false;
  }

  /**
   * Stores `value` as the Actions secret `name`: sealed for the repository's public key here, so
   * GitHub and the request only ever see the sealed box. The value is in no error or log line.
   */
  async putActionsSecret(name: string, value: string): Promise<void> {
    const secret = this.secretName(name);
    const { json } = await this.repoCall('GET', `${this.repoPath()}/actions/secrets/public-key`);
    const key = this.parse(secretsPublicKey, json);
    let sealed: string;
    try {
      sealed = sealSecret(key.key, value);
    } catch {
      throw new ScmError('bad_answer', GITHUB_TEXT.badAnswer);
    }
    await this.repoCall('PUT', `${this.repoPath()}/actions/secrets/${secret}`, {
      encrypted_value: sealed,
      key_id: key.key_id,
    });
  }

  /** The repository's languages, the one with the most bytes first. */
  async languages(): Promise<string[]> {
    const { json } = await this.repoCall('GET', `${this.repoPath()}/languages`);
    return Object.entries(this.parse(languagesAnswer, json))
      .sort((a, b) => b[1] - a[1])
      .map(([language]) => language);
  }

  /** Qualor's current check runs of `name` on `sha`: this App's only, the newest per name. */
  async checkRuns(revision: string, name: string): Promise<GitHubCheckRun[]> {
    const path = `${this.repoPath()}/commits/${this.sha(revision)}/check-runs?check_name=${encodeURIComponent(name)}&app_id=${this.#connection.appId}&filter=latest&per_page=${GITHUB_PAGE_SIZE}`;
    const { json } = await this.repoCall('GET', path);
    const appId = Number(this.#connection.appId);
    return this.parse(checkRuns, json).check_runs.filter(
      (r) => r.name === name && r.app?.id === appId,
    );
  }

  private checkRunBody(input: CheckRunUpdate) {
    return {
      status: 'completed',
      conclusion: input.conclusion,
      completed_at: new Date(this.now()).toISOString(),
      external_id: input.externalId,
      ...(input.detailsUrl === null ? {} : { details_url: input.detailsUrl }),
    };
  }

  /** A new check run; its output is a title and a summary, never annotations (github.md §6.1). */
  async createCheckRun(input: CheckRunInput): Promise<GitHubCheckRun> {
    const { json } = await this.repoCall('POST', `${this.repoPath()}/check-runs`, {
      name: input.name,
      head_sha: this.sha(input.headSha),
      ...this.checkRunBody(input),
      output: { title: input.title, summary: input.summary },
    });
    return this.parse(checkRun, json);
  }

  /** Updates the conclusion and the output (title and summary) of a check run. */
  async updateCheckRun(id: number, input: CheckRunUpdate): Promise<GitHubCheckRun> {
    const runId = this.checkId(id);
    const { json } = await this.repoCall('PATCH', `${this.repoPath()}/check-runs/${runId}`, {
      ...this.checkRunBody(input),
      output: { title: input.title, summary: input.summary },
    });
    return this.parse(checkRun, json);
  }

  async pullRequest(number: string): Promise<GitHubPullRequest> {
    const { json } = await this.repoCall('GET', `${this.repoPath()}/pulls/${this.number(number)}`);
    return this.parse(pullRequest, json);
  }

  pullRequestFiles(number: string, maxPages: number): Promise<Paged<GitHubFile>> {
    return this.pages(`${this.repoPath()}/pulls/${this.number(number)}/files`, file, maxPages);
  }

  issueComments(number: string, maxPages: number): Promise<Paged<GitHubComment>> {
    return this.pages(
      `${this.repoPath()}/issues/${this.number(number)}/comments`,
      comment,
      maxPages,
    );
  }

  async createComment(number: string, body: string): Promise<GitHubComment> {
    const { json } = await this.repoCall(
      'POST',
      `${this.repoPath()}/issues/${this.number(number)}/comments`,
      { body },
    );
    return this.parse(comment, json);
  }

  /** The pull request's review comments (comments on lines of its diff), oldest first. */
  reviewComments(number: string, maxPages: number): Promise<Paged<GitHubReviewComment>> {
    return this.pages(
      `${this.repoPath()}/pulls/${this.number(number)}/comments`,
      reviewComment,
      maxPages,
    );
  }

  /**
   * llm.md §8.4: a review comment on RIGHT-side lines `startLine..line` of `path` at `commitId`
   * (one line without `startLine`); `position_rejected` on a 422 (lines GitHub will not place).
   */
  async createReviewComment(
    number: string,
    input: { body: string; commitId: string; path: string; line: number; startLine?: number },
  ): Promise<GitHubReviewComment | 'position_rejected'> {
    const lines = commentLines(input);
    if (lines === null) throw this.invalid(GITHUB_TEXT.line);
    try {
      const { json } = await this.repoCall(
        'POST',
        `${this.repoPath()}/pulls/${this.number(number)}/comments`,
        {
          body: input.body,
          commit_id: this.sha(input.commitId),
          path: input.path,
          ...lines,
        },
      );
      return this.parse(reviewComment, json);
    } catch (err) {
      if (positionRefused(err)) return 'position_rejected';
      throw err;
    }
  }

  /**
   * A reply in the review thread whose first comment is `firstCommentId`: the new review comment,
   * which names that comment in `in_reply_to_id`. GitHub documents that it takes a reply to a
   * thread's first comment only, never to a reply, and a 404 for a comment it has no such thread
   * for, which is `not_found` (documented, not seen live).
   */
  async replyToReviewComment(
    number: string,
    firstCommentId: number,
    body: string,
  ): Promise<GitHubReviewComment> {
    const firstId = this.checkId(firstCommentId);
    const { json } = await this.repoCall(
      'POST',
      `${this.repoPath()}/pulls/${this.number(number)}/comments/${firstId}/replies`,
      { body },
    );
    return this.parse(reviewComment, json);
  }

  /**
   * The permission the GitHub user `login` has on the repository
   * (`GET …/collaborators/:login/permission`, under the Metadata (read) permission an installation
   * token always has): its legacy `permission` and its `roleName`, null when GitHub names no role
   * (an older Enterprise Server). What a person may decide through a reply in Qualor's threads
   * (6I-4) is read from it. Null when GitHub answers 404, and, with no request, for a login GitHub
   * could not have (a bot's `<slug>[bot]` among them): no rights.
   */
  async repositoryPermission(
    login: string,
  ): Promise<{ permission: string; roleName: string | null } | null> {
    if (login.length > MAX_LOGIN_CHARS || !GITHUB_LOGIN.test(login)) return null;
    try {
      const { json } = await this.repoCall(
        'GET',
        `${this.repoPath()}/collaborators/${encodeURIComponent(login)}/permission`,
      );
      const found = this.parse(collaboratorPermission, json);
      return { permission: found.permission, roleName: found.role_name ?? null };
    } catch (err) {
      if (err instanceof ScmError && err.status === 404) return null;
      throw err;
    }
  }

  /**
   * github.md §6.4: one pull request review (`event: COMMENT`) at `commitId` that holds a review
   * comment on the RIGHT side of `line` of `path` (the lines `startLine..line` when it has a
   * `startLine`) for each of `comments`, each the first of a thread: one request, one notification
   * and one timeline entry for them all. `body` is the review's own text, which GitHub requires
   * with `COMMENT`; it is no review comment. `position_rejected` on a 422: GitHub will not place a
   * position of the batch (or refused the request as spam), and made none of the comments.
   */
  async createReview(
    number: string,
    input: {
      body: string;
      commitId: string;
      comments: readonly { path: string; line: number; startLine?: number; body: string }[];
    },
  ): Promise<GitHubReview | 'position_rejected'> {
    if (input.comments.length === 0) throw new Error('a review of no comments');
    const lines = input.comments.map(commentLines);
    if (lines.includes(null)) throw this.invalid(GITHUB_TEXT.line);
    try {
      const { json } = await this.repoCall(
        'POST',
        `${this.repoPath()}/pulls/${this.number(number)}/reviews`,
        {
          commit_id: this.sha(input.commitId),
          event: 'COMMENT',
          body: input.body,
          comments: input.comments.map((c, i) => ({ path: c.path, ...lines[i], body: c.body })),
        },
      );
      return this.parse(review, json);
    } catch (err) {
      if (positionRefused(err)) return 'position_rejected';
      throw err;
    }
  }

  /**
   * The issues the pull request closes, at most `first` (GraphQL `closingIssuesReferences`),
   * with the repository's own id. A pull request or repository that is not there is `not_found`.
   * An issue the token cannot see is left out with the error that hides it (ruling S17,
   * `hiddenClosingIssue`), and the visible ones are returned. Any other error keeps
   * `graphqlFailure`'s distinctions: FORBIDDEN is `auth` with reason `permission_missing`, an older
   * GitHub Enterprise Server without the field is `bad_answer` with reason `unsupported`.
   */
  async closingIssues(
    number: string,
    first: number,
  ): Promise<{ repositoryId: number | null; issues: GitHubClosingIssue[] }> {
    const pull = Number(this.number(number));
    if (pull > GRAPHQL_MAX_INT) throw this.invalid(GITHUB_TEXT.prNumber);
    if (!Number.isInteger(first) || first < 1 || first > 100) throw this.invalid(GITHUB_TEXT.id);
    const { owner, repo } = this.repoRef();
    const hidden = new Set<number>();
    const data = await this.graphql(
      CLOSING_ISSUES_QUERY,
      { owner, name: repo, number: pull, first },
      closingIssuesData,
      false,
      (error, answered) => {
        const index = hiddenClosingIssue(error, answered);
        if (index !== null) hidden.add(index);
        return index !== null;
      },
    );
    const found = data.repository?.pullRequest?.closingIssuesReferences;
    if (found === undefined || data.repository === null) {
      throw new ScmError('not_found', GITHUB_TEXT.notFound, { status: 200, reason: 'http' });
    }
    const issues: GitHubClosingIssue[] = [];
    for (const [index, node] of found.nodes.entries()) {
      // A hidden node is null as GitHub answers it, or holds only what the token may see.
      if (node === null || hidden.has(index) || issues.length >= first) continue;
      issues.push({
        number: node.number,
        title: node.title,
        body: node.body ?? '',
        url: node.url,
        repositoryId: node.repository.databaseId ?? null,
        repository: node.repository.nameWithOwner,
      });
    }
    return { repositoryId: data.repository.databaseId ?? null, issues };
  }

  /** One page of a pull request's review threads, after the cursor `after`. */
  private async threadsPage(pull: number, after: string | null) {
    const { owner, repo } = this.repoRef();
    const data = await this.graphql(
      REVIEW_THREADS_QUERY,
      { owner, name: repo, number: pull, after },
      reviewThreadsData,
      false,
    );
    const threads = data.repository?.pullRequest?.reviewThreads;
    if (threads === undefined) {
      throw new ScmError('not_found', GITHUB_TEXT.notFound, { status: 200, reason: 'http' });
    }
    return threads;
  }

  /**
   * github.md §6.4 (ruling R6): the pull request's review threads, 100 to a page by cursor, at
   * most `maxPages` pages (`complete: false` when more remain). Only a thread's node id, its
   * resolution with the resolver's login, and its first comment's node id are read here; who
   * wrote the comments is read from {@link reviewComments}. A pull request that is not there is
   * `not_found`, never an empty list.
   */
  async reviewThreads(number: string, maxPages: number): Promise<Paged<GitHubReviewThread>> {
    const pull = Number(this.number(number));
    // GraphQL's Int! refuses anything larger; GitHub has no such pull request anyway.
    if (pull > GRAPHQL_MAX_INT) throw this.invalid(GITHUB_TEXT.prNumber);
    const items: GitHubReviewThread[] = [];
    let after: string | null = null;
    for (let page = 1; page <= maxPages; page++) {
      const threads = await this.threadsPage(pull, after);
      for (const thread of threads.nodes) {
        if (thread === null) continue;
        items.push({
          id: thread.id,
          isResolved: thread.isResolved,
          resolvedByLogin: thread.resolvedBy?.login ?? null,
          firstCommentNodeId: thread.comments.nodes[0]?.id ?? null,
        });
      }
      if (!threads.pageInfo.hasNextPage) return { items, complete: true };
      // A next page without a cursor to ask for it is not understood, never "the last page".
      if (threads.pageInfo.endCursor === null) {
        throw new ScmError('bad_answer', GITHUB_TEXT.badAnswer);
      }
      after = threads.pageInfo.endCursor;
    }
    return { items, complete: false };
  }

  /**
   * Resolves (`resolved`) or reopens a review thread. `not_found` when GitHub no longer knows the
   * thread (its comments were deleted): the caller skips it. `refused` when the App may not do it,
   * which leaves the thread as it is: with no request where the installation does not grant
   * Contents (write), and when GitHub answers the mutation with its FORBIDDEN (a token asked before
   * the installation granted it, or an owner who took the permission away since). Done means GitHub
   * reports the state asked for. Through an installation token the resolver GitHub names is the
   * App's own `<slug>[bot]` (ruling R6); a reopened thread names none.
   */
  async setThreadResolved(
    threadId: string,
    resolved: boolean,
  ): Promise<'done' | 'not_found' | 'refused'> {
    if (!NODE_ID.test(threadId)) throw this.invalid(GITHUB_TEXT.id);
    if (this.#access === null) throw new Error('useRepository first');
    if (!this.#contents) return 'refused';
    const variables = { id: threadId };
    try {
      let state: boolean;
      if (resolved) {
        const data = await this.graphql(
          RESOLVE_THREAD_MUTATION,
          variables,
          resolveThreadData,
          true,
        );
        state = data.resolveReviewThread.thread.isResolved;
      } else {
        const data = await this.graphql(
          UNRESOLVE_THREAD_MUTATION,
          variables,
          unresolveThreadData,
          true,
        );
        state = data.unresolveReviewThread.thread.isResolved;
      }
      if (state !== resolved)
        throw new ScmError('bad_answer', GITHUB_TEXT.badAnswer, { status: 200 });
      return 'done';
    } catch (err) {
      if (err instanceof ScmError && err.kind === 'not_found') return 'not_found';
      if (graphqlForbidden(err)) return 'refused';
      throw err;
    }
  }

  async updateComment(id: number, body: string): Promise<GitHubComment> {
    const commentId = this.checkId(id);
    const { json } = await this.repoCall(
      'PATCH',
      `${this.repoPath()}/issues/comments/${commentId}`,
      {
        body,
      },
    );
    return this.parse(comment, json);
  }
}
