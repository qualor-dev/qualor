/**
 * What the decoration job needs of any SCM client (plan 2C ruling GH11): one error type whose
 * `kind` it acts on (scm.md §4.3, github.md §5.3), and bounded listings.
 */

/** `transient` and `rate_limited` are retried; the others stop the job. */
export type ScmErrorKind =
  'transient' | 'rate_limited' | 'auth' | 'not_found' | 'refused' | 'bad_answer' | 'budget';

/**
 * What exactly failed, for callers that act on it without reading the message (the test
 * endpoint's codes, scm.md §2.1, github.md §2.2): `not_public` (an address the policy refuses),
 * `unresolved`, `timeout`, `unreachable` (a connection failure), `http` (the provider answered with
 * an error status), `bad_answer`, `budget`, `invalid_input` (an id, revision or ref Qualor would not
 * put into a path), `permission_missing` (a 403: the credentials are valid but lack a permission),
 * `not_installed` (GitHub only), `other`. Azure DevOps only (design §7.1): `token_endpoint`
 * (Microsoft Entra refused the service principal), `token_endpoint_unreachable`,
 * `token_endpoint_timeout` and `token_endpoint_error` (its token request failed in transport, ran
 * out of time, or got an error answer), `sign_in_required` (TF401444: the
 * identity is not a member of the organisation or has no access level), `html_answer` (a 3xx, or
 * a 2xx HTML page: a sign-in page, so the credential was refused). GitHub only: `unsupported` (a
 * GraphQL field the server's schema lacks, an older GitHub Enterprise Server: the answer is `bad_answer`).
 */
export type ScmErrorReason =
  | 'not_public'
  | 'unresolved'
  | 'timeout'
  | 'unreachable'
  | 'http'
  | 'bad_answer'
  | 'budget'
  | 'invalid_input'
  | 'not_installed'
  | 'permission_missing'
  | 'token_endpoint'
  | 'token_endpoint_unreachable'
  | 'token_endpoint_timeout'
  | 'token_endpoint_error'
  | 'sign_in_required'
  | 'html_answer'
  | 'unsupported'
  | 'stale'
  | 'other';

const DEFAULT_REASON: Record<ScmErrorKind, ScmErrorReason> = {
  transient: 'unreachable',
  rate_limited: 'http',
  auth: 'http',
  not_found: 'http',
  refused: 'other',
  bad_answer: 'bad_answer',
  budget: 'budget',
};

export interface ScmErrorOptions {
  status?: number | null;
  retryAfterSeconds?: number | null;
  providerMessage?: string | null;
  reason?: ScmErrorReason;
  request?: string | null;
}

/** A failed SCM request. `message` is one of the specs' fixed texts, never the provider's words. */
export class ScmError extends Error {
  readonly kind: ScmErrorKind;
  readonly reason: ScmErrorReason;
  readonly status: number | null;
  readonly retryAfterSeconds: number | null;
  /**
   * The request that failed, for the logs: its method and route, with each value Qualor put in
   * the path replaced by its name (`GET /repos/{owner}/{repo}/actions/organization-secrets`), so
   * it is a fixed text too. Set by the client that sent it ({@link namedRequest}); null when the
   * error came before any request.
   */
  request: string | null;
  /**
   * The provider's own message, for decisions only (never logged or shown): not enumerable, so a
   * logger or `JSON.stringify` serialising the error never includes it.
   */
  declare readonly providerMessage: string | null;

  constructor(kind: ScmErrorKind, message: string, options: ScmErrorOptions = {}) {
    super(message);
    this.name = 'ScmError';
    this.kind = kind;
    this.reason = options.reason ?? DEFAULT_REASON[kind];
    this.status = options.status ?? null;
    this.retryAfterSeconds = options.retryAfterSeconds ?? null;
    this.request = options.request ?? null;
    Object.defineProperty(this, 'providerMessage', {
      value: options.providerMessage ?? null,
      enumerable: false,
      writable: false,
    });
  }
}

/** `err`, naming the request it came from when it is an {@link ScmError} that names none yet. */
export function namedRequest(err: unknown, request: string): unknown {
  if (err instanceof ScmError && err.request === null) err.request = request;
  return err;
}

export interface Paged<T> {
  items: T[];
  /** False when the page bound stopped the listing before its end. */
  complete: boolean;
}
