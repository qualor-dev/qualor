/**
 * Forgejo's base URL and repository references. The base URL is the address of the Forgejo web
 * site (`https://git.example.org`, or with a path when it is served under one); the API is at
 * `<base>/api/v1`, and the web links Forgejo gives (a pull request's `html_url`) are under the base.
 */

const API_ROOT_HINT = 'Use the address of the Forgejo web site, without /api/v1';

/**
 * Checks a base URL already normalised by `normalBaseUrl` and allowed by `scmBaseUrlProblem`: the
 * web address of the instance, not its API root.
 */
export function forgejoBaseUrlProblem(normalised: string): string | null {
  const path = new URL(normalised).pathname.replace(/\/+$/, '');
  return /\/api(?:\/v\d+)?$/.test(path) ? API_ROOT_HINT : null;
}

/** Where Forgejo's own links (a pull request's `html_url`) live: the base URL itself. */
export function forgejoWebBase(baseUrl: string): string {
  return baseUrl;
}

/** The REST root of a normalised base URL. */
export function forgejoApiRoot(baseUrl: string): string {
  return `${baseUrl}/api/v1`;
}

/**
 * `owner/repo`, nothing else: Forgejo's user, organisation and repository names are letters,
 * digits, `-`, `_` and `.`; `.` and `..` are never a name (they would climb in a path).
 */
export const FORGEJO_REPO_PATTERN =
  /^(?!\.{1,2}\/)[A-Za-z0-9._-]{1,100}\/(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$/;

/** A pull request's index: 1-10 digits, the only form sent in a path. */
export const FORGEJO_PR_NUMBER = /^[1-9]\d{0,9}$/;

export interface ForgejoRepoRef {
  owner: string;
  repo: string;
}

export function parseRepoRef(ref: string): ForgejoRepoRef | null {
  if (!FORGEJO_REPO_PATTERN.test(ref)) return null;
  const [owner, repo] = ref.split('/') as [string, string];
  return { owner, repo };
}
