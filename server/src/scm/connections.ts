import { sql, type SQL } from 'drizzle-orm';
import type { Config } from '../config';
import { decryptSecret, encryptionKey } from '../crypto/secrets';
import type { Executor } from '../db/client';
import type { scmConnections } from '../db/schema';
import type { AzureClientOptions } from './azure/client';
import type { ForgejoClientOptions } from './forgejo/client';
import type { GitHubClientOptions } from './github/client';
import {
  accessLevelOf,
  GitLabClient,
  GitLabError,
  type GitLabClientOptions,
} from './gitlab/client';
import { isInternalHostAllowed, scmBaseUrlProblem } from './url';

/** data-model.md §2: the AAD binding an encrypted token to its column. */
export const SCM_TOKEN_AAD = 'scm_connections.token_enc';
/** scm.md §2.1: a resource bound per organisation. */
export const MAX_SCM_CONNECTIONS_PER_ORGANIZATION = 10;
/** scm.md §2.1: printable ASCII without spaces (it goes into a header), 1–1 024 characters. */
export const SCM_TOKEN_PATTERN = /^[\x21-\x7e]{1,1024}$/;
/** scm.md §4.4. */
export const UNDECRYPTABLE_TOKEN =
  'The stored token cannot be decrypted (QUALOR_SECRET_KEY changed?); set it again';

export type ScmConnectionRow = typeof scmConnections.$inferSelect;

export interface ScmDeps {
  secretKey: string;
  /** `QUALOR_SCM_INTERNAL_HOSTS` (config.ts). */
  internalHosts: ReadonlySet<string>;
  /** Tests shorten the timeouts and substitute DNS. */
  clientOptions?: GitLabClientOptions;
  /** The same for GitHub clients (github/connections.ts). */
  githubClientOptions?: GitHubClientOptions;
  /** The same for Forgejo clients (forgejo/connections.ts). */
  forgejoClientOptions?: ForgejoClientOptions;
  /** The same for Azure DevOps clients (azure/connections.ts). */
  azureClientOptions?: AzureClientOptions;
  /** Tests only (null in production): `Config.azureTokenOrigin`, the fake Entra's origin (Azure DevOps ruling 1). */
  azureTokenOrigin: string | null;
  /** Tests only (null in production): `Config.azureTestOrigin`, the fake Services organisation's origin (ruling 5). */
  azureTestOrigin: string | null;
}

/** The connections' dependencies from the server's configuration. */
export function scmDepsOf(
  config: Pick<Config, 'secretKey' | 'scmInternalHosts' | 'azureTokenOrigin' | 'azureTestOrigin'>,
): ScmDeps {
  return {
    secretKey: config.secretKey,
    internalHosts: config.scmInternalHosts,
    azureTokenOrigin: config.azureTokenOrigin,
    azureTestOrigin: config.azureTestOrigin,
  };
}

/**
 * A client for the connection, or why there is none: a token that no longer decrypts, or a base
 * URL the current `QUALOR_SCM_INTERNAL_HOSTS` no longer allows (checked again before any request,
 * like a webhook URL, so removing a host from the list stops requests to it at once).
 */
export function gitlabClientFor(
  row: ScmConnectionRow,
  deps: ScmDeps,
): { client: GitLabClient } | { problem: string } {
  const token = decryptSecret(encryptionKey(deps.secretKey), row.tokenEnc, SCM_TOKEN_AAD);
  if (token === null) return { problem: UNDECRYPTABLE_TOKEN };
  const problem = scmBaseUrlProblem(row.baseUrl, deps.internalHosts);
  if (problem) return { problem };
  return {
    client: new GitLabClient(
      {
        baseUrl: row.baseUrl,
        token,
        allowInternalHosts: isInternalHostAllowed(new URL(row.baseUrl), deps.internalHosts),
      },
      deps.clientOptions,
    ),
  };
}

/** scm.md §4.4: why a test failed, as a stable code the UI turns into its own words. */
export const TEST_PROBLEM_CODES = [
  'undecryptable',
  'url_not_allowed',
  'not_public',
  'unresolved',
  'timeout',
  'unreachable',
  'token_refused',
  'not_found',
  'http_error',
  'bad_answer',
  'not_installed',
  'permission_missing',
  // Azure DevOps design §7.1: TF401444 (the organisation has not added the identity, or it has
  // no access level), a sign-in page instead of an answer, Entra refusing the client, and the
  // three ways its token request fails before any refusal.
  'sign_in_required',
  'html_answer',
  'token_endpoint',
  'token_endpoint_unreachable',
  'token_endpoint_timeout',
  'token_endpoint_error',
  // Azure DevOps service hooks (sub-plan 5): a subscription of Qualor's on probation or disabled.
  'hook_probation',
  'hook_disabled',
] as const;
export type TestProblemCode = (typeof TEST_PROBLEM_CODES)[number];

/**
 * github.md §2.2: what a GitHub App's installation may lack of the access Qualor uses beyond what
 * every job needs (Checks and Pull requests, read and write, whose lack fails the test), as stable
 * codes the UI turns into its own words, in the order the test lists them: Contents (write), which
 * resolves and reopens Qualor's conversations; Issues (read), without which GitHub sends no Issue
 * comment event; and the events the App subscribes to: Check run (the Re-run button), Issue
 * comment (commands) and Pull request review comment (replies in Qualor's conversations). Azure
 * DevOps (sub-plan 5): `read_permissions`, the identity cannot read identities or a repository's
 * permissions, so no reply changes a status and every command is refused. Sub-plan 8:
 * `work_items`, the identity may not create work items in a mapped Azure Boards project (Work
 * items: Read & write).
 */
export const MISSING_ACCESS = [
  'contents_write',
  'issues_read',
  'event_check_run',
  'event_issue_comment',
  'event_pull_request_review_comment',
  'read_permissions',
  'work_items',
] as const;
export type MissingAccess = (typeof MISSING_ACCESS)[number];

export interface ConnectionTest {
  ok: boolean;
  user: { username: string } | null;
  /**
   * `id`: GitLab's and GitHub's numeric id, Azure DevOps' repository GUID. `accessLevel`: the
   * token user's GitLab access level in the project (30 Developer, 40 Maintainer), or null when
   * GitLab does not say, and always for GitHub and Azure DevOps.
   */
  project: { id: number | string; pathWithNamespace: string; accessLevel: number | null } | null;
  /** One of scm.md §4.4's fixed texts with its code; never GitLab's own words. */
  problem: { code: TestProblemCode; message: string } | null;
  /**
   * GitHub, with a repository: what its installation lacks ({@link MISSING_ACCESS}), `[]` when
   * nothing. Azure DevOps, with a mapped repository the identity sees: `['read_permissions']` or
   * `[]`. Null for GitLab, without a repository, when the check said nothing, and when the test
   * failed.
   */
  missingAccess: MissingAccess[] | null;
  /**
   * Azure DevOps (design §7.1): the repositories the identity sees and the projects that hold
   * them. Null for GitLab and GitHub, and when the test failed.
   */
  visible: { repositories: number; projects: number } | null;
  /**
   * Azure DevOps: the state of Qualor's service hook subscriptions in each Azure project that holds
   * a mapped repository. Absent (null in the API) for GitLab and GitHub, and when the test failed
   * or the subscriptions could not be read.
   */
  hooks?:
    | { projectId: string; state: 'enabled' | 'onProbation' | 'disabled' | 'stale' | 'missing' }[]
    | null;
}

function problemCode(err: GitLabError): TestProblemCode {
  if (err.reason === 'permission_missing') return 'permission_missing';
  if (err.kind === 'auth') return 'token_refused';
  if (err.kind === 'not_found') return 'not_found';
  switch (err.reason) {
    case 'not_public':
    case 'unresolved':
    case 'timeout':
    case 'unreachable':
    case 'bad_answer':
      return err.reason;
    case 'budget':
    case 'invalid_input':
      return 'bad_answer';
    // GitLab never raises not_installed (GitHub only) nor the Azure DevOps reasons; the switch
    // stays exhaustive.
    case 'http':
    case 'stale':
    case 'other':
    case 'not_installed':
    case 'token_endpoint':
    case 'token_endpoint_unreachable':
    case 'token_endpoint_timeout':
    case 'token_endpoint_error':
    case 'sign_in_required':
    case 'html_answer':
    case 'unsupported':
      return 'http_error';
  }
}

/**
 * `POST /scm-connections/{id}/test` (scm.md §2.1): `GET /user` and, with a project ref,
 * `GET /projects/:ref`, with the stored token. Answers only fixed texts (scm.md §4.4) and their
 * codes, never GitLab's own words, and the token's access level in the project, so the page can
 * warn that a Developer cannot set a commit status on a protected branch.
 */
export async function testConnection(
  row: ScmConnectionRow,
  deps: ScmDeps,
  projectRef: string | null,
): Promise<ConnectionTest> {
  const failed = (code: TestProblemCode, message: string): ConnectionTest => ({
    ok: false,
    user: null,
    project: null,
    problem: { code, message },
    missingAccess: null,
    visible: null,
  });
  const found = gitlabClientFor(row, deps);
  if ('problem' in found) {
    return failed(
      found.problem === UNDECRYPTABLE_TOKEN ? 'undecryptable' : 'url_not_allowed',
      found.problem,
    );
  }
  try {
    const user = await found.client.currentUser();
    const project = projectRef === null ? null : await found.client.project(projectRef);
    return {
      ok: true,
      user: { username: user.username },
      project: project
        ? {
            id: project.id,
            pathWithNamespace: project.path_with_namespace,
            accessLevel: accessLevelOf(project),
          }
        : null,
      problem: null,
      missingAccess: null,
      visible: null,
    };
  } catch (err) {
    if (err instanceof GitLabError) return failed(problemCode(err), err.message);
    throw err;
  }
}

/**
 * github.md §10: where a connection's merge request links live, in SQL (the twin of
 * `githubWebBase`, tested against it): the base URL for GitLab, Forgejo and Azure DevOps (`azureWebBase`:
 * web and API share it), the web base for GitHub. `c` is the alias of `scm_connections` in the
 * query (a fixed identifier, never user input).
 */
export function webBaseSql(c: string): SQL {
  const col = sql.raw(`${c}.base_url`);
  const provider = sql.raw(`${c}.provider`);
  // An unknown provider matches no arm: NULL, never GitLab's column.
  const github = sql`CASE WHEN ${col} = 'https://api.github.com' THEN 'https://github.com'
    WHEN ${col} ~ '^https://api\\.[a-z0-9-]+\\.ghe\\.com$' THEN 'https://' || substr(${col}, 13)
    WHEN right(${col}, 7) = '/api/v3' THEN left(${col}, length(${col}) - 7)
    ELSE ${col} END`;
  return sql`CASE ${provider} WHEN 'gitlab' THEN ${col} WHEN 'github' THEN ${github}
    WHEN 'azure' THEN ${col} WHEN 'forgejo' THEN ${col} END`;
}

/**
 * scm.md §8, github.md §10: a branch keeps its merge request's URL only while the URL is on the
 * web base of the connection its project is mapped to (the decoration job checks that when it
 * stores one). Called when a connection's base URL changes and when a project is mapped to another
 * connection, in the same transaction; a link that is no longer on the address is forgotten until
 * the next decoration records the merge request again. A project without a connection keeps its
 * links.
 */
export async function forgetForeignMergeRequestUrls(
  db: Executor,
  scope: { connectionId: string } | { projectId: string },
): Promise<void> {
  const where =
    'connectionId' in scope
      ? sql`p.scm_connection_id = ${scope.connectionId}`
      : sql`p.id = ${scope.projectId}`;
  await db.execute(sql`
    UPDATE branches b SET mr_url = NULL, updated_at = now()
      FROM projects p JOIN scm_connections c ON c.id = p.scm_connection_id
     WHERE b.project_id = p.id AND ${where} AND b.mr_url IS NOT NULL
       AND left(b.mr_url, length(${webBaseSql('c')}) + 1) <> ${webBaseSql('c')} || '/'`);
}
