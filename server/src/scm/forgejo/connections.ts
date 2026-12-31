import { decryptSecret, encryptionKey } from '../../crypto/secrets';
import {
  SCM_TOKEN_AAD,
  UNDECRYPTABLE_TOKEN,
  type ConnectionTest,
  type ScmConnectionRow,
  type ScmDeps,
  type TestProblemCode,
} from '../connections';
import { ScmError } from '../provider';
import { isInternalHostAllowed, scmBaseUrlProblem } from '../url';
import { ForgejoClient } from './client';
import { FORGEJO_TEXT } from './errors';
import { forgejoBaseUrlProblem, parseRepoRef } from './url';

/**
 * A client for a Forgejo connection, or why there is none: a token that no longer decrypts, or a
 * base URL the current `QUALOR_SCM_INTERNAL_HOSTS` or Forgejo's URL rules no longer allow (checked
 * again before any request, like a webhook URL, so removing a host from the list stops requests
 * to it at once).
 */
export function forgejoClientFor(
  row: ScmConnectionRow,
  deps: ScmDeps,
): { client: ForgejoClient } | { problem: string } {
  const token = decryptSecret(encryptionKey(deps.secretKey), row.tokenEnc, SCM_TOKEN_AAD);
  if (token === null) return { problem: UNDECRYPTABLE_TOKEN };
  const problem =
    scmBaseUrlProblem(row.baseUrl, deps.internalHosts) ?? forgejoBaseUrlProblem(row.baseUrl);
  if (problem) return { problem };
  return {
    client: new ForgejoClient(
      {
        baseUrl: row.baseUrl,
        token,
        allowInternalHosts: isInternalHostAllowed(new URL(row.baseUrl), deps.internalHosts),
      },
      deps.forgejoClientOptions,
    ),
  };
}

function problemCode(err: ScmError): TestProblemCode {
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
    // Forgejo never raises the GitHub-only or Azure DevOps reasons; the switch stays exhaustive.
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
 * `POST /scm-connections/{id}/test` for Forgejo: `GET /user` and, with `owner/repo`,
 * `GET /repos/{owner}/{repo}`, with the stored token. A token whose user may not write to the
 * repository fails the test, as Qualor posts commit statuses and review comments with it. Fixed
 * texts and codes only, never Forgejo's own words.
 */
export async function testForgejoConnection(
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
  const found = forgejoClientFor(row, deps);
  if ('problem' in found) {
    return failed(
      found.problem === UNDECRYPTABLE_TOKEN ? 'undecryptable' : 'url_not_allowed',
      found.problem,
    );
  }
  try {
    const user = await found.client.currentUser();
    let project: ConnectionTest['project'] = null;
    if (projectRef !== null) {
      const ref = parseRepoRef(projectRef);
      if (ref === null) return failed('not_found', FORGEJO_TEXT.notFound);
      const repo = await found.client.repository(ref);
      if (repo.permissions && !repo.permissions.push) {
        return failed('permission_missing', FORGEJO_TEXT.permission);
      }
      project = { id: repo.id, pathWithNamespace: repo.full_name, accessLevel: null };
    }
    return {
      ok: true,
      user: { username: user.login },
      project,
      problem: null,
      missingAccess: null,
      visible: null,
    };
  } catch (err) {
    if (err instanceof ScmError) return failed(problemCode(err), err.message);
    throw err;
  }
}
