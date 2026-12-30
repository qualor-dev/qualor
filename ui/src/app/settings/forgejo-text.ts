import type { ResponseBody } from '../api/types';

type TestResult = ResponseBody<'/api/v0/scm-connections/{id}/test', 'post'>;
type ProblemCode = NonNullable<TestResult['problem']>['code'];

/**
 * A failed Forgejo test in the UI's own words (the server's English text is never shown). Apart
 * from the lazy Forgejo page: Repositories tests a Forgejo connection too, and must not load the
 * page's module to word the answer.
 */
export function forgejoProblemText(code: ProblemCode): string {
  switch (code) {
    case 'undecryptable':
      return $localize`:@@forgejo.problem.undecryptable:The stored token can no longer be read (the server key changed). Replace the token.`;
    case 'url_not_allowed':
      return $localize`:@@forgejo.problem.urlNotAllowed:The server no longer allows this Forgejo address. Ask the operator to list its host and port in QUALOR_SCM_INTERNAL_HOSTS.`;
    case 'not_public':
      return $localize`:@@forgejo.problem.notPublic:This Forgejo is on an internal address. Ask the operator to list its host and port in QUALOR_SCM_INTERNAL_HOSTS.`;
    case 'unresolved':
      return $localize`:@@forgejo.problem.unresolved:The Forgejo host name could not be found.`;
    case 'timeout':
      return $localize`:@@forgejo.problem.timeout:Forgejo did not answer in time.`;
    case 'unreachable':
      return $localize`:@@forgejo.problem.unreachable:Forgejo could not be reached.`;
    case 'token_refused':
      return $localize`:@@forgejo.problem.tokenRefused:Forgejo refused the token. Check that it is valid and has not expired.`;
    case 'permission_missing':
      return $localize`:@@forgejo.problem.permission:The token lacks a permission in the Forgejo repository. Give its account write access to the repository, and the token the write:repository, write:issue and read:user scopes.`;
    case 'not_found':
      return $localize`:@@forgejo.problem.notFound:The Forgejo repository was not found, or the token cannot see it.`;
    case 'http_error':
      return $localize`:@@forgejo.problem.httpError:Forgejo answered with an error.`;
    case 'bad_answer':
      return $localize`:@@forgejo.problem.badAnswer:Forgejo's answer was not understood. Check the address: it is the web address, not the API root.`;
    default:
      return $localize`:@@forgejo.problem.unknown:The test failed.`;
  }
}

/** A Forgejo test answer as the pages show it: fixed sentences and the names Forgejo gave, as text only. */
export function forgejoTestText(result: TestResult): string {
  if (!result.ok || !result.user) {
    return result.problem
      ? forgejoProblemText(result.problem.code)
      : $localize`:@@forgejo.problem.unknown:The test failed.`;
  }
  return result.project
    ? $localize`:@@forgejo.testOkRepository:Connected as ${result.user.username}:user:; the repository ${result.project.pathWithNamespace}:repository: is reachable.`
    : $localize`:@@forgejo.testOk:Connected as ${result.user.username}:user:.`;
}
