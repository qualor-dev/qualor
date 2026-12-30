import type { IncomingHttpHeaders } from 'node:http';
import type { OutboundFailed } from '../../http/outbound';
import { ScmError } from '../provider';
import { errorBody } from './shapes';

/** Fixed texts of the errors: never Forgejo's own words. */
export const FORGEJO_TEXT = {
  permission:
    'The Forgejo token lacks the permission for this request (HTTP 403); it needs the write:repository, write:issue and read:user scopes and write access to the repository',
  notFound: 'The Forgejo repository or pull request was not found, or the token cannot see it',
  badAnswer: "Forgejo's answer was not understood",
} as const;

/** The methods the client sends. */
export type ForgejoMethod = 'GET' | 'POST' | 'PATCH' | 'DELETE';

/**
 * Forgejo's message (a string) as text, for decisions only, with the token cut out should Forgejo
 * ever echo it.
 */
export function forgejoMessage(body: Buffer, token: string): string | null {
  try {
    const parsed = errorBody.safeParse(JSON.parse(body.toString('utf8')));
    if (!parsed.success || typeof parsed.data.message !== 'string') return null;
    const message = parsed.data.message;
    return (token === '' ? message : message.split(token).join('[token]')).slice(0, 1_000);
  } catch {
    return null;
  }
}

/**
 * A request as a fixed text for the logs ({@link ScmError.request}): the method and the path under
 * `/api/v1` without its query, each value Qualor put in it replaced by its name.
 */
export function forgejoRoute(method: ForgejoMethod, path: string): string {
  const [bare = ''] = path.split('?');
  const route = bare
    .replace(/^\/repos\/[^/]+\/[^/]+/, '/repos/{repo}')
    .replace(/\/(?:[0-9a-f]{64}|[0-9a-f]{40})(?=\/|$)/g, '/{sha}')
    .replace(/\/\d+(?=\/|\.|$)/g, '/{id}');
  return `${method} ${route}`;
}

/** The error for a Forgejo request that got no answer: refused by the outbound rules, or no reply. */
export function transportError(failed: OutboundFailed): ScmError {
  switch (failed.cause) {
    case 'not_public':
      return new ScmError(
        'refused',
        'The Forgejo host resolves to a private, loopback or otherwise non-public address; list it in QUALOR_SCM_INTERNAL_HOSTS',
        { reason: 'not_public' },
      );
    case 'refused_address':
      return new ScmError(
        'refused',
        'The Forgejo host resolves to a link-local, cloud metadata or loopback address',
        { reason: 'not_public' },
      );
    case 'unresolved':
      return new ScmError('transient', 'The Forgejo host could not be resolved', {
        reason: 'unresolved',
      });
    case 'too_large':
      return new ScmError('bad_answer', FORGEJO_TEXT.badAnswer);
    case 'timeout':
    case 'connect_timeout':
      return new ScmError('transient', 'Forgejo did not answer within 10 s', {
        reason: 'timeout',
      });
    default:
      return new ScmError(
        'transient',
        failed.code
          ? `Forgejo could not be reached (${failed.code})`
          : 'Forgejo could not be reached',
        { reason: 'unreachable' },
      );
  }
}

/**
 * The `X-Total-Count` header Forgejo sends with a list, where it sends no `Link` header (a commit's
 * combined status, the reviews, the issue comments): the number of items in all pages; null when it
 * is absent or not a count.
 */
export function totalCount(headers: IncomingHttpHeaders): number | null {
  const value: unknown = headers['x-total-count'];
  if (typeof value !== 'string' || !/^\d{1,9}$/.test(value)) return null;
  return Number(value);
}
