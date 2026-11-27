import type { TokenScope } from '../db/schema';
import { forbidden, unauthenticated } from '../http/problem';
import type { ApiScope } from '../oauth/tokens';

/**
 * Contract C1: the only changes `api:write` allows, by route pattern; the AI route allows only the
 * features listed. The user's role still decides on each (route-permissions.ts).
 */
export const API_WRITE_ROUTES: ReadonlyArray<{
  method: 'POST';
  url: string;
  features?: readonly string[];
}> = Object.freeze([
  Object.freeze({ method: 'POST', url: '/api/v0/issues/:id/transition' }),
  Object.freeze({
    method: 'POST',
    url: '/api/v0/issues/:id/ai/:feature',
    features: Object.freeze(['explain', 'fix']),
  }),
]);

const API_PREFIX = '/api/v0/';
const READS = new Set(['GET', 'HEAD']);

/** The route's `:feature` parameter, when it is one string. */
function feature(params: unknown): string | null {
  const value =
    typeof params === 'object' && params !== null
      ? (params as { feature?: unknown }).feature
      : undefined;
  return typeof value === 'string' ? value : null;
}

/**
 * Contract C1: the REST scopes an OAuth bearer with `api:` scopes runs with on this route.
 * `url` is the route's pattern (`request.routeOptions.url`), never the raw request line, so no
 * spelling of a path can reach a route the pattern does not name. Outside /api/v0, or without an
 * `api:` scope, the bearer is no credential (401); a read is `read`; one of API_WRITE_ROUTES with
 * `api:write` is `write`; any other change is 403 INSUFFICIENT_SCOPE.
 */
export function apiBearerScopes(
  apiScopes: readonly ApiScope[],
  request: { method: string; url: string | undefined; params: unknown },
): TokenScope[] {
  const { method, url, params } = request;
  if (apiScopes.length === 0 || url === undefined || !url.startsWith(API_PREFIX)) {
    throw unauthenticated();
  }
  if (READS.has(method)) return ['read'];
  const writes = apiScopes.includes('api:write');
  if (!writes) throw forbidden('INSUFFICIENT_SCOPE', 'This app was allowed to read only');
  const asked = feature(params);
  const allowed = API_WRITE_ROUTES.some(
    (route) =>
      route.method === method &&
      route.url === url &&
      (route.features === undefined || (asked !== null && route.features.includes(asked))),
  );
  if (!allowed) {
    throw forbidden(
      'INSUFFICIENT_SCOPE',
      'This app may only change issue statuses and use the AI assistant',
    );
  }
  return ['write'];
}
