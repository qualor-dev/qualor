import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { RouteDeps } from '../app';
import { INTERNAL_HEADER, type InternalCalls } from '../mcp/internal';
import { ProblemError, unauthenticated } from '../http/problem';
import { isDemoUser } from './demo';
import { apiBearerScopes } from './oauth-api';
import {
  resolveRequestPrincipal,
  resolveToken,
  type Principal,
  type UserPrincipal,
} from './principal';
import { csrfTokenFor, isSsoSession, safeEqual, SESSION_COOKIE } from './sessions';

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
/**
 * Ruling R7: a user who must change their password may do only that, on a session their password
 * made or with a personal token. An SSO session was not made with that password: it is not held
 * up, and the flag stays for their next password sign-in.
 */
/** The one change the demo account may make: signing out. */
const ALLOWED_TO_DEMO = new Set(['/api/v0/auth/logout']);
const ALLOWED_BEFORE_PASSWORD_CHANGE = new Set([
  '/api/v0/auth/me',
  '/api/v0/auth/me/password',
  '/api/v0/auth/logout',
]);

async function resolveApiKeyOrBearer(
  request: FastifyRequest,
  deps: RouteDeps,
): Promise<Principal | null> {
  const rawApiKey = request.headers['x-api-key'];
  if (rawApiKey !== undefined) {
    return typeof rawApiKey === 'string' && rawApiKey.trim() !== ''
      ? resolveToken(deps.db, rawApiKey.trim())
      : null;
  }
  if (request.headers.authorization !== undefined) {
    return resolveRequestPrincipal(deps.db, request.headers.authorization, undefined);
  }
  return null;
}

async function resolveAuthenticatedPrincipal(
  request: FastifyRequest,
  deps: RouteDeps,
  internalCalls: InternalCalls,
): Promise<Principal> {
  // Ruling R4: the header is guarded by its one-time key alone, as before. An OAuth bearer gets
  // here only through resolveRequestPrincipal, with an `api:` scope, and runs with the REST
  // scopes apiBearerScopes gives this route (contract C1).
  const internal = request.headers[INTERNAL_HEADER];
  let resolved: Principal | null;
  if (internal !== undefined) {
    /** A repeated header is no key at all. */
    resolved = typeof internal === 'string' ? internalCalls.take(internal) : null;
  } else if (request.routeOptions.config.allowApiKeyHeader === true) {
    resolved = await resolveApiKeyOrBearer(request, deps);
  } else {
    resolved = await resolveRequestPrincipal(
      deps.db,
      request.headers.authorization,
      request.cookies[SESSION_COOKIE],
    );
  }
  if (!resolved) throw unauthenticated();
  if (resolved.kind === 'oauth' && resolved.audience === 'api') {
    return {
      ...resolved,
      scopes: apiBearerScopes(resolved.apiScopes, {
        method: request.method,
        url: request.routeOptions.url,
        params: request.params,
      }),
    };
  }
  return resolved;
}

function enforceSessionCsrf(
  request: FastifyRequest,
  principal: Principal,
  secretKey: string,
): void {
  if (principal.kind !== 'session' || !MUTATING.has(request.method)) return;
  const header = request.headers['x-qualor-csrf'];
  const expected = csrfTokenFor(secretKey, principal.sessionSecret);
  if (typeof header !== 'string' || !safeEqual(header, expected)) {
    throw new ProblemError(403, 'CSRF_FAILED', 'Missing or invalid X-Qualor-CSRF header');
  }
}

function enforceUserRestrictions(
  request: FastifyRequest,
  principal: Principal,
  config: RouteDeps['config'],
): void {
  if (principal.kind === 'project' || principal.kind === 'organization') return;
  const routeUrl = request.routeOptions.url ?? '';
  if (
    MUTATING.has(request.method) &&
    isDemoUser(config.demoUser, principal.user) &&
    !ALLOWED_TO_DEMO.has(routeUrl)
  ) {
    throw new ProblemError(403, 'DEMO_READ_ONLY', 'The demo is read-only');
  }
  if (
    passwordChangeRequired(principal, config.secretKey) &&
    !ALLOWED_BEFORE_PASSWORD_CHANGE.has(routeUrl)
  ) {
    throw new ProblemError(
      403,
      'PASSWORD_CHANGE_REQUIRED',
      'Change your password before doing anything else',
    );
  }
}

/**
 * Global onRequest hook (ruling R14): unknown routes fall through to the 404 handler, `config:
 * { public: true }` routes skip authentication entirely, everything else needs a valid principal
 * (401 before the body is parsed), an OAuth bearer one of the changes its `api:` scopes allow
 * (403 INSUFFICIENT_SCOPE), then cookie-authenticated mutations need a matching
 * X-Qualor-CSRF header (403), then users flagged `passwordChangeRequired` may only reach the
 * handful of routes that let them change it (403), unless an SSO sign-in made the session. The
 * demo account (QUALOR_DEMO_USER) may change nothing but sign out (403), whatever its role.
 */
export function installAuthentication(
  app: FastifyInstance,
  deps: RouteDeps,
  internalCalls: InternalCalls,
): void {
  app.decorateRequest('principal', null);
  app.addHook('onRequest', async (request) => {
    if (request.is404 || request.routeOptions.config.public === true) return;
    const principal = await resolveAuthenticatedPrincipal(request, deps, internalCalls);
    request.principal = principal;
    enforceSessionCsrf(request, principal, deps.config.secretKey);
    enforceUserRestrictions(request, principal, deps.config);
  });
}

/** Ruling R7 for this request: the user's flag, unless an SSO sign-in made the session. */
export function passwordChangeRequired(principal: UserPrincipal, secretKey: string): boolean {
  if (!principal.user.passwordChangeRequired) return false;
  return !(principal.kind === 'session' && isSsoSession(secretKey, principal.sessionSecret));
}
