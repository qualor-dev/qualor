import {
  API_SCOPES,
  MCP_SCOPES,
  OAUTH_SCOPES,
  type ApiScope,
  type McpScope,
  type OAuthScope,
} from './tokens';
import type { McpUrls } from './urls';

export type ScopeFamily = 'mcp' | 'api';
type Resources = Pick<McpUrls, 'resource' | 'apiResource'>;

export const isMcpScope = (s: string): s is McpScope =>
  (MCP_SCOPES as readonly string[]).includes(s);
export const isApiScope = (s: string): s is ApiScope =>
  (API_SCOPES as readonly string[]).includes(s);

/** Write brings its family's read; deduplicated, in OAUTH_SCOPES order. */
export function normaliseScopes(scopes: readonly OAuthScope[]): OAuthScope[] {
  const has = new Set<OAuthScope>(scopes);
  if (has.has('mcp:write')) has.add('mcp:read');
  if (has.has('api:write')) has.add('api:read');
  return OAUTH_SCOPES.filter((s) => has.has(s));
}

/** Null when the list is empty or holds both families. */
export function scopeFamily(scopes: readonly OAuthScope[]): ScopeFamily | null {
  const mcp = scopes.some(isMcpScope);
  const api = scopes.some(isApiScope);
  if (mcp === api) return null;
  return mcp ? 'mcp' : 'api';
}

/**
 * The scopes a `scope` parameter names, write bringing read; `[]` for a blank list, null when one
 * is unknown. Both families may appear: an authorization request is narrowed to one
 * (authorizationScopes), and a refresh may echo the scope of a grant that holds both.
 */
export function parseScopes(raw: string): OAuthScope[] | null {
  const asked = raw.split(' ').filter((s) => s !== '');
  const known = asked.filter((s): s is OAuthScope =>
    (OAUTH_SCOPES as readonly string[]).includes(s),
  );
  if (known.length !== asked.length) return null;
  return normaliseScopes(known);
}

export const resourceFor = (family: ScopeFamily, urls: Resources): string =>
  family === 'mcp' ? urls.resource : urls.apiResource;

/** The family whose resource this is; null for any other address. */
function familyOf(resource: string, urls: Resources): ScopeFamily | null {
  if (resource === urls.resource) return 'mcp';
  return resource === urls.apiResource ? 'api' : null;
}

const READ_SCOPE: Record<ScopeFamily, OAuthScope> = { mcp: 'mcp:read', api: 'api:read' };
const IN_FAMILY: Record<ScopeFamily, (s: OAuthScope) => boolean> = {
  mcp: isMcpScope,
  api: isApiScope,
};

export type AuthorizationScopes =
  | { ok: true; scopes: OAuthScope[]; resource: string }
  | { ok: false; error: 'invalid_scope' | 'invalid_target'; description: string };

/**
 * Spec §6 step 1, contract C1: one request, one resource, one scope family. The family is the
 * resource's (`resource` given), else that of a one-family scope, else `mcp` (an MCP client that
 * asks for every scope in the metadata). RFC 6749 §3.3 allows issuing fewer scopes than asked, so
 * scopes of the other family are dropped, and the pending request stores only what is left. A
 * missing scope is the family's read; an unknown one is `invalid_scope`; another resource, or
 * scopes of only the other family, `invalid_target`.
 */
export function authorizationScopes(
  rawScope: string | null,
  rawResource: string | null,
  urls: Resources,
): AuthorizationScopes {
  const asked = rawScope === null ? [] : parseScopes(rawScope);
  if (!asked) {
    return {
      ok: false,
      error: 'invalid_scope',
      description: 'Ask for mcp:read and mcp:write, or for api:read and api:write',
    };
  }
  const named = rawResource === null ? null : familyOf(rawResource, urls);
  if (rawResource !== null && !named) {
    return {
      ok: false,
      error: 'invalid_target',
      description: `The resource is ${urls.resource} or ${urls.apiResource}`,
    };
  }
  const family = named ?? scopeFamily(asked) ?? 'mcp';
  const scopes = asked.length === 0 ? [READ_SCOPE[family]] : asked.filter(IN_FAMILY[family]);
  if (scopes.length === 0) {
    const other = family === 'mcp' ? 'api' : 'mcp';
    return {
      ok: false,
      error: 'invalid_target',
      description: `The resource for these scopes is ${resourceFor(other, urls)}`,
    };
  }
  return { ok: true, scopes, resource: resourceFor(family, urls) };
}

/** The MCP resource with an `mcp:` scope granted, or the API resource with an `api:` scope. */
export function resourceAllowed(
  resource: string,
  granted: readonly OAuthScope[],
  urls: Resources,
): boolean {
  return (
    (resource === urls.resource && granted.some(isMcpScope)) ||
    (resource === urls.apiResource && granted.some(isApiScope))
  );
}
