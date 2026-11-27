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
 * Spec §6 step 1: a missing scope is `mcp:read`; write brings read; an unknown scope is null, and
 * so are both families asked together (one request, one resource). `mixed` lifts the last rule: a
 * refresh may echo the scope of a grant that holds both families.
 */
export function parseScopes(
  raw: string | null,
  options: { mixed?: boolean } = {},
): OAuthScope[] | null {
  if (raw === null || raw.trim() === '') return ['mcp:read'];
  const asked = raw.trim().split(/ +/);
  const known = asked.filter((s): s is OAuthScope =>
    (OAUTH_SCOPES as readonly string[]).includes(s),
  );
  if (known.length !== asked.length) return null;
  const scopes = normaliseScopes(known);
  if (!options.mixed && scopeFamily(scopes) === null) return null;
  return scopes;
}

export const resourceFor = (family: ScopeFamily, urls: Resources): string =>
  family === 'mcp' ? urls.resource : urls.apiResource;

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
