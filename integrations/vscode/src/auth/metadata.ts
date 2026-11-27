import { API_SCOPES } from '../constants';
import type { HttpFn } from '../http';
import { normalizeServerUrl, serverHost } from '../server-url';

export interface AuthServerMetadata {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  revocationEndpoint: string;
  registrationEndpoint: string | null;
  cimdSupported: boolean;
}

export type MetadataResult =
  | { ok: true; metadata: AuthServerMetadata }
  | {
      ok: false;
      reason: 'oauth-off' | 'no-api-scopes' | 'issuer-mismatch' | 'foreign-endpoint' | 'invalid';
      message: string;
    };

type Failure = Extract<MetadataResult, { ok: false }>;

const fail = (reason: Failure['reason'], message: string): Failure => ({
  ok: false,
  reason,
  message,
});

/** RFC 8414: the well-known path goes between the host and the issuer path. */
export function metadataUrl(serverUrl: string): string {
  const url = new URL(serverUrl);
  const path = url.pathname.replace(/\/+$/, '');
  return `${url.origin}/.well-known/oauth-authorization-server${path}`;
}

/** E6: the `resource` of the REST API, `${issuer}/api`. */
export function apiResource(issuer: string): string {
  return `${issuer.replace(/\/+$/, '')}/api`;
}

function originOf(value: string): string | null {
  try {
    return new URL(value).origin;
  } catch {
    return null;
  }
}

function hostOf(value: string): string {
  try {
    return new URL(value).host;
  } catch {
    return 'an invalid address';
  }
}

const REQUIRED = ['authorization_endpoint', 'token_endpoint', 'revocation_endpoint'] as const;

/** The four checks of E4, in order; the first failure is the result. Messages name hosts only. */
export async function fetchMetadata(serverUrl: string, http: HttpFn): Promise<MetadataResult> {
  const host = serverHost(serverUrl);
  const res = await http({
    method: 'GET',
    url: metadataUrl(serverUrl),
    headers: { accept: 'application/json' },
  });
  if (res.status === 404) return fail('oauth-off', `${host} does not offer browser sign-in.`);
  if (res.status !== 200) {
    return fail('invalid', `${host} answered HTTP ${res.status} for its sign-in metadata.`);
  }
  let doc: unknown;
  try {
    doc = JSON.parse(res.body);
  } catch {
    return fail('invalid', `${host} sent sign-in details that cannot be read.`);
  }
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) {
    return fail('invalid', `${host} sent sign-in details that cannot be read.`);
  }
  const m = doc as Record<string, unknown>;

  if (typeof m.issuer !== 'string') {
    return fail('invalid', `${host} sent sign-in details without an issuer.`);
  }
  const issuer = normalizeServerUrl(m.issuer);
  if (issuer === null || issuer !== normalizeServerUrl(serverUrl)) {
    return fail('issuer-mismatch', `${host} names ${hostOf(m.issuer)} as its sign-in issuer.`);
  }

  const scopes: unknown[] = Array.isArray(m.scopes_supported) ? m.scopes_supported : [];
  if (!API_SCOPES.every((scope) => scopes.includes(scope))) {
    return fail('no-api-scopes', `${host} does not offer sign-in for this extension yet.`);
  }

  const origin = new URL(issuer).origin;
  const read = (key: string, required: boolean): string | null | Failure => {
    const value = m[key];
    if (value === undefined || value === null) {
      return required ? fail('invalid', `${host} sent sign-in details without a ${key}.`) : null;
    }
    if (typeof value !== 'string' || originOf(value) === null) {
      return fail('invalid', `${host} sent sign-in details with an invalid ${key}.`);
    }
    if (originOf(value) !== origin) {
      return fail('foreign-endpoint', `${host} points sign-in at ${hostOf(value)}.`);
    }
    return value;
  };

  const found = {} as Record<(typeof REQUIRED)[number], string>;
  for (const key of REQUIRED) {
    const value = read(key, true);
    if (typeof value === 'object' && value !== null) return value;
    found[key] = value as string;
  }
  const registration = read('registration_endpoint', false);
  if (typeof registration === 'object' && registration !== null) return registration;

  return {
    ok: true,
    metadata: {
      issuer,
      authorizationEndpoint: found.authorization_endpoint,
      tokenEndpoint: found.token_endpoint,
      revocationEndpoint: found.revocation_endpoint,
      registrationEndpoint: registration,
      cimdSupported: m.client_id_metadata_document_supported === true,
    },
  };
}
