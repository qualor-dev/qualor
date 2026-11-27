import type { HttpFn } from '../http';
import type { StoredDcrClient } from './client-choice';
import type { AuthServerMetadata } from './metadata';

const NOT_ALLOWED = 'This server does not allow editors to register.';

/** The client document minus `client_id`, with only this editor's redirect URI. */
export function registrationBody(redirectUri: string): Record<string, unknown> {
  return {
    client_name: 'Qualor for VS Code',
    client_uri: 'https://qualor.dev/docs/vscode',
    redirect_uris: [redirectUri],
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    token_endpoint_auth_method: 'none',
    scope: 'api:read api:write',
  };
}

export async function registerClient(
  metadata: AuthServerMetadata,
  redirectUri: string,
  http: HttpFn,
): Promise<{ ok: true; client: StoredDcrClient } | { ok: false; message: string }> {
  if (metadata.registrationEndpoint === null) return { ok: false, message: NOT_ALLOWED };
  const res = await http({
    method: 'POST',
    url: metadata.registrationEndpoint,
    json: registrationBody(redirectUri),
  });
  if (res.status === 403) return { ok: false, message: NOT_ALLOWED };
  if (res.status === 429) {
    return { ok: false, message: 'The server limits registrations. Try again in an hour.' };
  }
  if (res.status === 201) {
    let id: unknown;
    try {
      id = (JSON.parse(res.body) as { client_id?: unknown }).client_id;
    } catch {
      id = undefined;
    }
    if (typeof id === 'string' && id !== '') {
      return { ok: true, client: { clientId: id, redirectUri } };
    }
    return { ok: false, message: 'The server answered the registration without a client id.' };
  }
  if (res.status === 400) {
    return { ok: false, message: "The server did not accept this editor's redirect address." };
  }
  return { ok: false, message: `The server could not register the editor (HTTP ${res.status}).` };
}
