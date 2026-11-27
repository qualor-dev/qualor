import { SECRET_KEYS } from '../constants';
import { serverOrigin } from '../server-url';
import { CIMD_REDIRECT_URIS, cimdClientId } from './install-id';
import type { AuthServerMetadata } from './metadata';
import type { SecretStore } from './secret-store';

export interface StoredDcrClient {
  clientId: string;
  redirectUri: string;
}

export type ClientChoice =
  | { kind: 'cimd'; clientId: string }
  | { kind: 'dcr'; clientId: string }
  | { kind: 'register' }
  | { kind: 'token'; reason: string };

export function chooseClient(input: {
  metadata: AuthServerMetadata;
  redirectUri: string;
  installId: string;
  storedDcr: StoredDcrClient | null;
  preferDcr: boolean;
  appName: string;
}): ClientChoice {
  const { metadata, redirectUri, storedDcr } = input;
  if (storedDcr !== null && storedDcr.redirectUri === redirectUri) {
    return { kind: 'dcr', clientId: storedDcr.clientId };
  }
  if (input.preferDcr && metadata.registrationEndpoint !== null) return { kind: 'register' };
  if (metadata.cimdSupported && CIMD_REDIRECT_URIS.includes(redirectUri)) {
    return { kind: 'cimd', clientId: cimdClientId(input.installId) };
  }
  if (metadata.registrationEndpoint !== null) return { kind: 'register' };
  return {
    kind: 'token',
    reason: `${input.appName} cannot use browser sign-in with this server.`,
  };
}

export async function readStoredDcr(
  store: SecretStore,
  serverUrl: string,
): Promise<StoredDcrClient | null> {
  const raw = await store.get(SECRET_KEYS.dcr(serverOrigin(serverUrl)));
  if (raw === undefined) return null;
  try {
    const value: unknown = JSON.parse(raw);
    if (typeof value !== 'object' || value === null) return null;
    const { clientId, redirectUri } = value as Record<string, unknown>;
    if (typeof clientId !== 'string' || typeof redirectUri !== 'string') return null;
    return { clientId, redirectUri };
  } catch {
    return null;
  }
}

export async function writeStoredDcr(
  store: SecretStore,
  serverUrl: string,
  client: StoredDcrClient,
): Promise<void> {
  const value: StoredDcrClient = { clientId: client.clientId, redirectUri: client.redirectUri };
  await store.store(SECRET_KEYS.dcr(serverOrigin(serverUrl)), JSON.stringify(value));
}
