import type { HttpFn } from '../http';
import type { SessionStore } from './session-store';
import { revokeRefreshToken } from './token-endpoint';

/**
 * Deletes the stored session. An OAuth session's refresh token is revoked first, best effort: an
 * unreachable server never keeps the user signed in. The install id and a DCR registration stay.
 */
export async function signOut(
  serverUrl: string,
  deps: { sessions: SessionStore; http: (serverUrl: string) => HttpFn },
): Promise<{ removed: boolean; revoked: boolean; kind: 'oauth' | 'pat' | null }> {
  const session = await deps.sessions.read(serverUrl);
  if (session === null) return { removed: false, revoked: false, kind: null };
  let revoked = false;
  if (
    session.kind === 'oauth' &&
    session.refreshToken !== null &&
    session.revocationEndpoint !== null &&
    session.clientId !== null
  ) {
    revoked = await revokeRefreshToken(
      {
        revocationEndpoint: session.revocationEndpoint,
        clientId: session.clientId,
        refreshToken: session.refreshToken,
      },
      deps.http(serverUrl),
    );
  }
  await deps.sessions.remove(serverUrl);
  return { removed: true, revoked, kind: session.kind };
}
