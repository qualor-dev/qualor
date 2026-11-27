import { describe, expect, it } from 'vitest';
import { accountSession, hasScopes, sessionChange } from './accounts';
import type { StoredSession } from './session-store';

const URL_A = 'https://q.example.com';

function stored(over: Partial<StoredSession> = {}): StoredSession {
  return {
    serverUrl: URL_A,
    kind: 'oauth',
    accessToken: `qlr_oat_${'1'.repeat(32)}`,
    refreshToken: `qlr_ort_${'1'.repeat(32)}`,
    expiresAt: 1,
    clientId: 'cid',
    issuer: URL_A,
    tokenEndpoint: `${URL_A}/oauth/token`,
    revocationEndpoint: `${URL_A}/oauth/revoke`,
    account: { id: 'u1', label: 'Ada' },
    createdAt: 1,
    ...over,
  };
}

describe('accountSession', () => {
  it('names the server in the label and gives an OAuth session the API scopes', () => {
    expect(accountSession(stored())).toEqual({
      id: URL_A,
      accessToken: `qlr_oat_${'1'.repeat(32)}`,
      account: { id: 'u1', label: 'Ada (q.example.com)' },
      scopes: ['api:read', 'api:write'],
    });
  });

  it('gives a personal token no scopes, and keeps the port in the label', () => {
    const s = accountSession(
      stored({
        serverUrl: 'http://127.0.0.1:9000',
        kind: 'pat',
        account: { id: 'u2', label: 'grace' },
      }),
    );
    expect(s.account.label).toBe('grace (127.0.0.1:9000)');
    expect(s.scopes).toEqual([]);
  });
});

describe('hasScopes', () => {
  it('matches every session when no scope is asked for', () => {
    expect(hasScopes(accountSession(stored({ kind: 'pat' })), [])).toBe(true);
    expect(hasScopes(accountSession(stored({ kind: 'pat' })), undefined)).toBe(true);
  });

  it('matches a session that has every scope asked for', () => {
    expect(hasScopes(accountSession(stored()), ['api:read'])).toBe(true);
    expect(hasScopes(accountSession(stored()), ['api:read', 'mcp:read'])).toBe(false);
    expect(hasScopes(accountSession(stored({ kind: 'pat' })), ['api:read'])).toBe(false);
  });
});

describe('sessionChange', () => {
  const a = accountSession(stored());

  it('reports a new session as added and a deleted one as removed', () => {
    expect(sessionChange(undefined, a)).toEqual({ added: [a], removed: [], changed: [] });
    expect(sessionChange(a, undefined)).toEqual({ added: [], removed: [a], changed: [] });
  });

  it('reports a refreshed token or another account as changed', () => {
    const refreshed = accountSession(stored({ accessToken: `qlr_oat_${'2'.repeat(32)}` }));
    expect(sessionChange(a, refreshed)).toEqual({ added: [], removed: [], changed: [refreshed] });
    const other = accountSession(stored({ account: { id: 'u9', label: 'Bea' } }));
    expect(sessionChange(a, other)).toEqual({ added: [], removed: [], changed: [other] });
  });

  it('reports nothing when nothing changed', () => {
    expect(sessionChange(a, accountSession(stored()))).toBeNull();
    expect(sessionChange(undefined, undefined)).toBeNull();
  });
});
