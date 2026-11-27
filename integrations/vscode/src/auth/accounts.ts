import { API_SCOPES } from '../constants';
import { serverHost } from '../server-url';
import type { StoredSession } from './session-store';

/** A `vscode.AuthenticationSession`, without loading `vscode`. */
export interface AccountSession {
  id: string;
  /** Always '': see accountSession. */
  accessToken: '';
  account: { id: string; label: string };
  scopes: readonly string[];
}

/**
 * The Accounts menu entry of a stored session: one per server (the id is the server URL), the
 * server's host in the label. A personal token has no scopes the extension knows of.
 *
 * It carries no token (accessToken ''). VS Code hands a provider's sessions to any extension the
 * user lets use the account; in 0.18 the entry is only for the Accounts menu, and the token goes
 * to the LSP alone, through qualor/setToken.
 */
export function accountSession(s: StoredSession): AccountSession {
  return {
    id: s.serverUrl,
    accessToken: '',
    account: { id: s.account.id, label: `${s.account.label} (${serverHost(s.serverUrl)})` },
    scopes: s.kind === 'oauth' ? [...API_SCOPES] : [],
  };
}

/** A session serves a request when it has every scope asked for; none asked matches all. */
export function hasScopes(session: AccountSession, scopes: readonly string[] | undefined): boolean {
  return (scopes ?? []).every((scope) => session.scopes.includes(scope));
}

export interface SessionChange {
  added: AccountSession[];
  removed: AccountSession[];
  changed: AccountSession[];
}

function same(a: AccountSession, b: AccountSession): boolean {
  return (
    a.id === b.id &&
    a.account.id === b.account.id &&
    a.account.label === b.account.label &&
    a.scopes.join(' ') === b.scopes.join(' ')
  );
}

/** What changed between the session VS Code was last told of and the stored one; null if nothing. */
export function sessionChange(
  before: AccountSession | undefined,
  after: AccountSession | undefined,
): SessionChange | null {
  if (before === undefined) {
    return after === undefined ? null : { added: [after], removed: [], changed: [] };
  }
  if (after === undefined) return { added: [], removed: [before], changed: [] };
  return same(before, after) ? null : { added: [], removed: [], changed: [after] };
}
