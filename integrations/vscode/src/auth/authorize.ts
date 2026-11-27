import { API_SCOPES } from '../constants';
import { apiResource, type AuthServerMetadata } from './metadata';

/** The authorization request URL; spaces are `%20`, never `+`. */
export function authorizeUrl(p: {
  metadata: AuthServerMetadata;
  clientId: string;
  redirectUri: string;
  state: string;
  challenge: string;
}): string {
  const pairs: [string, string][] = [
    ['response_type', 'code'],
    ['client_id', p.clientId],
    ['redirect_uri', p.redirectUri],
    ['scope', API_SCOPES.join(' ')],
    ['state', p.state],
    ['code_challenge', p.challenge],
    ['code_challenge_method', 'S256'],
    ['resource', apiResource(p.metadata.issuer)],
  ];
  const query = pairs
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');
  const base = p.metadata.authorizationEndpoint;
  return `${base}${base.includes('?') ? '&' : '?'}${query}`;
}

export interface PendingSignIn {
  serverUrl: string;
  issuer: string;
  state: string;
  verifier: string;
  clientId: string;
  redirectUri: string;
}

export type SignInAnswer = { code: string } | { error: string };

/** The server's PENDING_TTL_SECONDS. */
export const PENDING_TTL_MS = 600_000;

const MAX_DESCRIPTION = 300;
const TIMED_OUT = 'The sign-in timed out. Try again.';

interface Entry {
  pending: PendingSignIn;
  startedAt: number;
  resolve: (answer: SignInAnswer) => void;
  reject: (err: Error) => void;
}

function abortError(): Error {
  return new DOMException('The sign-in was cancelled.', 'AbortError');
}

/** Drops control characters and caps the length of text that came from the server. */
function clean(text: string): string {
  let out = '';
  for (const ch of text) {
    const c = ch.charCodeAt(0);
    if (c >= 0x20 && c !== 0x7f && !(c >= 0x80 && c <= 0x9f)) out += ch;
  }
  return out.slice(0, MAX_DESCRIPTION);
}

export class PendingSignIns {
  private readonly byState = new Map<string, Entry>();
  private readonly byServer = new Map<string, Entry>();

  constructor(private readonly now: () => number) {}

  /** One waiting sign-in per server: a new one replaces it (the old promise rejects with AbortError). */
  start(p: PendingSignIn, signal: AbortSignal): Promise<SignInAnswer> {
    this.byServer.get(p.serverUrl)?.reject(abortError());
    return new Promise<SignInAnswer>((resolve, reject) => {
      if (signal.aborted) {
        reject(abortError());
        return;
      }
      let settled = false;
      const onAbort = () => entry.reject(abortError());
      const timer = setTimeout(() => entry.reject(new Error(TIMED_OUT)), PENDING_TTL_MS);
      const settle = () => {
        if (settled) return false;
        settled = true;
        clearTimeout(timer);
        signal.removeEventListener('abort', onAbort);
        if (this.byState.get(p.state) === entry) this.byState.delete(p.state);
        if (this.byServer.get(p.serverUrl) === entry) this.byServer.delete(p.serverUrl);
        return true;
      };
      const entry: Entry = {
        pending: p,
        startedAt: this.now(),
        resolve: (answer) => {
          if (settle()) resolve(answer);
        },
        reject: (err) => {
          if (settle()) reject(err);
        },
      };
      signal.addEventListener('abort', onAbort);
      this.byState.set(p.state, entry);
      this.byServer.set(p.serverUrl, entry);
    });
  }

  /** Called with the callback URI's query string. Never throws. */
  deliver(
    query: string,
  ):
    | { result: 'delivered' }
    | { result: 'ignored'; reason: 'no-state' | 'unknown-state' | 'expired' } {
    try {
      const params = new URLSearchParams(query.startsWith('?') ? query.slice(1) : query);
      const state = params.get('state');
      if (state === null || state === '') return { result: 'ignored', reason: 'no-state' };
      const entry = this.byState.get(state);
      if (!entry) return { result: 'ignored', reason: 'unknown-state' };
      if (this.now() - entry.startedAt > PENDING_TTL_MS) {
        entry.reject(new Error(TIMED_OUT));
        return { result: 'ignored', reason: 'expired' };
      }
      if (params.get('iss') !== entry.pending.issuer) {
        entry.resolve({ error: 'The answer came from another server.' });
        return { result: 'delivered' };
      }
      const error = params.get('error');
      const code = params.get('code');
      if (error !== null) {
        const description = clean(params.get('error_description') ?? '');
        entry.resolve({
          error:
            description === '' ? `The server refused the sign-in (${clean(error)}).` : description,
        });
      } else if (code !== null && code !== '') {
        entry.resolve({ code });
      } else {
        entry.resolve({ error: 'The server answered without a code.' });
      }
      return { result: 'delivered' };
    } catch {
      return { result: 'ignored', reason: 'no-state' };
    }
  }
}
