import { bearer, type HttpFn } from '../http';
import { serverHost } from '../server-url';

export const MIN_SERVER_VERSION = '0.16.0';

const PAT = /^qlr_pat_[0-9A-Za-z]{32}$/;

export function patFormatProblem(token: string): string | null {
  if (PAT.test(token)) return null;
  if (token.startsWith('qlr_prj_')) {
    return 'This is a project analysis token. Create a personal access token in Qualor: your account, Tokens.';
  }
  return 'This is not a Qualor personal access token.';
}

export type PatCheck =
  | { ok: true; account: { id: string; label: string }; serverVersion: string }
  | { ok: false; message: string };

export type AccountResult =
  { ok: true; account: { id: string; label: string } } | { ok: false; status: number };

const REFUSED = 'The server refused this token.';

function parts(version: string): [number, number, number] | null {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(version);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function atLeast(version: string, minimum: string): boolean {
  const have = parts(version);
  const need = parts(minimum);
  if (have === null || need === null) return false;
  for (let i = 0; i < 3; i += 1) {
    if (have[i] !== need[i]) return (have[i] ?? 0) > (need[i] ?? 0);
  }
  return true;
}

function field(value: unknown, key: string): unknown {
  return typeof value === 'object' && value !== null
    ? (value as Record<string, unknown>)[key]
    : undefined;
}

/** `GET api/v0/auth/me` with the token: the account it belongs to. The token is only sent as a header. */
export async function fetchAccount(
  serverUrl: string,
  token: string,
  http: HttpFn,
): Promise<AccountResult> {
  const res = await http({
    method: 'GET',
    url: `${serverUrl}/api/v0/auth/me`,
    headers: bearer(token),
  });
  if (res.status !== 200) return { ok: false, status: res.status };
  let body: unknown;
  try {
    body = JSON.parse(res.body);
  } catch {
    return { ok: false, status: 200 };
  }
  const user = field(body, 'user');
  const id = field(user, 'id');
  const username = field(user, 'username');
  const displayName = field(user, 'displayName');
  if (typeof id !== 'string' || typeof username !== 'string') return { ok: false, status: 200 };
  const label = typeof displayName === 'string' && displayName !== '' ? displayName : username;
  return { ok: true, account: { id, label } };
}

/** A transport failure propagates as the HttpError of `http`; everything else is a message. */
export async function validatePersonalToken(
  serverUrl: string,
  token: string,
  http: HttpFn,
): Promise<PatCheck> {
  const host = serverHost(serverUrl);
  const noServer: PatCheck = { ok: false, message: `No Qualor server answered at ${host}.` };
  const res = await http({
    method: 'GET',
    url: `${serverUrl}/api/v0/system/version`,
    headers: bearer(token),
  });
  if (res.status === 401) return { ok: false, message: REFUSED };
  if (res.status !== 200) return noServer;
  let version: unknown;
  try {
    version = field(JSON.parse(res.body), 'version');
  } catch {
    return noServer;
  }
  if (typeof version !== 'string' || parts(version) === null) return noServer;
  if (!atLeast(version, MIN_SERVER_VERSION)) {
    return {
      ok: false,
      message: `Connected mode needs Qualor server 0.16 or later. This server runs ${version}.`,
    };
  }
  const me = await fetchAccount(serverUrl, token, http);
  if (me.ok) return { ok: true, account: me.account, serverVersion: version };
  if (me.status === 401) return { ok: false, message: REFUSED };
  return noServer;
}
