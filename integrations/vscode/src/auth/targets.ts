import type { EffectiveServer } from '../settings/settings';

export interface ServerChoice {
  url: string;
  needsConfirmation: boolean;
}

export type SignInTarget =
  | { kind: 'server'; server: ServerChoice }
  | { kind: 'pick'; servers: ServerChoice[] }
  | { kind: 'ask' }
  | { kind: 'problem'; message: string };

/**
 * The server qualor.signIn signs in to: the active folder's effective server. Without an active
 * folder (several folders, no editor in one), every folder's: one is taken, several are offered.
 * With none it asks for the address, unless a folder's address is invalid (asking would not fix it).
 */
export function signInTarget(
  active: EffectiveServer | undefined,
  folders: readonly EffectiveServer[],
): SignInTarget {
  const scope = active === undefined ? folders : [active];
  const servers: ServerChoice[] = [];
  for (const server of scope) {
    if (server.url === null || servers.some((s) => s.url === server.url)) continue;
    servers.push({ url: server.url, needsConfirmation: server.needsConfirmation });
  }
  const [first] = servers;
  if (first !== undefined) {
    return servers.length === 1 ? { kind: 'server', server: first } : { kind: 'pick', servers };
  }
  const problem = scope.find((server) => server.problem !== null)?.problem ?? null;
  return problem === null ? { kind: 'ask' } : { kind: 'problem', message: problem };
}

export type SignOutTarget =
  { kind: 'server'; url: string } | { kind: 'pick'; urls: string[] } | { kind: 'none' };

/** qualor.signOut: the active folder's server when it is signed in, else the signed-in servers. */
export function signOutTarget(active: string | null, signedIn: readonly string[]): SignOutTarget {
  if (active !== null && signedIn.includes(active)) return { kind: 'server', url: active };
  const [only] = signedIn;
  if (only === undefined) return { kind: 'none' };
  return signedIn.length === 1
    ? { kind: 'server', url: only }
    : { kind: 'pick', urls: [...signedIn] };
}
