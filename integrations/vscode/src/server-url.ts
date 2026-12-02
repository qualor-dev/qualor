import { trimTrailingSlashes } from './trim-slashes';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]', 'localhost']);

/** The server's own rule for addresses it talks to: https anywhere, plain http only to loopback. */
export function isLoopbackHttp(url: URL): boolean {
  return url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname);
}

/**
 * Trimmed; https, or http to loopback only; no user info, query or fragment; lower-case scheme and
 * host; default port dropped; trailing slashes removed; path kept. '' or invalid gives null.
 */
export function normalizeServerUrl(input: string): string | null {
  const text = input.trim();
  if (text === '' || text.includes('#') || text.includes('?')) return null;
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' && !isLoopbackHttp(url)) return null;
  if (url.username !== '' || url.password !== '' || url.hostname === '') return null;
  if (url.search !== '' || url.hash !== '') return null;
  const path = trimTrailingSlashes(url.pathname);
  return `${url.origin}${path}`;
}

/** RFC 8414 §3.1: the sign-in metadata address, the well-known path before the server's path. */
export function authServerMetadataUrl(serverUrl: string): string {
  const url = new URL(serverUrl);
  const path = trimTrailingSlashes(url.pathname);
  return `${url.origin}/.well-known/oauth-authorization-server${path}`;
}

export function serverOrigin(url: string): string {
  return new URL(url).origin;
}

/** host[:port], for messages. */
export function serverHost(url: string): string {
  return new URL(url).host;
}
