import { trimTrailingSlashes } from './trim-slashes';

/** One stable key for the spellings of a workspace folder URI. */
export function folderKey(uri: string, platform: NodeJS.Platform): string {
  const m = /^file:(?:\/\/([^/]*))?(\/.*)?$/i.exec(uri);
  if (!m) return uri;
  const host = (m[1] ?? '').toLowerCase();
  let p = m[2] ?? '/';
  try {
    p = decodeURIComponent(p);
  } catch {
    // keep the raw path when an escape is malformed
  }
  if (p.length > 1) p = trimTrailingSlashes(p) || '/';
  return `file://${host}${platform === 'win32' ? p.toLowerCase() : p}`;
}
