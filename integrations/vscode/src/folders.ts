/** One stable key for the spellings of a workspace folder URI. */
export function folderKey(uri: string, platform: NodeJS.Platform): string {
  const m = /^file:(?:\/\/[^/]*)?(\/.*)?$/i.exec(uri);
  if (!m) return uri;
  let p = m[1] ?? '/';
  try {
    p = decodeURIComponent(p);
  } catch {
    // keep the raw path when an escape is malformed
  }
  if (p.length > 1) p = p.replace(/\/+$/, '') || '/';
  return `file://${platform === 'win32' ? p.toLowerCase() : p}`;
}
