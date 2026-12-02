/**
 * Trailing separators removed with a scan from the end. `value.replace(/\/+$/, '')` retries from
 * every slash of a long run, so a run of tens of thousands of slashes (a server's issuer, a
 * setting) takes quadratic time; this takes one pass.
 */
function trimEndOf(value: string, separators: ReadonlySet<number>): string {
  let end = value.length;
  while (end > 0 && separators.has(value.charCodeAt(end - 1))) end--;
  return value.slice(0, end);
}

const SLASH = new Set([0x2f]);
const SLASH_OR_BACKSLASH = new Set([0x2f, 0x5c]);

/** `value` without its trailing `/`s. */
export function trimTrailingSlashes(value: string): string {
  return trimEndOf(value, SLASH);
}

/** `value` without its trailing `/`s and `\`s (a path of either platform). */
export function trimTrailingSeparators(value: string): string {
  return trimEndOf(value, SLASH_OR_BACKSLASH);
}
