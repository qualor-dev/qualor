const MAX = 64;

const isEdge = (char: string | undefined): boolean => char === '.' || char === '-';

/**
 * `text` without the `.` and `-` at its start, or at its end. Done by index: the regexes for
 * this (`/[.-]+$/`) backtrack quadratically on a long run of them in a claim an IdP sends.
 */
function trimStart(text: string): string {
  let start = 0;
  while (start < text.length && isEdge(text[start])) start += 1;
  return text.slice(start);
}

function trimEnd(text: string): string {
  let end = text.length;
  while (end > 0 && isEdge(text[end - 1])) end -= 1;
  return text.slice(0, end);
}

/**
 * sso-scim.md §8.4: a Qualor username from the IdP's claims (the `username` claim, else the
 * email's local part, else `user`), reduced to USERNAME_PATTERN. Only the base: it is never
 * matched against existing users, and a taken name gets `withSuffix`.
 */
export function deriveUsername(claims: { username: string | null; email: string | null }): string {
  // An empty or blank claim counts as absent (an IdP sending preferred_username: "").
  const given = (value: string | null) => (value !== null && value.trim() !== '' ? value : null);
  const email = given(claims.email);
  const raw = given(claims.username) ?? (email ? (email.split('@', 1)[0] ?? '') : '');
  const collapsed = raw.replace(/[^A-Za-z0-9._-]/g, '-').replace(/-+/g, '-');
  const cleaned = trimEnd(trimStart(collapsed).slice(0, MAX));
  return cleaned.length > 0 ? cleaned : 'user';
}

/** `base-n`, the base cut so the whole stays within 64 characters, then trimmed of `.` and `-`. */
export function withSuffix(base: string, n: number): string {
  const suffix = `-${n}`;
  const cut = trimEnd(base.slice(0, MAX - suffix.length));
  return (cut.length > 0 ? cut : 'user') + suffix;
}
