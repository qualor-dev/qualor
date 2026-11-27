/** The server's limit for a transition comment (server/src/routes/issues.ts). */
export const COMMENT_MAX = 2_000;

/** Why `text` cannot be sent as a comment, or null. */
export function commentProblem(text: string): string | null {
  const trimmed = text.trim();
  if (trimmed === '') return 'A comment is required.';
  if (trimmed.length > COMMENT_MAX) return 'At most 2,000 characters.';
  return null;
}
