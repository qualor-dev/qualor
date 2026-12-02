/**
 * Trims a run of one character off the end (or both ends) of a string in one pass. The regex
 * form (`/\/+$/`) restarts its scan at every character of a long run that does not end the
 * string, which takes quadratic time on input such as `'a' + '/'.repeat(n) + 'b'`.
 */
export function trimEndChar(text: string, char: string): string {
  let end = text.length;
  while (end > 0 && text[end - 1] === char) end -= 1;
  return end === text.length ? text : text.slice(0, end);
}

/** The text without the run of `char` at its start and at its end. */
export function trimChar(text: string, char: string): string {
  let start = 0;
  while (start < text.length && text[start] === char) start += 1;
  return trimEndChar(text.slice(start), char);
}
