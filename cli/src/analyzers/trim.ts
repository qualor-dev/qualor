/**
 * `text` without the trailing characters that are in `chars`. A loop, not `/[chars]+$/`: that
 * regex rescans a long run of those characters from every start (quadratic) when something else
 * follows the run, and these texts come from repositories and tool output.
 */
export function trimEndChars(text: string, chars: string): string {
  let end = text.length;
  while (end > 0 && chars.includes(text.charAt(end - 1))) end--;
  return text.slice(0, end);
}

/** `text` without the leading characters that are in `chars`; see `trimEndChars`. */
export function trimStartChars(text: string, chars: string): string {
  let start = 0;
  while (start < text.length && chars.includes(text.charAt(start))) start++;
  return text.slice(start);
}
