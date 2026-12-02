/**
 * Trimming by position instead of by regex: `/x+$/` retries from every `x` of a long run before it
 * fails, which is quadratic; these walk the string once.
 */

/** `text` without the trailing run of `char` (one character). */
export function trimTrailing(text: string, char: string): string {
  let end = text.length;
  while (end > 0 && text[end - 1] === char) end -= 1;
  return end === text.length ? text : text.slice(0, end);
}

/** `text` without leading and trailing SP and HTAB (the optional whitespace of RFC 9110 §5.6.3). */
export function trimBlanks(text: string): string {
  const blank = (c: string | undefined) => c === ' ' || c === '\t';
  let start = 0;
  let end = text.length;
  while (start < end && blank(text[start])) start += 1;
  while (end > start && blank(text[end - 1])) end -= 1;
  return text.slice(start, end);
}
