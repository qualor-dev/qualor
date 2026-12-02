// Trimming by a loop, not by a regex: `/x+$/` backtracks quadratically on a long run of x that does
// not end the text (sonarjs S5852), and these run on repository files, tool output and requests.

/** `text` without the run of characters listed in `chars` at its end. */
export function trimEndChars(text: string, chars: string): string {
  let end = text.length;
  while (end > 0 && chars.includes(text.charAt(end - 1))) end -= 1;
  return text.slice(0, end);
}

/** `text` without the run of characters listed in `chars` at its start. */
export function trimStartChars(text: string, chars: string): string {
  let start = 0;
  while (start < text.length && chars.includes(text.charAt(start))) start += 1;
  return text.slice(start);
}

/** `text` without the runs of characters listed in `chars` at both ends. */
export function trimChars(text: string, chars: string): string {
  return trimEndChars(trimStartChars(text, chars), chars);
}
