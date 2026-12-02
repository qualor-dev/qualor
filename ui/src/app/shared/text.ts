/** At most `max` UTF-16 units, never ending in half a surrogate pair (which cannot be encoded). */
export function clip(value: string, max: number): string {
  const cut = value.slice(0, max);
  return /[\uD800-\uDBFF]$/.test(cut) ? cut.slice(0, -1) : cut;
}

/** Code-unit order, as the server sorts (`compareCodeUnits` of `@qualor/shared`): not locale-dependent. */
export function compareCodeUnits(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

/** `s` without its trailing slashes; a loop, as `/\/+$/` backtracks quadratically on a long run. */
export function trimTrailingSlashes(s: string): string {
  let end = s.length;
  while (end > 0 && s[end - 1] === '/') end--;
  return s.slice(0, end);
}
