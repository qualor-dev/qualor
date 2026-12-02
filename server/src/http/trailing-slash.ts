/**
 * `value` without the slashes at its end. Same as `value.replace(/\/+$/, '')`, which backtracks
 * quadratically on a long run of slashes that is not at the end; this walks back once.
 */
export function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') end -= 1;
  return end === value.length ? value : value.slice(0, end);
}
