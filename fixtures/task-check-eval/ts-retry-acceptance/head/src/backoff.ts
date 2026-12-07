/** The wait before retry number `retry` (1, 2, 3): 2^retry seconds plus up to 500 ms of jitter. */
export function delayMs(retry: number, random: () => number = Math.random): number {
  return 2 ** retry * 1000 + Math.floor(random() * 500);
}
