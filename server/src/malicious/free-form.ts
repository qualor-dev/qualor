/** Words that come before a release, in this order; any other word is among the last of them. */
const BEFORE_RELEASE: Readonly<Record<string, number>> = { dev: 0, a: 1, alpha: 1, b: 2, beta: 2 };
const OTHER_WORD = 3;
const CANDIDATE = 4;
/** Packagist's patches of a release. */
const AFTER_RELEASE = new Set(['p', 'pl', 'patch']);

/** Where a word stands next to a release (0): before it, or after it. */
function rankOf(word: string): number {
  if (AFTER_RELEASE.has(word)) return 1;
  const known = word === 'rc' ? CANDIDATE : (BEFORE_RELEASE[word] ?? OTHER_WORD);
  return known - 10;
}

const isNumber = (part: string) => /^\d/.test(part);

function compareParts(a: string, b: string): number {
  if (isNumber(a) && isNumber(b)) {
    const [x, y] = [BigInt(a), BigInt(b)];
    if (x === y) return 0;
    return x < y ? -1 : 1;
  }
  const order = (isNumber(a) ? 0 : rankOf(a)) - (isNumber(b) ? 0 : rankOf(b));
  if (order !== 0 || a === b) return Math.sign(order);
  return a < b ? -1 : 1;
}

/** `v1.2.0-beta1+x` → 1, 2, 0, beta, 1; undefined when it does not start with a number. */
function partsOf(version: string): string[] | undefined {
  const text = version.replace(/^v/i, '').replace(/\+.*$/s, '').toLowerCase();
  const parts = text.match(/\d+|[a-z]+/g) ?? [];
  return /^\d/.test(text) ? parts : undefined;
}

/**
 * The order of versions that need not be SemVer, as RubyGems, NuGet and Packagist have them: any
 * number of numbers, and words, which come before the release (`2.0.0.rc1`, `1.2.3.4-preview1`).
 * -1, 0 or 1; null when one of them does not start with a number.
 */
export function compareFreeForm(a: string, b: string): number | null {
  const [x, y] = [partsOf(a), partsOf(b)];
  if (x === undefined || y === undefined) return null;
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const order = compareParts(x[i] ?? '0', y[i] ?? '0');
    if (order !== 0) return order;
  }
  return 0;
}
