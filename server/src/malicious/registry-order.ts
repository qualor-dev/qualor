/** A registry whose versions need not be SemVer: `1.2.3.4`, `2.0.0.rc1`, `1.0-p1`. */
export type RegistryOrder = 'gem' | 'nuget' | 'composer';

/** Where a part of a version stands: by rank, then by number, then by its letters. */
type Weight = readonly [rank: number, number: bigint, word: string];

interface Rules {
  /** The parts of what follows the leading numbers. */
  parts(rest: string): string[];
  /** undefined: this version has no part at `index`, the other one has. */
  weigh(part: string | undefined, index: number): Weight;
}

const isNumber = (part: string) => /^\d+$/.test(part);
const NOTHING: Weight = [0, 0n, ''];

/** Packagist's stabilities. A number, and no word at all, weigh as much as `stable`. */
const STABILITY: ReadonlyMap<string, number> = new Map(
  Object.entries({
    dev: -4,
    alpha: -3,
    a: -3,
    beta: -2,
    b: -2,
    rc: -1,
    stable: 0,
    patch: 1,
    pl: 1,
    p: 1,
  }),
);

const RULES: Readonly<Record<RegistryOrder, Rules>> = {
  // Gem::Version: any word is a pre-release and comes before any number; a hyphen is `.pre.`.
  gem: {
    parts: (rest) => rest.replaceAll('-', '.pre.').match(/\d+|[a-z]+/gi) ?? [],
    weigh(part) {
      if (part === undefined) return NOTHING;
      return isNumber(part) ? [0, BigInt(part), ''] : [-1, 0n, part];
    },
  },
  // NuGet: SemVer's labels after up to four numbers, in any case.
  nuget: {
    parts: (rest) => (rest.startsWith('-') ? rest.slice(1).toLowerCase().split('.') : []),
    weigh(part, index) {
      if (part === undefined) return index === 0 ? [2, 0n, ''] : [-1, 0n, ''];
      return isNumber(part) ? [0, BigInt(part), ''] : [1, 0n, part];
    },
  },
  // Composer: dev < alpha < beta < RC < stable < patch. A word it does not know is no release.
  composer: {
    parts: (rest) => rest.toLowerCase().match(/\d+|[a-z]+/g) ?? [],
    weigh(part) {
      if (part === undefined) return NOTHING;
      return isNumber(part) ? [0, BigInt(part), ''] : [STABILITY.get(part) ?? -4, 0n, ''];
    },
  },
};

function compareWeights(a: Weight, b: Weight): number {
  for (const i of [0, 1, 2] as const) {
    if (a[i] < b[i]) return -1;
    if (a[i] > b[i]) return 1;
  }
  return 0;
}

/** `v1.2.0-beta1+x` → the numbers 1, 2, 0 and the rest `-beta1`. */
function split(version: string): { numbers: bigint[]; rest: string } | undefined {
  const text = version.replace(/^v/i, '').split('+', 1)[0] ?? '';
  const leading = /^\d+(?:\.\d+)*/.exec(text)?.[0];
  if (leading === undefined) return undefined;
  return { numbers: leading.split('.').map(BigInt), rest: text.slice(leading.length) };
}

/** -1, 0 or 1 in the order of the registry; null when one does not start with a number. */
export function compareInRegistry(order: RegistryOrder, a: string, b: string): number | null {
  const [x, y] = [split(a), split(b)];
  if (x === undefined || y === undefined) return null;
  for (let i = 0; i < Math.max(x.numbers.length, y.numbers.length); i++) {
    const [m, n] = [x.numbers[i] ?? 0n, y.numbers[i] ?? 0n];
    if (m !== n) return m < n ? -1 : 1;
  }
  const { parts, weigh } = RULES[order];
  const [p, q] = [parts(x.rest), parts(y.rest)];
  for (let i = 0; i < Math.max(p.length, q.length); i++) {
    const compared = compareWeights(weigh(p[i], i), weigh(q[i], i));
    if (compared !== 0) return compared;
  }
  return 0;
}
