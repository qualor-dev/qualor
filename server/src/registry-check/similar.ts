import popular from './popular.json' with { type: 'json' };
import type { RegistryType } from './registries';

/** Shorter names are all one letter from another one. */
const MIN_LENGTH = 4;

/** Without the separators that people leave out or mix up. */
const plain = (name: string): string => name.toLowerCase().replace(/[-_.]/g, '');

interface List {
  readonly known: ReadonlySet<string>;
  /** A name without separators → the most popular one that reads so; by their downloads. */
  readonly byPlain: ReadonlyMap<string, string>;
}

function listOf(names: readonly string[]): List {
  const byPlain = new Map<string, string>();
  for (const name of names) {
    if (!byPlain.has(plain(name))) byPlain.set(plain(name), name);
  }
  return { known: new Set(names), byPlain };
}

const LISTS: Partial<Record<RegistryType, List>> = {
  npm: listOf(popular.npm.names),
  pypi: listOf(popular.pypi.names),
};

/** Whether one letter more, less or another, or two neighbours swapped, make `a` into `b`. */
function isOneEdit(a: string, b: string): boolean {
  if (Math.abs(a.length - b.length) > 1 || a === b) return false;
  let start = 0;
  while (start < a.length && a[start] === b[start]) start += 1;
  const rest = (text: string, skip: number) => text.slice(start + skip);
  if (a.length > b.length) return rest(a, 1) === rest(b, 0);
  if (a.length < b.length) return rest(a, 0) === rest(b, 1);
  if (rest(a, 1) === rest(b, 1)) return true;
  return a[start] === b[start + 1] && a[start + 1] === b[start] && rest(a, 2) === rest(b, 2);
}

/**
 * The popular package a name may be a slip of: the same without separators, or one edit away.
 * Only a hint in the text of an issue that exists for another reason, never a reason for one.
 */
export function similarPopular(type: RegistryType, name: string): string | null {
  const list = LISTS[type];
  const text = plain(name);
  if (list === undefined || text.length < MIN_LENGTH || list.known.has(name.toLowerCase())) {
    return null;
  }
  const same = list.byPlain.get(text);
  if (same !== undefined) return same;
  for (const [other, popularName] of list.byPlain) {
    if (other.length >= MIN_LENGTH && isOneEdit(text, other)) return popularName;
  }
  return null;
}
