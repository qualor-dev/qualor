const MAX_PATTERNS = 1000;
const MAX_PATTERN_LENGTH = 256;
/** How many patterns one with braces can stand for. */
const MAX_ALTERNATIVES = 64;

const BRACES = /\{([^{}]*)\}/;

/** `packages/{a,b}` → `packages/a` and `packages/b`; nothing when there are too many. */
function alternatives(pattern: string): string[] {
  const out: string[] = [];
  const left = [pattern];
  for (let next = left.pop(); next !== undefined; next = left.pop()) {
    const braces = BRACES.exec(next);
    if (braces === null) out.push(next);
    else {
      const before = next.slice(0, braces.index);
      const after = next.slice(braces.index + braces[0].length);
      for (const option of (braces[1] ?? '').split(',')) left.push(before + option + after);
    }
    if (out.length + left.length > MAX_ALTERNATIVES) return [];
  }
  return out;
}

/**
 * Matches a list against a pattern in which a star stands for any number of items. It goes back
 * to the last star only, so the time is at most the product of both lengths. A regular expression
 * made of a pattern, as picomatch makes one, can take forever on a pattern written for that.
 */
function matchesList<P, T>(
  pattern: readonly P[],
  items: readonly T[],
  isStar: (part: P) => boolean,
  fits: (part: P, item: T) => boolean,
): boolean {
  let at = 0;
  let star = -1;
  let taken = 0;
  for (let i = 0; i < items.length;) {
    const part = pattern[at];
    const item = items[i];
    if (part !== undefined && isStar(part)) {
      star = at++;
      taken = i;
    } else if (part !== undefined && item !== undefined && fits(part, item)) {
      at++;
      i++;
    } else if (star >= 0) {
      at = star + 1;
      i = ++taken;
    } else return false;
  }
  return pattern.slice(at).every(isStar);
}

const characters = (text: string) => Array.from(text);

const segments = (path: string) => path.split('/').filter((part) => part !== '' && part !== '.');

/** One pattern: `*` and `?` inside a folder name, `**` for any number of folders. */
function patternMatcher(pattern: string): (folders: readonly string[]) => boolean {
  const parts = segments(pattern).map(characters);
  const isGlobstar = (part: readonly string[]) => part.join('') === '**';
  const fits = (part: readonly string[], folder: string) =>
    matchesList(
      part,
      characters(folder),
      (c) => c === '*',
      (c, d) => c === '?' || c === d,
    );
  return (folders) => matchesList(parts, folders, isGlobstar, fits);
}

/**
 * The folders that `workspaces` patterns name. `!` takes folders out. Patterns of another kind,
 * such as `!(a|b)` inside a name, match nothing.
 */
export function workspaceFolders(patterns: readonly string[]): (path: string) => boolean {
  const usable = patterns
    .slice(0, MAX_PATTERNS)
    .filter((pattern) => pattern !== '' && pattern.length <= MAX_PATTERN_LENGTH);
  const matchers = (list: readonly string[]) => list.flatMap(alternatives).map(patternMatcher);
  const members = matchers(usable.filter((pattern) => !pattern.startsWith('!')));
  const others = matchers(
    usable.filter((pattern) => pattern.startsWith('!')).map((pattern) => pattern.slice(1)),
  );
  return (path) => {
    const folders = segments(path);
    return (
      members.some((matches) => matches(folders)) && !others.some((matches) => matches(folders))
    );
  };
}
