/**
 * A scan reads repositories nobody vouches for, and the time limit of the check only applies
 * between two steps. These limits keep every step short; no real project comes near them.
 */

/** The longest import, namespace or target that is read. */
export const MAX_NAME_LENGTH = 1000;

/** How many targets of one entry in `exports` or `paths` are tried. */
export const MAX_TARGETS = 64;

/** A namespace inside another one; undefined when the name gets too long, for good. */
export function joinNames(outer: string | undefined, inner: string): string | undefined {
  if (outer === undefined) return undefined;
  const name = outer === '' || inner === '' ? outer + inner : `${outer}.${inner}`;
  return name.length > MAX_NAME_LENGTH ? undefined : name;
}
