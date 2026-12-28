import { compareVersions } from '@qualor/shared/fix';
import { MALWARE_ECOSYSTEMS, type MalwareType } from './ecosystems';
import { compareInRegistry } from './registry-order';

/** The versions of a package that a record is about. */
export interface AffectedVersions {
  readonly versions: readonly string[];
  readonly ranges: readonly {
    /** The first version; `0` is the first there is. */
    readonly introduced: string;
    /** The first version that is clean again. */
    readonly fixed: string | null;
    readonly lastAffected: string | null;
  }[];
}

/**
 * npm puts this version in the place of a package it removed. It is empty, and old dependencies
 * still lead to it, but 184 records list it with the versions of the malware (December 2026).
 * Malware published under the same version would pass: an inventory has no checksum to tell the
 * two apart, and npm replaces it when it removes the package.
 */
const NPM_HOLDING_VERSION = /^0\.0\.1-security(?:\.\d+)?$/;

/** -1, 0 or 1 in the order of the registry; null when the versions have none. */
function compare(type: MalwareType, a: string, b: string): number | null {
  const { versions } = MALWARE_ECOSYSTEMS[type];
  if (versions === 'gem' || versions === 'nuget' || versions === 'composer') {
    return compareInRegistry(versions, a, b);
  }
  return compareVersions(versions, a, b);
}

/** Whether a record is about this version. A version without an order is in no bounded range. */
export function isAffected(
  type: MalwareType,
  version: string,
  { versions, ranges }: AffectedVersions,
): boolean {
  if (type === 'npm' && NPM_HOLDING_VERSION.test(version)) return false;
  const compareTo = (other: string) => compare(type, version, other);
  if (version !== '' && versions.some((listed) => listed === version || compareTo(listed) === 0)) {
    return true;
  }
  return ranges.some(({ introduced, fixed, lastAffected }) => {
    if (introduced !== '0' && (compareTo(introduced) ?? -1) < 0) return false;
    if (fixed !== null && (compareTo(fixed) ?? 0) >= 0) return false;
    return lastAffected === null || (compareTo(lastAffected) ?? 1) <= 0;
  });
}
