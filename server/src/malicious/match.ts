import { compareVersions, sameVersion } from '@qualor/shared/fix';
import { MALWARE_ECOSYSTEMS, type MalwareType } from './ecosystems';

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
 * still lead to it, but records list it with the versions of the malware.
 */
const NPM_HOLDING_VERSION = /^0\.0\.1-security(?:\.\d+)?$/;

/** Whether a record is about this version. A version without an order is in no bounded range. */
export function isAffected(
  type: MalwareType,
  version: string,
  { versions, ranges }: AffectedVersions,
): boolean {
  if (type === 'npm' && NPM_HOLDING_VERSION.test(version)) return false;
  const scheme = MALWARE_ECOSYSTEMS[type].versions;
  if (version !== '' && versions.some((listed) => sameVersion(scheme, listed, version))) {
    return true;
  }
  return ranges.some(({ introduced, fixed, lastAffected }) => {
    const compareTo = (other: string) => compareVersions(scheme, version, other);
    if (introduced !== '0' && (compareTo(introduced) ?? -1) < 0) return false;
    if (fixed !== null && (compareTo(fixed) ?? 0) >= 0) return false;
    return lastAffected === null || (compareTo(lastAffected) ?? 1) <= 0;
  });
}
