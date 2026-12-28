import type { VersionScheme } from '@qualor/shared/fix';
import { purlTypeOf } from '../vulnerabilities/purl';
import type { RegistryOrder } from './registry-order';

interface Ecosystem {
  /** The ecosystem's name in OSV's files. */
  readonly osv: string;
  readonly versions: VersionScheme | RegistryOrder;
}

/** The registries whose malicious packages OSV lists, by purl type. */
export const MALWARE_ECOSYSTEMS = {
  npm: { osv: 'npm', versions: 'semver' },
  pypi: { osv: 'PyPI', versions: 'pep440' },
  gem: { osv: 'RubyGems', versions: 'gem' },
  nuget: { osv: 'NuGet', versions: 'nuget' },
  cargo: { osv: 'crates.io', versions: 'semver' },
  golang: { osv: 'Go', versions: 'go' },
  maven: { osv: 'Maven', versions: 'maven' },
  composer: { osv: 'Packagist', versions: 'composer' },
} as const satisfies Readonly<Record<string, Ecosystem>>;

export type MalwareType = keyof typeof MALWARE_ECOSYSTEMS;

export const isMalwareType = (type: string): type is MalwareType =>
  Object.hasOwn(MALWARE_ECOSYSTEMS, type);

/** The type of a stored ecosystem (`pnpm` → `npm`); null when OSV has no malware list for it. */
export function malwareTypeOf(ecosystem: string): MalwareType | null {
  const type = purlTypeOf(ecosystem);
  return type !== null && isMalwareType(type) ? type : null;
}

/** The types of an inventory's packages that OSV has a malware list for. */
export function malwareTypesOf(
  packages: Iterable<{ readonly ecosystem: string }>,
): Set<MalwareType> {
  const types = new Set<MalwareType>();
  for (const { ecosystem } of packages) {
    const type = malwareTypeOf(ecosystem);
    if (type !== null) types.add(type);
  }
  return types;
}

/**
 * A package name as its registry compares it: one package has one normalised name. Names with the
 * same package URL (vulnerabilities/purl.ts) always have the same: matches are stored by that URL,
 * for all projects together.
 */
export function normalizedName(type: MalwareType, name: string): string {
  if (type === 'maven') return name.replace(':', '/').replace('/', ':');
  if (type === 'pypi') return name.toLowerCase().replace(/[-_.]+/g, '-'); // PEP 503
  return type === 'nuget' || type === 'composer' || type === 'cargo' ? name.toLowerCase() : name;
}
