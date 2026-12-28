import type { VersionScheme } from '@qualor/shared/fix';
import { purlTypeOf } from '../vulnerabilities/purl';

interface Ecosystem {
  /** The ecosystem's name in OSV's files. */
  readonly osv: string;
  readonly versions: VersionScheme;
  /** Versions need not be SemVer here (`1.2.3.4`, `2.0.0.rc1`): Maven's order takes any. */
  readonly freeForm?: true;
}

/** The registries whose malicious packages OSV lists, by purl type. */
export const MALWARE_ECOSYSTEMS = {
  npm: { osv: 'npm', versions: 'semver' },
  pypi: { osv: 'PyPI', versions: 'pep440' },
  gem: { osv: 'RubyGems', versions: 'semver', freeForm: true },
  nuget: { osv: 'NuGet', versions: 'semver', freeForm: true },
  cargo: { osv: 'crates.io', versions: 'semver' },
  golang: { osv: 'Go', versions: 'go' },
  maven: { osv: 'Maven', versions: 'maven' },
  composer: { osv: 'Packagist', versions: 'semver', freeForm: true },
} as const satisfies Readonly<Record<string, Ecosystem>>;

export type MalwareType = keyof typeof MALWARE_ECOSYSTEMS;

export const isMalwareType = (type: string): type is MalwareType =>
  Object.hasOwn(MALWARE_ECOSYSTEMS, type);

/** The type of a stored ecosystem (`pnpm` → `npm`); null when OSV has no malware list for it. */
export function malwareTypeOf(ecosystem: string): MalwareType | null {
  const type = purlTypeOf(ecosystem);
  return type !== null && isMalwareType(type) ? type : null;
}

/** A package name as its registry compares it: one package has one normalised name. */
export function normalizedName(type: MalwareType, name: string): string {
  if (type === 'pypi') return name.toLowerCase().replace(/[-_.]+/g, '-'); // PEP 503
  return type === 'nuget' || type === 'composer' || type === 'cargo' ? name.toLowerCase() : name;
}
