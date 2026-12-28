import { normalizedName } from '../malicious/ecosystems';
import { purlTypeOf } from '../vulnerabilities/purl';

interface Registry {
  /** The registry's name in the API of deps.dev. */
  readonly system: string;
  /** How a message calls it. */
  readonly label: string;
  /** A package that exists: the API knows no package at all when it does not know this one. */
  readonly known: string;
}

/**
 * The public registries whose packages are looked up, by purl type. Not Go: a module path is the
 * address of a repository, and a private one is ordinary.
 */
export const REGISTRIES = {
  npm: { system: 'npm', label: 'the public npm registry', known: 'react' },
  pypi: { system: 'pypi', label: 'PyPI', known: 'requests' },
  gem: { system: 'rubygems', label: 'RubyGems', known: 'rails' },
  nuget: { system: 'nuget', label: 'the public NuGet registry', known: 'newtonsoft.json' },
  cargo: { system: 'cargo', label: 'crates.io', known: 'serde' },
  maven: { system: 'maven', label: 'the public Maven repositories', known: 'junit:junit' },
} as const satisfies Readonly<Record<string, Registry>>;

export type RegistryType = keyof typeof REGISTRIES;

/** The registry of a stored ecosystem (`pnpm` → npm); null when its packages are not looked up. */
export function registryTypeOf(ecosystem: string): RegistryType | null {
  const type = purlTypeOf(ecosystem);
  return type !== null && Object.hasOwn(REGISTRIES, type) ? (type as RegistryType) : null;
}

/** npm's longest name; the other registries allow no longer one, or none that is in use. */
const MAX_NAME_LENGTH = 214;

/**
 * A package name as the API writes it: PyPI and NuGet names normalised, Maven's as
 * `group:artifact`, every other as it is. Null for what is no name of a package: nothing is asked.
 */
export function registryName(type: RegistryType, name: string): string | null {
  if (name.length > MAX_NAME_LENGTH || !/^[^\s\p{C}]+$/u.test(name) || /^\.+$/.test(name)) {
    return null;
  }
  return type === 'pypi' || type === 'nuget' || type === 'maven'
    ? normalizedName(type, name)
    : name;
}
