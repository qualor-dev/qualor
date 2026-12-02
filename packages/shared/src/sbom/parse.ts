/**
 * `parseSbom`: an uploaded SBOM's text to the inventory the server stores (0.16, spec §6.1–6.5).
 * It detects the format, guards `JSON.parse` (ruling R2), hands the document to its reader, and
 * then works out the distribution, the OS packages' sources, the duplicates, the package cap and
 * the warnings, the same for every format.
 */
import { REPORT_BOUNDS } from '../report/schema';
import { readCycloneDx } from './cyclonedx';
import { cutText, mergeLicenses, SBOM_BOUNDS } from './fields';
import {
  isModularityLabel,
  isOsPackageType,
  isPackageArch,
  osFamilyOf,
  sameOsVersion,
  trivyChecksRelease,
} from './os';
import { inventoryName, inventoryVersion, type Purl } from './purl';
import { readSpdx } from './spdx';
import {
  SBOM_MAX_DEPTH,
  SBOM_MAX_JSON_CONTAINERS,
  SBOM_MAX_JSON_KEYS,
  SBOM_MAX_JSON_VALUES,
  type SbomComponent,
  type SbomDistribution,
  type SbomDocument,
  type SbomEntry,
  type SbomInventory,
  type SbomRefusal,
  type SbomSkipped,
  type SbomWarning,
} from './types';

export interface ParseSbomOptions {
  /** At most this many packages after deduplication; `REPORT_BOUNDS.dependencies` by default. */
  maxPackages?: number;
}

export type ParseSbomResult = { inventory: SbomInventory } | { refusal: SbomRefusal };

/** The report schema's ecosystem pattern; a purl type outside it is an unsupported type (R3). */
const ECOSYSTEM = /^[a-z0-9-]{1,32}$/;
/** How much of the start of a text is looked at to tell XML or tag-value apart. */
const HEAD_CHARS = 4_096;
/** The database's bound on `os_family` and `os_version`. */
const OS_FIELD_CHARS = 64;
/** A longer `distro` qualifier (more than `<family>-<version>` can hold) is ignored. */
const DISTRO_CHARS = 2 * OS_FIELD_CHARS + 1;
const SRC_RPM = '.src.rpm';

const EXPORT_HINT = 'Export the SBOM as CycloneDX JSON or SPDX 2.3 JSON';

function refuse(code: SbomRefusal['code'], message: string): { refusal: SbomRefusal } {
  return { refusal: { code, message } };
}

/**
 * Which bound a JSON text passes, if any: more objects and arrays than
 * {@link SBOM_MAX_JSON_CONTAINERS}, more keys and values than {@link SBOM_MAX_JSON_VALUES}, or more
 * distinct keys than {@link SBOM_MAX_JSON_KEYS}. One linear scan, stopping at a bound:
 * - a key or a value starts at the first character that is neither white space nor a closing
 *   bracket, from the start of the text or after `{`, `[`, `,` or `:`;
 * - a string ends at the next quote that no backslash escapes;
 * - a key is a string that starts right after `{` or `,` inside an object. Keys are compared as
 *   written, escapes included.
 *
 * `JSON.parse` builds every value at once, so a flood of `{}`, of numbers, of short strings or of
 * unique keys must be refused before it.
 */
function jsonFlood(text: string): 'containers' | 'values' | 'keys' | null {
  const nesting = new JsonNesting();
  let values = 0;
  let expecting = true;
  let previous = 0;
  let i = 0;
  while (i < text.length) {
    const c = text.charCodeAt(i);
    if (isJsonSpace(c)) {
      i++;
      continue;
    }
    if (expecting && !isJsonClose(c) && ++values > SBOM_MAX_JSON_VALUES) return 'values';
    expecting = isJsonOpen(c) || c === 0x2c || c === 0x3a;
    if (c === 0x22) {
      const start = i + 1;
      i = stringEnd(text, start);
      if (nesting.string(previous, text, start, i)) return 'keys';
    } else if (nesting.other(c)) {
      return 'containers';
    }
    previous = c;
    i++;
  }
  return null;
}

/**
 * The containers and the keys {@link jsonFlood} counts, one method per token kind: each returns
 * true once its bound is passed.
 */
class JsonNesting {
  private containers = 0;
  /** The open containers, innermost last: true for an object. */
  private readonly open: boolean[] = [];
  private readonly keys = new Set<string>();

  /**
   * A token that is not a string: `{` (an object) or `[` opens a container, `}` or `]` closes
   * one. True past {@link SBOM_MAX_JSON_CONTAINERS} containers.
   */
  other(c: number): boolean {
    if (isJsonOpen(c)) {
      if (++this.containers > SBOM_MAX_JSON_CONTAINERS) return true;
      this.open.push(c === 0x7b);
    } else if (isJsonClose(c)) {
      this.open.pop();
    }
    return false;
  }

  /**
   * A string, `text` from `start` to `end`, right after the token that starts with `previous`: a
   * key when that is `{` or `,` inside an object. True past {@link SBOM_MAX_JSON_KEYS} keys.
   */
  string(previous: number, text: string, start: number, end: number): boolean {
    if ((previous === 0x7b || previous === 0x2c) && this.open.at(-1) === true) {
      this.keys.add(text.slice(start, end));
      return this.keys.size > SBOM_MAX_JSON_KEYS;
    }
    return false;
  }
}

/** JSON white space: a space, a line feed, a carriage return or a tab. */
function isJsonSpace(c: number): boolean {
  return c === 0x20 || c === 0x0a || c === 0x0d || c === 0x09;
}

/** `{` or `[`. */
function isJsonOpen(c: number): boolean {
  return c === 0x7b || c === 0x5b;
}

/** `}` or `]`. */
function isJsonClose(c: number): boolean {
  return c === 0x7d || c === 0x5d;
}

/**
 * The index of the quote that ends a string whose text starts at `start`: each backslash skips
 * the character after it. An unterminated string ends at the end of the text, or one past it when
 * its last backslash has nothing after it to escape.
 */
function stringEnd(text: string, start: number): number {
  let i = start;
  while (i < text.length) {
    const c = text.charCodeAt(i);
    if (c === 0x22) return i;
    i += c === 0x5c ? 2 : 1;
  }
  return i;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** A DSSE envelope, an in-toto Statement or a Sigstore bundle. */
function isAttestation(doc: Record<string, unknown>): boolean {
  if (typeof doc.payloadType === 'string' && 'payload' in doc) return true;
  if (typeof doc._type === 'string' && doc._type.startsWith('https://in-toto.io/Statement')) {
    return true;
  }
  return (
    typeof doc.mediaType === 'string' &&
    doc.mediaType.startsWith('application/vnd.dev.sigstore.bundle')
  );
}

function readDocument(doc: Record<string, unknown>): SbomDocument | SbomRefusal {
  if (isAttestation(doc)) {
    return {
      code: 'SBOM_FORMAT_UNSUPPORTED',
      message: `This is an attestation, not an SBOM. Upload the SBOM it carries: ${EXPORT_HINT}.`,
    };
  }
  if ('@context' in doc || '@graph' in doc) {
    return {
      code: 'SBOM_FORMAT_UNSUPPORTED',
      message: `SPDX 3 (JSON-LD) is not read. ${EXPORT_HINT}.`,
    };
  }
  if (doc.bomFormat === 'CycloneDX') return readCycloneDx(doc);
  if ('spdxVersion' in doc) return readSpdx(doc);
  return {
    code: 'SBOM_INVALID',
    message:
      'The JSON is neither a CycloneDX document (bomFormat "CycloneDX") nor an SPDX document (spdxVersion).',
  };
}

/**
 * `distro=debian-12` → debian, 12; `opensuse-leap-15.5` → opensuse-leap, 15.5 (the first dash
 * before a digit); `debian-bookworm` → debian, bookworm (else the last dash; a codename, which
 * {@link Distributions.addPackage} takes as the family only); apk's bare `3.20.3` → no id. Plain
 * string scans, no regular expression: one pass, whatever the value holds.
 */
function splitDistro(value: string): { id: string | null; version: string } {
  for (let at = value.indexOf('-', 1); at >= 0; at = value.indexOf('-', at + 1)) {
    const next = value.charCodeAt(at + 1);
    if (next >= 0x30 && next <= 0x39) {
      return { id: value.slice(0, at), version: value.slice(at + 1) };
    }
  }
  const dash = value.lastIndexOf('-');
  if (dash > 0 && dash < value.length - 1) {
    return { id: value.slice(0, dash), version: value.slice(dash + 1) };
  }
  return { id: null, version: value };
}

/** A distribution as one source names it; the version may be missing (a purl namespace alone). */
interface Candidate {
  family: string;
  version: string | null;
  fromComponent: boolean;
}

/**
 * The distributions an SBOM names (spec §6.4), merged: the same family with no version on one
 * side, or versions where one only adds parts (`12` and `12.15`), is one distribution. The OS
 * components are added first, and a purl's version never replaces a component's; between two
 * components, or two purls, the longer version wins.
 *
 * Two distributions, or OS packages of two types, are a refusal whatever follows, so the caller
 * asks {@link refusal} after every addition and stops at the first one. `found` therefore never
 * holds more than two candidates, and the work stays linear in the number of packages (an SBOM
 * of 50 000 distinct `distro` values would otherwise compare every pair).
 */
class Distributions {
  readonly found: Candidate[] = [];
  private readonly seen = new Set<string>();
  private readonly types = new Set<string>();

  add(name: string, version: string | null, fromComponent: boolean): void {
    const family = osFamilyOf(name).family;
    const key = `${family}\0${version ?? ''}\0${fromComponent}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    const same = this.found.find(
      (c) =>
        c.family === family &&
        (c.version === null || version === null || sameOsVersion(c.version, version)),
    );
    if (same === undefined) {
      this.found.push({ family, version, fromComponent });
    } else if (version === null) {
      // Nothing to add: the family is known already.
    } else if (same.version === null) {
      same.version = version;
      same.fromComponent = fromComponent;
    } else if (fromComponent === same.fromComponent && version.length > same.version.length) {
      same.version = version;
    }
  }

  /**
   * An OS package: its type, and the distribution its `distro` qualifier or namespace names. A
   * version that does not start with a digit is a codename (`distro=jessie`, the purl
   * specification's deb example; `debian-bookworm`): it names the family only (t2m5).
   */
  addPackage(purl: Purl): void {
    this.types.add(purl.type);
    const distro = purl.qualifiers.distro;
    if (distro !== undefined && distro.length <= DISTRO_CHARS) {
      const { id, version } = splitDistro(distro);
      const family = id ?? purl.namespace;
      const first = version.charCodeAt(0);
      const numeric = first >= 0x30 && first <= 0x39;
      if (family !== null) this.add(family, numeric ? version : null, false);
    } else if (purl.namespace !== null) {
      this.add(purl.namespace, null, false);
    }
  }

  /** `SBOM_MULTIPLE_OS` naming what was found, once there is more than one; else null. */
  refusal(): { refusal: SbomRefusal } | null {
    if (this.found.length < 2 && this.types.size < 2) return null;
    const labels =
      this.found.length > 1
        ? this.found.map((c) => (c.version === null ? c.family : `${c.family} ${c.version}`))
        : [...this.types].map((type) => `${type} packages`);
    return refuse(
      'SBOM_MULTIPLE_OS',
      `The SBOM describes more than one operating system (${labels.join(', ')}). Upload one SBOM per image.`,
    );
  }
}

/**
 * The source package a purl's `upstream` qualifier names (spec §6.4), or null. Two forms:
 * - `<name>@<version>` for deb, rpm and apk: Qualor's own OS match key (each part percent-encoded,
 *   joined by a literal `@`) and Syft's deb `<src>@<srcversion>` (the `@` itself encoded). The
 *   qualifier comes decoded, so both split at the first `@`: no deb, rpm or apk package name holds
 *   one. An empty version takes the binary's; nothing before the `@` names no source.
 * - Syft's own: rpm `<name>-<version>-<release>.src.rpm`, deb `<src>`, apk `<origin>`.
 * String operations only (`indexOf`, `lastIndexOf`, `endsWith`), so a long value costs linear time.
 */
function upstreamSource(purl: Purl, version: string): SbomEntry['source'] {
  const upstream = purl.qualifiers.upstream;
  if (upstream === undefined) return null;
  if (purl.type === 'rpm' && upstream.endsWith(SRC_RPM)) return srcRpmSource(upstream, version);
  const at = upstream.indexOf('@');
  if (at === 0) return null;
  if (at > 0) return { name: upstream.slice(0, at), version: upstream.slice(at + 1) || version };
  // rpm names its source only as a `.src.rpm` file; anything else is no source.
  return purl.type === 'rpm' ? null : { name: upstream, version };
}

/**
 * Syft's rpm `upstream`: `<name>-<version>-<release>.src.rpm`, split at the last two dashes, with
 * the binary's epoch (the version is at most 256 characters, so the epoch pattern runs on a
 * bounded string). Null when it does not split.
 */
function srcRpmSource(upstream: string, version: string): SbomEntry['source'] {
  const base = upstream.slice(0, -SRC_RPM.length);
  const releaseAt = base.lastIndexOf('-');
  const versionAt = releaseAt > 0 ? base.lastIndexOf('-', releaseAt - 1) : -1;
  if (versionAt < 1 || releaseAt - versionAt < 2 || releaseAt === base.length - 1) return null;
  const epoch = /^(\d+):/.exec(version)?.[1];
  const prefix = epoch === undefined ? '' : `${epoch}:`;
  return {
    name: base.slice(0, versionAt),
    version: `${prefix}${base.slice(versionAt + 1, releaseAt)}-${base.slice(releaseAt + 1)}`,
  };
}

function fits(source: SbomEntry['source']): source is NonNullable<SbomEntry['source']> {
  return (
    source !== null &&
    source.name !== '' &&
    source.version !== '' &&
    source.name.length <= SBOM_BOUNDS.name &&
    source.version.length <= SBOM_BOUNDS.version
  );
}

/**
 * The purl's `arch` qualifier (Trivy and Syft write it), when it is one {@link isPackageArch}
 * takes; null otherwise.
 */
function archOf(purl: Purl): string | null {
  const arch = purl.qualifiers.arch;
  return arch !== undefined && isPackageArch(arch) ? arch : null;
}

/**
 * The purl's `modularitylabel` qualifier (Trivy writes it for a modular RPM), when it is one
 * {@link isModularityLabel} takes; null otherwise. The purl parser already refused NUL and lone
 * surrogates.
 */
function modularityLabelOf(purl: Purl): string | null {
  const label = purl.qualifiers.modularitylabel;
  return label !== undefined && isModularityLabel(label) ? label : null;
}

/** The SBOM's source package, else the `upstream` qualifier's, else the binary itself. */
function sourceOf(c: SbomComponent, name: string, version: string): SbomEntry['source'] {
  if (fits(c.source)) return c.source;
  const upstream = upstreamSource(c.purl, version);
  return fits(upstream) ? upstream : { name, version };
}

/**
 * Why the OS packages of an SBOM with this distribution are not checked, or null when they are:
 * no distribution, a family Trivy does not know, or a release Trivy 0.74.0 cannot check (R29).
 */
function uncheckedWhy(distribution: SbomDistribution | null): string | null {
  if (distribution === null) {
    return 'the SBOM names no distribution (no operating-system component and no distro qualifier)';
  }
  const { family, version } = distribution;
  if (!osFamilyOf(family).known) {
    return `${family} is not a distribution the vulnerability database covers`;
  }
  if (!trivyChecksRelease(family, version)) {
    return `Trivy 0.74.0 needs the content sets of ${family} ${version} images, which Qualor does not keep`;
  }
  return null;
}

/** Adds the OS components' distributions; the refusal once they name more than one. */
function addOperatingSystems(
  doc: SbomDocument,
  distributions: Distributions,
): { refusal: SbomRefusal } | null {
  for (const os of doc.operatingSystems) {
    distributions.add(os.name, os.version || null, true);
    const multiple = distributions.refusal();
    if (multiple !== null) return multiple;
  }
  return null;
}

/** Merges a duplicate's licences and `direct` into the entry listed first. */
function mergeDuplicate(seen: SbomEntry, c: SbomComponent): void {
  seen.licenses = mergeLicenses(seen.licenses, c.licenses);
  if (c.direct === true || (c.direct === false && seen.direct === null)) seen.direct = c.direct;
}

/** A component's entry: the source, the arch and the modularity label only for an OS package. */
function newEntry(
  c: SbomComponent,
  ecosystem: string,
  name: string,
  version: string,
  os: boolean,
): SbomEntry {
  return {
    ecosystem,
    name,
    version,
    path: c.path,
    licenses: c.licenses,
    direct: c.direct,
    source: os ? sourceOf(c, name, version) : null,
    // A duplicate keeps the first entry's: of `glibc.i686` and `glibc.x86_64` (multilib, same
    // name and version), the one listed first.
    arch: os ? archOf(c.purl) : null,
    modularityLabel: os ? modularityLabelOf(c.purl) : null,
  };
}

/**
 * The components' entries, without duplicates, and the counts of what was skipped. Refused at a
 * second distribution, or past `maxPackages` entries.
 */
function collectEntries(
  doc: SbomDocument,
  distributions: Distributions,
  maxPackages: number,
): { entries: SbomEntry[]; skipped: SbomSkipped } | { refusal: SbomRefusal } {
  const skipped: SbomSkipped = {
    noPurl: doc.skipped.noPurl,
    unsupportedType: doc.skipped.unsupportedType,
    duplicate: 0,
  };
  const entries = new Map<string, SbomEntry>();
  for (const c of doc.components) {
    const ecosystem = c.purl.type;
    if (!ECOSYSTEM.test(ecosystem)) {
      skipped.unsupportedType++;
      continue;
    }
    const name = inventoryName(c.purl);
    const version = inventoryVersion(c.purl);
    if (
      version === null ||
      name.length > SBOM_BOUNDS.name ||
      version.length > SBOM_BOUNDS.version
    ) {
      skipped.noPurl++;
      continue;
    }
    const os = isOsPackageType(ecosystem);
    if (os) {
      distributions.addPackage(c.purl);
      const multiple = distributions.refusal();
      if (multiple !== null) return multiple;
    }
    const key = `${c.path}\0${ecosystem}\0${name}\0${version}`;
    const seen = entries.get(key);
    if (seen !== undefined) {
      skipped.duplicate++;
      mergeDuplicate(seen, c);
      continue;
    }
    if (entries.size >= maxPackages) {
      return refuse(
        'SBOM_TOO_MANY_PACKAGES',
        `The SBOM holds more than ${maxPackages} packages after removing duplicates.`,
      );
    }
    entries.set(key, newEntry(c, ecosystem, name, version, os));
  }
  return { entries: [...entries.values()], skipped };
}

/** The distribution left, when it has a version, cut to the database's bounds. */
function distributionOf(distributions: Distributions): SbomDistribution | null {
  // At most one distribution is left: addOperatingSystems and collectEntries refuse at the second.
  const only = distributions.found[0];
  if (only?.version === undefined || only.version === null) return null;
  return {
    family: cutText(only.family, OS_FIELD_CHARS),
    version: cutText(only.version, OS_FIELD_CHARS),
  };
}

/** The warnings: invalid purls, components nested too deep, OS packages that are not checked. */
function warningsOf(
  doc: SbomDocument,
  osPackages: number,
  distribution: SbomDistribution | null,
): SbomWarning[] {
  const warnings: SbomWarning[] = [];
  if (doc.invalidPurls.length > 0) {
    warnings.push({
      code: 'SBOM_PURL_INVALID',
      message: `Components whose purl does not parse were counted as without purl, for example ${doc.invalidPurls.map((p) => JSON.stringify(p)).join(', ')}.`,
    });
  }
  if (doc.tooDeep > 0) {
    warnings.push({
      code: 'SBOM_NESTING_TOO_DEEP',
      message: `${doc.tooDeep} components nested deeper than ${SBOM_MAX_DEPTH} levels were not read.`,
    });
  }
  const why = osPackages > 0 ? uncheckedWhy(distribution) : null;
  if (why !== null) {
    warnings.push({
      code: 'SBOM_OS_PACKAGES_UNCHECKED',
      message: `${osPackages} operating-system packages are stored but not checked for vulnerabilities: ${why}.`,
    });
  }
  return warnings;
}

/** The subject as one line, `<name> <version>`, cut to its bound. */
function subjectLine(name: string, version: string | null): string {
  return cutText(version === null ? name : `${name} ${version}`, SBOM_BOUNDS.subject);
}

function toInventory(doc: SbomDocument, maxPackages: number): ParseSbomResult {
  const distributions = new Distributions();
  const multiple = addOperatingSystems(doc, distributions);
  if (multiple !== null) return multiple;
  const collected = collectEntries(doc, distributions, maxPackages);
  if ('refusal' in collected) return collected;

  const distribution = distributionOf(distributions);
  const list = collected.entries;
  const osPackages = list.filter((e) => isOsPackageType(e.ecosystem)).length;
  const subjectVersion = doc.subject?.version ?? null;
  return {
    inventory: {
      format: doc.format,
      subject: doc.subject === null ? null : subjectLine(doc.subject.name, subjectVersion),
      subjectVersion: subjectVersion === null ? null : cutText(subjectVersion, SBOM_BOUNDS.version),
      distribution,
      entries: list,
      osPackages,
      skipped: collected.skipped,
      warnings: warningsOf(doc, osPackages, distribution),
    },
  };
}

export function parseSbom(text: string, options: ParseSbomOptions = {}): ParseSbomResult {
  const body = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const head = body.slice(0, HEAD_CHARS).trimStart();
  if (head.startsWith('<')) {
    return /<bom[\s>]|cyclonedx\.org\/schema\/bom/.test(head)
      ? refuse('SBOM_FORMAT_UNSUPPORTED', `CycloneDX XML is not read. ${EXPORT_HINT}.`)
      : refuse('SBOM_INVALID', `The SBOM is XML, not JSON. ${EXPORT_HINT}.`);
  }
  if (!head.startsWith('{') && !head.startsWith('[') && /^SPDXVersion:/m.test(head)) {
    return refuse('SBOM_INVALID', `The SBOM is SPDX tag-value, not JSON. ${EXPORT_HINT}.`);
  }
  const flood = jsonFlood(body);
  if (flood === 'containers') {
    return refuse(
      'SBOM_TOO_LARGE',
      `The SBOM holds more than ${SBOM_MAX_JSON_CONTAINERS} JSON objects and arrays.`,
    );
  }
  if (flood === 'values') {
    return refuse(
      'SBOM_TOO_LARGE',
      `The SBOM holds more than ${SBOM_MAX_JSON_VALUES} JSON keys and values.`,
    );
  }
  if (flood === 'keys') {
    return refuse(
      'SBOM_TOO_LARGE',
      `The SBOM holds more than ${SBOM_MAX_JSON_KEYS} distinct JSON keys.`,
    );
  }
  let doc: unknown;
  try {
    doc = JSON.parse(body);
  } catch {
    return refuse('SBOM_INVALID', `The SBOM is not valid JSON. ${EXPORT_HINT}.`);
  }
  if (!isRecord(doc)) {
    return refuse('SBOM_INVALID', 'The SBOM is not a JSON object.');
  }
  const read = readDocument(doc);
  if ('code' in read) return { refusal: read };
  return toInventory(read, options.maxPackages ?? REPORT_BOUNDS.dependencies);
}
