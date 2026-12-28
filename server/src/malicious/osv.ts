import { z } from 'zod';
import { isStorableText } from '../audit/canonical';
import { isMalwareType, MALWARE_ECOSYSTEMS, normalizedName, type MalwareType } from './ecosystems';
import type { AffectedVersions } from './match';

/** One package that a record of OSV (`MAL-…`) calls malicious. */
export interface MalwareRecord {
  readonly id: string;
  readonly type: MalwareType;
  /** Normalised, as {@link normalizedName} gives it. */
  readonly name: string;
  readonly affected: AffectedVersions;
  readonly publishedAt: string | null;
}

export const MALWARE_ID = /^MAL-\d{4}-\d{1,9}$/;
/** The page about a record. */
export const malwareUrl = (id: string): string => `https://osv.dev/vulnerability/${id}`;
/** A time as OSV writes it: up to nine digits after the second, or none. */
const OSV_TIME = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z$/;
/** More changes than this are read faster from the file with all records. */
export const MAX_CHANGES = 2000;

const MAX_NAME = 512;
const MAX_VERSION = 256;
const MAX_VERSIONS = 20_000;
const MAX_RANGES = 1000;

const TYPE_OF_ECOSYSTEM = new Map<string, MalwareType>(
  Object.entries(MALWARE_ECOSYSTEMS).flatMap(([type, { osv }]) =>
    isMalwareType(type) ? [[osv, type]] : [],
  ),
);

const versionSchema = z.string().max(MAX_VERSION).refine(isStorableText);
const eventSchema = z.object({
  introduced: versionSchema.optional(),
  fixed: versionSchema.optional(),
  last_affected: versionSchema.optional(),
});
type RangeEvent = z.output<typeof eventSchema>;
const recordSchema = z.object({
  id: z.string().regex(MALWARE_ID),
  published: z.string().optional().catch(undefined),
  modified: z.string().regex(OSV_TIME).nullable().catch(null),
  withdrawn: z.string().nullish(),
  affected: z
    .array(
      z.object({
        package: z.object({
          name: z.string().min(1).max(MAX_NAME).refine(isStorableText),
          ecosystem: z.string(),
        }),
        versions: z.array(versionSchema).nullish(),
        ranges: z.array(z.object({ type: z.string(), events: z.array(eventSchema) })).nullish(),
      }),
    )
    .nullish(),
});

type Range = AffectedVersions['ranges'][number];
/** The ranges of versions; the others are of Git commits. */
const VERSION_RANGES: ReadonlySet<string> = new Set(['SEMVER', 'ECOSYSTEM']);

/** The events of one range, in order: a start, and the end that follows it, if one does. */
function rangesOf(events: readonly RangeEvent[]): Range[] {
  const out: Range[] = [];
  let open: string | undefined;
  const close = (end: Partial<Range>) => {
    if (open !== undefined) out.push({ introduced: open, fixed: null, lastAffected: null, ...end });
    open = undefined;
  };
  for (const { introduced, fixed, last_affected: lastAffected } of events) {
    if (introduced) {
      close({});
      open = introduced;
    } else if (fixed) close({ fixed });
    else if (lastAffected) close({ lastAffected });
  }
  close({});
  return out;
}

function timeOf(text: string | undefined): string | null {
  const time = text === undefined ? Number.NaN : Date.parse(text);
  return Number.isNaN(time) ? null : new Date(time).toISOString();
}

export interface ParsedRecord {
  readonly id: string;
  /** When the record last changed, as OSV writes it. */
  readonly modified: string | null;
  readonly records: MalwareRecord[];
}

type RecordEntry = NonNullable<z.output<typeof recordSchema>['affected']>[number];

/** The versions and ranges that a record names, by package, without the registries we skip. */
function affectedByPackage(
  entries: readonly RecordEntry[],
): Map<string, { type: MalwareType; versions: string[]; ranges: Range[] }> {
  const byPackage = new Map<string, { type: MalwareType; versions: string[]; ranges: Range[] }>();
  for (const entry of entries) {
    const type = TYPE_OF_ECOSYSTEM.get(entry.package.ecosystem);
    if (type === undefined) continue;
    const key = `${type}:${normalizedName(type, entry.package.name)}`;
    const found = byPackage.get(key) ?? { type, versions: [], ranges: [] };
    byPackage.set(key, found);
    for (const version of entry.versions ?? []) if (version !== '') found.versions.push(version);
    const ranges = (entry.ranges ?? []).filter(({ type: kind }) => VERSION_RANGES.has(kind));
    for (const range of ranges.flatMap(({ events }) => rangesOf(events))) found.ranges.push(range);
  }
  return byPackage;
}

/**
 * Reads one record of OSV's malware list: the packages it is about, none when it is withdrawn or
 * about a registry Qualor does not check. Null when it is no such record, and when it is too large
 * to store as a whole: a part of it would call the other versions clean.
 */
export function parseMalwareRecord(body: Buffer): ParsedRecord | null {
  let json: unknown;
  try {
    json = JSON.parse(body.toString('utf8'));
  } catch {
    return null;
  }
  const { data } = recordSchema.safeParse(json);
  if (data === undefined) return null;
  const { id, modified, affected } = data;
  if (data.withdrawn) return { id, modified, records: [] };
  const publishedAt = timeOf(data.published);
  const records = [...affectedByPackage(affected ?? [])].map(
    ([key, { type, versions, ranges }]) => ({
      id,
      type,
      name: key.slice(type.length + 1),
      affected: { versions: [...new Set(versions)], ranges },
      publishedAt,
    }),
  );
  const isWhole = ({ affected: { versions, ranges } }: MalwareRecord) =>
    versions.length <= MAX_VERSIONS && ranges.length <= MAX_RANGES;
  if (!records.every(isWhole)) return null;
  return {
    id,
    modified,
    records: records.filter((r) => r.affected.versions.length + r.affected.ranges.length > 0),
  };
}

/** A time of OSV as text that sorts; null when it is none. */
function sortable(time: string | null): string | null {
  const [, seconds, fraction = ''] = OSV_TIME.exec(time ?? '') ?? [];
  return seconds === undefined ? null : `${seconds}.${fraction.padEnd(9, '0')}`;
}

/** Whether `time` is after `than`, both as OSV writes them. Null: before every time. */
export function isNewer(time: string | null, than: string | null): boolean {
  return (sortable(time) ?? '') > (sortable(than) ?? '');
}

/** What OSV's `modified_id.csv`, or its first part, says. */
export interface ChangeList {
  /**
   * The malware records that changed since the cursor, each with the time of its change.
   * `unknown`: the changes go back further than this part, or there is no cursor. `too_many`: more
   * than {@link MAX_CHANGES}.
   */
  readonly changed: ReadonlyMap<string, string> | 'unknown' | 'too_many';
  /** The time of the newest change to any record: the next cursor. */
  readonly newest: string;
  /** The time of the newest change to a malware record in this part. */
  readonly newestMalware: string | null;
}

const RECORD_ID = /^[A-Za-z0-9:._-]{1,100}$/;

interface Change {
  readonly id: string;
  /** The time of the change as OSV writes it, and as text that sorts. */
  readonly written: string;
  readonly time: string;
}

/** One line of the file; null when it is none. */
function changeOf(line: string): Change | null {
  const comma = line.indexOf(',');
  const written = line.slice(0, Math.max(0, comma));
  const id = line.slice(comma + 1);
  const time = sortable(written);
  return time === null || !RECORD_ID.test(id) ? null : { id, written, time };
}

/** The changes to malware records, and the first and last time of all; null: not such a file. */
function readChanges(lines: readonly string[]): {
  readonly malware: readonly Change[];
  readonly newest: string;
  readonly oldest: string;
} | null {
  const malware: Change[] = [];
  let newest: string | null = null;
  let oldest: string | null = null;
  for (const line of lines) {
    const change = changeOf(line);
    // The order tells whether this is the right file.
    if (change === null || (oldest !== null && change.time > oldest)) return null;
    oldest = change.time;
    newest ??= change.written;
    if (MALWARE_ID.test(change.id)) malware.push(change);
  }
  return newest === null || oldest === null ? null : { malware, newest, oldest };
}

/**
 * The malware records that changed since `cursor`, from OSV's `modified_id.csv` (the newest first)
 * or its first part (`complete: false`). Null: not such a file.
 */
export function changesSince(
  csv: string,
  cursor: string | null,
  complete: boolean,
): ChangeList | null {
  const lines = csv.split('\n');
  const last = lines.pop();
  if (complete && last !== undefined && last !== '') lines.push(last);
  const file = readChanges(lines);
  if (file === null) return null;
  const { malware, newest, oldest } = file;
  const newestMalware = malware[0]?.written ?? null;
  const from = sortable(cursor);
  if (from === null || !(complete || oldest < from)) {
    return { changed: 'unknown', newest, newestMalware };
  }
  const changed = new Map<string, string>();
  for (const { id, written, time } of malware) {
    if (time >= from && !changed.has(id)) changed.set(id, written);
  }
  return { changed: changed.size > MAX_CHANGES ? 'too_many' : changed, newest, newestMalware };
}
