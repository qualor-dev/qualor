import { sql } from 'drizzle-orm';
import { BULK_MAX_ROWS, jsonChunks, textList } from '../db/bulk';
import type { Executor } from '../db/client';
import { isMalwareType, normalizedName, type MalwareType } from './ecosystems';
import { isAffected, type AffectedVersions } from './match';
import type { MalwareRecord } from './osv';

/** A package of an inventory; the name as the lockfile writes it. */
export interface PackageRef {
  readonly type: MalwareType;
  readonly name: string;
  readonly version: string;
}

/** A record that calls a package malicious. */
export interface MaliciousMatch {
  readonly id: string;
  readonly publishedAt: string | null;
}

const nameKey = (type: string, name: string) => `${type}\u0000${name}`;

/** One key for every way to write the name of a package. */
export const packageKey = ({ type, name, version }: PackageRef): string =>
  `${nameKey(type, normalizedName(type, name))}\u0000${version}`;

/** A record and the package it names, as one text. */
const recordKey = (id: string, name: string) => `${id} ${name}`;

/** Writes records; answers how many are new or say something else than before. */
async function upsert(tx: Executor, records: readonly MalwareRecord[]): Promise<number> {
  const rows = records.map(({ id, type, name, affected, publishedAt }) => ({
    purl_type: type,
    name,
    malware_id: id,
    versions: affected.versions,
    ranges: affected.ranges,
    published_at: publishedAt,
  }));
  let changed = 0;
  for (const chunk of jsonChunks(rows)) {
    const written = await tx.execute(sql`
      INSERT INTO malicious_packages AS m (purl_type, name, malware_id, versions, ranges, published_at)
      SELECT DISTINCT ON (r.purl_type, r.name, r.malware_id)
             r.purl_type, r.name, r.malware_id, r.versions, r.ranges, r.published_at
        FROM jsonb_to_recordset(${chunk}::jsonb) AS r(purl_type text, name text, malware_id text,
             versions text[], ranges jsonb, published_at timestamptz)
      ON CONFLICT (purl_type, name, malware_id) DO UPDATE
        SET versions = excluded.versions, ranges = excluded.ranges,
            published_at = excluded.published_at
      WHERE (m.versions, m.ranges, m.published_at)
            IS DISTINCT FROM (excluded.versions, excluded.ranges, excluded.published_at)`);
    changed += written.rowCount ?? 0;
  }
  return changed;
}

/**
 * Makes the table hold exactly `records` for one ecosystem; `tx` is a transaction, so a list that
 * breaks off leaves everything as it was. `changed` counts new, different and removed rows.
 * `kept`: ids whose rows stay although `records` does not have them; read after the last record,
 * so whoever makes the records can still add to it.
 */
export async function replaceEcosystem(
  tx: Executor,
  type: MalwareType,
  records: AsyncIterable<MalwareRecord>,
  kept: readonly string[] = [],
): Promise<{ count: number; changed: number }> {
  const seen = new Set<string>();
  let changed = 0;
  let batch: MalwareRecord[] = [];
  for await (const record of records) {
    seen.add(recordKey(record.id, record.name));
    batch.push(record);
    if (batch.length < BULK_MAX_ROWS) continue;
    changed += await upsert(tx, batch);
    batch = [];
  }
  changed += await upsert(tx, batch);
  const gone = await tx.execute(sql`
    DELETE FROM malicious_packages
     WHERE purl_type = ${type}
       AND malware_id || ' ' || name NOT IN ${textList([...seen])}
       AND malware_id NOT IN ${textList(kept)}`);
  return { count: await countEcosystem(tx, type), changed: changed + (gone.rowCount ?? 0) };
}

/** How many packages of one ecosystem the table has, one for each record about them. */
export async function countEcosystem(tx: Executor, type: MalwareType): Promise<number> {
  const { rows } = await tx.execute<{ count: number }>(
    sql`SELECT count(*)::int AS count FROM malicious_packages WHERE purl_type = ${type}`,
  );
  return rows[0]?.count ?? 0;
}

/** Those of `ids` that the table has rows of. */
export async function knownIds(
  tx: Executor,
  type: MalwareType,
  ids: readonly string[],
): Promise<Set<string>> {
  if (ids.length === 0) return new Set();
  const { rows } = await tx.execute<{ id: string }>(sql`
    SELECT DISTINCT malware_id AS id FROM malicious_packages
     WHERE purl_type = ${type} AND malware_id IN ${textList(ids)}`);
  return new Set(rows.map(({ id }) => id));
}

/** What a record says now: no package when it is withdrawn or gone. */
export interface MalwareChange {
  readonly id: string;
  readonly records: readonly MalwareRecord[];
}

/** Replaces the rows of single records of one ecosystem; answers how many rows are different. */
export async function applyChanges(
  tx: Executor,
  type: MalwareType,
  changes: readonly MalwareChange[],
): Promise<number> {
  const records = changes.flatMap((change) => change.records);
  const kept = records.map(({ id, name }) => recordKey(id, name));
  const gone = await tx.execute(sql`
    DELETE FROM malicious_packages
     WHERE purl_type = ${type}
       AND malware_id IN ${textList(changes.map(({ id }) => id))}
       AND malware_id || ' ' || name NOT IN ${textList(kept)}`);
  return (gone.rowCount ?? 0) + (await upsert(tx, records));
}

interface Row extends Record<string, unknown> {
  purl_type: string;
  name: string;
  malware_id: string;
  versions: string[];
  ranges: AffectedVersions['ranges'];
  published_at: string | Date | null;
}

/** Adds the record of `row` to those of `packages`, all of its name, whose version it names. */
function addMatches(
  found: Map<string, MaliciousMatch[]>,
  row: Row,
  packages: readonly PackageRef[],
): void {
  const match: MaliciousMatch = {
    id: row.malware_id,
    publishedAt: row.published_at === null ? null : new Date(row.published_at).toISOString(),
  };
  const versions = new Set<string>();
  for (const one of packages) {
    if (versions.has(one.version) || !isAffected(one.type, one.version, row)) continue;
    versions.add(one.version);
    const key = packageKey(one);
    found.set(key, [...(found.get(key) ?? []), match]);
  }
}

/** The records about these packages, by {@link packageKey}, the lowest id first. */
export async function findMalicious(
  db: Executor,
  packages: readonly PackageRef[],
): Promise<Map<string, MaliciousMatch[]>> {
  const byName = new Map<string, PackageRef[]>();
  for (const one of packages) {
    const key = nameKey(one.type, normalizedName(one.type, one.name));
    const list = byName.get(key);
    if (list === undefined) byName.set(key, [one]);
    else list.push(one);
  }
  const names = [...byName.keys()].map((key) => {
    const [type = '', name = ''] = key.split('\u0000', 2);
    return { type, name };
  });
  const found = new Map<string, MaliciousMatch[]>();
  for (const chunk of jsonChunks(names)) {
    const { rows } = await db.execute<Row>(sql`
      SELECT m.purl_type, m.name, m.malware_id, m.versions, m.ranges, m.published_at
        FROM jsonb_to_recordset(${chunk}::jsonb) AS p(type text, name text)
        JOIN malicious_packages m ON m.purl_type = p.type AND m.name = p.name
       ORDER BY m.malware_id`);
    for (const row of rows) {
      if (!isMalwareType(row.purl_type)) continue;
      addMatches(found, row, byName.get(nameKey(row.purl_type, row.name)) ?? []);
    }
  }
  return found;
}
