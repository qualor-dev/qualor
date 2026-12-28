import { sql } from 'drizzle-orm';
import { jsonChunks } from '../db/bulk';
import type { Db } from '../db/client';
import { readVulndbSettings } from '../vulndb/settings';
import { malwareTypeOf } from './ecosystems';
import { malwareUrl } from './osv';
import { isMalwareChecked } from './status';
import { findMalicious, packageKey } from './store';

/** What {@link syncMaliciousMatches} needs to know of a package of an inventory. */
export interface InventoryPackage {
  ecosystem: string;
  name: string;
  version: string;
}

interface MatchRow {
  purl: string;
  vulnerability_id: string;
  primary_url: string;
  published_at: string | null;
}

/** The rows the packages of `purls` must have, by the list as it is now. */
async function wantedMatches(
  db: Db,
  purls: ReadonlyMap<string, InventoryPackage>,
): Promise<MatchRow[]> {
  if (!isMalwareChecked(await readVulndbSettings(db))) return [];
  const packages = [...purls].flatMap(([purl, { ecosystem, name, version }]) => {
    const type = malwareTypeOf(ecosystem);
    return type === null ? [] : [{ purl, type, name, version }];
  });
  const known = await findMalicious(db, packages);
  return packages.flatMap((one) =>
    (known.get(packageKey(one)) ?? []).map(({ id, publishedAt }) => ({
      purl: one.purl,
      vulnerability_id: id,
      primary_url: malwareUrl(id),
      published_at: publishedAt === null ? null : new Date(publishedAt).toISOString(),
    })),
  );
}

/**
 * Makes the `MAL-` matches of these packages equal to the list of malicious packages, so the
 * re-check gives them rows on the Vulnerabilities tab like any other match. Trivy's matches are not
 * touched: a new database replaces those (vulnerabilities/recheck.ts), and the list changes without
 * one. While the list is switched off, no package has such a match.
 */
export async function syncMaliciousMatches(
  db: Db,
  purls: ReadonlyMap<string, InventoryPackage>,
): Promise<void> {
  const wanted = await wantedMatches(db, purls);
  await db.transaction(async (tx) => {
    const kept = JSON.stringify(wanted.map((row) => `${row.purl}\n${row.vulnerability_id}`));
    for (const chunk of jsonChunks([...purls.keys()])) {
      await tx.execute(sql`
        DELETE FROM vulnerability_matches m
         USING jsonb_array_elements_text(${chunk}::jsonb) AS p(purl)
         WHERE m.purl = p.purl AND m.vulnerability_id LIKE 'MAL-%'
           AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(${kept}::jsonb) AS k(key)
                            WHERE k.key = m.purl || E'\\n' || m.vulnerability_id)`);
    }
    for (const chunk of jsonChunks(wanted)) {
      await tx.execute(sql`
        INSERT INTO vulnerability_matches (purl, vulnerability_id, severity, title, fixed_version,
          primary_url, published_at, vendor_ids)
        SELECT r.purl, r.vulnerability_id, 'critical', 'Known malicious package', NULL,
               r.primary_url, r.published_at, '{}'
          FROM jsonb_to_recordset(${chunk}::jsonb) AS r(purl text, vulnerability_id text,
               primary_url text, published_at timestamptz)
        ON CONFLICT (purl, vulnerability_id) DO UPDATE
          SET severity = excluded.severity, title = excluded.title,
              fixed_version = excluded.fixed_version, primary_url = excluded.primary_url,
              published_at = excluded.published_at, vendor_ids = excluded.vendor_ids`);
    }
  });
}
