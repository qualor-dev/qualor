import type { DependencyEntry, Report } from '@qualor/shared';
import { sql } from 'drizzle-orm';
import { jsonChunks } from '../db/bulk';
import type { Db } from '../db/client';
import { inventoryOf } from '../dependencies/findings';
import type { ProcessLogger } from '../ingest/fields';
import { mapConcurrent } from '../issues/query';
import { readVulndbSettings } from '../vulndb/settings';
import { firstPublished, LONG_AGO, type RegistryClient } from './client';
import { excluder } from './exclude';
import { REGISTRIES, registryName, registryTypeOf, type RegistryType } from './registries';

const ASKED_AT_ONCE = 16;
const ONE_ANSWER_MS = 5_000;
const ALL_ANSWERS_MS = 20_000;
const MAX_NAMES = 2_000;
/** A name that got no publication date is asked for again after this long. */
const UNDATED_HOURS = 24;

/** What the public registries say about the direct dependencies of one report. */
export type PackageFacts =
  | { enabled: false }
  | {
      enabled: true;
      /** When it was asked: what is new is new at this time. */
      at: Date;
      /** By {@link factKey}: when a package was first published, or that there is none. */
      byKey: ReadonlyMap<string, Date | 'not_found'>;
      /** Names without an answer; null when the lookup as a whole failed. */
      missing: number | null;
      /** Names that the API does not take: nothing is known of them, now or later. */
      refused: readonly string[];
    };

export interface LookupDeps {
  db: Db;
  client: RegistryClient;
  logger?: ProcessLogger;
  now?: () => Date;
  /** For tests: the time for all answers, and the most names asked for in one analysis. */
  totalMs?: number;
  maxNames?: number;
}

interface Name {
  readonly type: RegistryType;
  readonly name: string;
}

export const factKey = (type: RegistryType, name: string): string => `${type}\u0000${name}`;
const keyOf = ({ type, name }: Name): string => factKey(type, name);

/**
 * Files that mark no direct dependencies, because they name nothing else: somebody wrote each name
 * into them.
 */
const WRITTEN_BY_HAND: ReadonlySet<string> = new Set(['pip', 'packages-props']);

/** The package to look up for a dependency; null for one that is not looked up. */
export function lookedUp(
  entry: Pick<DependencyEntry, 'ecosystem' | 'name'> & { direct?: boolean | null | undefined },
  isExcluded: (name: string) => boolean,
): Name | null {
  const isDirect = entry.direct ?? WRITTEN_BY_HAND.has(entry.ecosystem);
  const type = registryTypeOf(entry.ecosystem);
  if (!isDirect || type === null || isExcluded(entry.name)) return null;
  const name = registryName(type, entry.name);
  return name === null || isExcluded(name) ? null : { type, name };
}

/** The answers that are stored and still count. */
async function storedAnswers(
  db: Db,
  names: readonly Name[],
  now: Date,
): Promise<Map<string, Date | 'not_found'>> {
  const answers = new Map<string, Date | 'not_found'>();
  const since = new Date(now.getTime() - UNDATED_HOURS * 3_600_000).toISOString();
  for (const chunk of jsonChunks(names)) {
    const { rows } = await db.execute<{
      purl_type: RegistryType;
      name: string;
      first_published_at: string | Date | null;
    }>(sql`
      SELECT p.purl_type, p.name, p.first_published_at
        FROM jsonb_to_recordset(${chunk}::jsonb) AS n(type text, name text)
        JOIN package_publications p ON p.purl_type = n.type AND p.name = n.name
       WHERE p.first_published_at > ${LONG_AGO.toISOString()}::timestamptz
          OR p.checked_at > ${since}::timestamptz`);
    for (const row of rows) {
      const first = row.first_published_at;
      answers.set(factKey(row.purl_type, row.name), first === null ? 'not_found' : new Date(first));
    }
  }
  return answers;
}

/** Stores answers. A real date is final: an answer that knows less never replaces it. */
async function storeAnswers(
  db: Db,
  answers: readonly (Name & { first: Date | 'not_found' })[],
  now: Date,
): Promise<void> {
  const rows = answers
    .map(({ type, name, first }) => ({
      type,
      name,
      first: first === 'not_found' ? null : first.toISOString(),
    }))
    // One order for every writer, so that two analyses never wait for each other's rows.
    .sort((a, b) => (keyOf(a) < keyOf(b) ? -1 : 1));
  for (const chunk of jsonChunks(rows)) {
    await db.execute(sql`
      INSERT INTO package_publications AS p (purl_type, name, first_published_at, checked_at)
      SELECT r.type, r.name, r.first, ${now.toISOString()}::timestamptz
        FROM jsonb_to_recordset(${chunk}::jsonb) AS r(type text, name text, first timestamptz)
      ON CONFLICT (purl_type, name) DO UPDATE
        SET first_published_at =
              CASE WHEN p.first_published_at > ${LONG_AGO.toISOString()}::timestamptz
                   THEN p.first_published_at ELSE excluded.first_published_at END,
            checked_at = excluded.checked_at`);
  }
}

interface Asked {
  /** Only for the names that it knows something about. */
  answers: (Name & { first: Date | 'not_found' })[];
  /** The names that it does not take. */
  refused: Name[];
}

/** Asks the API for `names`. */
async function ask(deps: LookupDeps, names: readonly Name[]): Promise<Asked> {
  const signal = AbortSignal.timeout(deps.totalMs ?? ALL_ANSWERS_MS);
  const one = (type: RegistryType, name: string) =>
    signal.aborted
      ? Promise.resolve(null)
      : firstPublished(type, name, { ...deps.client, timeoutMs: ONE_ANSWER_MS, signal });
  const got = await mapConcurrent(names, ASKED_AT_ONCE, async ({ type, name }) => {
    const first = await one(type, name);
    return first === null ? [] : [{ type, name, first }];
  });
  const all = got.flat();
  // An API that moved, or a proxy on the way, knows no package at all: that is no answer.
  const unknown = new Set(all.filter((a) => !(a.first instanceof Date)).map((a) => a.type));
  for (const type of unknown) {
    const isKnowing =
      all.some((a) => a.type === type && a.first instanceof Date) ||
      (await one(type, REGISTRIES[type].known)) instanceof Date;
    if (isKnowing) unknown.delete(type);
  }
  const asked: Asked = { answers: [], refused: [] };
  for (const { first, ...name } of all) {
    if (!(first instanceof Date) && unknown.has(name.type)) continue;
    if (first === 'refused') asked.refused.push(name);
    else asked.answers.push({ ...name, first });
  }
  return asked;
}

/**
 * Asks when the direct dependencies of a report were first published, if an administrator
 * switched the registry check on. Before the ingestion's transaction, which must not wait for
 * another server. Only names leave this server, never an excluded one. Never throws: what has no
 * answer in time is counted as missing.
 */
export async function lookUpPackages(deps: LookupDeps, report: Report): Promise<PackageFacts> {
  const now = deps.now?.() ?? new Date();
  try {
    const { registryCheck } = await readVulndbSettings(deps.db);
    if (!registryCheck.enabled) return { enabled: false };
    const isExcluded = excluder(registryCheck.exclude);
    const names = new Map<string, Name>();
    for (const entry of inventoryOf(report) ?? []) {
      const name = lookedUp(entry, isExcluded);
      if (name !== null) names.set(keyOf(name), name);
    }
    const byKey = await storedAnswers(deps.db, [...names.values()], now);
    const open = [...names.values()].filter((name) => !byKey.has(keyOf(name)));
    const { answers, refused } = await ask(deps, open.slice(0, deps.maxNames ?? MAX_NAMES));
    if (answers.length > 0) await storeAnswers(deps.db, answers, now);
    for (const answer of answers) byKey.set(keyOf(answer), answer.first);
    const missing = names.size - byKey.size - refused.length;
    if (open.length > 0) {
      deps.logger?.info(
        { names: names.size, asked: open.length, missing, refused: refused.length },
        'packages looked up in their registries',
      );
    }
    return { enabled: true, at: now, byKey, missing, refused: refused.map(({ name }) => name) };
  } catch (err) {
    deps.logger?.warn(
      { errorClass: err instanceof Error ? err.constructor.name : typeof err },
      'packages could not be looked up in their registries',
    );
    return { enabled: true, at: now, byKey: new Map(), missing: null, refused: [] };
  }
}
