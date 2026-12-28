import { randomBytes } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { mkdir, readdir, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { sql } from 'drizzle-orm';
import type { FastifyBaseLogger } from 'fastify';
import type { Config } from '../config';
import type { Db, Executor } from '../db/client';
import { LOCKS } from '../db/locks';
import { OutboundStreamError } from '../http/outbound';
import { mapConcurrent } from '../issues/query';
import { diskProblem, isDiskError } from '../vulndb/local';
import {
  fetchHttpsFile as realFetchHttpsFile,
  isOciProblem,
  openHttpsFile as realOpenHttpsFile,
  type OciProblem,
} from '../vulndb/oci';
import { enqueueRecheck as realEnqueueRecheck } from '../vulndb/recheck-queue';
import { maliciousBaseUrl, type VulndbSettings } from '../vulndb/settings';
import { MALWARE_ECOSYSTEMS, malwareTypeOf, type MalwareType } from './ecosystems';
import { changesSince, isNewer, MALWARE_ID, parseMalwareRecord, type ChangeList } from './osv';
import {
  MALWARE_TYPES,
  readMaliciousState,
  updateMaliciousState,
  type EcosystemState,
} from './state';
import { isMalwareChecked } from './status';
import {
  applyChanges,
  countEcosystem,
  knownIds,
  replaceEcosystem,
  type MalwareChange,
} from './store';
import { zipEntries, ZipProblem, type ZipLimits } from './zip-reader';

const MIB = 1024 * 1024;
/** The first part of the change list: about a month of npm. */
const LIST_PART_BYTES = 256 * 1024;
const LIST_MAX_BYTES = 64 * MIB;
const RECORD_MAX_BYTES = 8 * MIB;
/** All changed records of one run together; more is read from the file with all records. */
const RECORDS_MAX_BYTES = 64 * MIB;
const RECORDS_AT_ONCE = 8;
export const MALWARE_ZIP_MAX_BYTES = 1024 * MIB;
const ZIP_LIMITS: ZipLimits = {
  entries: 2_000_000,
  entryBytes: RECORD_MAX_BYTES,
  totalBytes: 4096 * MIB,
};
const LEFTOVER = /^malicious-[0-9a-f]{12}\.zip\.part$/;
/** A new name in `dir` for a file that is being received; {@link removeLeftovers} knows it. */
export const partFile = (dir: string): string =>
  join(dir, `malicious-${randomBytes(6).toString('hex')}.zip.part`);
/** Longer than any download may take: a file this old is of a run that was killed. */
const LEFTOVER_AGE_MS = 60 * 60_000;
/** How far the clocks of the server and of the source may differ. */
const CLOCK_SKEW_MS = 24 * 60 * 60_000;

export interface MaliciousUpdateDeps {
  db: Db;
  config: { vulndb: Pick<Config['vulndb'], 'dir' | 'internalHosts'> };
  /** Tests substitute the file client and the re-check queue. */
  fetchHttpsFile?: typeof realFetchHttpsFile;
  openHttpsFile?: typeof realOpenHttpsFile;
  enqueueRecheck?: typeof realEnqueueRecheck;
  now?: () => Date;
  logger?: Pick<FastifyBaseLogger, 'info' | 'warn'>;
  /** The server is stopping: a download is cut, and the check ends without a verdict. */
  shutdown?: AbortSignal;
}

type LastError = NonNullable<EcosystemState['lastError']>;
export interface Failed {
  problem: LastError;
}

export const failed = (code: string, message: string): Failed => ({ problem: { code, message } });
export const isFailed = (value: object): value is Failed => 'problem' in value;
const errorClass = (err: unknown): string =>
  err instanceof Error ? err.constructor.name : typeof err;
const timeOf = (deps: MaliciousUpdateDeps): string => (deps.now?.() ?? new Date()).toISOString();

/** Whether the server downloads the list: an uploaded one has no source to ask. */
export function isMalwareDownloaded(settings: VulndbSettings): boolean {
  return isMalwareChecked(settings) && settings.source.kind !== 'upload';
}

/** Logs the records that are read again later: a new shape of the data shows here first. */
function logUnreadable(deps: MaliciousUpdateDeps, type: MalwareType, ids: readonly string[]) {
  if (ids.length === 0) return;
  deps.logger?.warn(
    { component: 'vulndb', ecosystem: type, count: ids.length, ids: ids.slice(0, 10) },
    'malicious package records could not be read',
  );
}

/** Runs `change` as the only writer of the rows; the re-check is asked for last (its lock). */
async function writeRows<T extends { changed: number }>(
  deps: MaliciousUpdateDeps,
  change: (tx: Executor) => Promise<T>,
): Promise<T> {
  return deps.db.transaction(async (tx) => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(${LOCKS.maliciousPackages})`);
    const done = await change(tx);
    if (done.changed > 0) await (deps.enqueueRecheck ?? realEnqueueRecheck)(tx, { all: true });
    return done;
  });
}

/** A change list that was read, and what the state remembers of it. */
interface ReadList {
  readonly changes: ChangeList;
  readonly etag: string | null;
  readonly url: string;
}

export interface EcosystemFile {
  type: MalwareType;
  /** The file on disk; the caller removes it. */
  path: string;
  source: 'official' | 'mirror' | 'upload';
  /** The change list that was read before the file was downloaded, and the state before that. */
  list?: ReadList;
  before?: EcosystemState;
  /** Runs in the transaction that stores the rows, after them. */
  inTransaction?: (tx: Executor, state: EcosystemState) => Promise<void>;
}

/** Thrown out of the transaction, so that nothing of a refused file is stored. */
class Refused extends Error {
  constructor(readonly failure: Failed) {
    super(failure.problem.message);
  }
}

/** Reads the records of a file about one ecosystem, and keeps count of what is in it. */
class FileReader {
  entries = 0;
  /** Records about this ecosystem; and those about others, which no file of OSV has. */
  private own = 0;
  private foreign = 0;
  /** The time of the newest record: the changes after it are not in the file. */
  newest: string | null = null;
  /** The ids of the records that cannot be read: what was known of them stays. */
  readonly unreadable: string[] = [];

  constructor(
    private readonly file: EcosystemFile,
    private readonly signal: AbortSignal | undefined,
  ) {}

  async *records() {
    const { path, type } = this.file;
    const isRecord = (name: string) => name.startsWith('MAL-') && name.endsWith('.json');
    for await (const { name, body } of zipEntries(path, isRecord, ZIP_LIMITS)) {
      this.signal?.throwIfAborted();
      this.entries += 1;
      const id = name.slice(0, -'.json'.length);
      const record = parseMalwareRecord(body);
      if (record?.id !== id) {
        this.unreadable.push(MALWARE_ID.test(id) ? id : 'another name');
        continue;
      }
      if (isNewer(record.modified, this.newest)) this.newest = record.modified;
      const own = record.records.filter((one) => one.type === type);
      if (own.length > 0) this.own += 1;
      else if (record.records.length > 0) this.foreign += 1;
      yield* own;
    }
  }

  /** Why the file is not to be believed; null when it is. `before`: the rows it replaces. */
  problem(before: number): Failed | null {
    const { osv } = MALWARE_ECOSYSTEMS[this.file.type];
    const bad = this.unreadable.length;
    if (bad > Math.max(1, this.entries / 100) || (bad > 0 && bad === this.entries)) {
      return failed(
        'INVALID_DATA',
        `${bad} of ${this.entries} records in the file of ${osv} cannot be read`,
      );
    }
    // Every record withdrawn is possible; no record at all, or only those of others, is not.
    const isOther = this.foreign > 0 || (this.entries === 0 && before > 0);
    if (this.own === 0 && (isOther || this.file.source === 'upload')) {
      return failed('INVALID_DATA', `The file has no malicious packages of ${osv}`);
    }
    return null;
  }
}

/**
 * Replaces the list of one ecosystem with OSV's file of all its records, downloaded or uploaded,
 * in one transaction with the state. A file that cannot be used changes nothing: the answer says
 * why, and the state is not touched. Nor does a download during which another file was loaded: an
 * administrator uploaded it.
 */
export async function loadEcosystemFile(
  deps: MaliciousUpdateDeps,
  file: EcosystemFile,
): Promise<{ count: number; changed: number } | Failed> {
  const { type, source, list } = file;
  const reader = new FileReader(file, deps.shutdown);
  try {
    const done = await writeRows(deps, async (tx) => {
      const stored = (await readMaliciousState(tx))[type];
      const before = stored.count ?? 0;
      if (file.before && !isSameLoad(file.before, stored)) return { count: before, changed: 0 };
      const replaced = await replaceEcosystem(tx, type, reader.records(), reader.unreadable);
      const problem = reader.problem(before);
      if (problem !== null) throw new Refused(problem);
      // The list can be ahead of the file: then the next check starts at the file's last record.
      const isCurrent = list !== undefined && !isNewer(list.changes.newestMalware, reader.newest);
      const at = timeOf(deps);
      const state = await updateMaliciousState(tx, type, (old) => ({
        ...old,
        source,
        cursor: isCurrent ? list.changes.newest : reader.newest,
        etag: isCurrent ? list.etag : null,
        url: list?.url ?? null,
        count: replaced.count,
        loadedAt: at,
        lastCheckAt: at,
        lastError: null,
      }));
      await file.inTransaction?.(tx, state);
      return replaced;
    });
    logUnreadable(deps, type, reader.unreadable);
    deps.logger?.info(
      { component: 'vulndb', ecosystem: type, ...done },
      'malicious packages loaded',
    );
    return done;
  } catch (err) {
    if (err instanceof Refused) {
      logUnreadable(deps, type, reader.unreadable);
      return err.failure;
    }
    if (err instanceof ZipProblem) return failed(err.code, err.message);
    throw err;
  }
}

/** The same rows as when `before` was read: nobody loaded a file since. */
const isSameLoad = (before: EcosystemState, state: EcosystemState): boolean =>
  (['source', 'cursor', 'etag', 'loadedAt', 'count'] as const).every(
    (key) => before[key] === state[key],
  );

interface ReadRecords {
  readonly changes: readonly MalwareChange[];
  readonly unreadable: readonly string[];
  /** From before the change that the list names: a cache on the way still has them. */
  readonly stale: readonly MalwareChange[];
}

/** One ecosystem at its source, for the length of one check. */
class Source {
  readonly base: string;
  readonly osv: string;

  constructor(
    readonly deps: MaliciousUpdateDeps,
    readonly settings: VulndbSettings,
    readonly type: MalwareType,
  ) {
    this.base = maliciousBaseUrl(settings.source);
    this.osv = MALWARE_ECOSYSTEMS[type].osv;
  }

  get kind(): 'official' | 'mirror' {
    const { source } = this.settings;
    return source.kind === 'mirror' && source.maliciousUrl !== null ? 'mirror' : 'official';
  }

  private urlOf(file: string): string {
    return `${this.base}/${this.osv}/${file}`;
  }

  private options(maxBytes: number) {
    const { config, shutdown } = this.deps;
    return {
      internalHosts: config.vulndb.internalHosts,
      maxBytes,
      ...(shutdown ? { signal: shutdown } : {}),
    };
  }

  private failed(file: string, { code, message }: OciProblem): Failed {
    const host = new URL(this.base).host;
    return failed(code, code === 'NOT_FOUND' ? `${host} has no file ${this.osv}/${file}` : message);
  }

  /** The records that changed since the last check: from the first part, else the whole list. */
  async changes(state: EcosystemState): Promise<ReadList | 'not_modified' | Failed> {
    const file = 'modified_id.csv';
    const fetch = this.deps.fetchHttpsFile ?? realFetchHttpsFile;
    // Another address starts again: its list need not say the same as the one before.
    const cursor = state.loadedAt === null || state.url !== this.base ? null : state.cursor;
    const part = { etag: state.etag, range: { bytes: LIST_PART_BYTES } };
    for (const more of cursor === null ? [{}] : [part, {}]) {
      const got = await fetch(this.urlOf(file), { ...this.options(LIST_MAX_BYTES), ...more });
      if (isOciProblem(got)) return this.failed(file, got);
      if (got.kind === 'not_modified') return 'not_modified';
      const isWhole = got.complete ?? true;
      const changes = changesSince(got.body.toString('utf8'), cursor, isWhole);
      if (changes === null) {
        return failed('INVALID_DATA', `${this.osv}/${file} is not a list of changes`);
      }
      // As a cursor it would hide every change until then.
      const { newest } = changes;
      const limit = new Date(Date.parse(timeOf(this.deps)) + CLOCK_SKEW_MS).toISOString();
      if (isNewer(newest, limit)) {
        return failed(
          'INVALID_DATA',
          `${this.osv}/${file} names a change in the future: ${newest}`,
        );
      }
      if (changes.changed !== 'unknown' || isWhole)
        return { changes, etag: got.etag, url: this.base };
    }
    return failed('INVALID_DATA', `${this.osv}/${file} is not whole`);
  }

  /** These records as they are now; `missing`: read the file with all records instead. */
  async records(changed: ReadonlyMap<string, string>): Promise<ReadRecords | 'missing' | Failed> {
    const fetch = this.deps.fetchHttpsFile ?? realFetchHttpsFile;
    const unreadable: string[] = [];
    const stale: MalwareChange[] = [];
    const changes: MalwareChange[] = [];
    let bytes = 0;
    /** The first answer that ends it all: no further record is asked for. */
    let end: 'missing' | Failed | undefined;
    await mapConcurrent([...changed], RECORDS_AT_ONCE, async ([id, time]) => {
      if (end !== undefined) return;
      const file = `${id}.json`;
      const got = await fetch(this.urlOf(file), this.options(RECORD_MAX_BYTES));
      if (isOciProblem(got)) {
        if (got.code === 'TOO_LARGE') unreadable.push(id);
        // A file store that lists nothing answers 403 for a file it does not have.
        else if (got.code === 'NOT_FOUND' || got.code === 'AUTH') end ??= 'missing';
        else end ??= this.failed(file, got);
        return;
      }
      if (got.kind === 'not_modified') return;
      bytes += got.body.length;
      if (bytes > RECORDS_MAX_BYTES) {
        end ??= 'missing';
        return;
      }
      const record = parseMalwareRecord(got.body);
      if (record?.id !== id) {
        unreadable.push(id);
        return;
      }
      const change = { id, records: record.records.filter((r) => r.type === this.type) };
      (isNewer(time, record.modified) ? stale : changes).push(change);
    });
    return end ?? { changes, unreadable, stale };
  }

  /** Downloads the file with all records and loads it. */
  async loadAll(before: EcosystemState, list: ReadList): Promise<LastError | null> {
    const { deps, type } = this;
    const { dir } = deps.config.vulndb;
    const path = partFile(dir);
    const file = 'all.zip';
    try {
      const open = deps.openHttpsFile ?? realOpenHttpsFile;
      const chunks = await open(this.urlOf(file), this.options(MALWARE_ZIP_MAX_BYTES));
      if (isOciProblem(chunks)) return this.failed(file, chunks).problem;
      await mkdir(dir, { recursive: true });
      await pipeline(chunks, createWriteStream(path, { flags: 'wx' }));
      const loaded = await loadEcosystemFile(deps, {
        type,
        path,
        source: this.kind,
        list,
        before,
      });
      return isFailed(loaded) ? loaded.problem : null;
    } catch (err) {
      if (isDiskError(err)) return diskProblem(dir, err, 'The list of malicious packages');
      if (err instanceof OutboundStreamError) {
        const code = err.cause === 'too_large' ? 'TOO_LARGE' : 'STREAM_FAILED';
        return { code, message: err.reason };
      }
      throw err;
    } finally {
      await rm(path, { force: true }).catch(() => undefined);
    }
  }
}

/**
 * Stores changed records, unless a file was loaded in between. The cursor moves on when all of
 * them were read: else the next check reads them again, until there are too many and the file with
 * all records is read. It never moves back to an older list. An old copy of a record counts when
 * nothing is known of it yet.
 */
async function storeChanges(
  source: Source,
  before: EcosystemState,
  list: ReadList,
  { changes, unreadable, stale }: ReadRecords,
): Promise<void> {
  const { deps, type } = source;
  const isAll = unreadable.length + stale.length === 0;
  const { newest } = list.changes;
  const { changed } = await writeRows(deps, async (tx) => {
    if (!isSameLoad(before, (await readMaliciousState(tx))[type])) return { changed: 0 };
    const known = await knownIds(
      tx,
      type,
      stale.map(({ id }) => id),
    );
    const current = [...changes, ...stale.filter(({ id }) => !known.has(id))];
    const written = current.length === 0 ? 0 : await applyChanges(tx, type, current);
    const count = await countEcosystem(tx, type);
    await updateMaliciousState(tx, type, (state) => ({
      ...state,
      source: source.kind,
      cursor: isAll && isNewer(newest, state.cursor) ? newest : state.cursor,
      etag: isAll ? list.etag : null,
      url: list.url,
      count,
      lastCheckAt: timeOf(deps),
      lastError: null,
    }));
    return { changed: written };
  });
  if (changed > 0) {
    deps.logger?.info(
      { component: 'vulndb', ecosystem: type, changed },
      'malicious packages updated',
    );
  }
}

/** One check of one ecosystem: null when its list is current now, else what is wrong. */
async function checkEcosystem(source: Source, state: EcosystemState): Promise<LastError | null> {
  const { deps, type } = source;
  const list = await source.changes(state);
  if (list === 'not_modified') {
    const lastCheckAt = timeOf(deps);
    await updateMaliciousState(deps.db, type, (s) => ({ ...s, lastCheckAt, lastError: null }));
    return null;
  }
  if (isFailed(list)) return list.problem;
  const { changed } = list.changes;
  if (typeof changed === 'string') return source.loadAll(state, list);
  const read = await source.records(changed);
  if (read === 'missing') return source.loadAll(state, list);
  if (isFailed(read)) return read.problem;
  await storeChanges(source, state, list, read);
  const left = [...read.unreadable, ...read.stale.map(({ id }) => id)];
  logUnreadable(deps, type, left);
  // One odd record is read again; most of them odd: something else is wrong.
  if (left.length <= 1 || left.length <= changed.size / 2) return null;
  const what = `${left.length} of ${changed.size} changed records of ${source.osv} cannot be read, or are older than the list says`;
  return failed('INVALID_DATA', what).problem;
}

/**
 * The ecosystems of the stored inventories, and those an analysis asked for (request.ts). It
 * remembers the first ones as asked for too: the settings page shows the lists that are needed,
 * also those that could not be loaded and those an administrator has to upload.
 */
async function wantedTypes(deps: MaliciousUpdateDeps): Promise<MalwareType[]> {
  const { db } = deps;
  const { rows } = await db.execute<{ ecosystem: string }>(sql`
    SELECT DISTINCT ecosystem FROM branch_dependencies
     UNION
    SELECT DISTINCT ecosystem FROM version_dependencies`);
  const used = new Set(rows.map((row) => malwareTypeOf(row.ecosystem)));
  const state = await readMaliciousState(db);
  const wanted = MALWARE_TYPES.filter((type) => used.has(type) || state[type].requestedAt !== null);
  for (const type of wanted) {
    if (state[type].requestedAt !== null) continue;
    const requestedAt = timeOf(deps);
    await updateMaliciousState(db, type, (now) => ({
      ...now,
      requestedAt: now.requestedAt ?? requestedAt,
    }));
  }
  return wanted;
}

/** Removes the downloads of runs that were killed. Never throws. */
export async function removeLeftovers(dir: string): Promise<void> {
  try {
    for (const name of await readdir(dir)) {
      if (!LEFTOVER.test(name)) continue;
      const path = join(dir, name);
      const { mtimeMs } = await stat(path);
      if (Date.now() - mtimeMs > LEFTOVER_AGE_MS) await rm(path, { force: true });
    }
  } catch {
    // No directory yet, or a file that another run removed: the next run looks again.
  }
}

/**
 * The part of a `vulndb.update` run that keeps OSV's list of malicious packages current, one
 * ecosystem after the other and only those that an inventory has. Each has its own state: a
 * problem becomes its `lastError`, its rows stay, and the next one still runs. A stop of the
 * server cuts a download and records nothing. While an administrator uploads the lists, it only
 * finds out which ones are needed.
 */
export async function updateMalicious(
  deps: MaliciousUpdateDeps,
  settings: VulndbSettings,
): Promise<void> {
  if (!isMalwareChecked(settings)) return;
  const wanted = await wantedTypes(deps);
  if (!isMalwareDownloaded(settings)) return;
  const stopping = (): boolean => deps.shutdown?.aborted === true;
  await removeLeftovers(deps.config.vulndb.dir);
  for (const type of wanted) {
    if (stopping()) return;
    const before = (await readMaliciousState(deps.db))[type];
    let error: LastError | null;
    try {
      error = await checkEcosystem(new Source(deps, settings, type), before);
    } catch (err) {
      // Neither the source's answer nor its data: log its class, show a fixed text.
      if (!stopping()) {
        deps.logger?.warn(
          { component: 'vulndb', ecosystem: type, errorClass: errorClass(err) },
          'malicious packages update failed',
        );
      }
      error = { code: 'UPDATE_FAILED', message: 'The update failed. See the server log' };
    }
    if (error === null) continue;
    // The stop cut the download: what it ran into says nothing about the source.
    if (stopping()) return;
    const lastError = error;
    const lastCheckAt = timeOf(deps);
    // A file that was uploaded meanwhile is good: the problem was with the download.
    await updateMaliciousState(deps.db, type, (state) =>
      state.loadedAt === before.loadedAt ? { ...state, lastCheckAt, lastError } : state,
    );
  }
}
