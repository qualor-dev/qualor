import { createHash, randomBytes } from 'node:crypto';
import {
  constants,
  createWriteStream,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  type Stats,
  writeFileSync,
} from 'node:fs';
import { open, type FileHandle } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import {
  readTarGz,
  TarError,
  VULNDB_INFLATE_DEADLINE_MS,
  VULNDB_MAX_INFLATED_BYTES,
  type TarLimits,
  type TarWant,
} from '@qualor/shared/tar';
import { real, within } from '../analyzers/binary';
import { createWorkDir, releaseWorkDir, trackWorkDir } from '../analyzers/runner';
import { cacheInRepository, readDatabaseDate } from '../analyzers/trivy';
import type { Logger } from '../log';
import { clean, type ServerEndpoint } from '../server/http';
import { downloadServerVulndb, fetchServerVulndb, type ServerVulndb } from '../server/vulndb';

type Env = Readonly<Record<string, string | undefined>>;

export interface VulnerabilityDbInput {
  /** The server the token may be sent to; null without one and under `--dry-run`. */
  endpoint: ServerEndpoint | null;
  root: string;
  env: Env;
  log: Logger;
  now: () => Date;
  /** Where a private copy is extracted (the system's temporary directory by default). */
  tempRoot?: string;
  /** Test seam: smaller inflate caps than the server's (`VULNDB_MAX_INFLATED_BYTES`, …). */
  unpackLimits?: { maxBytes?: number; deadlineMs?: number };
}

export interface VulnerabilityDbChoice {
  /**
   * The Trivy cache directory (its database in `db/`) the scan uses; null keeps today's choice:
   * `QUALOR_TRIVY_CACHE_DIR` when it is outside the checkout, else the image's.
   */
  dir: string | null;
  /** Report warnings, each code at most once. */
  warnings: { code: string; message: string }[];
  /** Removes the private copy; never throws. Called after the analyzers. */
  cleanup: () => Promise<void>;
}

/**
 * Where the scanner keeps the server's database archive (P6): `QUALOR_TRIVY_CACHE_DIR` when it is
 * set and absolute, else `<home>/.cache/qualor/trivy`. Throws when the home directory cannot be
 * named (`os.homedir()`); `resolveVulnerabilityDb` catches that.
 */
export function vulnerabilityCacheDir(env: Env): string {
  const named = env['QUALOR_TRIVY_CACHE_DIR'];
  if (named !== undefined && named !== '' && path.isAbsolute(named)) return named;
  return path.join(os.homedir(), '.cache', 'qualor', 'trivy');
}

/** `dir` as a `/`-separated path inside `root` (on-disk names first); null outside or at the root. */
function repositoryPath(root: string, dir: string): string | null {
  for (const [r, d] of [
    [real(root), real(dir)],
    [path.resolve(root), path.resolve(dir)],
  ] as const) {
    if (!within(r, d)) continue;
    const rel = path.relative(r, d);
    return rel === '' ? null : rel.split(path.sep).join('/');
  }
  return null;
}

/**
 * The cache directory (`vulnerabilityCacheDir`) as a `/`-separated path inside the checkout `root`,
 * or null: outside it, or no home directory to name it. Every scan leaves it out of its files and
 * its Trivy runs, with Trivy off and on a tag scan too.
 */
export function repositoryCacheDirOf(root: string, env: Env): string | null {
  try {
    return repositoryPath(root, vulnerabilityCacheDir(env));
  } catch {
    return null;
  }
}

type Warning = VulnerabilityDbChoice['warnings'][number];
type Current = NonNullable<ServerVulndb['current']>;

const FETCH_FAILED = 'VULNERABILITY_DB_FETCH_FAILED';
const UNTRUSTED: Warning = {
  code: 'VULNERABILITY_DB_CACHE_UNTRUSTED',
  message:
    'QUALOR_TRIVY_CACHE_DIR is inside the repository; its database is used only after the server confirms its checksum. Using the database in the scanner image.',
};
const IMAGE = 'using the database in the scanner image';
const UNUSABLE = 'the archive is not a Trivy database';
const WRITE_FAILED = 'cannot write the database file';
const TOO_SLOW = 'unpacking the database took too long';

/** The cache files (P4): the archive, and what the server said of it (a hint, never trusted). */
const ARCHIVE = 'db.tar.gz';
const HINT = 'server.json';
/** In an extracted `db/`: the digest of the archive it came from (moves with it on rename). */
const MARKER = 'qualor-digest';

const MAX_ARCHIVE_BYTES = 2 * 1024 ** 3;
const MAX_HINT_BYTES = 4 * 1024;
/** Trivy's metadata.json is 143 bytes (`readDatabaseDate` reads at most 64 KiB). */
const MAX_METADATA_BYTES = 64 * 1024;
const HOUR_MS = 60 * 60 * 1000;
/** P8: `daily` reuses a copy fetched less than this long ago. */
const DAY_MS = 24 * HOUR_MS;
/**
 * A staging directory or private copy this old belongs to no running scan (the longest timeout is
 * a day).
 */
const STAGING_MAX_AGE_MS = 48 * HOUR_MS;
/** The private copy's directory: `createWorkDir` names it `qualor-vulndb-` and six characters. */
const WORK_ID = 'vulndb';
const WORK_DIR = /^qualor-vulndb-[A-Za-z0-9]{6}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const READ_CHUNK = 1024 * 1024;

const message = (err: unknown) => (err instanceof Error ? err.message : String(err));
const hex6 = () => randomBytes(6).toString('hex');

const failed = (reason: string, tail: string): Warning => ({
  code: FETCH_FAILED,
  message: `could not get the vulnerability database from the server (${reason}); ${tail}`,
});

/** `using the cached copy built <YYYY-MM-DD>`, from the archive's own metadata.json date. */
function cachedTail(updatedAt: string): string {
  const at = new Date(updatedAt);
  return Number.isNaN(at.getTime())
    ? 'using the cached copy'
    : `using the cached copy built ${at.toISOString().slice(0, 10)}`;
}

/** A failure reason as the warning shows it: printable and short. */
const shownReason = (reason: string) => clean(reason).slice(0, 120) || 'unexpected response';

/**
 * `file` is a regular file of at most `max` bytes as `lstat` sees it: a link is never followed
 * (`analyzers/trivy.ts`'s `regularFile` follows one).
 */
function regularFileNoFollow(file: string, max: number): boolean {
  try {
    const s = lstatSync(file);
    return s.isFile() && s.size <= max;
  } catch {
    return false;
  }
}

function removeQuietly(target: string, log: Logger): void {
  try {
    rmSync(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  } catch (err) {
    log.debug(`could not remove ${target}: ${message(err)}`);
  }
}

/** The digest an extracted `db/` came from, or null. */
function markerOf(db: string): string | null {
  const file = path.join(db, MARKER);
  if (!regularFileNoFollow(file, 128)) return null;
  try {
    const text = readFileSync(file, 'utf8').trim();
    return DIGEST.test(text) ? text : null;
  } catch {
    return null;
  }
}

/**
 * The build date of `<cache>/db` when it is the unpacked archive `digest`: its marker, a readable
 * metadata.json and a trivy.db file. Null otherwise.
 */
function unpackedDate(cache: string, digest: string): string | null {
  const live = path.join(cache, 'db');
  if (markerOf(live) !== digest) return null;
  if (!regularFileNoFollow(path.join(live, 'trivy.db'), Number.POSITIVE_INFINITY)) return null;
  return readDatabaseDate(cache);
}

interface Hint {
  digest: string;
  /** Epoch milliseconds, or null when server.json gives no valid date. */
  fetchedAt: number | null;
}

/** `server.json`: which archive the cache holds and when it was fetched. A hint only. */
function readHint(cache: string): Hint | null {
  const file = path.join(cache, HINT);
  if (!regularFileNoFollow(file, MAX_HINT_BYTES)) return null;
  try {
    const value = JSON.parse(readFileSync(file, 'utf8')) as {
      digest?: unknown;
      fetchedAt?: unknown;
    };
    if (typeof value.digest !== 'string' || !DIGEST.test(value.digest)) return null;
    const at = typeof value.fetchedAt === 'string' ? Date.parse(value.fetchedAt) : Number.NaN;
    return { digest: value.digest, fetchedAt: Number.isNaN(at) ? null : at };
  } catch {
    return null;
  }
}

/** Writes `server.json` through a temporary name and a rename (Review Focus 4). */
function writeHint(cache: string, hint: object, log: Logger): void {
  const tmp = path.join(cache, `${HINT}.${hex6()}.tmp`);
  try {
    writeFileSync(tmp, `${JSON.stringify(hint)}\n`, { flag: 'wx', mode: 0o644 });
    renameSync(tmp, path.join(cache, HINT));
  } catch (err) {
    removeQuietly(tmp, log);
    log.debug(`could not write ${HINT} in the vulnerability database cache: ${message(err)}`);
  }
}

/**
 * R4: removes what a killed scan left in the cache: partial and unverified downloads and temporary
 * `server.json` files older than an hour, staging directories older than two days. Only the names
 * this module and the download client make, so nothing else in the directory is touched.
 */
function prune(cache: string, log: Logger): void {
  let names: string[];
  try {
    names = readdirSync(cache);
  } catch {
    return;
  }
  const now = Date.now();
  for (const name of names) {
    let maxAge: number;
    if (/^db\.(?:[0-9a-f]{12}\.)?tar\.gz\.[0-9a-f]{12}\.partial$/.test(name)) maxAge = HOUR_MS;
    else if (/^db\.[0-9a-f]{12}\.tar\.gz$/.test(name)) maxAge = HOUR_MS;
    else if (/^server\.json\.[0-9a-f]{12}\.tmp$/.test(name)) maxAge = HOUR_MS;
    else if (/^db\.[0-9a-f]{12}\.old$/.test(name)) maxAge = HOUR_MS;
    else if (/^db\.[0-9a-f]{12}\.tmp$/.test(name)) maxAge = STAGING_MAX_AGE_MS;
    else continue;
    const target = path.join(cache, name);
    try {
      if (now - lstatSync(target).mtimeMs >= maxAge) removeQuietly(target, log);
    } catch {
      // Gone already (another scan removed it).
    }
  }
}

/**
 * A directory this module made with `mkdtemp`, as `lstat` saw it: a directory (never a link) and,
 * on POSIX, this user's with mode 0700. In a shared `/tmp`, another user's lookalike is skipped.
 */
function ownWorkDir(s: Stats): boolean {
  if (!s.isDirectory()) return false;
  if (process.platform === 'win32' || process.getuid === undefined) return true;
  return s.uid === process.getuid() && (s.mode & 0o777) === 0o700;
}

/**
 * Removes the private copies (over a gigabyte each) that scans killed before their cleanup left in
 * `tempRoot`: this module's directories only, two days old or more, so a running scan's copy
 * stays. The removal unlinks a link it meets and never follows one.
 */
function sweepWorkDirs(tempRoot: string, log: Logger): void {
  let names: string[];
  try {
    names = readdirSync(tempRoot);
  } catch {
    return;
  }
  const now = Date.now();
  for (const name of names) {
    if (!WORK_DIR.test(name)) continue;
    const dir = path.join(tempRoot, name);
    try {
      const s = lstatSync(dir);
      if (ownWorkDir(s) && now - s.mtimeMs >= STAGING_MAX_AGE_MS) removeQuietly(dir, log);
    } catch {
      // Gone already (another scan removed it).
    }
  }
}

/** The sha256 of the open file, read from its start (`sha256:<hex>`). */
async function sha256(fh: FileHandle): Promise<string> {
  const hash = createHash('sha256');
  const stream = fh.createReadStream({ start: 0, autoClose: false, highWaterMark: READ_CHUNK });
  for await (const chunk of stream) hash.update(chunk as Buffer);
  return `sha256:${hash.digest('hex')}`;
}

/**
 * Why an archive could not be used:
 * - `bad`: the archive itself is unusable (not a Trivy database, or past the inflate cap); the scan
 *   never tries it again;
 * - `write`: the copy could not be written (a full disk, say), not the archive's fault;
 * - `slow`: unpacking ran past its deadline (a slow disk, not the archive): the scan unpacks nothing
 *   more, and the archive is not bad, so the next scan tries it again.
 */
type Failure = { reason: string; kind: 'bad' | 'write' | 'slow' };

/** The archive entries `unpack` reads: `trivy.db` streamed, `metadata.json` kept, no other. */
const wantedEntry: TarWant = (name) => {
  if (name === 'trivy.db') return 'stream';
  return name === 'metadata.json' ? 'keep' : 'skip';
};

/**
 * Extracts the open archive into `db`: `trivy.db` streamed to disk, `metadata.json` checked
 * (schema version 2 and a date) and written; nothing else. Null when done, else why not. Past
 * `limits`' bytes the archive is unusable (a bomb or a broken file); past its deadline it is not
 * (a slow disk), so the next scan tries it again.
 */
async function unpack(fh: FileHandle, db: string, limits: TarLimits): Promise<Failure | null> {
  // Filled by the entry callback.
  const found: { metadata: Buffer | null; db: boolean } = { metadata: null, db: false };
  try {
    await readTarGz(
      fh.createReadStream({ start: 0, autoClose: false, highWaterMark: READ_CHUNK }),
      wantedEntry,
      async (entry) => {
        if (entry.want === 'keep') {
          if (found.metadata !== null) throw new TarError('The archive holds metadata.json twice');
          if (entry.data.length > MAX_METADATA_BYTES) {
            throw new TarError('metadata.json is larger than 64 KiB');
          }
          found.metadata = entry.data;
          return;
        }
        if (found.db) throw new TarError('The archive holds trivy.db twice');
        found.db = true;
        await pipeline(
          entry.body,
          createWriteStream(path.join(db, 'trivy.db'), { flags: 'wx', mode: 0o644 }),
        );
      },
      limits,
    );
  } catch (err) {
    if (!(err instanceof TarError)) throw err;
    return err.limit === 'deadline'
      ? { reason: TOO_SLOW, kind: 'slow' }
      : { reason: UNUSABLE, kind: 'bad' };
  }
  const meta = found.metadata;
  if (!found.db || meta === null) return { reason: UNUSABLE, kind: 'bad' };
  let parsed: unknown;
  try {
    parsed = JSON.parse(meta.toString('utf8'));
  } catch {
    return { reason: UNUSABLE, kind: 'bad' };
  }
  const value = parsed as { Version?: unknown; UpdatedAt?: unknown } | null;
  if (
    value === null ||
    typeof value !== 'object' ||
    value.Version !== 2 ||
    typeof value.UpdatedAt !== 'string' ||
    Number.isNaN(new Date(value.UpdatedAt).getTime())
  ) {
    return { reason: UNUSABLE, kind: 'bad' };
  }
  writeFileSync(path.join(db, 'metadata.json'), meta, { flag: 'wx', mode: 0o644 });
  return null;
}

/**
 * Renames the extracted `db` to `<cache>/db` (P4, Review Focus 4). An existing one is renamed
 * aside first, then removed, so a reader sees the old directory or the new one, never a
 * half-written one. True when `<cache>/db` now holds `digest`: this scan's copy, or the same one
 * another scan placed first.
 */
function place(db: string, cache: string, digest: string, log: Logger): boolean {
  const live = path.join(cache, 'db');
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      renameSync(db, live);
      return true;
    } catch {
      // `<cache>/db` exists: the same database (keep it), or another one (move it aside).
    }
    if (unpackedDate(cache, digest) !== null) return true;
    const aside = path.join(cache, `db.${hex6()}.old`);
    try {
      renameSync(live, aside);
    } catch (err) {
      log.debug(`could not move the old vulnerability database aside: ${message(err)}`);
    }
    removeQuietly(aside, log);
  }
  return false;
}

type Used =
  | { ok: true; digest: string; dir: string; updatedAt: string }
  | { ok: false; digest: string | null; failure?: Failure };

/** One scan's choice: the cache directory, a private temporary directory, what to clean up. */
class Choice {
  /** Null when it cannot be named (no home directory, R7): downloads go to a temporary directory. */
  readonly cache: string | null;
  readonly archive: string | null;
  /** P4: inside the checkout, the cache is never trusted alone and never extracted in place. */
  readonly inside: boolean;
  /** P5: `QUALOR_TRIVY_CACHE_DIR` names a directory inside the checkout. */
  readonly namedInside: boolean;
  private work: string | null = null;
  private writable: boolean | undefined;
  private readonly leftovers: string[] = [];

  constructor(private readonly input: VulnerabilityDbInput) {
    let cache: string | null = null;
    try {
      cache = vulnerabilityCacheDir(input.env);
    } catch (err) {
      input.log.debug(
        `no vulnerability database cache (the home directory is unknown: ${message(err)}); downloading without caching`,
      );
    }
    this.cache = cache;
    this.archive = cache === null ? null : path.join(cache, ARCHIVE);
    this.inside = cache !== null && cacheInRepository(input.root, cache);
    const named = input.env['QUALOR_TRIVY_CACHE_DIR'];
    this.namedInside = named !== undefined && named !== '' && path.isAbsolute(named) && this.inside;
  }

  get log(): Logger {
    return this.input.log;
  }

  result(dir: string | null, warnings: Warning[]): VulnerabilityDbChoice {
    return {
      dir,
      warnings,
      cleanup: () => this.cleanup(),
    };
  }

  /** Today's choice, without a warning unless a database of the user's in the checkout is ignored. */
  keep(): VulnerabilityDbChoice {
    return this.result(null, this.ignoresOwnDatabase() ? [UNTRUSTED] : []);
  }

  /**
   * P5: `QUALOR_TRIVY_CACHE_DIR` inside the checkout holds a database someone put there
   * (`db/trivy.db`), and the scan does not use it. The scanner never unpacks into a cache inside
   * the checkout, so its own archive, `server.json` or leftovers are no such database.
   */
  private ignoresOwnDatabase(): boolean {
    if (!this.namedInside || this.cache === null) return false;
    try {
      lstatSync(path.join(this.cache, 'db', 'trivy.db'));
      return true;
    } catch {
      return false;
    }
  }

  /** Today's choice after a failure: one `VULNERABILITY_DB_FETCH_FAILED`. */
  fallback(reason: string): VulnerabilityDbChoice {
    return this.result(null, [failed(shownReason(reason), this.todaysTail())]);
  }

  /**
   * What today's choice reads: a named directory outside the checkout that holds a database
   * (trusted, as today), else the image's.
   */
  private todaysTail(): string {
    const named = this.input.env['QUALOR_TRIVY_CACHE_DIR'];
    if (named === undefined || named === '' || !path.isAbsolute(named) || this.inside) return IMAGE;
    const updatedAt = readDatabaseDate(named);
    return updatedAt === null ? IMAGE : cachedTail(updatedAt);
  }

  /** A private temporary directory for this scan, removed by `cleanup` (and on Ctrl+C). */
  workDir(): string {
    this.work ??= createWorkDir(WORK_ID, this.input.tempRoot);
    return this.work;
  }

  /** P6: the cache directory exists and takes a file; false (logged at debug) otherwise. */
  cacheWritable(): boolean {
    if (this.writable !== undefined) return this.writable;
    if (this.cache === null) {
      this.writable = false;
      return false;
    }
    try {
      mkdirSync(this.cache, { recursive: true });
      const probe = path.join(this.cache, `.write-check.${hex6()}`);
      writeFileSync(probe, '', { flag: 'wx' });
      rmSync(probe, { force: true });
      this.writable = true;
    } catch (err) {
      this.log.debug(
        `the vulnerability database cache ${this.cache} cannot be written (${message(err)}); downloading without caching`,
      );
      this.writable = false;
    }
    return this.writable;
  }

  /**
   * Hashes the archive `file` from disk and, when `accept` takes its digest, extracts it from the
   * same open file (a concurrent rename cannot swap it in between). A rejected archive is never
   * extracted. With `unpack: false` only a copy `<cache>/db` holds already is used; nothing is
   * unpacked. Never throws.
   */
  async use(
    file: string | null,
    accept: (digest: string) => boolean,
    { unpack: mayUnpack = true }: { unpack?: boolean } = {},
  ): Promise<Used> {
    let fh: FileHandle | undefined;
    try {
      // A regular file only: never a link, a FIFO (which would block) or a directory.
      if (file === null || !regularFileNoFollow(file, MAX_ARCHIVE_BYTES)) {
        return { ok: false, digest: null };
      }
      // Swapped in after the check, a FIFO cannot block the scan (O_NONBLOCK) and a link is not
      // followed (O_NOFOLLOW: the open fails). Windows has neither flag.
      fh = await open(
        file,
        constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0),
      );
      const stat = await fh.stat();
      if (!stat.isFile() || stat.size === 0 || stat.size > MAX_ARCHIVE_BYTES) {
        return { ok: false, digest: null };
      }
      const digest = await sha256(fh);
      if (!accept(digest)) {
        this.log.debug(`the cached vulnerability database archive (${digest}) is not used`);
        return { ok: false, digest };
      }
      const placed = await this.extract(fh, digest, mayUnpack);
      if (placed === null) {
        this.log.debug(`the cached vulnerability database archive (${digest}) is not unpacked`);
        return { ok: false, digest };
      }
      return 'reason' in placed
        ? { ok: false, digest, failure: placed }
        : { ok: true, digest, ...placed };
    } catch (err) {
      this.log.debug(`cannot read the vulnerability database archive: ${message(err)}`);
      return { ok: false, digest: null };
    } finally {
      await fh?.close().catch(() => undefined);
    }
  }

  /**
   * Where Trivy reads the verified archive (P4): `<cache>/db`, extracted once and reused while it
   * matches, for a writable cache outside the checkout; else a private temporary copy. Without
   * `mayUnpack`, null unless `<cache>/db` holds it already.
   */
  private async extract(
    fh: FileHandle,
    digest: string,
    mayUnpack: boolean,
  ): Promise<{ dir: string; updatedAt: string } | Failure | null> {
    const cache = this.cache;
    if (cache !== null && !this.inside) {
      const updatedAt = unpackedDate(cache, digest);
      if (updatedAt !== null) return { dir: cache, updatedAt };
    }
    if (!mayUnpack) return null;
    const shared = cache !== null && !this.inside && this.cacheWritable() ? cache : null;
    let staging: string | null = null;
    const discard = () => {
      if (staging === null) return;
      if (shared === null) removeQuietly(staging, this.log);
      else releaseWorkDir(staging, this.log);
    };
    try {
      // A private work directory that cannot be made is a write failure, as a full disk is.
      staging = path.join(shared ?? this.workDir(), `db.${hex6()}.tmp`);
      // A staging copy in the cache is removed on Ctrl+C too (the work directory already is).
      if (shared !== null) trackWorkDir(staging);
      const db = path.join(staging, 'db');
      mkdirSync(db, { recursive: true });
      // The server's caps: a bomb cannot fill the disk, a stalled disk cannot hold the scan.
      const limits = this.input.unpackLimits;
      const problem = await unpack(fh, db, {
        maxBytes: limits?.maxBytes ?? VULNDB_MAX_INFLATED_BYTES,
        deadline: Date.now() + (limits?.deadlineMs ?? VULNDB_INFLATE_DEADLINE_MS),
      });
      const updatedAt = problem === null ? readDatabaseDate(staging) : null;
      if (problem !== null || updatedAt === null) {
        discard();
        return problem ?? { reason: UNUSABLE, kind: 'bad' };
      }
      writeFileSync(path.join(db, MARKER), `${digest}\n`, { flag: 'wx', mode: 0o644 });
      if (shared === null) return { dir: staging, updatedAt };
      if (place(db, shared, digest, this.log)) {
        discard();
        return { dir: shared, updatedAt: readDatabaseDate(shared) ?? updatedAt };
      }
      // Another scan holds `<cache>/db` open: this scan reads its own copy, removed afterwards.
      this.leftovers.push(staging);
      return { dir: staging, updatedAt };
    } catch (err) {
      this.log.debug(`cannot extract the vulnerability database: ${message(err)}`);
      discard();
      return { reason: WRITE_FAILED, kind: 'write' };
    }
  }

  /**
   * Row 6: a downloaded archive replaces the cached one only once it proved usable; `server.json`
   * follows it. Never throws.
   */
  keepDownload(incoming: string, hint: object | null): void {
    if (this.cache === null || this.archive === null) return;
    try {
      renameSync(incoming, this.archive);
    } catch (err) {
      this.log.debug(`could not keep the downloaded vulnerability database: ${message(err)}`);
      removeQuietly(incoming, this.log);
      return;
    }
    if (hint !== null) writeHint(this.cache, hint, this.log);
  }

  cleanup(): Promise<void> {
    for (const dir of this.leftovers.splice(0)) releaseWorkDir(dir, this.log);
    if (this.work !== null) {
      releaseWorkDir(this.work, this.log);
      this.work = null;
    }
    return Promise.resolve();
  }
}

/**
 * The decision table (vuln plan 3, P4–P8). Every archive is hashed from disk on each use;
 * `server.json` only dates it.
 *
 * | Situation | Result |
 * |---|---|
 * | Trivy disabled | `dir: null`, no warning |
 * | No endpoint, `--dry-run`, a missing route or `serve: false`, and no database of the user's in the cache (last row) | `dir: null`, no warning |
 * | Cache archive whose sha256 equals the current digest | extract and use it; no download |
 * | `daily`, the cache `fetchedAt` < 24 h, and its sha256 in `accepted` | extract and use it; no download |
 * | Otherwise | download the current archive into the cache, then extract and use it |
 * | Download failed, with a cached archive whose sha256 is in `accepted` | use the cache, warn `VULNERABILITY_DB_FETCH_FAILED` with its build date |
 * | Metadata failed, the cache directory outside the root, and the archive's sha256 equal to `server.json`'s digest | use the cache, warn `VULNERABILITY_DB_FETCH_FAILED` with its build date (a cache outside the checkout is trusted, as today) |
 * | Metadata failed and the cache directory inside the root | never use it: nothing can verify it. Image, warn `VULNERABILITY_DB_FETCH_FAILED` |
 * | Download or metadata failed, no usable cache | `dir: null` (image), warn `VULNERABILITY_DB_FETCH_FAILED` "…using the database in the scanner image" |
 * | No endpoint, a missing route or `serve: false`, and `QUALOR_TRIVY_CACHE_DIR` inside the root holding a `db/trivy.db` of the user's | image, warn `VULNERABILITY_DB_CACHE_UNTRUSTED` |
 *
 * One warning per scan: a failure warns `VULNERABILITY_DB_FETCH_FAILED` (which says the image is
 * used); a scan without the server's database that ignores a database the user put in a cache in
 * the checkout warns `VULNERABILITY_DB_CACHE_UNTRUSTED`. An archive, `server.json` or leftovers
 * there give no warning (spec §10: an older server, `serve: false` and `--dry-run` warn nothing).
 * "Trivy disabled" is the caller's (it does not ask). An archive that is not a Trivy database
 * counts as a failed download. Never throws: a scan never fails because of this (spec §13).
 */
export async function resolveVulnerabilityDb(
  input: VulnerabilityDbInput,
): Promise<VulnerabilityDbChoice> {
  let choice: Choice | undefined;
  try {
    choice = new Choice(input);
    return await decide(choice, input);
  } catch (err) {
    input.log.debug(`choosing the vulnerability database failed: ${message(err)}`);
    if (choice === undefined) {
      return {
        dir: null,
        warnings: [],
        cleanup: () => Promise.resolve(),
      };
    }
    await choice.cleanup();
    return choice.fallback('unexpected error');
  }
}

async function decide(c: Choice, input: VulnerabilityDbInput): Promise<VulnerabilityDbChoice> {
  if (input.endpoint === null) return c.keep();
  sweepWorkDirs(input.tempRoot ?? os.tmpdir(), c.log);
  const meta = await fetchServerVulndb(input.endpoint, c.log);
  if (meta === 'unsupported') return c.keep();
  if ('failed' in meta) return metadataFailed(c, meta.failed);
  if (!meta.serve || meta.current === null) return c.keep();
  return served(c, input, input.endpoint, meta, meta.current);
}

/** The metadata request failed: only a cache outside the checkout, as server.json names it. */
async function metadataFailed(c: Choice, reason: string): Promise<VulnerabilityDbChoice> {
  if (c.cache !== null && !c.inside) {
    const hint = readHint(c.cache);
    if (hint !== null) {
      const used = await c.use(c.archive, (digest) => digest === hint.digest);
      if (used.ok) {
        return c.result(used.dir, [failed(shownReason(reason), cachedTail(used.updatedAt))]);
      }
    }
  }
  return c.fallback(reason);
}

/** What `served` learns from the archives it tries. */
interface Attempts {
  /** The digests the server accepts: the current one first. */
  accepted: Set<string>;
  /** Digests of archives that are not a Trivy database: never tried again in this scan. */
  bad: Set<string>;
  /** An unpack ran past its deadline: the next one on this disk would too, so none follows. */
  slow: boolean;
  /** Why the server's database is not used, once something failed. */
  reason: string | null;
}

/** Records why an archive could not be used, and whether it is not a Trivy database at all. */
function note(attempts: Attempts, used: Used, log: Logger): void {
  if (used.ok || used.failure === undefined) return;
  attempts.reason = used.failure.reason;
  if (used.failure.kind === 'slow') {
    attempts.slow = true;
    log.debug(
      `unpacking ${used.digest ?? 'the archive'} took too long: this scan unpacks no other copy; the next scan tries it again`,
    );
  } else if (used.failure.kind === 'bad' && used.digest !== null) {
    attempts.bad.add(used.digest);
    log.debug(`the archive ${used.digest} is not a Trivy database: not tried again in this scan`);
  }
}

/** An archive the server accepts and that did not prove bad. */
function usable(attempts: Attempts, digest: string): boolean {
  return attempts.accepted.has(digest) && !attempts.bad.has(digest);
}

/** `server.json` dates the cached archive less than 24 h ago (and at most an hour ahead). */
function fetchedRecently(hint: Hint | null, now: number): boolean {
  const fetchedAt = hint?.fetchedAt ?? null;
  const age = fetchedAt === null ? null : now - fetchedAt;
  return age !== null && age < DAY_MS && age > -HOUR_MS;
}

/**
 * Uses a downloaded archive when the server accepts it; when the cache is writable it replaces the
 * cached one (row 6), with `server.json` only for the current digest. Null when it is not usable.
 */
async function useDownload(
  c: Choice,
  input: VulnerabilityDbInput,
  current: Current,
  attempts: Attempts,
  incoming: string,
  writable: boolean,
): Promise<VulnerabilityDbChoice | null> {
  const used = await c.use(incoming, (digest) => usable(attempts, digest));
  if (!used.ok) {
    note(attempts, used, c.log);
    return null;
  }
  if (writable) {
    c.keepDownload(
      incoming,
      used.digest === current.digest
        ? {
            digest: current.digest,
            builtAt: current.builtAt,
            fetchedAt: input.now().toISOString(),
          }
        : null,
    );
  }
  return c.result(used.dir, []);
}

/**
 * Downloads the current archive (the cache already holds it when only its extraction failed),
 * under a new name: the cached archive stays until the new one proved usable (row 6). Null, with
 * the reason in `attempts`, when the download or the archive failed.
 */
async function downloadCurrent(
  c: Choice,
  input: VulnerabilityDbInput,
  endpoint: ServerEndpoint,
  current: Current,
  attempts: Attempts,
  writable: boolean,
): Promise<VulnerabilityDbChoice | null> {
  const cache = writable ? c.cache : null;
  let incoming: string;
  try {
    incoming =
      cache !== null ? path.join(cache, `db.${hex6()}.tar.gz`) : path.join(c.workDir(), ARCHIVE);
  } catch (err) {
    c.log.debug(`cannot make a directory for the vulnerability database: ${message(err)}`);
    attempts.reason = WRITE_FAILED;
    return null;
  }
  // Ctrl+C removes an archive in the cache until it is kept (the work directory already is).
  if (cache !== null) trackWorkDir(incoming);
  try {
    const mib = Math.max(1, Math.round(current.sizeBytes / 1024 / 1024));
    c.log.info(`downloading the vulnerability database from the server (${mib} MiB)`);
    const got = await downloadServerVulndb(endpoint, current.digest, current.sizeBytes, incoming);
    if (got.ok) {
      const used = await useDownload(c, input, current, attempts, incoming, writable);
      if (used !== null) return used;
      attempts.reason ??= 'unexpected response';
    } else {
      attempts.reason = got.reason;
    }
    removeQuietly(incoming, c.log);
    return null;
  } finally {
    // Renamed to the cached archive or removed by now: the release only forgets it.
    if (cache !== null) releaseWorkDir(incoming, c.log);
  }
}

async function served(
  c: Choice,
  input: VulnerabilityDbInput,
  endpoint: ServerEndpoint,
  meta: ServerVulndb,
  current: Current,
): Promise<VulnerabilityDbChoice> {
  const attempts: Attempts = {
    accepted: new Set([current.digest, ...meta.accepted]),
    bad: new Set<string>(),
    slow: false,
    reason: null,
  };
  const now = input.now().getTime();
  const hint = c.cache === null ? null : readHint(c.cache);
  const writable = c.cacheWritable();
  if (writable && c.cache !== null) prune(c.cache, c.log);
  const fresh = fetchedRecently(hint, now);

  // The cached archive: the current one, or (daily) an accepted one fetched less than 24 h ago.
  const cached = await c.use(
    c.archive,
    (digest) =>
      digest === current.digest ||
      (meta.policy === 'daily' &&
        attempts.accepted.has(digest) &&
        hint?.digest === digest &&
        fresh),
  );
  if (cached.ok) return c.result(cached.dir, []);
  note(attempts, cached, c.log);

  if (!attempts.slow && cached.digest !== current.digest) {
    const downloaded = await downloadCurrent(c, input, endpoint, current, attempts, writable);
    if (downloaded !== null) return downloaded;
  }
  // The download failed: a cached archive the server still accepts (another scan may have just
  // fetched the current one). After a slow unpack the scan unpacks nothing more (the next unpack
  // on this disk would be as slow): only a copy `<cache>/db` holds already, else the fallback
  // (ruling B1-e″).
  const again = await c.use(c.archive, (digest) => usable(attempts, digest), {
    unpack: !attempts.slow,
  });
  if (again.ok) {
    return c.result(
      again.dir,
      again.digest === current.digest
        ? []
        : [
            failed(
              shownReason(attempts.reason ?? 'unexpected response'),
              cachedTail(again.updatedAt),
            ),
          ],
    );
  }
  return c.fallback(attempts.reason ?? 'unexpected response');
}
