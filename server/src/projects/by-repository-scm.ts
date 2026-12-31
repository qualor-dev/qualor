import { and, asc, eq, inArray, isNull, or, sql, type SQL } from 'drizzle-orm';
import { assertNever } from '@qualor/shared';
import type { FastifyBaseLogger } from 'fastify';
import type { Executor } from '../db/client';
import { projects, scmConnections } from '../db/schema';
import { azureClientFor } from '../scm/azure/connections';
import { gitlabClientFor, type ScmConnectionRow, type ScmDeps } from '../scm/connections';
import { ScmError } from '../scm/provider';
import { normalBaseUrl } from '../scm/url';
import type { ScmRuntime } from '../scm/runtime';
import type { RemoteRef, RepositoryMatch } from './by-repository';

/** Bounds on asking the SCM which repository a git remote is (plan 0.18-10). */
export const SCM_LOOKUP_TIMEOUT_MS = 5_000;
export const MAX_SCM_LOOKUPS = 3;
export const REPOSITORY_ID_TTL_MS = 600_000;
export const REPOSITORY_MISS_TTL_MS = 60_000;
export const MAX_CACHED_REPOSITORY_IDS = 1_000;

const MAX_ITEMS = 20;

/** The remote's repository id by connection and lookup; `null` is a cached "none". */
export class RepositoryIdCache {
  readonly #entries = new Map<string, { id: string | null; expiresAt: number }>();
  readonly #now: () => number;

  constructor(now: () => number = Date.now) {
    this.#now = now;
  }

  /** undefined: not cached (or expired); null: cached "none". */
  get(key: string): string | null | undefined {
    const entry = this.#entries.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= this.#now()) {
      this.#entries.delete(key);
      return undefined;
    }
    return entry.id;
  }

  set(key: string, id: string | null, ttlMs: number): void {
    this.#entries.delete(key);
    this.#entries.set(key, { id, expiresAt: this.#now() + ttlMs });
    while (this.#entries.size > MAX_CACHED_REPOSITORY_IDS) {
      const oldest = this.#entries.keys().next();
      if (oldest.done) break;
      this.#entries.delete(oldest.value);
    }
  }
}

function segmentsOf(path: string): string[] {
  return path.split('/').filter(Boolean);
}

// eslint-disable-next-line no-control-regex
const UNSAFE_SEGMENT = /^\.{0,2}$|[/\\\u0000-\u001f\u007f]/;

/** The segments URL-decoded; null for a bad escape or a segment that is empty, a dot segment, or holds a separator or control character. */
function decoded(segments: string[]): string[] | null {
  try {
    const out = segments.map((s) => decodeURIComponent(s));
    return out.some((s) => UNSAFE_SEGMENT.test(s)) ? null : out;
  } catch {
    return null;
  }
}

function parsedBase(baseUrl: string): URL | null {
  try {
    return new URL(baseUrl);
  } catch {
    return null;
  }
}

/** The remote's path below the connection's base path, when the remote is on the connection's host. */
export function gitlabPathOf(remote: RemoteRef, baseUrl: string): string | null {
  const base = parsedBase(baseUrl);
  if (!base || base.hostname.toLowerCase() !== remote.host) return null;
  const basePath = segmentsOf(base.pathname.toLowerCase()).join('/');
  const path =
    basePath !== '' && remote.path.startsWith(`${basePath}/`)
      ? remote.path.slice(basePath.length + 1)
      : remote.path;
  return path.split('/').length >= 2 ? path : null;
}

/** `[<p>/]_git/<r>` read from the segments after the organisation or collection. */
function gitForm(rest: string[]): { project: string; repository: string } | null {
  const at = rest.indexOf('_git');
  if (at < 0 || at > 1 || rest.length !== at + 2) return null;
  const repository = rest[at + 1];
  const project = at === 0 ? repository : rest[0];
  if (!repository || !project) return null;
  return { project, repository };
}

/** `v3/<org>/<p>/<r>`, the SSH form. */
function sshForm(segments: string[], org: string): { project: string; repository: string } | null {
  const [v3, name, project, repository] = segments;
  if (segments.length !== 4 || v3 !== 'v3' || name?.toLowerCase() !== org) return null;
  return project && repository ? { project, repository } : null;
}

const VISUALSTUDIO = '.visualstudio.com';

/**
 * A cloud remote of the organisation `org` (lower case), on either of its hosts: an organisation
 * keeps `<org>.visualstudio.com` after the move to `dev.azure.com/<org>`, and remotes cloned
 * before it name the old host.
 */
function cloudForm(
  remote: RemoteRef,
  segments: string[],
  org: string,
): { project: string; repository: string } | null {
  if (remote.host === 'dev.azure.com') {
    return segments[0]?.toLowerCase() === org ? gitForm(segments.slice(1)) : null;
  }
  if (remote.host === `${org}${VISUALSTUDIO}`) {
    const rest = segments[0]?.toLowerCase() === 'defaultcollection' ? segments.slice(1) : segments;
    return gitForm(rest);
  }
  if (remote.host === 'ssh.dev.azure.com' || remote.host === `vs-ssh${VISUALSTUDIO}`) {
    return sshForm(segments, org);
  }
  return null;
}

/**
 * The Azure DevOps project and repository names the remote names, on the connection's
 * organisation. The lookup goes to the connection's own base URL whichever host the remote names.
 */
export function azureRepositoryOf(
  remote: RemoteRef,
  baseUrl: string,
): { project: string; repository: string } | null {
  const base = parsedBase(baseUrl);
  if (!base) return null;
  const baseHost = base.hostname.toLowerCase();
  const segments = decoded(segmentsOf(remote.path));
  const baseSegments = decoded(segmentsOf(base.pathname));
  if (!segments || !baseSegments) return null;
  if (baseHost === 'dev.azure.com') {
    const org = baseSegments[0]?.toLowerCase();
    return org === undefined ? null : cloudForm(remote, segments, org);
  }
  if (baseHost.endsWith(VISUALSTUDIO)) {
    return cloudForm(remote, segments, baseHost.slice(0, -VISUALSTUDIO.length));
  }
  if (remote.host !== baseHost) return null;
  const lower = (list: string[]) => list.map((s) => s.toLowerCase());
  const prefix = lower(baseSegments);
  const head = lower(segments.slice(0, prefix.length));
  return head.join('/') === prefix.join('/') ? gitForm(segments.slice(prefix.length)) : null;
}

/** What the lookups need of a GitLab or Azure DevOps client (tests give fakes). */
export interface LookupClients {
  gitlab(
    row: ScmConnectionRow,
  ): { client: { project(ref: string): Promise<{ id: number }> } } | { problem: string };
  azure(
    row: ScmConnectionRow,
  ):
    | { client: { repositoryByName(project: string, name: string): Promise<{ id: string }> } }
    | { problem: string };
}

/** The real clients, each with the lookup's own timeout. */
export function lookupClientsOf(
  scm: ScmDeps,
  runtime?: Pick<ScmRuntime, 'azureTokens'>,
): LookupClients {
  const deps: ScmDeps = {
    ...scm,
    clientOptions: { ...scm.clientOptions, timeoutMs: SCM_LOOKUP_TIMEOUT_MS },
    azureClientOptions: { ...scm.azureClientOptions, timeoutMs: SCM_LOOKUP_TIMEOUT_MS },
  };
  return {
    gitlab: (row) => gitlabClientFor(row, deps),
    azure: (row) => azureClientFor(row, deps, runtime),
  };
}

function withTimeout<T>(work: Promise<T>): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const cut = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new ScmError('transient', 'The repository lookup timed out')),
      SCM_LOOKUP_TIMEOUT_MS,
    );
  });
  return Promise.race([work, cut]).finally(() => clearTimeout(timer));
}

export interface ScmLookupOptions {
  scm: ScmDeps;
  runtime?: Pick<ScmRuntime, 'azureTokens'>;
  cache: RepositoryIdCache;
  log: Pick<FastifyBaseLogger, 'warn'>;
  /** Tests give fakes; default: the real clients of `scm`. */
  clients?: LookupClients;
}

interface Lookup {
  row: ScmConnectionRow;
  /** The GitLab path, or `<project>/<repository>`. */
  lookup: string;
}

function lookupOf(row: ScmConnectionRow, remote: RemoteRef): Lookup | null {
  switch (row.provider) {
    case 'gitlab': {
      const path = gitlabPathOf(remote, row.baseUrl);
      return path === null ? null : { row, lookup: path };
    }
    case 'azure': {
      const found = azureRepositoryOf(remote, row.baseUrl);
      return found === null ? null : { row, lookup: `${found.project}/${found.repository}` };
    }
    case 'github':
    case 'forgejo':
      // The candidates query selects gitlab and azure rows only.
      return null;
    default:
      return assertNever(row.provider, 'provider');
  }
}

async function askScm(
  { row, lookup }: Lookup,
  remote: RemoteRef,
  clients: LookupClients,
): Promise<string> {
  switch (row.provider) {
    case 'gitlab': {
      const made = clients.gitlab(row);
      if ('problem' in made) throw new Error(made.problem);
      return String((await made.client.project(lookup)).id);
    }
    case 'azure': {
      const found = azureRepositoryOf(remote, row.baseUrl);
      if (found === null) throw new Error('not an Azure DevOps remote');
      const made = clients.azure(row);
      if ('problem' in made) throw new Error(made.problem);
      const repository = await made.client.repositoryByName(found.project, found.repository);
      return repository.id.toLowerCase();
    }
    case 'github':
      throw new Error('no repository lookup for a GitHub connection');
    case 'forgejo':
      throw new Error('no repository lookup for a Forgejo connection');
    default:
      return assertNever(row.provider, 'provider');
  }
}

/** The repository id of the remote on the connection, null when there is none or it cannot be asked. */
async function repositoryIdOf(
  found: Lookup,
  remote: RemoteRef,
  clients: LookupClients,
  o: ScmLookupOptions,
): Promise<string | null> {
  // The address is in the key: a connection an administrator points elsewhere is asked again.
  const key = `${found.row.id}\u0000${normalBaseUrl(found.row.baseUrl)}\u0000${found.lookup}`;
  const cached = o.cache.get(key);
  if (cached !== undefined) return cached;
  try {
    const id = await withTimeout(askScm(found, remote, clients));
    o.cache.set(key, id, REPOSITORY_ID_TTL_MS);
    return id;
  } catch (error) {
    const kind = (error as { kind?: unknown }).kind;
    o.cache.set(key, null, REPOSITORY_MISS_TTL_MS);
    if (kind !== 'not_found') {
      o.log.warn(
        `repository lookup on connection ${found.row.id} failed (${typeof kind === 'string' ? kind : 'unknown'})`,
      );
    }
    return null;
  }
}

/**
 * The visible projects mapped to the remote by a GitLab numeric id or an Azure DevOps repository
 * GUID, which the remote itself does not carry: the connections whose host the remote is on, and
 * that hold such a project the caller sees, are asked (at most {@link MAX_SCM_LOOKUPS}, in
 * parallel, each bounded and cached). A lookup that fails matches nothing.
 */
export async function projectsByScmId(
  db: Executor,
  remote: RemoteRef,
  visible: SQL | undefined,
  o: ScmLookupOptions,
): Promise<RepositoryMatch[]> {
  const ids = await db
    .selectDistinct({ id: scmConnections.id })
    .from(projects)
    .innerJoin(scmConnections, eq(scmConnections.id, projects.scmConnectionId))
    .where(
      and(
        inArray(scmConnections.provider, ['gitlab', 'azure']),
        isNull(scmConnections.problem),
        sql`position('/' in ${projects.scmProjectRef}) = 0`,
        visible,
      ),
    )
    .orderBy(asc(scmConnections.id));
  if (ids.length === 0) return [];
  const rows = await db
    .select()
    .from(scmConnections)
    .where(
      inArray(
        scmConnections.id,
        ids.map((r) => r.id),
      ),
    )
    .orderBy(asc(scmConnections.id));
  const lookups = rows
    .map((row) => lookupOf(row, remote))
    .filter((l): l is Lookup => l !== null)
    .slice(0, MAX_SCM_LOOKUPS);
  if (lookups.length === 0) return [];
  const clients = o.clients ?? lookupClientsOf(o.scm, o.runtime);
  const answers = await Promise.all(
    lookups.map(async (l) => ({ id: l.row.id, ref: await repositoryIdOf(l, remote, clients, o) })),
  );
  const mapped = answers.filter((a): a is { id: string; ref: string } => a.ref !== null);
  if (mapped.length === 0) return [];
  return db
    .select({
      id: projects.id,
      key: projects.key,
      name: projects.name,
      organizationId: projects.organizationId,
    })
    .from(projects)
    .where(
      and(
        or(
          ...mapped.map((m) =>
            and(
              eq(projects.scmConnectionId, m.id),
              eq(sql`lower(${projects.scmProjectRef})`, m.ref),
            ),
          ),
        ),
        visible,
      ),
    )
    .orderBy(asc(projects.key))
    .limit(MAX_ITEMS);
}
