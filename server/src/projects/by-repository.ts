import { compareCodeUnits, type ScmProvider } from '@qualor/shared';
import { and, asc, eq, inArray, sql, type SQL } from 'drizzle-orm';
import type { Executor } from '../db/client';
import { projects, scmConnections } from '../db/schema';
import { githubWebBase } from '../scm/github/url';
import { trimChar, trimEndChar } from '../trim';

/** Both parts lower-cased; the path has no leading or trailing `/` and no `.git`. */
export interface RemoteRef {
  host: string;
  path: string;
}

export interface RepositoryMatch {
  id: string;
  key: string;
  name: string;
  organizationId: string;
}

const MAX_ITEMS = 20;
const MAX_CANDIDATES = 100;
/** Each segment adds a suffix to the lookup query; GitLab nests at most 20 levels. */
const MAX_SEGMENTS = 32;
// eslint-disable-next-line no-control-regex
const FORBIDDEN = /[\s\u0000-\u0008\u000e-\u001f\u007f?#\\]/;
const HOST = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/;
const URL_REMOTE = /^(?:https|ssh):\/\/(?:[^/@]*@)?([^/@:]+)(?::\d+)?\/(.+)$/i;
const SCP_REMOTE = /^[^/@:\s]+@([^/@:]+):(?!\/)(.+)$/;

function cleanPath(raw: string): string | null {
  const withoutGit = trimEndChar(raw, '/').replace(/\.git$/i, '');
  const segments = trimEndChar(withoutGit, '/').toLowerCase().split('/');
  if (segments.length < 2 || segments.length > MAX_SEGMENTS) return null;
  if (segments.some((s) => s === '' || s === '.' || s === '..')) return null;
  return segments.join('/');
}

/** Reads `https://`, `ssh://` and scp-like (`git@host:path`) remotes; anything else is null. */
export function parseRemote(remote: string): RemoteRef | null {
  if (remote === '' || FORBIDDEN.test(remote)) return null;
  const match = URL_REMOTE.exec(remote) ?? SCP_REMOTE.exec(remote);
  if (!match) return null;
  const host = (match[1] ?? '').toLowerCase();
  const path = cleanPath(match[2] ?? '');
  if (!HOST.test(host) || path === null) return null;
  return { host, path };
}

/** Where the connection's repositories are served on the web: GitHub's API root maps to its site. */
export function connectionWebBase(provider: ScmProvider, baseUrl: string): string {
  return provider === 'github' ? githubWebBase(baseUrl) : baseUrl; // provider-guard: only GitHub serves its API on a different host than its web site
}

export function remoteMatches(
  remote: RemoteRef,
  mapping: { provider: ScmProvider; baseUrl: string; ref: string },
): boolean {
  let base: URL;
  try {
    base = new URL(connectionWebBase(mapping.provider, mapping.baseUrl));
  } catch {
    return false;
  }
  if (base.hostname.toLowerCase() !== remote.host) return false;
  const basePath = trimChar(base.pathname, '/').toLowerCase();
  const ref = mapping.ref.toLowerCase();
  // A single-segment ref (a GitLab numeric id, an Azure GUID) never names a remote path.
  if (!ref.includes('/')) return false;
  return remote.path === ref || (basePath !== '' && remote.path === `${basePath}/${ref}`);
}

/** The path's suffixes of 2 or more segments (`a/b/c` gives `a/b/c` and `b/c`). */
function suffixesOf(path: string): string[] {
  const segments = path.split('/');
  const out: string[] = [];
  for (let i = 0; i <= segments.length - 2; i += 1) out.push(segments.slice(i).join('/'));
  return out;
}

/** Path matches first, then the SCM's, each project once, ordered by key, at most 20. */
export function mergeMatches(
  byPath: RepositoryMatch[],
  byScmId: RepositoryMatch[],
): RepositoryMatch[] {
  if (byScmId.length === 0) return byPath;
  const seen = new Set<string>();
  const merged = [...byPath, ...byScmId].filter((m) => !seen.has(m.id) && seen.add(m.id));
  return merged.toSorted((a, b) => compareCodeUnits(a.key, b.key)).slice(0, MAX_ITEMS);
}

export async function projectsForRemote(
  db: Executor,
  remote: RemoteRef,
  visible: SQL | undefined,
): Promise<RepositoryMatch[]> {
  const rows = await db
    .select({
      id: projects.id,
      key: projects.key,
      name: projects.name,
      organizationId: projects.organizationId,
      provider: scmConnections.provider,
      baseUrl: scmConnections.baseUrl,
      ref: projects.scmProjectRef,
    })
    .from(projects)
    .innerJoin(scmConnections, eq(scmConnections.id, projects.scmConnectionId))
    .where(and(inArray(sql`lower(${projects.scmProjectRef})`, suffixesOf(remote.path)), visible))
    .orderBy(asc(projects.key))
    .limit(MAX_CANDIDATES);
  return rows
    .filter((r) => r.ref !== null && remoteMatches(remote, { ...r, ref: r.ref }))
    .slice(0, MAX_ITEMS)
    .map(({ id, key, name, organizationId }) => ({ id, key, name, organizationId }));
}
