import { eq } from 'drizzle-orm';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  ADMIN_PASSWORD,
  createProject,
  createTestContext,
  login,
  organizationId,
  type Session,
  type TestContext,
} from '../../test/app';
import { encryptionKey, encryptSecret } from '../crypto/secrets';
import { projects, scmConnections } from '../db/schema';
import { SCM_TOKEN_AAD, scmDepsOf } from '../scm/connections';
import { GitLabError } from '../scm/gitlab/client';
import { parseRemote, type RemoteRef } from './by-repository';
import {
  MAX_SCM_LOOKUPS,
  projectsByScmId,
  REPOSITORY_MISS_TTL_MS,
  RepositoryIdCache,
  SCM_LOOKUP_TIMEOUT_MS,
  type LookupClients,
} from './by-repository-scm';

const GUID = 'ab12cd34-0000-4000-8000-00000000abcd';

describe('projectsByScmId', () => {
  let ctx: TestContext;
  let admin: Session;
  let org: string;
  let tokenEnc: ReturnType<typeof encryptSecret>;
  let n = 0;
  let now = 1_000_000;
  const warnings: string[] = [];
  const log = { warn: (line: string) => void warnings.push(line) } as never;
  let cache: RepositoryIdCache;
  /** Connection id to the lookups made on it. */
  let calls: Map<string, string[]>;
  let gitlabAnswer: (path: string) => Promise<{ id: number }>;
  let azureAnswer: (project: string, name: string) => Promise<{ id: string }>;

  const clients: LookupClients = {
    gitlab: (row) => ({
      client: {
        project: (path) => {
          calls.set(row.id, [...(calls.get(row.id) ?? []), path]);
          return gitlabAnswer(path);
        },
      },
    }),
    azure: (row) => ({
      client: {
        repositoryByName: (project, name) => {
          calls.set(row.id, [...(calls.get(row.id) ?? []), `${project}/${name}`]);
          return azureAnswer(project, name);
        },
      },
    }),
  };

  async function connection(
    provider: 'gitlab' | 'azure' | 'forgejo',
    baseUrl: string,
    extra: Partial<typeof scmConnections.$inferInsert> = {},
  ) {
    const [row] = await ctx.db
      .insert(scmConnections)
      .values({
        organizationId: org,
        provider,
        baseUrl,
        tokenEnc,
        ...(provider === 'azure' ? { azureAuth: 'pat' as const } : {}),
        ...extra,
      })
      .returning();
    return row!;
  }
  async function mapped(connectionId: string, ref: string) {
    n += 1;
    const p = await createProject(ctx, admin, { organizationId: org, key: `scm/p${n}` });
    await ctx.db
      .update(projects)
      .set({ scmConnectionId: connectionId, scmProjectRef: ref })
      .where(eq(projects.id, p.id));
    return p;
  }
  const remote = (text: string): RemoteRef => parseRemote(text)!;
  const find = (r: RemoteRef) =>
    projectsByScmId(ctx.db, r, undefined, {
      scm: scmDepsOf(ctx.config),
      cache,
      log,
      clients,
    });

  beforeAll(async () => {
    ctx = await createTestContext();
    admin = await login(ctx, 'admin', ADMIN_PASSWORD);
    org = await organizationId(ctx, 'default');
    tokenEnc = encryptSecret(encryptionKey(ctx.config.secretKey), 'x', SCM_TOKEN_AAD);
  });
  afterAll(async () => {
    await ctx.close();
  });
  const reset = () => {
    vi.useRealTimers();
    warnings.length = 0;
    calls = new Map();
    cache = new RepositoryIdCache(() => now);
    const notFound = async () => {
      throw new GitLabError('not_found', 'no');
    };
    gitlabAnswer = notFound;
    azureAnswer = notFound;
  };
  beforeAll(reset);
  afterEach(reset);

  it('never asks a Forgejo connection: its owner/repo is matched by path alone', async () => {
    const forgejo = await connection('forgejo', 'https://match.forgejo.test');
    await mapped(forgejo.id, 'acme/payments');
    expect(await find(remote('https://match.forgejo.test/acme/payments.git'))).toEqual([]);
    expect(calls.size).toBe(0);
  });

  it('matches a GitLab numeric id and an Azure GUID', async () => {
    const gitlab = await connection('gitlab', 'https://match.gitlab.test');
    const azure = await connection('azure', 'https://dev.azure.com/matchorg');
    const byId = await mapped(gitlab.id, '42');
    const byGuid = await mapped(azure.id, GUID);
    await mapped(gitlab.id, '43');
    gitlabAnswer = async (path) => {
      expect(path).toBe('group/proj');
      return { id: 42 };
    };
    azureAnswer = async () => ({ id: GUID.toUpperCase() });
    const g = await find(remote('git@match.gitlab.test:group/proj.git'));
    expect(g.map((m) => m.id)).toEqual([byId.id]);
    const a = await find(remote('https://dev.azure.com/matchorg/shop/_git/web'));
    expect(a.map((m) => m.id)).toEqual([byGuid.id]);
  });

  it('asks the SCM only for connections with id-mapped projects the caller sees', async () => {
    const withProject = await connection('gitlab', 'https://only.gitlab.test/a');
    const without = await connection('gitlab', 'https://only.gitlab.test/b');
    const problem = await connection('gitlab', 'https://only.gitlab.test/c', {
      problem: { code: 'token_refused', at: new Date().toISOString() } as never,
    });
    await mapped(withProject.id, '7');
    await mapped(without.id, 'group/path');
    await mapped(problem.id, '8');
    await find(remote('https://only.gitlab.test/group/proj.git'));
    expect([...calls.keys()]).toEqual([withProject.id]);
  });

  it('answers with nothing when the SCM fails, caches that, and logs one warn', async () => {
    const c = await connection('gitlab', 'https://fail.gitlab.test');
    await mapped(c.id, '5');
    gitlabAnswer = async () => {
      throw new GitLabError('transient', 'down');
    };
    const r = remote('https://fail.gitlab.test/secret-group/secret-proj');
    expect(await find(r)).toEqual([]);
    expect(warnings).toEqual([`repository lookup on connection ${c.id} failed (transient)`]);
    expect(warnings.join()).not.toContain('secret');
    now += REPOSITORY_MISS_TTL_MS - 1;
    expect(await find(r)).toEqual([]);
    expect(calls.get(c.id)).toHaveLength(1);
    expect(warnings).toHaveLength(1);
    now += 1;
    expect(await find(r)).toEqual([]);
    expect(calls.get(c.id)).toHaveLength(2);
  });

  it('asks again when an administrator points the connection elsewhere', async () => {
    const c = await connection('gitlab', 'https://repoint.gitlab.test');
    const p = await mapped(c.id, '61');
    gitlabAnswer = async () => ({ id: 61 });
    const r = remote('https://repoint.gitlab.test/group/proj');
    expect((await find(r)).map((m) => m.id)).toEqual([p.id]);
    expect((await find(r)).map((m) => m.id)).toEqual([p.id]);
    expect(calls.get(c.id)).toEqual(['group/proj']);
    await ctx.db
      .update(scmConnections)
      .set({ baseUrl: 'https://repoint.gitlab.test/moved' })
      .where(eq(scmConnections.id, c.id));
    gitlabAnswer = async () => ({ id: 62 });
    expect(await find(r)).toEqual([]);
    expect(calls.get(c.id)).toEqual(['group/proj', 'group/proj']);
  });

  it('does not warn for a repository the SCM does not know', async () => {
    const c = await connection('gitlab', 'https://unknown.gitlab.test');
    await mapped(c.id, '5');
    expect(await find(remote('https://unknown.gitlab.test/group/proj'))).toEqual([]);
    expect(warnings).toEqual([]);
  });

  it('cuts a client that never answers at the timeout', async () => {
    const c = await connection('gitlab', 'https://hang.gitlab.test');
    await mapped(c.id, '5');
    gitlabAnswer = () => new Promise(() => undefined);
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const pending = find(remote('https://hang.gitlab.test/group/proj'));
    while (!calls.has(c.id)) await new Promise((resolve) => setImmediate(resolve));
    await vi.advanceTimersByTimeAsync(SCM_LOOKUP_TIMEOUT_MS);
    expect(await pending).toEqual([]);
    expect(warnings).toEqual([`repository lookup on connection ${c.id} failed (transient)`]);
  });

  it('asks the connections in parallel: one timeout ends a call that waits on three', async () => {
    for (let i = 0; i < MAX_SCM_LOOKUPS; i += 1) {
      const c = await connection('gitlab', `https://parallel.gitlab.test/x${i}`);
      await mapped(c.id, `${200 + i}`);
    }
    gitlabAnswer = () => new Promise(() => undefined);
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    let settled = false;
    const pending = find(remote('https://parallel.gitlab.test/group/proj')).finally(() => {
      settled = true;
    });
    while (calls.size === 0) await new Promise((resolve) => setImmediate(resolve));
    expect(calls.size).toBe(MAX_SCM_LOOKUPS);
    await vi.advanceTimersByTimeAsync(SCM_LOOKUP_TIMEOUT_MS);
    for (let i = 0; i < 50 && !settled; i += 1) {
      await new Promise((resolve) => setImmediate(resolve));
    }
    expect(settled).toBe(true);
    expect(await pending).toEqual([]);
    expect(warnings).toHaveLength(MAX_SCM_LOOKUPS);
  });

  it('looks up at most three connections', async () => {
    for (let i = 0; i < MAX_SCM_LOOKUPS + 2; i += 1) {
      const c = await connection('gitlab', `https://many.gitlab.test/x${i}`);
      await mapped(c.id, `${100 + i}`);
    }
    await find(remote('https://many.gitlab.test/group/proj'));
    expect(calls.size).toBe(MAX_SCM_LOOKUPS);
  });
});
