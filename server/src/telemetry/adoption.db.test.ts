import { randomUUID } from 'node:crypto';
import { sql } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createIngestHarness, type IngestHarness, type IngestProject } from '../../test/ingest';
import { first } from '../db/rows';
import {
  apiTokens,
  dependencyFixes,
  jiraConnections,
  jiraLinks,
  oauthClients,
  oauthGrants,
  projectFixSettings,
  repositorySetupItems,
  repositorySetupRuns,
  users,
  vulnerabilityDecisions,
  type FixState,
} from '../db/schema';
import { collectAdoptionUsage } from './adoption';
import { ADOPTION_NOT_COUNTED, collectTelemetry } from './collect';
import { installationId } from './installation-id';

const NOW = sql`now()`;
const OLD = sql`now() - interval '31 days'`;
const NONE = {
  editors30d: { vscode: 0, visualStudio: 0 },
  repositorySetup30d: { projects: 0, ciMergeRequests: 0 },
  fixMergeRequests: { projects: 0, open: 0, merged30d: 0 },
  jira: { organizations: 0, issues30d: 0 },
  organizationTokens30d: 0,
  vulnerabilityDecisions30d: 0,
};

describe('telemetry: adoption (0.21)', () => {
  let h: IngestHarness;
  let p: IngestProject;
  let organizationId: string;
  const db = () => h.ctx.db;

  beforeAll(async () => {
    h = await createIngestHarness();
    p = await h.project('secret-team/secret-project');
    organizationId = first(
      (await db().execute<{ id: string }>(sql`SELECT id FROM organizations`)).rows,
    ).id;
  });
  afterAll(() => h.close());

  const person = async () => {
    const name = `u-${randomUUID().slice(0, 8)}`;
    const values = { username: name, email: `${name}@example.test`, displayName: name };
    return first(await db().insert(users).values(values).returning()).id;
  };

  it('is all zeros on a new server', async () => {
    expect(await collectAdoptionUsage(db())).toEqual(NONE);
  });

  it('counts the people behind each editor extension, however it signed in', async () => {
    const client = async (clientId: string, source: 'cimd' | 'dcr', name: string) =>
      first(
        await db()
          .insert(oauthClients)
          .values({ clientId, source, name, redirectUris: [], metadata: {} })
          .returning(),
      ).id;
    const grant = (
      userId: string,
      clientRowId: string,
      over: Partial<typeof oauthGrants.$inferInsert> = {},
    ) =>
      db()
        .insert(oauthGrants)
        .values({ userId, clientRowId, scopes: ['mcp'], lastUsedAt: NOW as never, ...over });
    const [ann, bob, eve] = [await person(), await person(), await person()];
    const laptop = await client('https://qualor.dev/clients/vscode/a.json', 'cimd', 'x');
    const desktop = await client('https://qualor.dev/clients/vscode/b.json', 'cimd', 'x');
    const offline = await client('qlr_cli_1', 'dcr', 'Qualor for VS Code');
    const studio = await client('https://qualor.dev/clients/vs/a.json', 'cimd', 'x');
    const studioOffline = await client('qlr_cli_2', 'dcr', 'Qualor for Visual Studio');
    const other = await client('https://agent.test/client.json', 'cimd', 'Qualor for VS Code');
    await grant(ann, laptop);
    await grant(ann, desktop);
    await grant(bob, offline);
    await grant(eve, laptop, { lastUsedAt: OLD as never });
    await grant(eve, desktop, { revokedAt: NOW as never });
    await grant(ann, studio);
    await grant(bob, studioOffline);
    await grant(eve, studio);
    await grant(eve, other);

    expect((await collectAdoptionUsage(db())).editors30d).toEqual({ vscode: 2, visualStudio: 3 });
  });

  it('counts each project and merge request of Add repositories once, whatever is tried again', async () => {
    const run = async (createdAt: typeof NOW) =>
      first(
        await db()
          .insert(repositorySetupRuns)
          .values({ organizationId, createdAt: createdAt as never })
          .returning(),
      ).id;
    type Item = Partial<typeof repositorySetupItems.$inferInsert>;
    const items = (runId: string, rows: Item[]) =>
      db()
        .insert(repositorySetupItems)
        .values(
          rows.map((row, position) => ({
            runId,
            position,
            repositoryRef: 'r',
            repositoryName: 'secret/repo',
            ...row,
          })),
        );
    const [a, b, old] = [
      (await h.project('secret-team/a')).id,
      (await h.project('secret-team/b')).id,
      (await h.project('secret-team/old')).id,
    ];
    const mergeRequest = (id: number): Item => ({
      ciOutcome: 'merge_request',
      ciUrl: `https://git.secret.test/mr/${id}`,
    });
    await items(await run(NOW), [
      { projectId: a, projectOutcome: 'created', ciOutcome: 'failed' },
      { projectId: b, projectOutcome: 'created', ...mergeRequest(1) },
      { projectOutcome: 'failed', ciOutcome: 'skipped' },
    ]);
    // Try again: the projects exist now, and one merge request is still open.
    await items(await run(NOW), [
      { projectId: a, projectOutcome: 'adopted', ...mergeRequest(2) },
      { projectId: b, projectOutcome: 'adopted', ...mergeRequest(1) },
    ]);
    await items(await run(OLD), [
      { projectId: old, projectOutcome: 'created', ...mergeRequest(3) },
    ]);

    expect((await collectAdoptionUsage(db())).repositorySetup30d).toEqual({
      projects: 2,
      ciMergeRequests: 2,
    });
  });

  it('counts the fix merge requests open now and those merged in 30 days', async () => {
    await db().insert(projectFixSettings).values({ projectId: p.id, enabled: true });
    const off = await h.project('secret-team/off');
    await db().insert(projectFixSettings).values({ projectId: off.id, enabled: false });
    const fix = (
      packageName: string,
      state: FixState,
      updatedAt: typeof NOW = NOW,
      over: Partial<typeof dependencyFixes.$inferInsert> = {},
    ) =>
      db()
        .insert(dependencyFixes)
        .values({
          projectId: p.id,
          family: 'js',
          packageName,
          state,
          origin: 'auto',
          branch: `qualor/fix-${packageName}`,
          mrNumber: 7,
          headSha: 'a'.repeat(40),
          updatedAt: updatedAt as never,
          ...over,
        });
    await fix('a', 'open', OLD);
    // Rebuilt from the current main: its merge request stays open meanwhile.
    const lease = { leaseTokenHash: 'x', leaseUntil: NOW as never };
    await fix('e', 'preparing', NOW, lease);
    await fix('f', 'preparing', NOW, { ...lease, mrNumber: null });
    await fix('b', 'merged');
    await fix('c', 'merged', OLD);
    await fix('d', 'fixed');

    expect((await collectAdoptionUsage(db())).fixMergeRequests).toEqual({
      projects: 1,
      open: 2,
      merged30d: 1,
    });
  });

  it('counts Jira, organisation tokens and vulnerability decisions', async () => {
    const connection = first(
      await db()
        .insert(jiraConnections)
        .values({
          organizationId,
          deployment: 'data_center',
          siteUrl: 'https://jira.secret.test',
          tokenEnc: {} as never,
        })
        .returning(),
    ).id;
    const link = (packageName: string, state: 'created' | 'failed', createdAt = NOW) =>
      db()
        .insert(jiraLinks)
        .values({
          projectId: p.id,
          connectionId: connection,
          kind: 'vulnerability',
          packageName,
          vulnerabilityId: 'CVE-1',
          state,
          origin: 'manual',
          jiraIssueId: '1',
          jiraKey: 'SECRET-1',
          createdAt: createdAt as never,
        });
    await link('a', 'created');
    await link('b', 'failed');
    await link('c', 'created', OLD);
    const token = (lastUsedAt: typeof NOW | null) =>
      db()
        .insert(apiTokens)
        .values({
          kind: 'organization',
          organizationId,
          name: 'ci',
          prefix: randomUUID().slice(0, 8),
          secretHash: Buffer.from('x'),
          scopes: ['read'],
          lastUsedAt: lastUsedAt as never,
        });
    await token(NOW);
    await token(OLD);
    await token(null);
    const decision = (packageName: string, decidedAt: typeof NOW) =>
      db()
        .insert(vulnerabilityDecisions)
        .values({
          projectId: p.id,
          packageName,
          vulnerabilityId: 'CVE-1',
          status: 'wont_fix',
          decidedAt: decidedAt as never,
        });
    await decision('a', NOW);
    await decision('b', OLD);

    expect(await collectAdoptionUsage(db())).toMatchObject({
      jira: { organizations: 1, issues30d: 1 },
      organizationTokens30d: 1,
      vulnerabilityDecisions30d: 1,
    });
  });

  it('is part of the report, holds numbers only, and is left out when it cannot be counted', async () => {
    const debug = vi.fn();
    const collect = async (database = db()) =>
      collectTelemetry({
        db: database,
        edition: { edition: () => 'community' },
        installationId: await installationId(db()),
        database: 'external',
        env: {},
        dockerEnvExists: false,
        logger: { debug },
      });
    const report = await collect();
    expect(report).toMatchObject({ schema: 3, adoption: await collectAdoptionUsage(db()) });
    expect(JSON.stringify(report)).not.toMatch(/secret|SECRET|qualor\.dev|CVE-/);

    const broken = new Proxy(db(), {
      get(target, key) {
        const value: unknown = Reflect.get(target, key, target);
        if (key !== 'execute') return value;
        return (query: ReturnType<typeof sql>) =>
          JSON.stringify(query.queryChunks).includes('jira_links')
            ? Promise.reject(new Error('no such table'))
            : target.execute(query);
      },
    });
    const without = await collect(broken);
    expect(without).toMatchObject({ schema: 3, integrations: expect.any(Object) as object });
    expect(without).not.toHaveProperty('adoption');
    expect(debug).toHaveBeenCalledWith(
      { component: 'telemetry', errorClass: 'Error' },
      ADOPTION_NOT_COUNTED,
    );
  });
});
