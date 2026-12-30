import type { Report } from '@qualor/shared';
import type { Config } from '../src/config';
import type { FakeForgejo } from './fake-forgejo';
import type { IngestHarness, IngestProject } from './ingest';
import { reportWith, type ReportParts } from './reports';
import { PUBLIC_URL } from './scm';

/** The fake listens on 127.0.0.1 with its own port, which the operator lists (scm.md §2.1). */
export function forgejoTestConfig(fake: FakeForgejo): Partial<Config> {
  return {
    scmInternalHosts: new Set([new URL(fake.url).host]) as ReadonlySet<string>,
    publicUrl: PUBLIC_URL,
  };
}

/** A Forgejo connection of the harness's organisation to the fake, through the API. */
export async function forgejoConnection(h: IngestHarness, fake: FakeForgejo): Promise<string> {
  const created = await h.ctx.app.inject({
    method: 'POST',
    url: '/api/v0/scm-connections',
    headers: h.orgAdmin.headers,
    payload: {
      organizationId: h.organizationId,
      provider: 'forgejo',
      baseUrl: fake.url,
      token: fake.token,
    },
  });
  if (created.statusCode !== 201) throw new Error(`connection: ${created.body}`);
  return (created.json() as { id: string }).id;
}

/** A Qualor project mapped to `owner/repo` of the fake on the given connection. */
export async function mappedForgejoProject(
  h: IngestHarness,
  key: string,
  repo: string,
  connectionId: string,
): Promise<IngestProject & { connectionId: string }> {
  const project = await h.project(key);
  const mapped = await h.ctx.app.inject({
    method: 'PATCH',
    url: `/api/v0/projects/${project.id}`,
    headers: h.orgAdmin.headers,
    payload: { scmConnectionId: connectionId, scmProjectRef: repo },
  });
  if (mapped.statusCode !== 200) throw new Error(`mapping: ${mapped.body}`);
  return { ...project, connectionId };
}

/** A pull request report from Forgejo Actions: #number of feature/x into main at `revision`. */
export function forgejoPullRequestReport(
  number: number,
  revision: string,
  parts: ReportParts & { forgejo?: Report['scm']['forgejo'] } = {},
): Report {
  const { forgejo = { runId: '5', checkout: 'head' }, ...rest } = parts;
  const report = reportWith({
    branch: 'feature/x',
    mergeRequest: { id: String(number), targetBranch: 'main', sourceBranch: 'feature/x' },
    revision,
    baseline: { revision: 'b'.repeat(40), kind: 'merge_base', status: 'ok' },
    ...rest,
  });
  return { ...report, scm: { ...report.scm, provider: 'forgejo', forgejo } };
}
