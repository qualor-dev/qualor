import { and, eq } from 'drizzle-orm';
import { GUARD_ENGINE, hex32 } from '@qualor/shared';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createIngestHarness, type IngestHarness, type IngestProject } from '../../test/ingest';
import { engine, file, finding } from '../../test/reports';
import { mergeRequestReport } from '../../test/scm';
import { analyses, issues, measures, rules } from '../db/schema';

const RULES = ['test-removed', 'test-skipped'].map((id) => ({
  id,
  defaultSeverity: 'medium' as const,
  quality: 'maintainability' as const,
}));

/** A guard finding the way the scanner sends it: medium, no snippet, hashes = the identity. */
function guardFinding(ruleId: string, identity: string, path: string | null, line = 1) {
  const hash = hex32(`guard:${ruleId}\u0000${identity}`);
  return finding({
    engineId: GUARD_ENGINE,
    ruleId,
    severity: 'medium',
    path,
    line,
    message: `This change touches ${identity}.`,
    lineHash: hash,
    contextHash: hash,
  });
}

describe('guard issues stay in new code (test protection, ruling R14)', () => {
  let h: IngestHarness;
  let n = 0;

  beforeAll(async () => {
    h = await createIngestHarness();
  });
  afterAll(async () => {
    await h.close();
  });

  const mr = (
    p: IngestProject,
    revision: string,
    findings: ReturnType<typeof guardFinding>[],
    status: 'ok' | 'skipped' | 'failed' = 'ok',
    iid = 7,
  ) =>
    mergeRequestReport(iid, revision, {
      projectKey: p.key,
      engines: [engine(GUARD_ENGINE, RULES, status)],
      files: [file('src/a.test.ts', { newLines: [] }), file('src/old.ts', { newLines: [] })],
      findings,
    });
  const issuesOf = async (p: IngestProject) =>
    h.ctx.db
      .select({ issue: issues, ruleKey: rules.key })
      .from(issues)
      .innerJoin(rules, eq(rules.id, issues.ruleId))
      .where(eq(issues.projectId, p.id));
  const newMeasure = async (analysisId: string) => {
    const [row] = await h.ctx.db
      .select({ value: measures.value })
      .from(measures)
      .where(
        and(
          eq(measures.analysisId, analysisId),
          eq(measures.metricKey, 'issues'),
          eq(measures.scope, 'new'),
        ),
      );
    return row?.value;
  };
  const gateOf = async (analysisId: string) =>
    (await h.ctx.db.select().from(analyses).where(eq(analyses.id, analysisId)))[0]!.gateStatus;
  const transition = (ids: string[], to: string) =>
    h.ctx.app.inject({
      method: 'POST',
      url: '/api/v0/issues/bulk-transition',
      headers: h.orgAdmin.headers,
      payload: { ids, to, comment: 'accepted' },
    });
  const project = () => h.project(`guard/p${++n}`);

  it('a file-less guard issue still counts as new on the second analysis', async () => {
    const p = await project();
    const f = guardFinding('test-removed', 'deleted-test-file', null);
    await p.ingestOk(mr(p, '1'.repeat(40), [f]));
    const second = await p.ingestOk(mr(p, '2'.repeat(40), [f]));
    const [row] = await issuesOf(p);
    expect(row).toMatchObject({ ruleKey: 'guard:test-removed' });
    expect(row!.issue.inNewCode).toBe(true);
    expect(row!.issue.status).toBe('open');
    expect(await newMeasure(second)).toBe(1);
  });

  it('a located guard issue on a line that is not new is in new code', async () => {
    const p = await project();
    const f = guardFinding('test-skipped', 'a-skipped-test', 'src/old.ts', 5);
    await p.ingestOk(mr(p, '1'.repeat(40), [f]));
    const second = await p.ingestOk(mr(p, '2'.repeat(40), [f]));
    const [row] = await issuesOf(p);
    expect(row!.issue.inNewCode).toBe(true);
    expect(await newMeasure(second)).toBe(1);
  });

  it('an accepted guard issue stays accepted when the same finding comes again', async () => {
    const p = await project();
    const f = guardFinding('test-removed', 'one-test', null);
    await p.ingestOk(mr(p, '1'.repeat(40), [f]));
    const [first] = await issuesOf(p);
    expect((await transition([first!.issue.id], 'wont_fix')).statusCode).toBe(200);
    const again = await p.ingestOk(mr(p, '2'.repeat(40), [f]));
    const rows = await issuesOf(p);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.issue.status).toBe('wont_fix');
    expect(await newMeasure(again)).toBe(0);
  });

  it('one more removed test gives a new open issue next to the accepted one', async () => {
    const p = await project();
    const f = guardFinding('test-removed', 'one-test', null);
    await p.ingestOk(mr(p, '1'.repeat(40), [f]));
    const [first] = await issuesOf(p);
    await transition([first!.issue.id], 'wont_fix');
    const other = guardFinding('test-removed', 'another-test', null);
    const again = await p.ingestOk(mr(p, '2'.repeat(40), [f, other]));
    const rows = await issuesOf(p);
    expect(rows.map((r) => r.issue.status).sort()).toEqual(['open', 'wont_fix']);
    expect(rows.find((r) => r.issue.status === 'open')!.issue.inNewCode).toBe(true);
    expect(await newMeasure(again)).toBe(1);
  });

  it('guard skipped with a reason leaves the open guard issues as they are', async () => {
    const p = await project();
    const f = guardFinding('test-removed', 'kept-open', null);
    await p.ingestOk(mr(p, '1'.repeat(40), [f]));
    await p.ingestOk(mr(p, '2'.repeat(40), [], 'skipped'));
    const [row] = await issuesOf(p);
    expect(row!.issue.status).toBe('open');
    expect(row!.issue.inNewCode).toBe(true);
  });

  it('guard ok without the finding closes the issue', async () => {
    const p = await project();
    const f = guardFinding('test-removed', 'restored', null);
    await p.ingestOk(mr(p, '1'.repeat(40), [f]));
    await p.ingestOk(mr(p, '2'.repeat(40), []));
    const [row] = await issuesOf(p);
    expect(row!.issue.status).toBe('closed');
  });

  it('with guard active in "Qualor way" a new guard issue fails the gate, and deactivated in the * profile it is filtered out', async () => {
    const p = await project();
    const f = guardFinding('test-removed', 'gate-test', null);
    const failing = await p.ingestOk(mr(p, '1'.repeat(40), [f], 'ok', 11));
    expect(await gateOf(failing)).toBe('failed');

    const created = await h.ctx.app.inject({
      method: 'POST',
      url: '/api/v0/quality-profiles',
      headers: h.orgAdmin.headers,
      payload: { organizationId: h.organizationId, name: `Guard off ${n}`, language: '*' },
    });
    expect(created.statusCode, created.body).toBe(201);
    const profileId = (created.json() as { id: string }).id;
    const off = await h.ctx.app.inject({
      method: 'PUT',
      url: `/api/v0/quality-profiles/${profileId}/rules/${encodeURIComponent('guard:test-removed')}`,
      headers: h.orgAdmin.headers,
      payload: { active: false },
    });
    expect(off.statusCode, off.body).toBe(200);
    const assigned = await h.ctx.app.inject({
      method: 'PUT',
      url: `/api/v0/projects/${p.id}/quality-profiles/*`,
      headers: h.orgAdmin.headers,
      payload: { profileId },
    });
    expect(assigned.statusCode, assigned.body).toBe(200);

    const filtered = await p.ingestOk(mr(p, '2'.repeat(40), [f], 'ok', 12));
    expect(await gateOf(filtered)).toBe('passed');
    const [analysis] = await h.ctx.db.select().from(analyses).where(eq(analyses.id, filtered));
    expect(analysis!.warnings).toContainEqual(
      expect.objectContaining({ code: 'FINDINGS_FILTERED_BY_PROFILE', count: 1 }),
    );
    expect(await newMeasure(filtered)).toBe(0);
  });
});
