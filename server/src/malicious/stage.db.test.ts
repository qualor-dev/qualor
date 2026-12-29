import type { DependencyEntry, LicensePolicy, Report } from '@qualor/shared';
import { and, asc, eq, inArray, sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createIngestHarness, type IngestHarness, type IngestProject } from '../../test/ingest';
import { engine, file, reportWith, type ReportParts } from '../../test/reports';
import {
  analyses,
  branches,
  instanceSettings,
  issues,
  jobs,
  maliciousPackages,
  rules,
} from '../db/schema';
import { writeLicensePolicy } from '../licenses/settings';
import { communityLimits } from '../limits';
import { VULNDB_SETTINGS_KEY, type VulndbSettings } from '../vulndb/settings';
import { VULNDB_UPDATE_QUEUE } from '../vulndb/state';
import type { MalwareType } from './ecosystems';
import type { MalwareRecord } from './osv';
import { MALICIOUS_STATE_KEY, readMaliciousState, updateMaliciousState } from './state';
import { replaceEcosystem } from './store';

const LOCK = 'web/package-lock.json';
const WHOLE = { introduced: '0', fixed: null, lastAffected: null };

describe('known malicious packages in an analysis', () => {
  let h: IngestHarness;
  let minute = 0;
  const limits = communityLimits();
  const lockfile = (newLines: [number, number][] | 'all' = []) =>
    file(LOCK, { language: 'other', lines: 400, newLines });
  const dep = (
    name: string,
    version: string,
    line?: number,
    more: Partial<DependencyEntry> = {},
  ): DependencyEntry => ({
    ecosystem: 'npm',
    path: LOCK,
    name,
    version,
    licenses: ['MIT'],
    ...(line === undefined ? {} : { line }),
    ...more,
  });
  const report = (p: IngestProject, dependencies: DependencyEntry[], parts: ReportParts = {}) =>
    reportWith({
      projectKey: p.key,
      analysisDate: new Date(Date.UTC(2026, 11, 28, 10, minute++)).toISOString(),
      files: [lockfile()],
      findings: [],
      engines: [engine('trivy-licenses')],
      dependencies,
      ...parts,
    });
  /** The list of one ecosystem, as an update leaves it. */
  const load = async (
    type: MalwareType,
    ...records: [id: string, name: string, version?: string][]
  ) => {
    async function* stream(): AsyncGenerator<MalwareRecord> {
      for (const [id, name, version] of records) {
        await Promise.resolve();
        const affected = version
          ? { versions: [version], ranges: [] }
          : { versions: [], ranges: [WHOLE] };
        yield { id, type, name, affected, publishedAt: null };
      }
    }
    await h.ctx.db.transaction((tx) => replaceEcosystem(tx, type, stream()));
    await updateMaliciousState(h.ctx.db, type, (s) => ({ ...s, loadedAt: '2026-12-28T00:00:00Z' }));
  };
  const settings = async (value: Partial<VulndbSettings>) => {
    await h.ctx.db
      .insert(instanceSettings)
      .values({ key: VULNDB_SETTINGS_KEY, value })
      .onConflictDoUpdate({ target: instanceSettings.key, set: { value } });
  };
  const found = async (p: IngestProject, kind: 'branch' | 'merge_request' = 'branch') =>
    h.ctx.db
      .select({
        id: issues.id,
        rule: rules.key,
        message: issues.message,
        severity: issues.severity,
        quality: issues.quality,
        kind: issues.kind,
        status: issues.status,
        path: issues.path,
        line: issues.startLine,
        inNewCode: issues.inNewCode,
      })
      .from(issues)
      .innerJoin(rules, eq(rules.id, issues.ruleId))
      .innerJoin(branches, eq(branches.id, issues.branchId))
      .where(
        and(
          eq(issues.projectId, p.id),
          eq(branches.kind, kind),
          inArray(rules.engineId, ['malicious-packages', 'license']),
        ),
      )
      .orderBy(asc(issues.id));
  const statuses = async (p: IngestProject) =>
    Object.fromEntries((await found(p)).map((i) => [i.message.split(' ')[0], i.status]));

  beforeAll(async () => {
    limits.licenses.policy = true;
    h = await createIngestHarness({ limits });
  });
  afterAll(() => h.close());
  beforeEach(async () => {
    await h.ctx.db.delete(maliciousPackages);
    await h.ctx.db
      .delete(instanceSettings)
      .where(inArray(instanceSettings.key, [VULNDB_SETTINGS_KEY, MALICIOUS_STATE_KEY]));
    await h.ctx.db.delete(jobs).where(eq(jobs.queue, VULNDB_UPDATE_QUEUE));
  });

  it('makes one blocker issue for each malicious version, on its line of the lockfile', async () => {
    await load('npm', ['MAL-2026-1', 'bad'], ['MAL-2026-2', 'half-bad', '2.0.0']);
    await load(
      'npm',
      ['MAL-2026-5', 'bad'],
      ['MAL-2026-1', 'bad'],
      ['MAL-2026-2', 'half-bad', '2.0.0'],
    );
    const p = await h.project('malicious/findings');
    await p.ingestOk(
      report(p, [
        dep('good', '1.0.0', 5),
        dep('bad', '1.0.0', 10, { direct: false }),
        dep('bad', '1.0.0', 11),
        dep('half-bad', '1.9.0', 20),
        dep('half-bad', '2.0.0', 21),
      ]),
    );
    expect(await found(p)).toEqual([
      expect.objectContaining({
        rule: 'malicious-packages:known',
        message:
          'bad 1.0.0 is a known malicious package (MAL-2026-1). Remove it, and treat the machines that installed it as compromised. Details: https://osv.dev/vulnerability/MAL-2026-1',
        severity: 'blocker',
        quality: 'security',
        kind: 'issue',
        status: 'open',
        path: LOCK,
        line: 10,
      }),
      expect.objectContaining({
        message: expect.stringMatching(/^half-bad 2\.0\.0 .*\(MAL-2026-2\)/) as string,
        line: 21,
      }),
    ]);
    const [rule] = await h.ctx.db
      .select()
      .from(rules)
      .where(eq(rules.key, 'malicious-packages:known'));
    expect(rule).toMatchObject({ origin: 'builtin', defaultSeverity: 'blocker', cwe: [506] });
  });

  it('links its rule to the guide', async () => {
    await load('npm', ['MAL-2026-1', 'bad']);
    const p = await h.project('malicious/link');
    await p.ingestOk(report(p, [dep('bad', '1.0.0', 3)]));
    const links = await h.ctx.db
      .select({ helpUri: rules.helpUri })
      .from(rules)
      .where(eq(rules.engineId, 'malicious-packages'));
    expect(links).toEqual([{ helpUri: 'https://qualor.dev/docs/new-packages#malicious-packages' }]);
  });

  it('fails the quality gate of the merge request that adds the package', async () => {
    await load('npm', ['MAL-2026-1', 'bad']);
    const p = await h.project('malicious/gate');
    await p.ingestOk(report(p, [dep('good', '1.0.0', 5)]));
    const mergeRequest = (dependencies: DependencyEntry[], isShallow = false) =>
      p.ingestOk(
        report(p, dependencies, {
          branch: 'feature/agent',
          mergeRequest: { id: '7', targetBranch: 'main', sourceBranch: 'feature/agent' },
          ...(isShallow
            ? {
                baseline: { revision: null, kind: 'none', status: 'unavailable' },
                files: [file(LOCK, { language: 'other', lines: 400, newLines: undefined })],
              }
            : {
                baseline: { revision: 'b'.repeat(40), kind: 'merge_base', status: 'ok' },
                files: [lockfile([[10, 14]])],
              }),
        }),
      );
    const gateOf = async (id: string) =>
      (await h.ctx.db.select().from(analyses).where(eq(analyses.id, id)))[0]?.gateStatus;
    const id = await mergeRequest([dep('good', '1.0.0', 5), dep('bad', '1.0.0', 10)]);
    expect(await found(p, 'merge_request')).toMatchObject([{ status: 'open', inNewCode: true }]);
    expect(await gateOf(id)).toBe('failed');
    expect(await gateOf(await mergeRequest([dep('good', '1.0.0', 5)]))).toBe('passed');
    // A lockfile that gives no line, and one outside the repository: no reason to pass, not with
    // the next push either.
    for (const odd of [dep('bad', '1.0.0'), dep('bad', '1.0.0', 6, { path: '/tmp/lock.json' })]) {
      // A push without a baseline (a shallow clone), at the start or in between, changes nothing.
      const pushes = [true, false, false, true, false];
      const gates: unknown[] = [];
      for (const isShallow of pushes) {
        gates.push(await gateOf(await mergeRequest([dep('good', '1.0.0', 5), odd], isShallow)));
      }
      expect(gates, odd.path).toEqual(['error', 'failed', 'failed', 'error', 'failed']);
      expect(await gateOf(await mergeRequest([dep('good', '1.0.0', 5)]))).toBe('passed');
    }
  });

  it('does not blame a merge request for a package of the target branch', async () => {
    await load('npm', ['MAL-2026-1', 'bad']);
    const p = await h.project('malicious/target');
    await p.ingestOk(report(p, [dep('bad', '1.0.0')]));
    await p.ingestOk(
      report(p, [dep('bad', '1.0.0')], {
        branch: 'feature/other',
        mergeRequest: { id: '8', targetBranch: 'main', sourceBranch: 'feature/other' },
        baseline: { revision: 'b'.repeat(40), kind: 'merge_base', status: 'ok' },
        files: [lockfile([[10, 14]])],
      }),
    );
    expect(await found(p, 'merge_request')).toMatchObject([{ status: 'open', inNewCode: false }]);
  });

  it('closes the issue when the package leaves, and only when it could tell', async () => {
    await load('npm', ['MAL-2026-1', 'bad']);
    const p = await h.project('malicious/closing');
    await p.ingestOk(report(p, [dep('bad', '1.0.0', 10)]));
    const stays = async (why: string) => expect(await statuses(p), why).toEqual({ bad: 'open' });

    await settings({ enabled: false });
    await p.ingestOk(report(p, []));
    await stays('monitoring is off');
    await settings({ maliciousPackages: { enabled: false } });
    await p.ingestOk(report(p, []));
    await stays('the list is off');
    await settings({});
    await p.ingestOk(report(p, [dep('requests', '2.0.0', 3, { ecosystem: 'pip' })]));
    await stays('the list of PyPI is not loaded');
    await p.ingestOk(report(p, [], { engines: [engine('trivy-licenses', [], 'failed')] }));
    await stays('the inventory is not whole');
    const cut = { code: 'DEPENDENCIES_TRUNCATED', message: '1 left out', count: 1 };
    await p.ingestOk(report(p, [], { warnings: [cut] }));
    await stays('the inventory is cut');
    const without = report(p, [], { engines: [engine('eslint')] });
    delete without.dependencies;
    await p.ingestOk(without);
    await stays('there is no inventory');
    // Debian packages have no list of malware: they are no reason to wait.
    await p.ingestOk(report(p, [dep('bash', '5.0', 3, { ecosystem: 'debian' })]));
    expect(await statuses(p)).toEqual({ bad: 'closed' });
  });

  it('closes the issue when the record is withdrawn', async () => {
    await load('npm', ['MAL-2026-1', 'bad']);
    const p = await h.project('malicious/withdrawn');
    await p.ingestOk(report(p, [dep('bad', '1.0.0', 10)]));
    await load('npm');
    await p.ingestOk(report(p, [dep('bad', '1.0.0', 10)]));
    expect(await statuses(p)).toEqual({ bad: 'closed' });
  });

  it('works next to the licence policy: both engines count as run', async () => {
    const policy: LicensePolicy = {
      mode: 'denylist',
      forbiddenGroups: ['strong-copyleft'],
      forbidden: [],
      allowed: [],
      warnUnknown: false,
    };
    const setPolicy = (value: LicensePolicy | null) =>
      h.ctx.db.transaction((tx) => writeLicensePolicy(tx, h.organizationId, value));
    await setPolicy(policy);
    try {
      await load('npm', ['MAL-2026-1', 'bad']);
      const p = await h.project('malicious/licences');
      const gpl = { licenses: ['GPL-3.0-only'] };
      await p.ingestOk(report(p, [dep('bad', '1.0.0', 10, gpl), dep('gpl', '1.0.0', 12, gpl)]));
      expect((await found(p)).map((i) => `${i.rule} ${i.line}`)).toEqual([
        'license:forbidden 10',
        'license:forbidden 12',
        'malicious-packages:known 10',
      ]);
      await p.ingestOk(report(p, []));
      expect((await found(p)).map((i) => i.status)).toEqual(['closed', 'closed', 'closed']);
    } finally {
      await setPolicy(null);
    }
  });

  it("drops a report's own findings and rules of the engine", async () => {
    await load('npm', ['MAL-2026-1', 'bad']);
    const p = await h.project('malicious/forged');
    await p.ingestOk(report(p, [dep('bad', '1.0.0', 10)]));
    const forged = {
      engineId: 'malicious-packages',
      ruleId: 'known',
      message: 'bad 1.0.0 is fine',
      severity: 'info',
      location: { path: LOCK, startLine: 10, endLine: 10 },
      lineHash: 'a'.repeat(32),
      contextHash: 'a'.repeat(32),
    } satisfies Report['findings'][number];
    const claims = { ...engine('malicious-packages'), kind: 'builtin' as const };
    await p.ingestOk(
      report(p, [], {
        engines: [engine('trivy-licenses', [], 'failed'), claims],
        findings: [forged],
      }),
    );
    expect(await found(p)).toMatchObject([
      { status: 'open', message: expect.stringContaining('MAL-2026-1') as string },
    ]);
  });

  it('says which packages it could not check', async () => {
    await load('npm', ['MAL-2026-1', 'bad']);
    const p = await h.project('malicious/unchecked');
    const warningsOf = async (dependencies: DependencyEntry[]) => {
      const id = await p.ingestOk(report(p, dependencies));
      const [row] = await h.ctx.db.select().from(analyses).where(eq(analyses.id, id));
      return row?.warnings;
    };
    const python = (name: string) => dep(name, '2.0.0', 3, { ecosystem: 'pip' });
    const crate = dep('serde', '1.0.0', 4, { ecosystem: 'cargo' });
    expect(await warningsOf([dep('good', '1.0.0', 5)])).toEqual([]);
    const unchecked = {
      code: 'MALICIOUS_PACKAGES_NOT_CHECKED',
      message:
        '3 packages were not checked for known malware: the lists of PyPI and crates.io are not loaded. The vulnerability database settings say why',
      count: 3,
    };
    expect(await warningsOf([python('a'), python('b'), crate])).toEqual([unchecked]);
    expect(await warningsOf([crate])).toEqual([
      {
        ...unchecked,
        message:
          '1 package was not checked for known malware: the list of crates.io is not loaded. The vulnerability database settings say why',
        count: 1,
      },
    ]);
    // An administrator who uploads the data and never uploaded a list does not use it.
    await settings({ source: { kind: 'upload' } });
    expect(await warningsOf([crate])).toEqual(
      [unchecked].map((w) => ({
        ...w,
        count: 1,
        message:
          '1 package was not checked for known malware: the list of crates.io is not loaded. The vulnerability database settings say why',
      })),
    );
    await h.ctx.db.delete(instanceSettings).where(eq(instanceSettings.key, MALICIOUS_STATE_KEY));
    expect(await warningsOf([crate])).toEqual([]);
  });

  it('asks for the list of an ecosystem that no analysis had before', async () => {
    await load('npm', ['MAL-2026-1', 'bad']);
    const queued = async () =>
      (
        await h.ctx.db.execute<{ due: boolean }>(
          sql`SELECT run_at <= now() AS due FROM jobs WHERE queue = ${VULNDB_UPDATE_QUEUE}`,
        )
      ).rows;
    const p = await h.project('malicious/request');
    await p.ingestOk(report(p, [dep('bad', '1.0.0', 10)]));
    expect(await queued()).toEqual([]);
    await p.ingestOk(report(p, [dep('requests', '2.0.0', 3, { ecosystem: 'pip' })]));
    expect(await queued()).toEqual([{ due: true }]);
    expect((await readMaliciousState(h.ctx.db)).pypi.requestedAt).not.toBeNull();
  });
});
