import type { DependencyEntry } from '@qualor/shared';
import { and, asc, eq } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createIngestHarness, type IngestHarness, type IngestProject } from '../../test/ingest';
import { engine, file, reportWith, type ReportParts } from '../../test/reports';
import {
  analyses,
  branches,
  instanceSettings,
  issues,
  maliciousPackages,
  rules,
} from '../db/schema';
import { MALICIOUS_STATE_KEY, updateMaliciousState } from '../malicious/state';
import { replaceEcosystem } from '../malicious/store';
import { LONG_AGO } from './client';
import { factKey, type PackageFacts } from './lookup';

const LOCK = 'package-lock.json';
const NOW = new Date('2026-12-28T12:00:00Z');
const daysAgo = (days: number) => new Date(NOW.getTime() - days * 86_400_000);

describe('new and unknown packages in an analysis', () => {
  let h: IngestHarness;
  let p: IngestProject;
  let facts: PackageFacts;
  let minute = 0;

  const dep = (
    name: string,
    line?: number,
    more: Partial<DependencyEntry> = {},
  ): DependencyEntry => ({
    ecosystem: 'npm',
    path: LOCK,
    name,
    version: '1.0.0',
    licenses: ['MIT'],
    direct: true,
    ...(line === undefined ? {} : { line }),
    ...more,
  });
  const know = (
    byName: Record<string, Date | 'not_found'>,
    missing: number | null = 0,
    refused: string[] = [],
  ) => {
    const byKey = new Map(
      Object.entries(byName).map(([name, first]) => [factKey('npm', name), first] as const),
    );
    facts = { enabled: true, at: NOW, byKey, missing, refused };
  };
  const ingest = async (dependencies: DependencyEntry[], parts: ReportParts = {}) => {
    const id = await p.ingestOk(
      reportWith({
        projectKey: p.key,
        analysisDate: new Date(Date.UTC(2026, 11, 28, 10, minute++)).toISOString(),
        files: [file(LOCK, { language: 'other', lines: 400 })],
        findings: [],
        engines: [engine('trivy-licenses')],
        dependencies,
        ...parts,
      }),
    );
    const [row] = await h.ctx.db.select().from(analyses).where(eq(analyses.id, id));
    const warnings = row!.warnings.filter((w) => w.code.startsWith('REGISTRY_'));
    return { gateStatus: row!.gateStatus, warnings };
  };
  const found = async (kind: 'branch' | 'merge_request' = 'branch') =>
    h.ctx.db
      .select({
        id: issues.id,
        rule: rules.key,
        message: issues.message,
        severity: issues.severity,
        quality: issues.quality,
        status: issues.status,
        startLine: issues.startLine,
        inNewCode: issues.inNewCode,
      })
      .from(issues)
      .innerJoin(rules, eq(rules.id, issues.ruleId))
      .innerJoin(branches, eq(branches.id, issues.branchId))
      .where(and(eq(issues.projectId, p.id), eq(branches.kind, kind)))
      .orderBy(asc(issues.message));
  /** Puts one version of an npm package on the list of malicious packages. */
  const listAsMalware = async (name: string, version: string) => {
    async function* records() {
      await Promise.resolve();
      const affected = { versions: [version], ranges: [] };
      yield { id: 'MAL-2026-7', type: 'npm' as const, name, affected, publishedAt: null };
    }
    await h.ctx.db.transaction((tx) => replaceEcosystem(tx, 'npm', records()));
    await updateMaliciousState(h.ctx.db, 'npm', (s) => ({ ...s, loadedAt: NOW.toISOString() }));
  };
  const open = async () => (await found()).filter((i) => i.status === 'open').map((i) => i.message);

  beforeAll(async () => {
    h = await createIngestHarness({ lookUpPackages: () => Promise.resolve(facts) });
  });
  beforeEach(async () => {
    p = await h.project(`new-packages/p${minute++}`);
  });
  afterAll(async () => {
    await h.close();
  });

  it('reports a name the registry does not have, and a package that is new in it', async () => {
    know({ 'made-up': 'not_found', fresh: daysAgo(29), grown: daysAgo(30), old: new Date(0) });
    const row = await ingest([
      dep('made-up', 3),
      dep('fresh', 8, { version: '2.1.0' }),
      dep('grown', 13),
      dep('old', 18),
      // A dependency of a dependency is not judged, even when the name is known from elsewhere.
      dep('made-up', 90, { direct: false, path: 'other/package-lock.json' }),
    ]);
    expect(await found()).toMatchObject([
      {
        rule: 'new-packages:recent',
        message:
          'fresh was first published on 2026-11-29. Few people have looked at a package this new: check that it is the one you meant.',
        severity: 'medium',
        quality: 'security',
        startLine: 8,
      },
      {
        rule: 'new-packages:not-found',
        message:
          'made-up is not in the public npm registry. If the name is a mistake, fix it: anyone can register it. If the package is private, ask an administrator to exclude it from the registry check.',
        severity: 'high',
        quality: 'security',
        startLine: 3,
      },
    ]);
    expect(row.warnings).toEqual([]);
  });

  it('names the popular package that a name may be a slip of', async () => {
    know({ lodahs: 'not_found', crossenv: daysAgo(3) });
    await ingest([dep('lodahs', 3), dep('crossenv', 5)]);
    expect((await open()).map((message) => message.split('. ').at(-1))).toEqual([
      'Did you mean cross-env?',
      'Did you mean lodash?',
    ]);
  });

  it('leaves a known malicious package to the check for malware', async () => {
    try {
      // A registry removes malware, so its name is unknown by then: one issue says what to do.
      know({ stealer: 'not_found', dropper: daysAgo(2) });
      await ingest([dep('stealer', 3), dep('dropper', 5)]);
      expect((await open()).map((message) => message.split(' ').slice(0, 3).join(' '))).toEqual([
        'dropper was first',
        'stealer is not',
      ]);
      await listAsMalware('stealer', '1.0.0');
      await ingest([dep('stealer', 3), dep('dropper', 5)]);
      expect((await open()).map((message) => message.split('. ')[0])).toEqual([
        'dropper was first published on 2026-12-26',
        'stealer 1.0.0 is a known malicious package (MAL-2026-7)',
      ]);
      await listAsMalware('dropper', '1.0.0');
      await ingest([dep('stealer', 3, { version: '2.0.0' }), dep('dropper', 5)]);
      expect((await open()).map((message) => message.split('. ')[0])).toEqual([
        'dropper 1.0.0 is a known malicious package (MAL-2026-7)',
        // Another version than the listed one: only its registry has something to say about it.
        'stealer is not in the public npm registry',
      ]);
    } finally {
      await h.ctx.db.delete(maliciousPackages);
      await h.ctx.db.delete(instanceSettings).where(eq(instanceSettings.key, MALICIOUS_STATE_KEY));
    }
  });

  it('links its rules to the guide', async () => {
    know({ 'made-up': 'not_found' });
    await ingest([dep('made-up', 3)]);
    const links = await h.ctx.db
      .select({ helpUri: rules.helpUri })
      .from(rules)
      .where(eq(rules.engineId, 'new-packages'));
    expect(links).toEqual([
      { helpUri: 'https://qualor.dev/docs/new-packages#new-packages' },
      { helpUri: 'https://qualor.dev/docs/new-packages#new-packages' },
    ]);
  });

  it('is new code in the merge request that adds the package', async () => {
    know({});
    await ingest([]);
    know({ 'made-up': 'not_found' });
    const row = await ingest([dep('made-up', 11)], {
      branch: 'feature/agent',
      mergeRequest: { id: '7', targetBranch: 'main', sourceBranch: 'feature/agent' },
      baseline: { revision: 'b'.repeat(40), kind: 'merge_base', status: 'ok' },
      files: [file(LOCK, { language: 'other', lines: 400, newLines: [[10, 14]] })],
    });
    expect(await found('merge_request')).toMatchObject([{ status: 'open', inNewCode: true }]);
    expect(row.gateStatus).toBe('failed');
  });

  it('keeps one issue for a name, whatever its versions', async () => {
    know({ private: 'not_found' });
    await ingest([dep('private', 3)]);
    const [before] = await found();
    await h.ctx.db.update(issues).set({ status: 'wont_fix' }).where(eq(issues.id, before!.id));
    await ingest([
      dep('private', 5, { version: '1.1.0' }),
      dep('private', 9, { version: '2.0.0' }),
    ]);
    expect(await found()).toMatchObject([{ id: before!.id, status: 'wont_fix', startLine: 5 }]);
  });

  it('closes an issue only when every name was answered', async () => {
    know({ a: 'not_found', b: 'not_found' });
    await ingest([dep('a', 3), dep('b', 5)]);
    expect(await open()).toHaveLength(2);
    know({ b: 'not_found' }, 1);
    const partly = await ingest([dep('a', 3), dep('b', 5)]);
    expect(await open()).toHaveLength(2);
    expect(partly.warnings).toEqual([
      {
        code: 'REGISTRY_CHECK_INCOMPLETE',
        message:
          'The registry check has no answer from api.deps.dev for 1 of the direct dependencies. The next analysis asks again',
        count: 1,
      },
    ]);
    know({}, null);
    expect((await ingest([dep('a', 3)])).warnings).toEqual([
      {
        code: 'REGISTRY_CHECK_INCOMPLETE',
        message: 'The registry check has no answer from api.deps.dev. The next analysis asks again',
      },
    ]);
    expect(await open()).toHaveLength(2);
    // A failed licence pass, or an inventory that was cut, says nothing about what is missing.
    know({});
    await ingest([], { engines: [engine('trivy-licenses', [], 'failed')] });
    await ingest([], { warnings: [{ code: 'DEPENDENCIES_TRUNCATED', message: 'cut' }] });
    expect(await open()).toHaveLength(2);
    know({ b: 'not_found' });
    await ingest([dep('b', 5)]);
    expect(await open()).toEqual([expect.stringMatching(/^b is not in/)]);
  });

  it('warns of names that the API does not take, and closes what is answered', async () => {
    know({ a: 'not_found' });
    await ingest([dep('a', 3)]);
    know({ a: LONG_AGO }, 0, ['odd']);
    expect((await ingest([dep('a', 3), dep('odd', 5)])).warnings).toEqual([
      {
        code: 'REGISTRY_CHECK_REFUSED',
        message:
          'The registry check could not check 1 of the direct dependencies: api.deps.dev does not accept the name (odd)',
        count: 1,
      },
    ]);
    expect(await open()).toEqual([]);
    know({}, 0, ['o1', 'o2', 'o3', 'o4']);
    expect((await ingest([dep('o1', 3)])).warnings).toMatchObject([
      { message: expect.stringMatching(/ 4 of .* the names \(o1, o2, o3 and 1 more\)$/), count: 4 },
    ]);
  });

  it('closes its issues when an administrator switches it off', async () => {
    know({ a: 'not_found' });
    await ingest([dep('a', 3)]);
    facts = { enabled: false };
    const row = await ingest([dep('a', 3)], { engines: [] });
    expect(await open()).toEqual([]);
    expect(row.warnings).toEqual([]);
  });
});
