import { gunzipSync, gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { makeReport } from '../../test/make-report';
import { REPORT_BOUNDS, reportSchema, type Report } from './schema';

function issues(report: unknown): string[] {
  const r = reportSchema.safeParse(report);
  return r.success ? [] : r.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`);
}

/** Narrows away `null | undefined` without a non-null assertion (forbidden by lint). */
function must<T>(value: T | null | undefined, message = 'expected a value'): T {
  if (value === null || value === undefined) throw new Error(message);
  return value;
}

const base = makeReport();
const finding = must(base.findings[0]);
const file = must(base.files[0]);

describe('reportSchema', () => {
  it('accepts a valid report', () => {
    expect(issues(base)).toEqual([]);
  });

  it('round-trips through JSON + gzip unchanged', () => {
    const bytes = gzipSync(JSON.stringify(base));
    const parsed = reportSchema.parse(JSON.parse(gunzipSync(bytes).toString('utf8')));
    expect(parsed).toEqual(base);
  });

  it('strips unknown fields (forward compatibility)', () => {
    const parsed = reportSchema.parse({ ...base, futureField: 1 });
    expect(parsed).not.toHaveProperty('futureField');
  });

  it('rejects unsupported schema versions', () => {
    expect(issues({ ...base, schemaVersion: 2 })[0]).toMatch(/^schemaVersion/);
  });

  it.each(['../x.ts', '/abs.ts', 'src\\a.ts', './a.ts'])('rejects bad file path %j', (p) => {
    expect(issues({ ...base, files: [{ ...file, path: p }] }).join()).toMatch(/files\.0\.path/);
  });

  it('rejects duplicate file paths', () => {
    expect(issues({ ...base, files: [file, file] }).join()).toMatch(/duplicate file path/);
  });

  it('accepts a Python file (plan 8C)', () => {
    expect(issues({ ...base, files: [{ ...file, language: 'python' }] })).toEqual([]);
  });

  it('rejects a finding on a file that is not in files[]', () => {
    const f = { ...finding, location: { ...must(finding.location), path: 'src/missing.ts' } };
    expect(issues({ ...base, findings: [f] }).join()).toMatch(/findings\.0\.location\.path/);
  });

  it('accepts a file-less finding (location null)', () => {
    expect(issues({ ...base, findings: [{ ...finding, location: null }] })).toEqual([]);
  });

  it('rejects a finding whose engine is not listed', () => {
    expect(issues({ ...base, findings: [{ ...finding, engineId: 'pmd' }] }).join()).toMatch(
      /findings\.0\.engineId/,
    );
  });

  it('rejects an external engine claiming a reserved id', () => {
    const engines = [{ ...must(base.engines[0]), kind: 'external' as const }];
    expect(issues({ ...base, engines }).join()).toMatch(/reserved/);
    // 6M: the server's licence engine and the CLI's licence pass. 6I: the server's AI review.
    for (const id of ['license', 'trivy-licenses', 'ai']) {
      const claimed = [{ ...must(base.engines[0]), id, kind: 'external' as const, rules: [] }];
      expect(issues({ ...base, engines: claimed, findings: [] }).join(), id).toMatch(/reserved/);
    }
  });

  it('refuses a rule of quality licensing: only the server makes licence issues (6M, final review I3)', () => {
    const engine = must(base.engines[0]);
    const rule = { id: 'forbidden', kind: 'issue' as const, defaultSeverity: 'high' as const };
    for (const quality of ['security', 'reliability', 'maintainability']) {
      const engines = [{ ...engine, rules: [{ ...rule, quality }] }];
      expect(issues({ ...base, engines }), quality).toEqual([]);
    }
    const engines = [{ ...engine, rules: [{ ...rule, quality: 'licensing' }] }];
    expect(issues({ ...base, engines }).join()).toMatch(/engines\.0\.rules\.0\.quality/);
  });

  it('takes a rule scope of main, test or all, and a rule without one (0.13)', () => {
    const engine = must(base.engines[0]);
    const rule = { id: 'S2004', kind: 'issue' as const };
    for (const scope of ['main', 'test', 'all']) {
      expect(
        issues({ ...base, engines: [{ ...engine, rules: [{ ...rule, scope }] }] }),
        scope,
      ).toEqual([]);
    }
    expect(issues({ ...base, engines: [{ ...engine, rules: [rule] }] })).toEqual([]);
    const bad = [{ ...engine, rules: [{ ...rule, scope: 'Main' }] }];
    expect(issues({ ...base, engines: bad }).join()).toMatch(/engines.0.rules.0.scope/);
  });

  it('rejects invalid engine ids', () => {
    const engines = [{ ...must(base.engines[0]), id: 'Bad_Id' }];
    expect(issues({ ...base, engines }).join()).toMatch(/engines\.0\.id/);
  });

  it('rejects over-long messages and too many secondary locations', () => {
    const long = { ...finding, message: 'x'.repeat(REPORT_BOUNDS.messageChars + 1) };
    expect(issues({ ...base, findings: [long] }).join()).toMatch(/findings\.0\.message/);
    const sec = Array.from({ length: REPORT_BOUNDS.secondaryLocations + 1 }, () => ({
      path: 'src/a.ts',
      startLine: 1,
    }));
    expect(issues({ ...base, findings: [{ ...finding, secondaryLocations: sec }] }).join()).toMatch(
      /secondaryLocations/,
    );
  });

  it('bounds scm.renames (report-format §9)', () => {
    const rename = { from: 'src/a.ts', to: 'src/b.ts' };
    const at = (n: number) => ({
      ...base,
      scm: { ...base.scm, renames: Array.from({ length: n }, () => rename) },
    });
    expect(issues(at(REPORT_BOUNDS.renames))).toEqual([]);
    expect(issues(at(REPORT_BOUNDS.renames + 1)).join()).toMatch(/scm\.renames/);
  });

  it('accepts the optional GitLab CI context and checks its values (scm.md §3)', () => {
    const at = (gitlab: unknown) => ({ ...base, scm: { ...base.scm, gitlab } });
    expect(
      issues(
        at({ projectId: '4711', pipelineId: '99001', mergeRequestEventType: 'merged_result' }),
      ),
    ).toEqual([]);
    expect(issues(at({}))).toEqual([]);
    expect(issues(at({ projectId: '47a' })).join()).toMatch(/scm\.gitlab\.projectId/);
    expect(issues(at({ pipelineId: 1 })).join()).toMatch(/scm\.gitlab\.pipelineId/);
    expect(issues(at({ mergeRequestEventType: 'push' })).join()).toMatch(
      /scm\.gitlab\.mergeRequestEventType/,
    );
    // Bounded: ids are 1-20 ASCII digits, nothing else.
    for (const bad of ['', '1'.repeat(21), ' 1', '1\n', '-1', '\u0661', '1e3']) {
      expect(issues(at({ projectId: bad })).join(), JSON.stringify(bad)).toMatch(
        /scm\.gitlab\.projectId/,
      );
    }
    expect(issues(at({ projectId: '1'.repeat(20) }))).toEqual([]);
    expect(issues(at(null)).join()).toMatch(/scm\.gitlab/);
  });

  it('keeps reports without scm.gitlab valid and drops unknown scm.gitlab keys (scm.md §3)', () => {
    // An older CLI's report has no scm.gitlab at all.
    expect(base.scm).not.toHaveProperty('gitlab');
    expect(issues(base)).toEqual([]);
    // Nothing but the three known fields survives parsing, so no stray value (a token) is kept.
    const parsed = reportSchema.parse({
      ...base,
      scm: { ...base.scm, gitlab: { projectId: '1', jobToken: 'glcbt-SECRET', password: 'x' } },
    });
    expect(parsed.scm.gitlab).toEqual({ projectId: '1' });
    expect(JSON.stringify(parsed)).not.toContain('SECRET');
  });

  it("accepts an engine's vulnerability database and checks it (plan 2B)", () => {
    const at = (database: unknown) => ({
      ...base,
      engines: base.engines.map((e) => ({ ...e, database })),
    });
    expect(issues(at({ name: 'trivy-db', updatedAt: '2026-09-25T06:36:11.019457553Z' }))).toEqual(
      [],
    );
    expect(issues(at(undefined))).toEqual([]);
    // report-format.md §9: at most 64 characters, however many fraction digits.
    const long = `2026-09-25T06:36:11.${'0'.repeat(50)}Z`;
    expect(issues(at({ name: 'trivy-db', updatedAt: long })).join()).toMatch(
      /engines.0.database.updatedAt/,
    );
    expect(issues(at({ name: 'trivy-db', updatedAt: 'yesterday' })).join()).toMatch(
      /engines\.0\.database\.updatedAt/,
    );
    expect(issues(at({ name: '', updatedAt: '2026-09-25T06:36:11Z' })).join()).toMatch(
      /engines\.0\.database\.name/,
    );
    expect(issues(at({ name: 'x'.repeat(65), updatedAt: '2026-09-25T06:36:11Z' }))).not.toEqual([]);
  });

  it('rejects inverted ranges', () => {
    const f = { ...finding, location: { ...must(finding.location), startLine: 5, endLine: 4 } };
    expect(issues({ ...base, findings: [f] }).join()).toMatch(/endLine/);
    expect(issues({ ...base, files: [{ ...file, newLines: [[4, 3]] }] }).join()).toMatch(
      /newLines/,
    );
  });

  it('requires a baseline revision when baseline status is ok', () => {
    const scm = {
      ...base.scm,
      baseline: { revision: null, kind: 'merge_base' as const, status: 'ok' as const },
    };
    expect(issues({ ...base, scm }).join()).toMatch(/scm\.baseline\.revision/);
  });

  it('forbids newLines when the baseline is unavailable', () => {
    const scm = {
      ...base.scm,
      baseline: { revision: null, kind: 'none' as const, status: 'unavailable' as const },
    };
    expect(issues({ ...base, scm }).join()).toMatch(/files\.0\.newLines/);
    const { newLines: _drop, ...noNewLines } = file;
    void _drop;
    expect(issues({ ...base, scm, files: [noNewLines] })).toEqual([]);
  });

  it('accepts newLines "all" for added files', () => {
    expect(issues({ ...base, files: [{ ...file, newLines: 'all' }] })).toEqual([]);
  });

  it('requires at least two blocks per duplication group', () => {
    const one = { blocks: [{ path: 'src/a.ts', startLine: 1, endLine: 2 }] };
    expect(issues({ ...base, duplications: [one] }).join()).toMatch(/duplications\.0\.blocks/);
  });

  it('limits properties to 4 KiB', () => {
    const big = { ...finding, properties: { blob: 'x'.repeat(5000) } };
    expect(issues({ ...base, findings: [big] }).join()).toMatch(/properties/);
  });

  it('bounds partialFingerprints to 16 keys of <= 128 chars with values <= 256 chars', () => {
    const pf = (partialFingerprints: Record<string, string>) =>
      issues({ ...base, findings: [{ ...finding, partialFingerprints }] });
    const sixteen = Object.fromEntries(Array.from({ length: 16 }, (_, i) => [`k${i}`, 'v']));
    expect(pf(sixteen)).toEqual([]);
    expect(pf({ ['k'.repeat(128)]: 'v'.repeat(256) })).toEqual([]);
    expect(pf({ ...sixteen, k16: 'v' }).join()).toMatch(/partialFingerprints/);
    expect(pf({ ['k'.repeat(129)]: 'v' }).join()).toMatch(/partialFingerprints/);
    expect(pf({ k: 'v'.repeat(257) }).join()).toMatch(/partialFingerprints/);
  });

  it('types line ranges as tuples', () => {
    const r: Report = base;
    const first = must(r.files[0]).newLines;
    expect(Array.isArray(first) && first[0]).toEqual([3, 4]);
  });
});

describe('scm.azure', () => {
  const GUID = '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d';
  const withAzure = (azure: unknown) => {
    const report = structuredClone(base);
    (report.scm as Record<string, unknown>).provider = 'azure';
    (report.scm as Record<string, unknown>).azure = azure;
    return reportSchema.safeParse(report);
  };

  it('accepts the four fields and drops unknown keys', () => {
    const full = { projectId: GUID, repositoryId: GUID, buildId: '42', checkout: 'head' };
    const parsed = withAzure({ ...full, token: 'x' });
    expect(parsed.success).toBe(true);
    expect(parsed.data?.scm.azure).toEqual(full);
  });

  it('refuses an upper-case GUID, a non-digit build id and an unknown checkout, naming the field', () => {
    for (const [azure, path] of [
      [{ projectId: GUID.toUpperCase() }, 'scm.azure.projectId'],
      [{ repositoryId: 'not-a-guid' }, 'scm.azure.repositoryId'],
      [{ buildId: '12a' }, 'scm.azure.buildId'],
      [{ checkout: 'merge' }, 'scm.azure.checkout'],
    ] as const) {
      const parsed = withAzure(azure);
      expect(parsed.success).toBe(false);
      expect(parsed.error?.issues.map((i) => i.path.join('.'))).toContain(path);
    }
  });
});

describe('scm.github (github.md §3)', () => {
  const withGithub = (github: unknown) => {
    const report = structuredClone(base);
    (report.scm as Record<string, unknown>).provider = 'github';
    (report.scm as Record<string, unknown>).github = github;
    return reportSchema.safeParse(report);
  };

  it('accepts the three fields and drops unknown keys', () => {
    const parsed = withGithub({ repositoryId: '123', runId: '456', checkout: 'head', token: 'x' });
    expect(parsed.success).toBe(true);
    expect(parsed.data?.scm.github).toEqual({
      repositoryId: '123',
      runId: '456',
      checkout: 'head',
    });
  });

  it('refuses a malformed id and an unknown checkout, naming the field', () => {
    for (const [github, path] of [
      [{ repositoryId: '12a' }, 'scm.github.repositoryId'],
      [{ runId: '1'.repeat(21) }, 'scm.github.runId'],
      [{ checkout: 'merge' }, 'scm.github.checkout'],
    ] as const) {
      const parsed = withGithub(github);
      expect(parsed.success).toBe(false);
      expect(parsed.error?.issues.map((i) => i.path.join('.'))).toContain(path);
    }
  });

  it('accepts a Swift file (plan 8F)', () => {
    expect(issues({ ...base, files: [{ ...file, language: 'swift' }] })).toEqual([]);
  });

  it('accepts a PHP file (plan 9A)', () => {
    expect(issues({ ...base, files: [{ ...file, language: 'php' }] })).toEqual([]);
  });

  it('accepts a Ruby file (plan 9B)', () => {
    expect(issues({ ...base, files: [{ ...file, language: 'ruby' }] })).toEqual([]);
  });

  it('accepts a Go file (plan 9C)', () => {
    expect(issues({ ...base, files: [{ ...file, language: 'go' }] })).toEqual([]);
  });

  it('accepts C and C++ files (plan 9D)', () => {
    expect(
      issues({
        ...base,
        files: [
          { ...file, language: 'c' },
          { ...file, path: 'b.cpp', language: 'cpp' },
        ],
      }),
    ).toEqual([]);
  });
});

describe('reportSchema dependencies', () => {
  const entry = {
    ecosystem: 'npm',
    path: 'package-lock.json',
    name: 'a',
    version: '1.0.0',
    licenses: ['MIT'],
  };
  const with_ = (dependencies: unknown) => issues({ ...base, dependencies });

  it('accepts no field, an empty array and a full entry', () => {
    expect(issues(base)).toEqual([]);
    expect(with_([])).toEqual([]);
    expect(with_([{ ...entry, line: 3, direct: true }])).toEqual([]);
  });

  it('refuses entries over each limit', () => {
    expect(with_([{ ...entry, ecosystem: 'NPM' }])).not.toEqual([]);
    expect(with_([{ ...entry, ecosystem: 'a'.repeat(33) }])).not.toEqual([]);
    expect(with_([{ ...entry, path: 'a'.repeat(1_025) }])).not.toEqual([]);
    expect(with_([{ ...entry, name: 'a'.repeat(513) }])).not.toEqual([]);
    expect(with_([{ ...entry, version: 'a'.repeat(257) }])).not.toEqual([]);
    expect(with_([{ ...entry, licenses: Array(17).fill('MIT') }])).not.toEqual([]);
    expect(with_([{ ...entry, licenses: ['a'.repeat(257)] }])).not.toEqual([]);
  });

  it('refuses more than 50 000 entries', () => {
    expect(with_(Array(50_000).fill(entry))).toEqual([]);
    expect(with_(Array(50_001).fill(entry))).not.toEqual([]);
  });
});

describe('reportSchema scm.tag and dependencyIgnores', () => {
  const withTag = (tag: unknown) => issues({ ...base, scm: { ...base.scm, tag } });
  const withIgnores = (dependencyIgnores: unknown) => issues({ ...base, dependencyIgnores });

  it('accepts both fields and keeps them unchanged', () => {
    const report = {
      ...base,
      scm: { ...base.scm, tag: 'v2.3.4' },
      dependencyIgnores: [{ id: 'CVE-2026-1' }, { id: 'GHSA-x', expiresAt: '2026-12-31' }],
    };
    expect(reportSchema.parse(report)).toEqual(report);
    expect(withTag(null)).toEqual([]);
  });

  it('still accepts a report without either field', () => {
    expect(issues(base)).toEqual([]);
  });

  it('refuses an empty or over-long tag', () => {
    expect(withTag('')).not.toEqual([]);
    expect(withTag('a'.repeat(255))).toEqual([]);
    expect(withTag('a'.repeat(256))).not.toEqual([]);
  });

  it('bounds dependencyIgnores and checks expiresAt', () => {
    const one = { id: 'CVE-2026-1' };
    expect(withIgnores(Array(10_000).fill(one))).toEqual([]);
    expect(withIgnores(Array(10_001).fill(one))).not.toEqual([]);
    expect(withIgnores([{ id: '' }])).not.toEqual([]);
    expect(withIgnores([{ id: 'a'.repeat(513) }])).not.toEqual([]);
    expect(withIgnores([{ id: 'CVE-2026-1', expiresAt: '2026-13-01' }])).not.toEqual([]);
  });
});

describe('reportSchema notScanned', () => {
  const entry = { path: 'src/build', directory: true, files: 3, reason: 'built-in' };
  const notScanned = {
    files: 4,
    binaryFiles: 2,
    entries: [
      { ...entry, pattern: '**/build/**' },
      { path: '.npmrc', directory: false, files: 1, reason: 'hidden' },
    ],
  };
  const withEntries = (entries: unknown) =>
    issues({ ...base, notScanned: { ...notScanned, entries } });

  it('keeps the field unchanged, and a report without it stays without it', () => {
    expect(reportSchema.parse({ ...base, notScanned }).notScanned).toEqual(notScanned);
    expect(reportSchema.parse(base).notScanned).toBeUndefined();
  });

  it('accepts a reason this version does not know, so a newer scanner is not refused', () => {
    expect(withEntries([{ ...entry, reason: 'some-new-reason' }])).toEqual([]);
    expect(withEntries([{ ...entry, reason: 'Bad Reason' }])).not.toEqual([]);
  });

  it('bounds the entries, the counts, the paths and the patterns', () => {
    expect(withEntries(Array(500).fill(entry))).toEqual([]);
    expect(withEntries(Array(501).fill(entry))).not.toEqual([]);
    expect(withEntries([{ ...entry, files: 0 }])).not.toEqual([]);
    expect(withEntries([{ ...entry, path: '../x' }])).not.toEqual([]);
    expect(withEntries([{ ...entry, pattern: 'a'.repeat(512) }])).toEqual([]);
    expect(withEntries([{ ...entry, pattern: 'a'.repeat(513) }])).not.toEqual([]);
    expect(issues({ ...base, notScanned: { ...notScanned, files: -1 } })).not.toEqual([]);
  });
});
