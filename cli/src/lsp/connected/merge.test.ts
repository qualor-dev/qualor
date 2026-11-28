import { contextHash, lineHash, splitSourceLines, type ReportFinding } from '@qualor/shared';
import { describe, expect, it } from 'vitest';
import type { AnalyzeFileResult, LocalEngine, LocalFinding } from '../analyze-file';
import type { ProfileRow, ServerIssue } from './api';
import { enginesRun, mergeFile, type MergeInput } from './merge';
import type { ProfileLookup, ProfileView } from './profile';

const TEXT = ['const a = 1;', 'eval(x);', 'const b = 2;', 'danger(y);', 'const c = 3;'].join('\n');
const lines = splitSourceLines(TEXT);
const REL = 'src/a.ts';

function local(
  line: number,
  over: Partial<LocalFinding> = {},
  engineId = 'qualor',
  ruleId = 'r1',
  buffer: readonly string[] = lines,
): LocalFinding {
  return {
    finding: {
      engineId,
      ruleId,
      message: 'local msg',
      location: { path: REL, startLine: line, startColumn: 2, endLine: line, endColumn: 6 },
      lineHash: lineHash(buffer, line, line),
      contextHash: contextHash(buffer, line, line),
    } as ReportFinding,
    ruleKey: `${engineId}:${ruleId}`,
    quality: 'security',
    kind: 'vulnerability',
    helpUri: null,
    fingerprint: `fp-${engineId}-${ruleId}-${line}`,
    severity: 'medium',
    cwe: [],
    ...over,
  } as LocalFinding;
}

function issue(line: number, over: Partial<ServerIssue> = {}): ServerIssue {
  return {
    id: `i${line}`,
    ruleKey: 'qualor:r1',
    engine: 'qualor',
    cwe: [],
    severity: 'high',
    status: 'open',
    message: 'server msg',
    path: REL,
    startLine: line,
    startColumn: 1,
    endLine: line,
    endColumn: 3,
    fingerprint: `fp-qualor-r1-${line}`,
    lineHash: lineHash(lines, line, line),
    contextHash: contextHash(lines, line, line),
    ...over,
  };
}

const result = (
  findings: LocalFinding[],
  engines: LocalEngine[] = ['qualor'],
  language: string = 'typescript',
  kind: 'main' | 'test' = 'main',
): AnalyzeFileResult => ({
  inScope: true,
  file: { language, kind } as AnalyzeFileResult['file'],
  findings,
  skipped: [],
  timingsMs: Object.fromEntries(engines.map((e) => [e, 1])),
  warnings: [],
});

const base = (over: Partial<MergeInput>): MergeInput => ({
  relPath: REL,
  lines,
  result: result([]),
  issues: [],
  profiles: null,
  tier: 'full',
  analysisDate: '2026-11-20',
  ...over,
});

const prof = (unknownRules: 'activate' | 'ignore', rows: ProfileRow[] = []): ProfileLookup => {
  const v: ProfileView = { unknownRules, rows: new Map(rows.map((r) => [r.ruleKey, r])) };
  return () => v;
};

const noEngineResult = {
  inScope: true,
  file: { language: 'typescript', kind: 'main' },
  findings: [],
  skipped: [{ engine: 'qualor', reason: 'no engine' }],
  timingsMs: {},
  warnings: [],
} as AnalyzeFileResult;

describe('enginesRun', () => {
  it('lists engines with a timing and not skipped; none for null, out of scope or no engine', () => {
    expect(enginesRun(null).size).toBe(0);
    expect(enginesRun({ ...result([]), inScope: false }).size).toBe(0);
    const r = result([], ['qualor', 'ruff']);
    r.skipped = [{ engine: 'ruff', reason: 'x' }];
    expect([...enginesRun(r)]).toEqual(['qualor']);
    expect(enginesRun(noEngineResult).size).toBe(0);
  });
});

describe('mergeFile', () => {
  it('shows a local finding and the server issue with its fingerprint once, as both, with the issue id and the server severity', () => {
    const out = mergeFile(base({ result: result([local(2)]), issues: [issue(2)] }));
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({
      origin: 'both',
      issueId: 'i2',
      severity: 'high',
      message: 'local msg',
      location: { startLine: 2, startColumn: 2 },
    });
    expect(out[0]!.local).not.toBeNull();
  });

  it('keeps one both item for a Gitleaks finding whose server line hash is of redacted text', () => {
    // Pins matcher pass 3 (line + message): the hashes differ, the line and the message agree.
    const l = local(2, { fingerprint: 'same' }, 'gitleaks', 'key');
    const i = issue(2, {
      ruleKey: 'gitleaks:key',
      engine: 'gitleaks',
      message: 'local msg',
      fingerprint: 'same',
      lineHash: 'f'.repeat(32),
      contextHash: 'e'.repeat(32),
    });
    const out = mergeFile(base({ result: result([l], ['gitleaks']), issues: [i] }));
    expect(out.map((o) => o.origin)).toEqual(['both']);
  });

  it('pairs a Gitleaks finding that moved with its issue by the equal redacted-text hashes (pass 1)', () => {
    const l = local(4, {}, 'gitleaks', 'key');
    const i = issue(2, {
      ruleKey: 'gitleaks:key',
      engine: 'gitleaks',
      message: 'server msg',
      startLine: 6,
      endLine: 6,
      lineHash: l.finding.lineHash,
      contextHash: l.finding.contextHash,
    });
    const out = mergeFile(base({ result: result([l], ['gitleaks']), issues: [i] }));
    expect(out.map((o) => o.origin)).toEqual(['both']);
  });

  it('unions the CWE lists of a both item', () => {
    const out = mergeFile(
      base({ result: result([local(2, { cwe: [89] })]), issues: [issue(2, { cwe: [79, 89] })] }),
    );
    expect([...out[0]!.cwe].sort()).toEqual([79, 89]);
  });

  it('pairs by rule and line hash after the issue moved (matcher pass 2)', () => {
    // analysed when the same line sat at 4; the matcher pairs it by its hashes
    const moved = issue(2, { startLine: 4, endLine: 4 });
    const out = mergeFile(base({ result: result([local(2)]), issues: [moved] }));
    expect(out).toHaveLength(1);
    expect(out[0]!.origin).toBe('both');
  });

  it.each([
    ['CRLF', TEXT.replace(/\n/g, '\r\n')],
    ['a BOM', '\uFEFF' + TEXT],
    ['mixed endings', TEXT.replace('\n', '\r\n').replace(/\n(?=danger)/, '\r\n')],
  ])("matches a %s buffer's local finding with the issue of the LF analysis", (_n, text) => {
    const buf = splitSourceLines(text);
    // the buffer's own hashes equal the LF analysis' (the real functions drop CR and the BOM)
    expect(lineHash(buf, 1, 1)).toBe(lineHash(lines, 1, 1));
    expect(contextHash(buf, 1, 1)).toBe(contextHash(lines, 1, 1));
    for (const line of [1, 2]) {
      const out = mergeFile(
        base({
          lines: buf,
          result: result([local(line, {}, 'qualor', 'r1', buf)]),
          issues: [issue(line)],
        }),
      );
      expect(out.map((o) => [o.origin, o.issueId])).toEqual([['both', `i${line}`]]);
    }
  });

  it('keeps a false positive hidden after a line was inserted above it (line hash alone)', () => {
    const buf = splitSourceLines(['// new', ...TEXT.split('\n')].join('\n'));
    const fp = issue(2, { status: 'false_positive', message: 'older wording' });
    const out = mergeFile(
      base({ lines: buf, result: result([local(3, {}, 'qualor', 'r1', buf)]), issues: [fp] }),
    );
    expect(out).toEqual([]);
  });

  it('hides the duplicate of a false-positive primary on the same line', () => {
    const q = issue(2, { ruleKey: 'qualor:sqli', cwe: [89], status: 'false_positive' });
    const r = local(2, { cwe: [89] }, 'ruff', 'S608');
    expect(mergeFile(base({ result: result([r], ['ruff'], 'python'), issues: [q] }))).toEqual([]);
  });

  it.each(['false_positive', 'wont_fix'] as const)(
    'hides the duplicate of a paired %s primary',
    (status) => {
      const q = local(2, { cwe: [89] }, 'qualor', 'sqli');
      const r = local(2, { cwe: [89] }, 'ruff', 'S608');
      const iss = issue(2, { ruleKey: 'qualor:sqli', cwe: [89], status });
      expect(
        mergeFile(base({ result: result([q, r], ['qualor', 'ruff'], 'python'), issues: [iss] })),
      ).toEqual([]);
    },
  );

  describe('a moved server-only primary', () => {
    // semgrep analysed the text with the finding at line 4; the buffer now has it at line 2.
    const semgrep = (status: ServerIssue['status']) =>
      issue(2, {
        engine: 'semgrep',
        ruleKey: 'semgrep:sqli',
        cwe: [89],
        status,
        startLine: 4,
        endLine: 4,
        fingerprint: 'sg',
      });
    const dup = local(2, { cwe: [89] }, 'ruff', 'S608');
    const onOldLine = local(4, { cwe: [89] }, 'ruff', 'S608');
    const run = (status: ServerIssue['status']) =>
      mergeFile(
        base({
          result: result([dup, onOldLine], ['ruff'], 'python'),
          issues: [semgrep(status)],
        }),
      );

    it('collapses the local duplicate on the placed line and leaves the old line alone', () => {
      const out = run('open');
      expect(out.map((o) => [o.ruleKey, o.location.startLine])).toEqual([
        ['semgrep:sqli', 2],
        ['ruff:S608', 4],
      ]);
    });

    it('hides the duplicate when the primary is false positive, and still leaves the old line', () => {
      expect(run('false_positive').map((o) => [o.ruleKey, o.location.startLine])).toEqual([
        ['ruff:S608', 4],
      ]);
    });
  });

  it('leaves an issue with no start line out of the dedupe (never grouped on line 1)', () => {
    const q = issue(2, { ruleKey: 'qualor:sqli', cwe: [89], startLine: null, id: 'nl' });
    const r = local(1, { cwe: [89] }, 'ruff', 'S608');
    const out = mergeFile(base({ result: result([r], ['ruff'], 'python'), issues: [q] }));
    expect(out.map((o) => o.ruleKey).sort()).toEqual(['qualor:sqli', 'ruff:S608']);
  });

  it('puts the date part of a full lastAnalyzedAt into the stale note', () => {
    const un = issue(4, { engine: 'eslint', ruleKey: 'eslint:x', lineHash: 'a'.repeat(32) });
    const out = mergeFile(
      base({ result: null, issues: [un], analysisDate: '2026-11-20T08:15:30.000Z' }),
    );
    expect(out[0]!.message).toBe(
      'server msg (from the analysis of 2026-11-20; the line may have changed)',
    );
  });

  it.each(['false_positive', 'wont_fix'] as const)(
    'hides a local finding the server marked %s',
    (status) => {
      expect(
        mergeFile(base({ result: result([local(2)]), issues: [issue(2, { status })] })),
      ).toEqual([]);
    },
  );

  it('shows a local finding whose issue was resolved, as local (a regression)', () => {
    const out = mergeFile(base({ result: result([local(2)]), issues: [] }));
    expect(out.map((o) => [o.origin, o.issueId])).toEqual([['local', undefined]]);
  });

  it('hides an issue of an engine that ran locally when no local finding matches it, placed or not', () => {
    const placed = issue(2);
    const unplaced = issue(4, { lineHash: 'a'.repeat(32), fingerprint: 'u' });
    expect(mergeFile(base({ result: result([]), issues: [placed, unplaced] }))).toEqual([]);
  });

  it('shows an issue of a server-only engine at its placed line, and stale at its original line when unplaced', () => {
    const sonar = (line: number, over: Partial<ServerIssue> = {}) =>
      issue(line, { engine: 'eslint', ruleKey: 'eslint:x', fingerprint: `e${line}`, ...over });
    const out = mergeFile(
      base({
        result: result([]),
        issues: [
          sonar(3, {
            startLine: 2,
            endLine: 2,
            lineHash: lineHash(lines, 3, 3),
            contextHash: contextHash(lines, 3, 3),
          }),
          sonar(4, { lineHash: 'a'.repeat(32), id: 'un' }),
        ],
      }),
    );
    expect(out).toHaveLength(2);
    expect(out[0]).toMatchObject({ origin: 'server', location: { startLine: 3 } });
    expect(out[0]!.stale).toBeUndefined();
    expect(out[1]).toMatchObject({
      origin: 'server',
      stale: true,
      location: { startLine: 4 },
      message: 'server msg (from the analysis of 2026-11-20; the line may have changed)',
    });
  });

  it('shows a server-only issue on a file the local scan does not analyse (inScope false)', () => {
    const r = { ...result([]), inScope: false, file: null };
    const out = mergeFile(base({ result: r, issues: [issue(2)] }));
    expect(out.map((o) => o.origin)).toEqual(['server']);
  });

  it('shows a server-only issue with no start line on line 1, not stale', () => {
    const out = mergeFile(base({ result: null, issues: [issue(2, { startLine: null })] }));
    expect(out[0]).toMatchObject({ location: { startLine: 1 } });
    expect(out[0]!.stale).toBeUndefined();
  });

  it('never shows false positive or wont-fix issues on their own', () => {
    expect(mergeFile(base({ result: null, issues: [issue(2, { status: 'wont_fix' })] }))).toEqual(
      [],
    );
  });

  it('hides a local finding whose rule the profile switched off, and one scoped to main code on a test file', () => {
    const rows: ProfileRow[] = [
      { ruleKey: 'qualor:r1', active: false, severityOverride: null, scope: 'all' },
      { ruleKey: 'qualor:r2', active: true, severityOverride: null, scope: 'main' },
    ];
    const r = result([local(2), local(4, {}, 'qualor', 'r2')], ['qualor'], 'typescript', 'test');
    expect(mergeFile(base({ result: r, profiles: prof('activate', rows) }))).toEqual([]);
    const main = result([local(4, {}, 'qualor', 'r2')]);
    expect(mergeFile(base({ result: main, profiles: prof('activate', rows) }))).toHaveLength(1);
  });

  it('hides a local quality finding whose qualor: rule the profile switched off', () => {
    const quality = (line: number, ruleId: string): LocalFinding => ({
      ...local(line, {}, 'qualor', ruleId),
      source: 'quality',
      quality: 'maintainability',
    });
    const rows: ProfileRow[] = [
      { ruleKey: 'qualor:java.empty-catch', active: false, severityOverride: null, scope: 'all' },
    ];
    const r = result(
      [quality(2, 'java.empty-catch'), quality(4, 'java.long-method')],
      ['quality'],
      'java',
    );
    const out = mergeFile(base({ result: r, profiles: prof('activate', rows) }));
    expect(out.map((f) => f.ruleKey)).toEqual(['qualor:java.long-method']);
  });

  it('a deactivated sonarjs rule in the bound profile hides its local finding', () => {
    const sonar = (line: number, ruleId: string): LocalFinding => ({
      ...local(line, {}, 'sonarjs', ruleId),
      source: 'sonarjs',
      quality: 'maintainability',
    });
    const rows: ProfileRow[] = [
      { ruleKey: 'sonarjs:S1481', active: false, severityOverride: null, scope: 'all' },
    ];
    const r = result([sonar(2, 'S1481'), sonar(4, 'S3776')], ['sonarjs'], 'typescript');
    const out = mergeFile(base({ result: r, profiles: prof('activate', rows) }));
    expect(out.map((f) => f.ruleKey)).toEqual(['sonarjs:S3776']);
  });

  it('shows the server qualor issue of a quality rule unless the quality engine ran, and of a security rule unless the security rules ran', () => {
    const quality = issue(2, { quality: 'maintainability' });
    const security = issue(4, { quality: 'security', ruleKey: 'qualor:r2' });
    const keys = (engines: LocalEngine[]) =>
      mergeFile(base({ result: result([], engines), issues: [quality, security] })).map(
        (f) => f.ruleKey,
      );
    expect(keys([])).toEqual(['qualor:r1', 'qualor:r2']);
    expect(keys(['quality'])).toEqual(['qualor:r2']);
    expect(keys(['qualor'])).toEqual(['qualor:r1']);
    expect(keys(['qualor', 'quality'])).toEqual([]);
  });

  it('drops a finding by the scope of a kept default row (main-only rule on a test file)', () => {
    const rows: ProfileRow[] = [
      { ruleKey: 'qualor:r1', active: true, severityOverride: null, scope: 'main' },
    ];
    const r = result([local(2)], ['qualor'], 'typescript', 'test');
    expect(mergeFile(base({ result: r, profiles: prof('ignore', rows) }))).toEqual([]);
  });

  it('applies the profile severity override to a local-only finding', () => {
    const rows: ProfileRow[] = [
      { ruleKey: 'qualor:r1', active: true, severityOverride: 'info', scope: 'all' },
    ];
    const out = mergeFile(base({ result: result([local(2)]), profiles: prof('activate', rows) }));
    expect(out[0]).toMatchObject({ origin: 'local', severity: 'info' });
  });

  it.each([
    ['activate', 1],
    ['ignore', 0],
  ] as const)('a rule the server has not met follows unknown_rules=%s', (u, n) => {
    expect(mergeFile(base({ result: result([local(2)]), profiles: prof(u) }))).toHaveLength(n);
  });

  it('asks the profile of the governing language', () => {
    const asked: string[] = [];
    mergeFile(
      base({
        result: result([local(2), local(4, {}, 'gitleaks', 'k')], ['qualor', 'gitleaks']),
        profiles: (l) => {
          asked.push(l);
          return null;
        },
      }),
    );
    expect(asked.sort()).toEqual(['*', 'typescript']);
  });

  it('keeps the higher-priority engine when two local engines report one problem on one line', () => {
    const q = local(2, { cwe: [89] }, 'qualor', 'sqli');
    const r = local(2, { cwe: [89] }, 'ruff', 'S608');
    const out = mergeFile(base({ result: result([r, q], ['qualor', 'ruff'], 'python') }));
    expect(out.map((o) => o.ruleKey)).toEqual(['qualor:sqli']);
  });

  it('collapses a local finding into the server-only issue of a higher-priority engine on the same line', () => {
    const r = local(2, { cwe: [89] }, 'ruff', 'S608');
    const i = issue(2, { engine: 'qualor', ruleKey: 'qualor:sqli', cwe: [89], fingerprint: 'q' });
    const out = mergeFile(base({ result: result([r], ['ruff'], 'python'), issues: [i] }));
    expect(out.map((o) => o.ruleKey)).toEqual(['qualor:sqli']);
    expect(out[0]!.origin).toBe('server');
  });

  it("merge keeps the server's PMD issue primary over a local paired quality finding", () => {
    const q = local(2, { quality: 'reliability' }, 'qualor', 'java/nan-comparison');
    const pmd = issue(2, {
      engine: 'pmd',
      ruleKey: 'pmd:ComparisonWithNaN',
      quality: 'reliability',
      fingerprint: 'pmd',
    });
    const out = mergeFile(base({ result: result([q], ['qualor'], 'java'), issues: [pmd] }));
    expect(out.map((o) => o.ruleKey)).toEqual(['pmd:ComparisonWithNaN']);
    expect(out[0]!.origin).toBe('server');
    // A qualor security finding keeps its rank over the same PMD issue.
    const sec = local(2, { quality: 'security' }, 'qualor', 'java/nan-comparison');
    const secOut = mergeFile(base({ result: result([sec], ['qualor'], 'java'), issues: [pmd] }));
    expect(secOut.map((o) => o.ruleKey)).toEqual(['qualor:java/nan-comparison']);
  });

  it('on a limited server matches by rule and start line and shows server-only issues as stale', () => {
    const noHash = { lineHash: null, contextHash: null, fingerprint: null };
    const out = mergeFile(
      base({
        tier: 'limited',
        result: result([local(2)]),
        issues: [
          issue(2, noHash),
          issue(4, { ...noHash, engine: 'eslint', ruleKey: 'eslint:x', id: 'e' }),
        ],
      }),
    );
    expect(out.map((o) => [o.origin, o.stale ?? false])).toEqual([
      ['both', false],
      ['server', true],
    ]);
  });

  it("a renamed file shows its local findings as local, and the old path's verdicts do not hide them", () => {
    const old = issue(2, { status: 'false_positive' }); // the old path's verdict, same hashes
    const out = mergeFile(base({ relPath: 'src/b.ts', result: result([local(2)]), issues: [old] }));
    expect(out.map((o) => o.origin)).toEqual(['local']);
  });

  it('drops issues of other paths', () => {
    expect(mergeFile(base({ result: null, issues: [issue(2, { path: 'src/a.tsx' })] }))).toEqual(
      [],
    );
  });

  it('passes local findings through, filtered by the profile, while issues are not loaded (issues null)', () => {
    const rows: ProfileRow[] = [
      { ruleKey: 'qualor:r2', active: false, severityOverride: null, scope: 'all' },
    ];
    const r = result([local(2), local(4, {}, 'qualor', 'r2')]);
    const out = mergeFile(base({ result: r, issues: null, profiles: prof('activate', rows) }));
    expect(out.map((o) => o.ruleKey)).toEqual(['qualor:r1']);
  });

  it('with no local engines (universal VSIX, §C5) shows every open issue as server, placed or stale', () => {
    const issues = [issue(2), issue(4, { lineHash: 'a'.repeat(32), fingerprint: 'u', id: 'un' })];
    for (const r of [noEngineResult, null]) {
      const out = mergeFile(base({ result: r, issues }));
      expect(out.map((o) => [o.origin, o.stale ?? false])).toEqual([
        ['server', false],
        ['server', true],
      ]);
    }
  });

  it('sorts by line, then column', () => {
    const out = mergeFile(base({ result: result([local(4, {}, 'qualor', 'r2'), local(2)]) }));
    expect(out.map((o) => o.location.startLine)).toEqual([2, 4]);
  });

  it('hashes a candidate line once per merge: 1 000 server-only issues on a 1 MB line in under 500 ms', () => {
    const long = ['var a=1;'.repeat(131_072)];
    const placed = lineHash(long, 1, 1);
    const issues = Array.from({ length: 1_000 }, (_v, n) =>
      issue(1, {
        id: `i-${n}`,
        ruleKey: `eslint:r${n}`,
        engine: 'eslint',
        fingerprint: null,
        lineHash: n % 2 === 0 ? placed : 'moved',
      }),
    );
    let best = Infinity;
    let out: ReturnType<typeof mergeFile> = [];
    for (let run = 0; run < 3; run++) {
      const start = performance.now();
      out = mergeFile(base({ lines: long, result: result([]), issues }));
      best = Math.min(best, performance.now() - start);
    }
    expect(best).toBeLessThan(500);
    expect(out).toHaveLength(1_000);
    expect(out.filter((o) => o.stale === true)).toHaveLength(500);
  });
});
