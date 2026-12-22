import { chmodSync, existsSync, unlinkSync } from 'node:fs';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import type { ReportFinding, RuleMeta } from '@qualor/shared';
import { describe, expect, it, vi } from 'vitest';
import { captureIO } from '../../test/io';
import { commitAll, initRepo, SCAN_TEST_ENV } from '../../test/git';
import { TEST_CA_PEM, TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM } from '../../test/tls';
import { useTempDirs, writeTree } from '../../test/tmp';
import type { Analyzer } from '../analyzers/types';
import type { CheckFlags } from '../args';
import { EXIT } from '../errors';
import { VERSION } from '../index';
import { silentLogger } from '../log';
import type { SonarjsWorker, WorkerOutcome } from '../lsp/sonarjs-worker';
import type { ApplyConnectedModeOptions } from './connected';
import { runCheckGuard } from './guard';
import { evaluateLoopBreaker } from './hooks';
import { readHookStdin, runCheck } from './run';
import type { CheckFinding, ResolvedEngines } from './types';

const tmp = useTempDirs();

// Constructed at runtime so the repository's own Gitleaks scan sees no token literal.
const FAKE_GH_SECRET = ['ghp', '_A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8'].join('');

function testIO(cwd: string) {
  return captureIO({ cwd, env: SCAN_TEST_ENV });
}

function defaultFlags(over: Partial<CheckFlags> = {}): CheckFlags {
  return {
    format: 'text',
    minSeverity: 'info',
    allLines: false,
    noGuard: false,
    maxRetries: 2,
    offline: true,
    requireServer: false,
    files: [],
    ...over,
  };
}

function fakeEngines(over: Partial<ResolvedEngines> = {}): ResolvedEngines {
  return {
    layout: 'path',
    source: 'path',
    opengrep: null,
    astGrep: null,
    gitleaks: null,
    ruff: null,
    sonarjsWorker: null,
    pmdDir: null,
    pmdBin: null,
    goRunner: null,
    staticcheck: null,
    rulesDir: null,
    node: process.execPath,
    warnings: [],
    ...over,
  };
}

function sampleIssue(over: Partial<ReportFinding> = {}): ReportFinding {
  return {
    engineId: 'ruff',
    ruleId: 'S608',
    message: 'SQL query uses string interpolation',
    severity: 'high',
    location: { path: 'src/app.py', startLine: 1 },
    lineHash: '1'.repeat(32),
    contextHash: '2'.repeat(32),
    ...over,
  };
}

function sarifRule(over: Partial<RuleMeta> = {}): RuleMeta {
  return {
    id: 'S608',
    name: 'S608',
    shortDescription: 'Hardcoded SQL expression',
    defaultSeverity: 'high',
    quality: 'security',
    kind: 'issue',
    cwe: [89],
    ...over,
  };
}

describe('readHookStdin', () => {
  it('reads piped JSON payload without hanging and handles empty streams', async () => {
    const s1 = new PassThrough();
    const p1 = readHookStdin(s1, { firstByteMs: 500, bodyMs: 500 });
    s1.end(JSON.stringify({ session_id: 's-1', cwd: '/tmp/app', stop_hook_active: true }));
    expect(JSON.parse(await p1)).toEqual({
      session_id: 's-1',
      cwd: '/tmp/app',
      stop_hook_active: true,
    });

    const s2 = new PassThrough();
    const p2 = readHookStdin(s2, { firstByteMs: 30, bodyMs: 50 });
    expect(await p2).toBe('');
  });
});

describe('runCheck', () => {
  it('exits 0 immediately on zero-change repo without calling discoverEngines or applyConnected, and clears stale loop state', async () => {
    const root = tmp();
    const stateDir = tmp();
    initRepo(root);
    writeTree(root, { 'src/a.ts': 'export const a = 1;\n' });
    commitAll(root, 'init');

    const staleFinding: CheckFinding = {
      engine: 'ruff',
      ruleId: 'E501',
      ruleKey: 'ruff:E501',
      message: 'line too long',
      severity: 'low',
      kind: 'issue',
      quality: 'maintainability',
      scope: 'all',
      fileKind: 'main',
      fileLanguage: 'python',
      location: { path: 'src/a.py', startLine: 1 },
      lineHash: '1'.repeat(32),
      contextHash: '2'.repeat(32),
      fingerprint: 'f'.repeat(64),
      helpUri: null,
      cwe: [],
    };
    const flags = defaultFlags({ format: 'claude-hook' });
    const scope = JSON.stringify(flags);
    evaluateLoopBreaker({
      format: 'claude-hook',
      root,
      scope,
      stdin: { session_id: 'sess-zero', stop_hook_active: false },
      blocking: [staleFinding],
      maxRetries: 2,
      stateDir,
    });

    const discoverMock = vi.fn(async () => fakeEngines());
    const connectedMock = vi.fn();

    const hookIo = testIO(root);
    const hookExit = await runCheck(flags, hookIo.io, silentLogger, {
      discoverEngines: discoverMock,
      applyConnected: connectedMock,
      readStdin: async () =>
        JSON.stringify({ session_id: 'sess-zero', cwd: root, stop_hook_active: true }),
      stateDir,
    });
    expect(hookExit).toBe(EXIT.OK);
    expect(hookIo.stdout()).toBe('');
    expect(discoverMock).not.toHaveBeenCalled();
    expect(connectedMock).not.toHaveBeenCalled();

    // After zero-change clean run, stale state was deleted, so next block starts at attempts: 1.
    const next = evaluateLoopBreaker({
      format: 'claude-hook',
      root,
      scope,
      stdin: { session_id: 'sess-zero', stop_hook_active: true },
      blocking: [staleFinding],
      maxRetries: 2,
      stateDir,
    });
    expect(next).toEqual({ action: 'block', attempts: 1 });

    const jsonIo = testIO(root);
    expect(
      await runCheck(defaultFlags({ format: 'json' }), jsonIo.io, silentLogger, {
        discoverEngines: discoverMock,
        applyConnected: connectedMock,
      }),
    ).toBe(EXIT.OK);
    expect(JSON.parse(jsonIo.stdout())).toMatchObject({
      status: 'passed',
      changedFiles: 0,
      blocking: [],
      warnings: [],
    });

    const textIo = testIO(root);
    expect(
      await runCheck(defaultFlags({ format: 'text' }), textIo.io, silentLogger, {
        discoverEngines: discoverMock,
        applyConnected: connectedMock,
      }),
    ).toBe(EXIT.OK);
    expect(textIo.stdout()).toContain('Qualor check: clean (0 changed files');
  });

  it('filters to changed lines by default, includes unchanged lines with --all-lines, treats hotspots as warnings, and blocks according to format and minSeverity', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, {
      'src/app.py':
        ['line1 = 1', 'line2 = "legacy"', 'line3 = 3', 'line4 = 4', 'line5 = 5', 'line6 = 6'].join(
          '\n',
        ) + '\n',
      'tests/test_app.py': 'def test_ok():\n    assert True\n',
    });
    commitAll(root, 'init');

    // Modify only line 6 in src/app.py
    writeTree(root, {
      'src/app.py':
        [
          'line1 = 1',
          'line2 = "legacy"',
          'line3 = 3',
          'line4 = 4',
          'line5 = 5',
          'line6 = "changed"',
        ].join('\n') + '\n',
    });

    const unchangedIssue = sampleIssue({
      ruleId: 'S608',
      message: 'Unchanged line SQL',
      severity: 'high',
      location: { path: 'src/app.py', startLine: 2 },
      lineHash: 'a'.repeat(32),
    });
    const changedMediumIssue = sampleIssue({
      ruleId: 'B001',
      message: 'Changed line medium issue',
      severity: 'medium',
      location: { path: 'src/app.py', startLine: 6 },
      lineHash: 'b'.repeat(32),
    });
    const changedHotspot = sampleIssue({
      engineId: 'sonarjs',
      ruleId: 'hotspot-1',
      message: 'Review regex complexity',
      severity: 'high',
      location: { path: 'src/app.py', startLine: 6 },
      lineHash: 'c'.repeat(32),
    });

    const makeBatch = (findings: ReportFinding[]) => async () => ({
      engines: [
        {
          id: 'ruff',
          kind: 'builtin' as const,
          version: '0.16.9',
          status: 'ok' as const,
          reason: null,
          durationMs: 10,
          rules: [
            sarifRule({ id: 'S608', defaultSeverity: 'high', kind: 'issue', cwe: [89] }),
            sarifRule({ id: 'B001', defaultSeverity: 'medium', kind: 'issue', cwe: [] }),
          ],
        },
        {
          id: 'sonarjs',
          kind: 'builtin' as const,
          version: '2.0.4',
          status: 'ok' as const,
          reason: null,
          durationMs: 10,
          rules: [
            sarifRule({
              id: 'hotspot-1',
              defaultSeverity: 'high',
              kind: 'hotspot',
              quality: 'security',
              cwe: [],
            }),
          ],
        },
      ],
      findings,
      warnings: [],
      secrets: { texts: [], unknown: false },
      timingsMs: { ruff: 10, sonarjs: 10 },
      skipped: [],
    });

    // 1) Default changed-lines only + minSeverity=info: blocks on changedMediumIssue, drops unchangedIssue, warns on changedHotspot
    const jsonDefaultIo = testIO(root);
    const exitDefault = await runCheck(
      defaultFlags({ format: 'json', noGuard: true }),
      jsonDefaultIo.io,
      silentLogger,
      {
        discoverEngines: async () => fakeEngines(),
        runBatch: makeBatch([unchangedIssue, changedMediumIssue, changedHotspot]),
      },
    );
    expect(exitDefault).toBe(EXIT.GATE_FAILED);
    const parsedDefault = JSON.parse(jsonDefaultIo.stdout()) as {
      status: string;
      blocking: CheckFinding[];
      warnings: CheckFinding[];
    };
    expect(parsedDefault.status).toBe('failed');
    expect(parsedDefault.blocking.map((f) => f.ruleId)).toEqual(['B001']);
    expect(parsedDefault.warnings.map((f) => f.ruleId)).toEqual(['hotspot-1']);

    // 2) --all-lines includes unchanged line issue
    const allLinesIo = testIO(root);
    expect(
      await runCheck(
        defaultFlags({ format: 'json', allLines: true, noGuard: true }),
        allLinesIo.io,
        silentLogger,
        {
          discoverEngines: async () => fakeEngines(),
          runBatch: makeBatch([unchangedIssue, changedMediumIssue]),
        },
      ),
    ).toBe(EXIT.GATE_FAILED);
    expect(
      (JSON.parse(allLinesIo.stdout()) as { blocking: CheckFinding[] }).blocking.map(
        (f) => f.ruleId,
      ),
    ).toEqual(['S608', 'B001']);

    // 3) Hotspot only (or issue below --min-severity high) -> exits 0 with warning
    const warnOnlyIo = testIO(root);
    expect(
      await runCheck(
        defaultFlags({ format: 'json', minSeverity: 'high', noGuard: true }),
        warnOnlyIo.io,
        silentLogger,
        {
          discoverEngines: async () => fakeEngines(),
          runBatch: makeBatch([changedMediumIssue, changedHotspot]),
        },
      ),
    ).toBe(EXIT.OK);
    const warnParsed = JSON.parse(warnOnlyIo.stdout()) as {
      status: string;
      blocking: CheckFinding[];
      warnings: CheckFinding[];
    };
    expect(warnParsed.status).toBe('passed');
    expect(warnParsed.blocking).toEqual([]);
    expect(warnParsed.warnings.map((f) => f.ruleId)).toEqual(['hotspot-1', 'B001']);

    // 4) claude-hook blocking -> exit 0 + {"decision":"block"}
    const stateDir = tmp();
    const claudeIo = testIO(root);
    expect(
      await runCheck(
        defaultFlags({ format: 'claude-hook', noGuard: true }),
        claudeIo.io,
        silentLogger,
        {
          discoverEngines: async () => fakeEngines(),
          runBatch: makeBatch([changedMediumIssue]),
          readStdin: async () => JSON.stringify({ session_id: 'c1', stop_hook_active: false }),
          stateDir,
        },
      ),
    ).toBe(EXIT.OK);
    expect(JSON.parse(claudeIo.stdout())).toMatchObject({
      decision: 'block',
      reason: expect.stringContaining('ruff:B001'),
    });

    // 5) openhands-hook blocking -> exit 2 + {"decision":"deny"}
    const ohIo = testIO(root);
    expect(
      await runCheck(
        defaultFlags({ format: 'openhands-hook', noGuard: true }),
        ohIo.io,
        silentLogger,
        {
          discoverEngines: async () => fakeEngines(),
          runBatch: makeBatch([changedMediumIssue]),
          readStdin: async () => JSON.stringify({ session_id: 'oh1' }),
          stateDir,
        },
      ),
    ).toBe(2);
    expect(JSON.parse(ohIo.stdout())).toMatchObject({
      decision: 'deny',
      reason: expect.stringContaining('ruff:B001'),
    });

    // 6) guard finding always blocks even under --min-severity high, unless --no-guard
    const guardFinding: ReportFinding = {
      engineId: 'guard',
      ruleId: 'test-skipped',
      message: 'Test skipped in tests/test_app.py',
      severity: 'medium',
      location: { path: 'tests/test_app.py', startLine: 1 },
      lineHash: 'd'.repeat(32),
      contextHash: 'e'.repeat(32),
    };
    const guardIo = testIO(root);
    expect(
      await runCheck(
        defaultFlags({ format: 'json', minSeverity: 'high', noGuard: false }),
        guardIo.io,
        silentLogger,
        {
          discoverEngines: async () => fakeEngines(),
          runBatch: makeBatch([]),
          runGuard: async () => ({
            findings: [guardFinding],
            warnings: [],
            skippedReason: null,
            durationMs: 5,
          }),
        },
      ),
    ).toBe(EXIT.GATE_FAILED);
    expect(
      (JSON.parse(guardIo.stdout()) as { blocking: CheckFinding[] }).blocking.map((f) => f.ruleKey),
    ).toEqual(['guard:test-skipped']);
  });

  it('batches 5 changed files in one analyzer invocation, isolates Gitleaks in a cleaned temp mirror, and disposes SonarjsWorker', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, {
      'unrelated.txt': 'should never be copied into gitleaks mirror\n',
      'src/f1.ts': 'export const f1 = 1;\n',
      'src/f2.ts': 'export const f2 = 2;\n',
      'src/f3.ts': 'export const f3 = 3;\n',
      'src/f4.ts': 'export const f4 = 4;\n',
      'src/f5.ts': 'export const f5 = 5;\n',
    });
    commitAll(root, 'init');

    for (let i = 1; i <= 5; i++) {
      writeTree(root, { [`src/f${i}.ts`]: `export const f${i} = ${i * 10};\n` });
    }

    const ruffCalls: string[][] = [];
    let gitleaksMirrorSeen: string | null = null;
    let gitleaksSawUnrelated = true;
    let gitleaksFilesCount = 0;

    const fakeBatchAnalyzer: Analyzer = {
      id: 'qualor',
      languages: ['typescript'],
      prepare: async (ctx) => {
        ruffCalls.push(ctx.files.map((f) => f.path));
        return {
          collected: {
            version: '1.0.0',
            sarif: {
              version: '2.1.0',
              runs: [
                {
                  tool: { driver: { name: 'qualor', rules: [] } },
                  results: [],
                },
              ],
            },
          },
        };
      },
    };

    const fakeGitleaks: Analyzer = {
      id: 'gitleaks',
      languages: [],
      prepare: async (ctx) => {
        gitleaksMirrorSeen = ctx.root;
        gitleaksSawUnrelated = existsSync(path.join(ctx.root, 'unrelated.txt'));
        gitleaksFilesCount = ctx.files.length;
        return {
          collected: {
            version: '8.30.1',
            sarif: {
              version: '2.1.0',
              runs: [{ tool: { driver: { name: 'gitleaks', rules: [] } }, results: [] }],
            },
          },
        };
      },
    };

    const lintMock = vi.fn(async (): Promise<WorkerOutcome> => ({
      id: 1,
      ok: true,
      typed: false,
      results: [],
      rules: [],
    }));
    const disposeMock = vi.fn(async () => {});
    const fakeWorker = {
      lint: lintMock,
      dispose: disposeMock,
    } as unknown as SonarjsWorker;

    const c = testIO(root);
    const code = await runCheck(
      defaultFlags({ format: 'json', noGuard: true }),
      c.io,
      silentLogger,
      {
        discoverEngines: async () => fakeEngines(),
        analyzers: [fakeBatchAnalyzer, fakeGitleaks],
        sonarjsWorker: fakeWorker,
      },
    );
    expect(code).toBe(EXIT.OK);

    // Batched once over all 5 changed files (never 5 invocations)
    expect(ruffCalls).toHaveLength(1);
    expect(ruffCalls[0]).toEqual(['src/f1.ts', 'src/f2.ts', 'src/f3.ts', 'src/f4.ts', 'src/f5.ts']);

    // Private temp mirror for Gitleaks contained only changed files and was removed in finally
    expect(gitleaksMirrorSeen).not.toBeNull();
    expect(gitleaksMirrorSeen).not.toBe(root);
    expect(gitleaksSawUnrelated).toBe(false);
    expect(gitleaksFilesCount).toBe(5);
    expect(existsSync(gitleaksMirrorSeen!)).toBe(false);
    expect(existsSync(path.dirname(gitleaksMirrorSeen!))).toBe(false);

    // One shared SonarjsWorker over all 5 JS/TS files, disposed in finally
    expect(lintMock).toHaveBeenCalledTimes(5);
    expect(disposeMock).toHaveBeenCalledTimes(1);
  });

  it('sets secrets.unknown = true and fails closed on guard free text when Gitleaks fails or is missing (Review Focus #2)', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, { 'src/app.ts': 'export const ok = 1;\n' });
    commitAll(root, 'init');

    // Add a line with both a suppression marker and a secret token literal.
    writeTree(root, {
      'src/app.ts': `export const token = "${FAKE_GH_SECRET}"; // eslint-disable-next-line\n`,
    });

    const unavailableGitleaks: Analyzer = {
      id: 'gitleaks',
      languages: [],
      prepare: async () => ({ unavailable: 'Gitleaks is not installed' }),
    };

    let guardReceivedUnknown: boolean | undefined;
    const guardSpy = vi.fn(async (o: Parameters<typeof runCheckGuard>[0]) => {
      guardReceivedUnknown = o.secrets.unknown;
      return runCheckGuard(o);
    });

    const stateDir = tmp();
    const hookIo = testIO(root);
    const exitCode = await runCheck(
      defaultFlags({ format: 'claude-hook' }),
      hookIo.io,
      silentLogger,
      {
        discoverEngines: async () => fakeEngines(),
        analyzers: [unavailableGitleaks],
        runGuard: guardSpy,
        readStdin: async () =>
          JSON.stringify({ session_id: 'sec-unknown', stop_hook_active: false }),
        stateDir,
      },
    );

    expect(exitCode).toBe(EXIT.OK);
    expect(guardSpy).toHaveBeenCalledTimes(1);
    expect(guardReceivedUnknown).toBe(true);

    const payload = JSON.parse(hookIo.stdout()) as { decision?: string; reason?: string };
    expect(payload.decision).toBe('block');
    expect(payload.reason).toContain('guard:suppression-added');
    expect(payload.reason).not.toContain(FAKE_GH_SECRET);
    expect(payload.reason).not.toContain('eslint-disable-next-line');

    // Verify text output also never echoes the secret or suppression line when Gitleaks failed.
    const textIo = testIO(root);
    expect(
      await runCheck(defaultFlags({ format: 'text' }), textIo.io, silentLogger, {
        discoverEngines: async () => fakeEngines(),
        analyzers: [unavailableGitleaks],
      }),
    ).toBe(EXIT.GATE_FAILED);
    expect(textIo.stdout()).toContain('guard:suppression-added');
    expect(textIo.stdout()).not.toContain(FAKE_GH_SECRET);
    expect(textIo.stdout()).not.toContain('eslint-disable-next-line');
  });

  it('passes findings through applyConnectedMode before line/severity filtering and respects severityOverride & verdicts', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, { 'src/app.py': 'x = 1\n' });
    commitAll(root, 'init');
    writeTree(root, { 'src/app.py': 'x = 2\ny = 3\n' });

    const fUpgraded = sampleIssue({
      ruleId: 'S100',
      message: 'Upgraded by server profile',
      severity: 'low',
      location: { path: 'src/app.py', startLine: 1 },
      lineHash: '1'.repeat(32),
    });
    const fSuppressed = sampleIssue({
      ruleId: 'S200',
      message: 'Suppressed by server verdict',
      severity: 'high',
      location: { path: 'src/app.py', startLine: 2 },
      lineHash: '2'.repeat(32),
    });

    const connectedMock = vi.fn(async (o: ApplyConnectedModeOptions) => {
      expect(o.findings.map((f) => f.ruleId)).toEqual(['S100', 'S200']);
      return {
        connected: true,
        serverUrl: 'https://qualor.test',
        projectKey: 'acme/app',
        branchName: 'main',
        findings: o.findings
          .filter((f) => f.ruleId !== 'S200')
          .map((f) => (f.ruleId === 'S100' ? { ...f, severity: 'high' as const } : f)),
        suppressedCount: 1,
        warning: null,
      };
    });

    const ioCapture = testIO(root);
    const exitCode = await runCheck(
      defaultFlags({ format: 'json', minSeverity: 'high', noGuard: true }),
      ioCapture.io,
      silentLogger,
      {
        discoverEngines: async () => fakeEngines(),
        runBatch: async () => ({
          engines: [
            {
              id: 'ruff',
              kind: 'builtin',
              version: '0.16.9',
              status: 'ok',
              reason: null,
              durationMs: 5,
              rules: [
                sarifRule({ id: 'S100', defaultSeverity: 'low' }),
                sarifRule({ id: 'S200', defaultSeverity: 'high' }),
              ],
            },
          ],
          findings: [fUpgraded, fSuppressed],
          warnings: [],
          secrets: { texts: [], unknown: false },
          timingsMs: { ruff: 5 },
          skipped: [],
        }),
        applyConnected: connectedMock,
      },
    );

    expect(exitCode).toBe(EXIT.GATE_FAILED);
    expect(connectedMock).toHaveBeenCalledTimes(1);
    const out = JSON.parse(ioCapture.stdout()) as {
      blocking: CheckFinding[];
      connected: { enabled: boolean; suppressedCount: number };
    };
    expect(out.connected).toMatchObject({ enabled: true, suppressedCount: 1 });
    expect(out.blocking.map((f) => ({ id: f.ruleId, severity: f.severity }))).toEqual([
      { id: 'S100', severity: 'high' },
    ]);
  });

  it('uses hook stdin cwd when no explicit files are given and enforces loop-breaker stall stop end-to-end', async () => {
    const repoRoot = tmp();
    const callerCwd = tmp();
    const stateDir = tmp();
    initRepo(repoRoot);
    writeTree(repoRoot, { 'src/a.py': 'a = 1\n' });
    commitAll(repoRoot, 'init');
    writeTree(repoRoot, { 'src/a.py': 'a = 2\n' });

    const blockingBatch = async () => ({
      engines: [
        {
          id: 'ruff',
          kind: 'builtin' as const,
          version: '0.16.9',
          status: 'ok' as const,
          reason: null,
          durationMs: 5,
          rules: [sarifRule({ id: 'S608', defaultSeverity: 'high' })],
        },
      ],
      findings: [sampleIssue({ location: { path: 'src/a.py', startLine: 1 } })],
      warnings: [],
      secrets: { texts: [], unknown: false },
      timingsMs: { ruff: 5 },
      skipped: [],
    });

    // Turn 1: blocks
    const io1 = testIO(callerCwd);
    expect(
      await runCheck(defaultFlags({ format: 'claude-hook', noGuard: true }), io1.io, silentLogger, {
        discoverEngines: async () => fakeEngines(),
        runBatch: blockingBatch,
        readStdin: async () =>
          JSON.stringify({ session_id: 'loop-e2e', cwd: repoRoot, stop_hook_active: false }),
        stateDir,
      }),
    ).toBe(EXIT.OK);
    expect(JSON.parse(io1.stdout())).toMatchObject({ decision: 'block' });

    // Turn 2: identical finding with stop_hook_active: true -> stall stop (allow with systemMessage)
    const io2 = testIO(callerCwd);
    expect(
      await runCheck(defaultFlags({ format: 'claude-hook', noGuard: true }), io2.io, silentLogger, {
        discoverEngines: async () => fakeEngines(),
        runBatch: blockingBatch,
        readStdin: async () =>
          JSON.stringify({ session_id: 'loop-e2e', cwd: repoRoot, stop_hook_active: true }),
        stateDir,
      }),
    ).toBe(EXIT.OK);
    const parsed2 = JSON.parse(io2.stdout()) as { decision?: string; systemMessage?: string };
    expect(parsed2.decision).toBeUndefined();
    expect(parsed2.systemMessage).toContain('stopped blocking');
    expect(parsed2.systemMessage).toContain('no progress');
  });

  describe('two Qualor hooks on one stop', () => {
    function changedRepo(): string {
      const root = tmp();
      initRepo(root);
      writeTree(root, { 'src/a.py': 'a = 1\n' });
      commitAll(root, 'init');
      writeTree(root, { 'src/a.py': 'a = 2\n' });
      return root;
    }
    const batch = {
      engines: [
        {
          id: 'ruff',
          kind: 'builtin' as const,
          version: '0.16.9',
          status: 'ok' as const,
          reason: null,
          durationMs: 5,
          rules: [sarifRule({ id: 'S608', defaultSeverity: 'high' })],
        },
      ],
      findings: [sampleIssue({ location: { path: 'src/a.py', startLine: 1 } })],
      warnings: [],
      secrets: { texts: [], unknown: false },
      timingsMs: { ruff: 5 },
      skipped: [],
    };
    // As GitHub Copilot sends it: its copies run one after the other.
    const stdin = async () =>
      JSON.stringify({
        session_id: 'twice',
        timestamp: '2026-12-23T00:00:00.000Z',
        stop_hook_active: false,
      });
    const hook = (over: Partial<CheckFlags> = {}) =>
      defaultFlags({ format: 'claude-hook', noGuard: true, ...over });

    it('analyses once and answers once when both run at the same time', async () => {
      const root = changedRepo();
      const stateDir = tmp();
      let finish = () => {};
      const gate = new Promise<void>((resolve) => (finish = resolve));
      const runBatch = vi.fn(async () => {
        await gate;
        return batch;
      });
      const deps = {
        discoverEngines: async () => fakeEngines(),
        runBatch,
        readStdin: stdin,
        stateDir,
      };
      const first = testIO(root);
      const second = testIO(root);
      const running = runCheck(hook(), first.io, silentLogger, deps);
      await vi.waitFor(() => expect(runBatch).toHaveBeenCalledTimes(1), 10_000);

      expect(await runCheck(hook(), second.io, silentLogger, deps)).toBe(EXIT.OK);
      expect(second.stdout()).toBe('');
      finish();
      expect(await running).toBe(EXIT.OK);
      expect(JSON.parse(first.stdout())).toMatchObject({ decision: 'block' });
      expect(runBatch).toHaveBeenCalledTimes(1);
    });

    it('says nothing in a copy that runs right after the first, engine notices included', async () => {
      const root = changedRepo();
      const deps = {
        discoverEngines: async () => fakeEngines({ warnings: ['engines are old'] }),
        runBatch: async () => batch,
        readStdin: stdin,
        stateDir: tmp(),
      };
      const first = testIO(root);
      const second = testIO(root);
      await runCheck(hook(), first.io, silentLogger, deps);
      expect(await runCheck(hook(), second.io, silentLogger, deps)).toBe(EXIT.OK);
      expect(JSON.parse(first.stdout())).toMatchObject({ decision: 'block' });
      expect(second.stdout()).toBe('');
    });

    it.each<Partial<CheckFlags>>([
      { base: 'HEAD' },
      { maxRetries: 3 },
      { minSeverity: 'low' },
      { projectKey: 'other' },
    ])('lets a copy with other flags answer for itself: %o', async (other) => {
      const root = changedRepo();
      const deps = {
        discoverEngines: async () => fakeEngines(),
        runBatch: async () => batch,
        readStdin: stdin,
        stateDir: tmp(),
      };
      const first = testIO(root);
      const second = testIO(root);
      await runCheck(hook(), first.io, silentLogger, deps);
      await runCheck(hook(other), second.io, silentLogger, deps);
      expect(JSON.parse(second.stdout())).toMatchObject({ decision: 'block' });
    });

    it('still tells the person about findings that appear after it stopped blocking', async () => {
      const root = changedRepo();
      const stateDir = tmp();
      let at = 1_800_000_000_000;
      const run = async (active: boolean, line: number) => {
        at += 60_000;
        const now = at;
        const io = testIO(root);
        await runCheck(hook({ allLines: true }), io.io, silentLogger, {
          discoverEngines: async () => fakeEngines(),
          runBatch: async () => ({
            ...batch,
            findings: [
              sampleIssue({
                location: { path: 'src/a.py', startLine: 1 },
                lineHash: String(line).repeat(32),
              }),
            ],
          }),
          readStdin: async () => JSON.stringify({ session_id: 'late', stop_hook_active: active }),
          stateDir,
          now: () => now,
        });
        return JSON.parse(io.stdout()) as { decision?: string; systemMessage?: string };
      };
      expect(await run(false, 1)).toMatchObject({ decision: 'block' });
      expect((await run(true, 1)).systemMessage).toContain('no progress');
      expect(await run(true, 2)).toEqual({
        systemMessage:
          'Qualor check already stopped blocking in this turn; 1 blocking issue remains for human review.',
      });
    });

    it('shows its notice in GitHub Copilot on stderr with exit 2, and blocks there as elsewhere', async () => {
      const root = changedRepo();
      const run = async (session: string, active: boolean, copilot: boolean, stateDir: string) => {
        const io = captureIO({ cwd: root, env: { ...SCAN_TEST_ENV, COPILOT_CLI: '1' } });
        const code = await runCheck(hook(), io.io, silentLogger, {
          discoverEngines: async () => fakeEngines(),
          runBatch: async () => batch,
          readStdin: async () =>
            JSON.stringify({
              session_id: session,
              stop_hook_active: active,
              ...(copilot && { stop_reason: 'end_turn' }),
            }),
          stateDir,
        });
        return { code, stdout: io.stdout(), stderr: io.stderr() };
      };
      const notice =
        'Qualor check stopped blocking after 1 attempt (no progress); 1 blocking issue remains for human review.';

      const copilotState = tmp();
      const block = await run('cp', false, true, copilotState);
      expect(block.code).toBe(EXIT.OK);
      expect(JSON.parse(block.stdout)).toMatchObject({ decision: 'block' });
      expect(await run('cp', true, true, copilotState)).toEqual({
        code: 2,
        stdout: '',
        stderr: `${notice}\n`,
      });

      const nestedState = tmp();
      await run('nested', false, false, nestedState);
      const nested = await run('nested', true, false, nestedState);
      expect(nested.code).toBe(EXIT.OK);
      expect(JSON.parse(nested.stdout)).toEqual({ systemMessage: notice });
    });

    it('gives the stop back when the analysis throws', async () => {
      const root = changedRepo();
      const stateDir = tmp();
      const deps = { discoverEngines: async () => fakeEngines(), readStdin: stdin, stateDir };
      await expect(
        runCheck(hook(), testIO(root).io, silentLogger, {
          ...deps,
          runBatch: async () => {
            throw new Error('engine crashed');
          },
        }),
      ).rejects.toThrow('engine crashed');
      const next = testIO(root);
      await runCheck(hook(), next.io, silentLogger, { ...deps, runBatch: async () => batch });
      expect(JSON.parse(next.stdout())).toMatchObject({ decision: 'block' });
    });
  });

  it('deduplicates equivalent cross-engine findings and handles explicit files without git', async () => {
    const root = tmp();
    writeTree(root, { 'src/app.py': 'query = "SELECT " + user_input\n' });

    const sonarFinding = sampleIssue({
      engineId: 'sonarjs',
      ruleId: 'S3649',
      message: 'Sonar SQLi',
      severity: 'high',
      location: { path: 'src/app.py', startLine: 1 },
      lineHash: 'a'.repeat(32),
    });
    const ruffFinding = sampleIssue({
      engineId: 'ruff',
      ruleId: 'S608',
      message: 'Ruff SQLi',
      severity: 'high',
      location: { path: 'src/app.py', startLine: 1 },
      lineHash: 'a'.repeat(32),
    });

    const io = testIO(root);
    const code = await runCheck(
      defaultFlags({ format: 'json', files: ['src/app.py'] }),
      io.io,
      silentLogger,
      {
        discoverEngines: async () => fakeEngines(),
        runBatch: async () => ({
          engines: [
            {
              id: 'sonarjs',
              kind: 'builtin',
              version: '2.0.4',
              status: 'ok',
              reason: null,
              durationMs: 5,
              rules: [sarifRule({ id: 'S3649', defaultSeverity: 'high', cwe: [89] })],
            },
            {
              id: 'ruff',
              kind: 'builtin',
              version: '0.16.9',
              status: 'ok',
              reason: null,
              durationMs: 5,
              rules: [sarifRule({ id: 'S608', defaultSeverity: 'high', cwe: [89] })],
            },
          ],
          findings: [ruffFinding, sonarFinding],
          warnings: [],
          secrets: { texts: [], unknown: false },
          timingsMs: { sonarjs: 5, ruff: 5 },
          skipped: [],
        }),
      },
    );

    expect(code).toBe(EXIT.GATE_FAILED);
    const parsed = JSON.parse(io.stdout()) as {
      blocking: CheckFinding[];
      skipped: Array<{ engine: string }>;
    };
    expect(parsed.blocking).toHaveLength(1);
    expect(parsed.blocking[0]!.ruleKey).toBe('sonarjs:S3649');
    expect(parsed.skipped.some((s) => s.engine === 'guard')).toBe(true);
  });

  it('masks guard free text and cross-engine messages when Gitleaks detects a secret', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, { 'src/app.ts': 'export const ok = 1;\n' });
    commitAll(root, 'init');
    writeTree(root, {
      'src/app.ts': `export const token = "${FAKE_GH_SECRET}"; // eslint-disable-next-line\n`,
    });

    const secretGitleaks: Analyzer = {
      id: 'gitleaks',
      languages: [],
      prepare: async () => ({
        collected: {
          version: '8.30.1',
          sarif: {
            version: '2.1.0',
            runs: [
              {
                tool: {
                  driver: {
                    name: 'gitleaks',
                    rules: [{ id: 'github-pat', shortDescription: { text: 'GitHub PAT' } }],
                  },
                },
                results: [
                  {
                    ruleId: 'github-pat',
                    message: { text: `Found ${FAKE_GH_SECRET}` },
                    locations: [
                      {
                        physicalLocation: {
                          artifactLocation: { uri: 'src/app.ts' },
                          region: {
                            startLine: 1,
                            startColumn: 23,
                            endLine: 1,
                            endColumn: 23 + FAKE_GH_SECRET.length,
                            snippet: { text: FAKE_GH_SECRET },
                          },
                        },
                      },
                    ],
                  },
                ],
              },
            ],
          },
        },
      }),
    };

    const io = testIO(root);
    const code = await runCheck(defaultFlags({ format: 'json' }), io.io, silentLogger, {
      discoverEngines: async () => fakeEngines(),
      analyzers: [secretGitleaks],
    });
    expect(code).toBe(EXIT.GATE_FAILED);
    const rawOut = io.stdout();
    expect(rawOut).not.toContain(FAKE_GH_SECRET);
    const parsed = JSON.parse(rawOut) as { blocking: CheckFinding[] };
    expect(parsed.blocking.some((f) => f.ruleKey === 'gitleaks:github-pat')).toBe(true);
    expect(parsed.blocking.some((f) => f.ruleKey === 'guard:suppression-added')).toBe(true);
  });

  it('sets secrets.unknown = true into runGuard while still scanning staged files on partial Gitleaks mirror staging (Review Focus #2)', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, {
      'src/a.ts': 'export const a = 1;\n',
      'src/b.ts': 'export const b = 1;\n',
    });
    commitAll(root, 'init');

    writeTree(root, {
      'src/a.ts': `export const token = "${FAKE_GH_SECRET}"; // eslint-disable-next-line\n`,
      'src/b.ts': 'export const b = 2;\n',
    });

    const mutatingRootAnalyzer: Analyzer = {
      id: 'ruff',
      languages: [],
      prepare: async (ctx) => {
        // Delete one changed file before Gitleaks stages its private temp mirror.
        unlinkSync(path.join(ctx.root, 'src', 'b.ts'));
        return {
          collected: {
            version: '0.16.9',
            sarif: {
              version: '2.1.0',
              runs: [{ tool: { driver: { name: 'ruff', rules: [] } }, results: [] }],
            },
          },
        };
      },
    };

    let stagedPaths: string[] = [];
    const partialGitleaks: Analyzer = {
      id: 'gitleaks',
      languages: [],
      prepare: async (ctx) => {
        stagedPaths = ctx.files.map((f) => f.path);
        return {
          collected: {
            version: '8.30.1',
            sarif: {
              version: '2.1.0',
              runs: [
                {
                  tool: {
                    driver: {
                      name: 'gitleaks',
                      rules: [{ id: 'github-pat', shortDescription: { text: 'GitHub PAT' } }],
                    },
                  },
                  results: [
                    {
                      ruleId: 'github-pat',
                      message: { text: `Found ${FAKE_GH_SECRET}` },
                      locations: [
                        {
                          physicalLocation: {
                            artifactLocation: { uri: 'src/a.ts' },
                            region: {
                              startLine: 1,
                              startColumn: 23,
                              endLine: 1,
                              endColumn: 23 + FAKE_GH_SECRET.length,
                              snippet: { text: FAKE_GH_SECRET },
                            },
                          },
                        },
                      ],
                    },
                  ],
                },
              ],
            },
          },
        };
      },
    };

    let guardReceivedUnknown: boolean | undefined;
    const guardSpy = vi.fn(async (o: Parameters<typeof runCheckGuard>[0]) => {
      guardReceivedUnknown = o.secrets.unknown;
      return runCheckGuard(o);
    });

    const hookIo = testIO(root);
    const code = await runCheck(defaultFlags({ format: 'claude-hook' }), hookIo.io, silentLogger, {
      discoverEngines: async () => fakeEngines(),
      analyzers: [mutatingRootAnalyzer, partialGitleaks],
      runGuard: guardSpy,
      readStdin: async () =>
        JSON.stringify({ session_id: 'partial-mirror', stop_hook_active: false }),
      stateDir: tmp(),
    });

    expect(code).toBe(EXIT.OK);
    expect(stagedPaths).toEqual(['src/a.ts']);
    expect(guardSpy).toHaveBeenCalledTimes(1);
    expect(guardReceivedUnknown).toBe(true);

    const payload = JSON.parse(hookIo.stdout()) as { decision?: string; reason?: string };
    expect(payload.decision).toBe('block');
    expect(payload.reason).toContain('gitleaks:github-pat');
    expect(payload.reason).toContain('guard:suppression-added');
    expect(payload.reason).not.toContain(FAKE_GH_SECRET);
    expect(payload.reason).not.toContain('eslint-disable-next-line');
  });

  it('confines Gitleaks mirror binary resolution against diff.root as well as mirrorRoot (Review Focus #1)', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, { 'src/app.ts': 'export const x = 1;\n' });
    commitAll(root, 'init');
    writeTree(root, { 'src/app.ts': 'export const x = 2;\n' });

    const repoGitleaks = path.join(
      root,
      'bin',
      process.platform === 'win32' ? 'gitleaks.exe' : 'gitleaks',
    );
    writeTree(root, { [path.relative(root, repoGitleaks).replace(/\\/g, '/')]: '#!/bin/sh\n' });
    chmodSync(repoGitleaks, 0o755);

    let resolvedGitleaks: string | null | undefined;
    const probingGitleaks: Analyzer = {
      id: 'gitleaks',
      languages: [],
      prepare: async (ctx) => {
        resolvedGitleaks = ctx.resolveBinary('gitleaks');
        return {
          collected: {
            version: '8.30.1',
            sarif: {
              version: '2.1.0',
              runs: [{ tool: { driver: { name: 'gitleaks', rules: [] } }, results: [] }],
            },
          },
        };
      },
    };

    const io = testIO(root);
    const code = await runCheck(
      defaultFlags({ format: 'json', noGuard: true }),
      io.io,
      silentLogger,
      {
        discoverEngines: async () => fakeEngines({ gitleaks: repoGitleaks }),
        analyzers: [probingGitleaks],
      },
    );
    expect(code).toBe(EXIT.OK);
    expect(resolvedGitleaks).toBeNull();
  });

  it('resolves relative QUALOR_CA_FILE against invocation cwd rather than diff.root in connected mode (Review Focus #1)', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, {
      'qualor.yml': 'version: 1\nproject:\n  key: acme/app\n',
      'packages/app/src/a.ts': 'export const a = 1;\n',
      'packages/app/sub-ca.pem': TEST_CA_PEM,
    });
    commitAll(root, 'init');
    writeTree(root, { 'packages/app/src/a.ts': 'export const a = 2;\n' });

    const server = createServer(
      { key: TEST_SERVER_KEY_PEM, cert: TEST_SERVER_CERT_PEM },
      (req, res) => {
        const url = new URL(req.url ?? '/', 'https://127.0.0.1');
        res.setHeader('content-type', 'application/json');
        if (url.pathname === '/api/v0/system/version') {
          return res.end(JSON.stringify({ version: VERSION }));
        }
        if (url.pathname === '/api/v0/projects/by-key') {
          return res.end(
            JSON.stringify({
              id: 'proj-1',
              key: 'acme/app',
              name: 'App',
              organizationId: 'org-1',
              mainBranchName: 'main',
              permissions: ['project.read'],
            }),
          );
        }
        if (url.pathname === '/api/v0/projects/proj-1') {
          return res.end(
            JSON.stringify({
              id: 'proj-1',
              key: 'acme/app',
              name: 'App',
              organizationId: 'org-1',
              mainBranchName: 'main',
              permissions: ['project.read'],
            }),
          );
        }
        if (url.pathname === '/api/v0/projects/proj-1/branches') {
          return res.end(JSON.stringify({ items: [], nextCursor: null }));
        }
        if (url.pathname === '/api/v0/projects/proj-1/quality-profiles') {
          return res.end('[]');
        }
        res.statusCode = 404;
        res.end('{}');
      },
    );
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const subDir = path.join(root, 'packages', 'app');
      const io = captureIO({
        cwd: subDir,
        env: {
          ...SCAN_TEST_ENV,
          QUALOR_URL: `https://127.0.0.1:${port}`,
          QUALOR_TOKEN: ['qlr_pat_', 'z'.repeat(32)].join(''),
          QUALOR_CA_FILE: 'sub-ca.pem',
        },
      });
      const code = await runCheck(
        defaultFlags({ format: 'json', noGuard: true }),
        io.io,
        silentLogger,
        {
          discoverEngines: async () => fakeEngines(),
          runBatch: async () => ({
            engines: [],
            findings: [],
            warnings: [],
            secrets: { texts: [], unknown: false },
            timingsMs: {},
            skipped: [],
          }),
        },
      );
      expect(code).toBe(EXIT.OK);
      const parsed = JSON.parse(io.stdout()) as {
        connected: { enabled: boolean; projectKey: string | null };
      };
      expect(parsed.connected.enabled).toBe(true);
      expect(parsed.connected.projectKey).toBe('acme/app');
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
