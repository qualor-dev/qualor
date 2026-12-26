import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { captureIO } from '../../test/io';
import { TEST_CA_PEM } from '../../test/tls';
import { useTempDirs, writeTree } from '../../test/tmp';
import { CliError, EXIT } from '../errors';
import { silentLogger } from '../log';
import type { discoverEngines } from './engines';
import type { ResolvedEngines } from './types';
import type { CheckFinding, LoopState } from './types';
import {
  blockingFingerprintHash,
  claimStop,
  evaluateLoopBreaker,
  mergeHookConfig,
  parseHookStdin,
  runHookInit,
} from './hooks';

const tmp = useTempDirs();

function canCreateDirLinks(): boolean {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'qualor-hook-link-probe-'));
  try {
    const target = path.join(dir, 'target');
    mkdirSync(target);
    symlinkSync(target, path.join(dir, 'link'), process.platform === 'win32' ? 'junction' : 'dir');
    return true;
  } catch {
    return false;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function makeFinding(over: Partial<CheckFinding> = {}): CheckFinding {
  return {
    engine: 'qualor',
    ruleId: 'js/sql-injection',
    ruleKey: 'qualor:js/sql-injection',
    message: 'Untrusted input flows into SQL query.',
    severity: 'high',
    kind: 'issue',
    quality: 'security',
    scope: 'all',
    fileKind: 'main',
    fileLanguage: 'typescript',
    location: { path: 'src/orders.ts', startLine: 42 },
    lineHash: '1'.repeat(32),
    contextHash: '2'.repeat(32),
    fingerprint: 'a'.repeat(64),
    helpUri: 'https://github.com/qualor-dev/qualor-rules/blob/main/docs/rules/js/sql-injection.md',
    cwe: [89],
    ...over,
  };
}

function fakeEngines(overrides: Partial<ResolvedEngines> = {}): ResolvedEngines {
  return {
    layout: 'vsix',
    source: '/opt/qualor-cache',
    opengrep: '/opt/qualor-cache/engines/opengrep',
    astGrep: '/opt/qualor-cache/engines/ast-grep',
    gitleaks: '/opt/qualor-cache/engines/gitleaks',
    ruff: '/opt/qualor-cache/engines/ruff',
    sonarjsWorker: null,
    pmdDir: null,
    pmdBin: null,
    goRunner: null,
    staticcheck: null,
    rulesDir: '/opt/qualor-cache/rules',
    node: null,
    warnings: [],
    ...overrides,
  };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('parseHookStdin', () => {
  it('parses Claude Code Stop payload with session_id, cwd, and stop_hook_active', () => {
    expect(
      parseHookStdin(
        JSON.stringify({
          session_id: 'sess-123',
          cwd: '/workspace/app',
          stop_hook_active: true,
          hook_event_name: 'Stop',
        }),
      ),
    ).toEqual({
      session_id: 'sess-123',
      cwd: '/workspace/app',
      stop_hook_active: true,
      stop: expect.any(String) as string,
    });
  });

  it('keeps the stop_reason and the timestamp that GitHub Copilot sends', () => {
    expect(
      parseHookStdin(
        JSON.stringify({ session_id: 'cp-1', stop_reason: 'end_turn', timestamp: 'x' }),
      ),
    ).toEqual({
      session_id: 'cp-1',
      stop_reason: 'end_turn',
      timestamp: 'x',
      stop: expect.any(String) as string,
    });
    expect(parseHookStdin(JSON.stringify({ stop_reason: 7, timestamp: 8 }))).toEqual({
      stop: expect.any(String) as string,
    });
  });

  it('identifies a stop by the whole input', () => {
    const input = (text: string) =>
      parseHookStdin(JSON.stringify({ session_id: 's', last_assistant_message: text })).stop;
    expect(input('done')).toBeDefined();
    expect(input('done')).toBe(input('done'));
    expect(input('done')).not.toBe(input('done again'));
  });

  it('parses OpenHands stop payload without stop_hook_active', () => {
    expect(
      parseHookStdin(
        JSON.stringify({
          session_id: 'oh-456',
          cwd: '/workspace/app',
        }),
      ),
    ).toEqual({
      session_id: 'oh-456',
      cwd: '/workspace/app',
      stop: expect.any(String) as string,
    });
  });

  it('returns {} for empty, malformed, or non-object JSON without throwing', () => {
    expect(parseHookStdin('')).toEqual({});
    expect(parseHookStdin('   \n\t  ')).toEqual({});
    expect(parseHookStdin('{not valid json')).toEqual({});
    expect(parseHookStdin('null')).toEqual({});
    expect(parseHookStdin('[]')).toEqual({});
    expect(parseHookStdin('"hello"')).toEqual({});
    expect(
      parseHookStdin(JSON.stringify({ session_id: '', cwd: 42, stop_hook_active: 'true' })),
    ).toEqual({ stop: expect.any(String) as string });
  });
});

describe('blockingFingerprintHash', () => {
  it('produces an order-independent SHA-256 hex digest sensitive to ruleKey, path, and fingerprint', () => {
    const a = makeFinding({
      ruleKey: 'qualor:js/a',
      location: { path: 'src/a.ts', startLine: 1 },
      fingerprint: '1'.repeat(64),
    });
    const b = makeFinding({
      ruleKey: 'guard:test-skipped',
      location: null,
      fingerprint: '2'.repeat(64),
    });

    const h1 = blockingFingerprintHash([a, b]);
    const h2 = blockingFingerprintHash([b, a]);
    expect(h1).toMatch(/^[0-9a-f]{64}$/);
    expect(h2).toBe(h1);

    const changedRule = blockingFingerprintHash([{ ...a, ruleKey: 'qualor:js/other' }, b]);
    const changedPath = blockingFingerprintHash([
      { ...a, location: { path: 'src/other.ts', startLine: 1 } },
      b,
    ]);
    const changedFp = blockingFingerprintHash([{ ...a, fingerprint: '9'.repeat(64) }, b]);
    expect(changedRule).not.toBe(h1);
    expect(changedPath).not.toBe(h1);
    expect(changedFp).not.toBe(h1);
  });
});

describe('evaluateLoopBreaker', () => {
  const findingA = makeFinding({ ruleKey: 'qualor:js/a', fingerprint: 'a'.repeat(64) });
  const findingB = makeFinding({ ruleKey: 'qualor:js/b', fingerprint: 'b'.repeat(64) });
  const findingC = makeFinding({ ruleKey: 'qualor:js/c', fingerprint: 'c'.repeat(64) });

  it('clears existing state and returns clean when blocking findings are empty', () => {
    const root = tmp();
    const stateDir = tmp();
    const first = evaluateLoopBreaker({
      format: 'claude-hook',
      root,
      stdin: { session_id: 's1', stop_hook_active: false },
      blocking: [findingA],
      maxRetries: 2,
      stateDir,
      now: () => 1_000,
    });
    expect(first).toEqual({ action: 'block', attempts: 1 });

    const filesBefore = path.join(stateDir);
    expect(existsSync(filesBefore)).toBe(true);

    const clean = evaluateLoopBreaker({
      format: 'claude-hook',
      root,
      stdin: { session_id: 's1', stop_hook_active: true },
      blocking: [],
      maxRetries: 2,
      stateDir,
      now: () => 2_000,
    });
    expect(clean).toEqual({ action: 'allow', attempts: 0, stopReason: 'clean' });

    const remaining = evaluateLoopBreaker({
      format: 'claude-hook',
      root,
      stdin: { session_id: 's1', stop_hook_active: true },
      blocking: [findingA],
      maxRetries: 2,
      stateDir,
      now: () => 3_000,
    });
    // Prior state was deleted on clean, so this starts at attempt 1 rather than hitting no_progress.
    expect(remaining).toEqual({ action: 'block', attempts: 1 });
  });

  it('never blocks and clears state when maxRetries is 0 (warn_only)', () => {
    const root = tmp();
    const stateDir = tmp();
    evaluateLoopBreaker({
      format: 'openhands-hook',
      root,
      stdin: { session_id: 's-warn' },
      blocking: [findingA],
      maxRetries: 2,
      stateDir,
      now: () => 1_000,
    });

    const res = evaluateLoopBreaker({
      format: 'openhands-hook',
      root,
      stdin: { session_id: 's-warn' },
      blocking: [findingA],
      maxRetries: 0,
      stateDir,
      now: () => 2_000,
    });
    expect(res).toEqual({ action: 'allow', attempts: 0, stopReason: 'warn_only' });
  });

  it('enforces maxRetries and stall detection in claude-hook and resets retries on stop_hook_active: false (Review Focus #4)', () => {
    const root = tmp();
    const stateDir = tmp();
    const session = 'claude-sess-1';

    // Max retries path: Turn 1 (false, A) -> block 1; Turn 2 (true, B) -> block 2; Turn 3 (true, C) -> allow (max_retries)
    expect(
      evaluateLoopBreaker({
        format: 'claude-hook',
        root,
        stdin: { session_id: session, stop_hook_active: false },
        blocking: [findingA],
        maxRetries: 2,
        stateDir,
        now: () => 1_000,
      }),
    ).toEqual({ action: 'block', attempts: 1 });

    expect(
      evaluateLoopBreaker({
        format: 'claude-hook',
        root,
        stdin: { session_id: session, stop_hook_active: true },
        blocking: [findingB],
        maxRetries: 2,
        stateDir,
        now: () => 2_000,
      }),
    ).toEqual({ action: 'block', attempts: 2 });

    expect(
      evaluateLoopBreaker({
        format: 'claude-hook',
        root,
        stdin: { session_id: session, stop_hook_active: true },
        blocking: [findingC],
        maxRetries: 2,
        stateDir,
        now: () => 3_000,
      }),
    ).toEqual({ action: 'allow', attempts: 2, stopReason: 'max_retries' });

    // Stall detection: Turn 1 (false, A) -> block 1; Turn 2 (true, identical A) -> allow (no_progress)
    expect(
      evaluateLoopBreaker({
        format: 'claude-hook',
        root,
        stdin: { session_id: session, stop_hook_active: false },
        blocking: [findingA],
        maxRetries: 2,
        stateDir,
        now: () => 4_000,
      }),
    ).toEqual({ action: 'block', attempts: 1 });

    expect(
      evaluateLoopBreaker({
        format: 'claude-hook',
        root,
        stdin: { session_id: session, stop_hook_active: true },
        blocking: [findingA],
        maxRetries: 2,
        stateDir,
        now: () => 5_000,
      }),
    ).toEqual({ action: 'allow', attempts: 1, stopReason: 'no_progress' });

    // Review Focus #4: New user turn (stop_hook_active: false) resets retries even for identical A.
    expect(
      evaluateLoopBreaker({
        format: 'claude-hook',
        root,
        stdin: { session_id: session, stop_hook_active: false },
        blocking: [findingA],
        maxRetries: 2,
        stateDir,
        now: () => 6_000,
      }),
    ).toEqual({ action: 'block', attempts: 1 });

    expect(
      evaluateLoopBreaker({
        format: 'claude-hook',
        root,
        stdin: { session_id: session, stop_hook_active: false },
        blocking: [findingA],
        maxRetries: 2,
        stateDir,
        now: () => 17_000,
      }),
    ).toEqual({ action: 'block', attempts: 1 });
  });

  describe('two Qualor hooks on one stop', () => {
    let root: string;
    let stateDir: string;
    beforeEach(() => {
      root = tmp();
      stateDir = tmp();
    });
    /**
     * One hook run that reaches the loop breaker at `at`. `stop` stands for the agent's input: every
     * copy of the hook gets the same one. GitHub Copilot puts a timestamp into it.
     */
    const run = (
      stop: string,
      active: boolean,
      blocking: CheckFinding[],
      at: number,
      over: { startedAt?: number; timestamp?: string; scope?: string } = {},
    ) =>
      evaluateLoopBreaker({
        format: 'claude-hook',
        root,
        stdin: {
          session_id: 's',
          stop_hook_active: active,
          stop,
          ...(over.timestamp !== undefined && { timestamp: over.timestamp }),
        },
        blocking,
        maxRetries: 2,
        stateDir,
        now: () => at,
        startedAt: over.startedAt ?? at,
        ...(over.scope !== undefined && { scope: over.scope }),
      });

    it('counts copies that run one after the other once and keeps the limit', () => {
      const copilot = { timestamp: '2026-12-23T00:00:00.000Z' };
      expect(run('1', false, [findingA], 10_000, copilot)).toEqual({
        action: 'block',
        attempts: 1,
      });
      expect(run('1', false, [findingA], 90_000, copilot)).toEqual({
        action: 'allow',
        attempts: 1,
        stopReason: 'duplicate',
      });
      expect(run('2', true, [findingB], 100_000, copilot)).toEqual({
        action: 'block',
        attempts: 2,
      });
      expect(run('2', true, [findingB], 110_000, copilot)).toEqual({
        action: 'allow',
        attempts: 2,
        stopReason: 'duplicate',
      });
      expect(run('3', true, [findingC], 120_000, copilot)).toEqual({
        action: 'allow',
        attempts: 2,
        stopReason: 'max_retries',
      });
      // The late copy after a release stays silent too: it must not open a new cycle.
      expect(run('3', true, [findingC], 130_000, copilot)).toEqual({
        action: 'allow',
        attempts: 2,
        stopReason: 'duplicate',
      });
    });

    it('takes a copy that started before the first one finished for a duplicate', () => {
      run('1', false, [findingA], 10_000);
      expect(run('1', false, [findingA], 12_000, { startedAt: 9_000 })).toMatchObject({
        stopReason: 'duplicate',
      });
    });

    it('stays released until the next prompt, whatever forces the agent on', () => {
      run('1', false, [findingA], 10_000);
      expect(run('2', true, [findingA], 30_000)).toMatchObject({ stopReason: 'no_progress' });
      expect(run('3', true, [findingB], 60_000)).toEqual({
        action: 'allow',
        attempts: 1,
        stopReason: 'released',
      });
      expect(run('3', true, [findingB], 61_000, { startedAt: 59_000 })).toMatchObject({
        stopReason: 'duplicate',
      });
      expect(run('4', false, [findingB], 90_000)).toEqual({ action: 'block', attempts: 1 });
    });

    it.each([{}, { timestamp: '2026-12-23T00:00:00.000Z' }])(
      'tells the person when the agent gives up at once with the same findings: %o',
      (input) => {
        run('1', false, [findingA], 10_000, input);
        run('2', true, [findingB], 20_000, input);
        expect(run('3', true, [findingB], 21_000, input)).toEqual({
          action: 'allow',
          attempts: 2,
          stopReason: 'no_progress',
        });
      },
    );

    it('tells the person when the agent gives up with the very same last message', () => {
      run('1', false, [findingA], 10_000);
      run('same', true, [findingB], 20_000);
      expect(run('same', true, [findingB], 21_000)).toMatchObject({ stopReason: 'no_progress' });
    });

    it('does not take a new stop for a copy after the clock was set back', () => {
      run('1', true, [findingA], 10_000_000);
      expect(run('2', true, [findingA], 6_400_000)).toMatchObject({ stopReason: 'no_progress' });
    });

    it('counts a new stop with other findings right after the last one', () => {
      run('1', true, [findingA], 10_000);
      expect(run('2', true, [findingB], 11_000)).toEqual({ action: 'block', attempts: 2 });
    });

    it('keeps a counter per scope, and the key of 0.20 without one', () => {
      run('1', false, [findingA], 10_000);
      const key = createHash('sha256')
        .update(`s\u0000${realpathSync.native(root)}`, 'utf8')
        .digest('hex');
      expect(readdirSync(stateDir)).toEqual([`${key}.json`]);
      expect(run('1', false, [findingA], 11_000, { scope: 'base=main' })).toEqual({
        action: 'block',
        attempts: 1,
      });
      expect(readdirSync(stateDir)).toHaveLength(2);
    });
  });

  it('stops blocking on turn 2 for identical findings in openhands-hook and enforces maxRetries and 15-min sessionless TTL (Review Focus #4)', () => {
    const root = tmp();
    const stateDir = tmp();

    // Stall on turn 2 without stop_hook_active
    expect(
      evaluateLoopBreaker({
        format: 'openhands-hook',
        root,
        stdin: { session_id: 'oh-stall' },
        blocking: [findingA],
        maxRetries: 2,
        stateDir,
        now: () => 10_000,
      }),
    ).toEqual({ action: 'block', attempts: 1 });

    expect(
      evaluateLoopBreaker({
        format: 'openhands-hook',
        root,
        stdin: { session_id: 'oh-stall' },
        blocking: [findingA],
        maxRetries: 2,
        stateDir,
        now: () => 11_000,
      }),
    ).toEqual({ action: 'allow', attempts: 1, stopReason: 'no_progress' });

    // Progress path up to maxRetries: A -> B -> C
    expect(
      evaluateLoopBreaker({
        format: 'openhands-hook',
        root,
        stdin: { session_id: 'oh-progress' },
        blocking: [findingA],
        maxRetries: 2,
        stateDir,
        now: () => 20_000,
      }),
    ).toEqual({ action: 'block', attempts: 1 });

    expect(
      evaluateLoopBreaker({
        format: 'openhands-hook',
        root,
        stdin: { session_id: 'oh-progress' },
        blocking: [findingB],
        maxRetries: 2,
        stateDir,
        now: () => 21_000,
      }),
    ).toEqual({ action: 'block', attempts: 2 });

    expect(
      evaluateLoopBreaker({
        format: 'openhands-hook',
        root,
        stdin: { session_id: 'oh-progress' },
        blocking: [findingC],
        maxRetries: 2,
        stateDir,
        now: () => 22_000,
      }),
    ).toEqual({ action: 'allow', attempts: 2, stopReason: 'max_retries' });

    // Sessionless 15-minute TTL expiry
    const t0 = 1_000_000;
    expect(
      evaluateLoopBreaker({
        format: 'openhands-hook',
        root,
        stdin: {},
        blocking: [findingA],
        maxRetries: 2,
        stateDir,
        now: () => t0,
      }),
    ).toEqual({ action: 'block', attempts: 1 });

    // After > 15 minutes without session_id, prior state has expired cleanly -> blocks at attempts: 1
    expect(
      evaluateLoopBreaker({
        format: 'openhands-hook',
        root,
        stdin: {},
        blocking: [findingA],
        maxRetries: 2,
        stateDir,
        now: () => t0 + 15 * 60 * 1000 + 1,
      }),
    ).toEqual({ action: 'block', attempts: 1 });
  });

  it('expires session-scoped state after 24 hours and writes only { attempts, lastFingerprintHash, updatedAt } with 0o600 mode', () => {
    const root = tmp();
    const stateDir = tmp();
    const t0 = 5_000_000;
    const secretMsg = ['gh', 'p_', 'x9Y8'.repeat(9)].join('');
    const secretFinding = makeFinding({
      message: `Secret ${secretMsg} leaked`,
      location: { path: 'src/very/secret/path.ts', startLine: 9 },
    });

    expect(
      evaluateLoopBreaker({
        format: 'openhands-hook',
        root,
        stdin: { session_id: 'sess-24h' },
        blocking: [secretFinding],
        maxRetries: 2,
        stateDir,
        now: () => t0,
      }),
    ).toEqual({ action: 'block', attempts: 1 });

    const files = readdirSync(stateDir).filter((f) => f.endsWith('.json'));
    expect(files).toHaveLength(1);
    const statePath = path.join(stateDir, files[0]!);
    const rawText = readFileSync(statePath, 'utf8');
    expect(rawText).not.toContain(secretMsg);
    expect(rawText).not.toContain('src/very/secret/path.ts');
    expect(rawText).not.toContain(root);

    const parsed = JSON.parse(rawText) as LoopState;
    expect(Object.keys(parsed).sort()).toEqual(['attempts', 'lastFingerprintHash', 'updatedAt']);
    expect(parsed.attempts).toBe(1);
    expect(parsed.lastFingerprintHash).toMatch(/^[0-9a-f]{64}$/);
    expect(parsed.updatedAt).toBe(t0);

    if (process.platform !== 'win32') {
      expect(statSync(statePath).mode & 0o777).toBe(0o600);
    }

    // Still active at 23 hours: identical finding triggers no_progress
    expect(
      evaluateLoopBreaker({
        format: 'openhands-hook',
        root,
        stdin: { session_id: 'sess-24h' },
        blocking: [secretFinding],
        maxRetries: 2,
        stateDir,
        now: () => t0 + 23 * 60 * 60 * 1000,
      }),
    ).toEqual({ action: 'allow', attempts: 1, stopReason: 'no_progress' });

    // Write again at t0, then advance past 24 hours -> expired cleanly
    evaluateLoopBreaker({
      format: 'openhands-hook',
      root,
      stdin: { session_id: 'sess-24h' },
      blocking: [secretFinding],
      maxRetries: 2,
      stateDir,
      now: () => t0,
    });
    expect(
      evaluateLoopBreaker({
        format: 'openhands-hook',
        root,
        stdin: { session_id: 'sess-24h' },
        blocking: [secretFinding],
        maxRetries: 2,
        stateDir,
        now: () => t0 + 24 * 60 * 60 * 1000 + 1,
      }),
    ).toEqual({ action: 'block', attempts: 1 });
  });

  it('opportunistically prunes state files older than 24 h while preserving fresh ones', () => {
    const root = tmp();
    const stateDir = tmp();
    mkdirSync(stateDir, { recursive: true });
    const oldFile = path.join(stateDir, `${'0'.repeat(64)}.json`);
    const freshFile = path.join(stateDir, `${'1'.repeat(64)}.json`);
    const nowMs = Date.now();
    writeFileSync(
      oldFile,
      JSON.stringify({
        attempts: 1,
        lastFingerprintHash: 'a'.repeat(64),
        updatedAt: nowMs - 90_000_000,
      }),
    );
    writeFileSync(
      freshFile,
      JSON.stringify({ attempts: 1, lastFingerprintHash: 'b'.repeat(64), updatedAt: nowMs }),
    );
    const oldSec = (nowMs - 25 * 60 * 60 * 1000) / 1000;
    utimesSync(oldFile, oldSec, oldSec);

    evaluateLoopBreaker({
      format: 'claude-hook',
      root,
      stdin: { session_id: 'active', stop_hook_active: false },
      blocking: [],
      maxRetries: 2,
      stateDir,
      now: () => nowMs,
    });

    expect(existsSync(oldFile)).toBe(false);
    expect(existsSync(freshFile)).toBe(true);
  });

  it('recovers cleanly from a corrupt state file without throwing', () => {
    const root = tmp();
    const stateDir = tmp();
    const first = evaluateLoopBreaker({
      format: 'claude-hook',
      root,
      stdin: { session_id: 'corrupt-test', stop_hook_active: false },
      blocking: [findingA],
      maxRetries: 2,
      stateDir,
      now: () => 1_000,
    });
    expect(first).toEqual({ action: 'block', attempts: 1 });

    // Corrupt all JSON state files in stateDir
    for (const entry of readdirSync(stateDir).filter((f) => f.endsWith('.json'))) {
      writeFileSync(path.join(stateDir, entry), '{corrupt');
    }

    const afterCorrupt = evaluateLoopBreaker({
      format: 'claude-hook',
      root,
      stdin: { session_id: 'corrupt-test', stop_hook_active: true },
      blocking: [findingA],
      maxRetries: 2,
      stateDir,
      now: () => 2_000,
    });
    expect(afterCorrupt).toEqual({ action: 'block', attempts: 1 });
  });

  it('scopes default stateDir by UID when process.getuid exists and refuses unsafe symlinked, non-directory, or wrong-owner stateDir (CWE-377)', () => {
    const fakeTmp = tmp();
    const root = tmp();
    const originalGetuid = Object.getOwnPropertyDescriptor(process, 'getuid');
    const tmpSpy = vi.spyOn(os, 'tmpdir').mockReturnValue(fakeTmp);

    try {
      const expectedUid = lstatSync(fakeTmp).uid;
      Object.defineProperty(process, 'getuid', {
        value: () => expectedUid,
        configurable: true,
        writable: true,
      });

      const res = evaluateLoopBreaker({
        format: 'claude-hook',
        root,
        stdin: { session_id: 'uid-scope-test', stop_hook_active: false },
        blocking: [findingA],
        maxRetries: 2,
        now: () => 1_000,
      });
      expect(res).toEqual({ action: 'block', attempts: 1 });
      const uidStateDir = path.join(fakeTmp, `qualor-check-state-${expectedUid}`);
      expect(existsSync(uidStateDir)).toBe(true);
      expect(readdirSync(uidStateDir).some((f) => f.endsWith('.json'))).toBe(true);

      // Existing directory owned by a different UID must be refused without reading/writing inside it.
      const foreignDir = tmp();
      Object.defineProperty(process, 'getuid', {
        value: () => expectedUid + 1,
        configurable: true,
        writable: true,
      });
      expect(() =>
        evaluateLoopBreaker({
          format: 'claude-hook',
          root,
          stdin: { session_id: 'foreign-owner', stop_hook_active: false },
          blocking: [findingA],
          maxRetries: 2,
          stateDir: foreignDir,
          now: () => 1_000,
        }),
      ).toThrow(/unsafe/i);
      expect(readdirSync(foreignDir)).toEqual([]);
    } finally {
      tmpSpy.mockRestore();
      if (originalGetuid !== undefined) {
        Object.defineProperty(process, 'getuid', originalGetuid);
      } else {
        Reflect.deleteProperty(process, 'getuid');
      }
    }

    // Regular file at stateDir is refused.
    const fileAsStateDir = path.join(tmp(), 'not-a-dir');
    writeFileSync(fileAsStateDir, 'occupied');
    expect(() =>
      evaluateLoopBreaker({
        format: 'claude-hook',
        root,
        stdin: { session_id: 'file-dir', stop_hook_active: false },
        blocking: [findingA],
        maxRetries: 2,
        stateDir: fileAsStateDir,
        now: () => 1_000,
      }),
    ).toThrow(/unsafe/i);

    // Symlink / junction stateDir is refused without touching target files.
    if (canCreateDirLinks()) {
      const linkParent = tmp();
      const targetDir = path.join(linkParent, 'victim-target');
      mkdirSync(targetDir);
      const sentinelPath = path.join(targetDir, 'keep.json');
      writeFileSync(sentinelPath, '{"keep":true}');
      const symlinkStateDir = path.join(linkParent, 'qualor-check-state-link');
      symlinkSync(targetDir, symlinkStateDir, process.platform === 'win32' ? 'junction' : 'dir');

      expect(() =>
        evaluateLoopBreaker({
          format: 'claude-hook',
          root,
          stdin: { session_id: 'symlink-test', stop_hook_active: false },
          blocking: [findingA],
          maxRetries: 2,
          stateDir: symlinkStateDir,
          now: () => 1_000,
        }),
      ).toThrow(/unsafe/i);
      expect(readdirSync(targetDir)).toEqual(['keep.json']);
      expect(readFileSync(sentinelPath, 'utf8')).toBe('{"keep":true}');
    }
  });
});

describe('claimStop', () => {
  const T0 = 1_800_000_000_000;
  let root: string;
  let stateDir: string;
  beforeEach(() => {
    root = tmp();
    stateDir = tmp();
  });
  const claim = (over: Partial<Parameters<typeof claimStop>[0]> = {}) =>
    claimStop({
      root,
      stdin: { session_id: 's' },
      stateDir,
      now: () => T0,
      isAlive: () => true,
      ...over,
    });
  const locks = () => readdirSync(stateDir).filter((name) => name.endsWith('.lock'));

  it('refuses a second copy while the first runs, and gives the stop back on release', () => {
    const first = claim();
    expect(first).not.toBeNull();
    expect(claim()).toBeNull();
    first?.release();
    expect(locks()).toEqual([]);
    const second = claim();
    expect(second).not.toBeNull();
    second?.release();
  });

  it('replaces a lock whose process is gone, and one older than eight minutes', () => {
    expect(claim()).not.toBeNull();
    expect(claim({ isAlive: () => false })).not.toBeNull();
    expect(claim({ now: () => T0 + 480_000 })).toBeNull();
    expect(claim({ now: () => T0 + 480_001 })).not.toBeNull();
    expect(locks()).toHaveLength(1);
  });

  it('waits for a lock that is being written, and replaces one that never was', () => {
    claim();
    const file = path.join(stateDir, locks()[0]!);
    writeFileSync(file, '');
    expect(claim()).toBeNull();
    const oldSec = Date.now() / 1000 - 6;
    utimesSync(file, oldSec, oldSec);
    expect(claim()).not.toBeNull();
  });

  it('does not wait for the check of an earlier stop that outlived its hook', () => {
    const orphan = claim({ stdin: { session_id: 's', stop: 'interrupted' } });
    const next = claim({ stdin: { session_id: 's', stop: 'next' } });
    expect(next).not.toBeNull();
    expect(claim({ stdin: { session_id: 's', stop: 'next' } })).toBeNull();
    orphan?.release();
    expect(locks()).toHaveLength(1);
    next?.release();
    expect(locks()).toEqual([]);
  });

  it('checks anyway when a dead lock cannot be removed', () => {
    claim();
    const file = path.join(stateDir, locks()[0]!);
    rmSync(file);
    mkdirSync(file);
    expect(claim()).not.toBeNull();
    expect(claim()).not.toBeNull();
  });

  it('leaves alone a lock that another run took over', () => {
    const first = claim();
    const second = claim({ isAlive: () => false });
    first?.release();
    expect(locks()).toHaveLength(1);
    second?.release();
    expect(locks()).toEqual([]);
  });

  it('checks two sessions and two scopes in one repository side by side', () => {
    expect(claim()).not.toBeNull();
    expect(claim({ stdin: { session_id: 'other' } })).not.toBeNull();
    expect(claim({ scope: 'base=main' })).not.toBeNull();
  });

  it('never refuses a run without a session or without a usable state directory', () => {
    expect(claim({ stdin: {} })).not.toBeNull();
    expect(claim({ stdin: {} })).not.toBeNull();
    expect(locks()).toEqual([]);
    const file = path.join(root, 'not-a-directory');
    writeFileSync(file, '');
    expect(claim({ stateDir: file })).not.toBeNull();
    expect(claim({ stateDir: file })).not.toBeNull();
  });

  it('recognises its own process as alive and a finished one as gone', () => {
    const real = { root, stdin: { session_id: 'real' }, stateDir };
    expect(claimStop(real)).not.toBeNull();
    expect(claimStop(real)).toBeNull();
    const finished = spawnSync(process.execPath, ['-e', '']).pid;
    writeFileSync(
      path.join(stateDir, locks()[0]!),
      JSON.stringify({ pid: finished, at: Date.now() }),
    );
    expect(claimStop(real)).not.toBeNull();
  });

  it('is pruned after 24 hours like the state files', () => {
    claim({ stdin: { session_id: 'old' }, now: () => Date.now() });
    const oldSec = (Date.now() - 25 * 60 * 60 * 1000) / 1000;
    utimesSync(path.join(stateDir, locks()[0]!), oldSec, oldSec);
    evaluateLoopBreaker({
      format: 'claude-hook',
      root,
      stdin: { session_id: 's' },
      blocking: [],
      maxRetries: 2,
      stateDir,
    });
    expect(locks()).toEqual([]);
  });
});

describe('mergeHookConfig', () => {
  it('creates fresh Claude Code and OpenHands hook configs with timeout 180 and optional --base', () => {
    const claude = mergeHookConfig('claude', null);
    expect(claude.changed).toBe(true);
    expect(JSON.parse(claude.json)).toEqual({
      hooks: {
        Stop: [
          {
            hooks: [
              {
                type: 'command',
                command: 'qualor check --format claude-hook',
                timeout: 180,
              },
            ],
          },
        ],
      },
    });

    const openhands = mergeHookConfig('openhands', null, { base: 'origin/main' });
    expect(openhands.changed).toBe(true);
    expect(JSON.parse(openhands.json)).toEqual({
      stop: [
        {
          matcher: '*',
          hooks: [
            {
              type: 'command',
              command: 'qualor check --format openhands-hook --base origin/main',
              timeout: 180,
            },
          ],
        },
      ],
    });
  });

  it('preserves unrelated keys and existing hooks and is idempotent on repeated calls', () => {
    const existingClaude = JSON.stringify(
      {
        permissions: { allow: ['Bash(git status)'] },
        hooks: {
          PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'echo pre' }] }],
          Stop: [{ hooks: [{ type: 'command', command: 'echo custom-stop' }] }],
        },
      },
      null,
      2,
    );

    const first = mergeHookConfig('claude', existingClaude);
    expect(first.changed).toBe(true);
    const parsed = JSON.parse(first.json) as {
      permissions: { allow: string[] };
      hooks: { PreToolUse: unknown[]; Stop: Array<{ hooks: Array<{ command: string }> }> };
    };
    expect(parsed.permissions).toEqual({ allow: ['Bash(git status)'] });
    expect(parsed.hooks.PreToolUse).toHaveLength(1);
    expect(parsed.hooks.Stop).toHaveLength(2);
    expect(parsed.hooks.Stop[0]!.hooks[0]!.command).toBe('echo custom-stop');
    expect(parsed.hooks.Stop[1]!.hooks[0]!.command).toBe('qualor check --format claude-hook');

    const second = mergeHookConfig('claude', first.json);
    expect(second.changed).toBe(false);
    expect(second.json).toBe(first.json);

    const existingOh = JSON.stringify({
      pre_tool_use: [{ matcher: '*', hooks: [{ type: 'command', command: 'echo pre' }] }],
      stop: [{ matcher: '*', hooks: [{ type: 'command', command: 'echo oh-stop' }] }],
    });
    const ohFirst = mergeHookConfig('openhands', existingOh);
    expect(ohFirst.changed).toBe(true);
    const ohParsed = JSON.parse(ohFirst.json) as {
      pre_tool_use: unknown[];
      stop: Array<{ hooks: Array<{ command: string }> }>;
    };
    expect(ohParsed.pre_tool_use).toHaveLength(1);
    expect(ohParsed.stop).toHaveLength(2);
    const ohSecond = mergeHookConfig('openhands', ohFirst.json);
    expect(ohSecond.changed).toBe(false);
    expect(ohSecond.json).toBe(ohFirst.json);

    // Updating --base replaces the Qualor command in-place without adding a duplicate entry
    const claudeWithBase = mergeHookConfig('claude', first.json, { base: 'origin/main' });
    expect(claudeWithBase.changed).toBe(true);
    const updatedClaude = JSON.parse(claudeWithBase.json) as {
      hooks: { Stop: Array<{ hooks: Array<{ command: string }> }> };
    };
    expect(updatedClaude.hooks.Stop).toHaveLength(2);
    expect(updatedClaude.hooks.Stop[1]!.hooks[0]!.command).toBe(
      'qualor check --format claude-hook --base origin/main',
    );
  });

  it('creates a fresh Codex config, and keeps what an existing one holds', () => {
    expect(JSON.parse(mergeHookConfig('codex', null).json)).toEqual({
      hooks: {
        Stop: [
          {
            hooks: [
              { type: 'command', command: 'qualor check --format claude-hook', timeout: 180 },
            ],
          },
        ],
      },
    });

    const start = [{ hooks: [{ type: 'command', command: 'echo start' }] }];
    const custom = { hooks: [{ type: 'command', command: 'echo stop' }] };
    const merged = mergeHookConfig(
      'codex',
      JSON.stringify({ hooks: { SessionStart: start, Stop: [custom] } }),
      { base: 'origin/main' },
    );
    expect(merged.changed).toBe(true);
    expect(JSON.parse(merged.json)).toEqual({
      hooks: {
        SessionStart: start,
        Stop: [
          custom,
          {
            hooks: [
              {
                type: 'command',
                command: 'qualor check --format claude-hook --base origin/main',
                timeout: 180,
              },
            ],
          },
        ],
      },
    });
    expect(mergeHookConfig('codex', merged.json, { base: 'origin/main' })).toEqual({
      json: merged.json,
      changed: false,
    });
  });

  it('creates a fresh GitHub Copilot config with flat entries', () => {
    const fresh = mergeHookConfig('copilot', null);
    expect(fresh.changed).toBe(true);
    expect(JSON.parse(fresh.json)).toEqual({
      version: 1,
      hooks: {
        Stop: [{ type: 'command', command: 'qualor check --format claude-hook', timeoutSec: 180 }],
      },
    });
    expect(mergeHookConfig('copilot', fresh.json)).toEqual({ json: fresh.json, changed: false });
  });

  it('adds the version that GitHub Copilot requires to a file that lacks it', () => {
    const ours = { type: 'command', command: 'qualor check --format claude-hook', timeoutSec: 60 };
    const merged = mergeHookConfig('copilot', JSON.stringify({ hooks: { Stop: [ours] } }));
    expect(merged.changed).toBe(true);
    expect(JSON.parse(merged.json)).toEqual({ version: 1, hooks: { Stop: [ours] } });
  });

  it('updates only its own command in an existing GitHub Copilot config', () => {
    const start = [{ type: 'command', command: 'echo start' }];
    const custom = { type: 'command', command: 'echo stop' };
    const ours = {
      type: 'command',
      command: 'qualor check --format claude-hook',
      timeoutSec: 60,
      env: { QUALOR_LOG_LEVEL: 'info' },
    };
    const merged = mergeHookConfig(
      'copilot',
      JSON.stringify({ version: 1, hooks: { sessionStart: start, Stop: [custom, ours] } }),
      { base: 'origin/main' },
    );
    expect(merged.changed).toBe(true);
    expect(JSON.parse(merged.json)).toEqual({
      version: 1,
      hooks: {
        sessionStart: start,
        Stop: [
          custom,
          { ...ours, command: 'qualor check --format claude-hook --base origin/main' },
        ],
      },
    });
  });

  it('keeps a timeout that a GitHub Copilot entry sets under its other name', () => {
    const ours = { type: 'command', command: 'qualor check --format claude-hook', timeout: 90 };
    const merged = mergeHookConfig(
      'copilot',
      JSON.stringify({ version: 1, hooks: { Stop: [ours] } }),
      { base: 'main' },
    );
    expect(JSON.parse(merged.json)).toEqual({
      version: 1,
      hooks: { Stop: [{ ...ours, command: 'qualor check --format claude-hook --base main' }] },
    });
  });

  it.each([
    ['codex', '{"hooks": []}', '.codex/hooks.json'],
    ['codex', '{"hooks": {"Stop": {}}}', '.codex/hooks.json'],
    ['copilot', '{"version": 2, "hooks": {}}', '.github/hooks/qualor.json'],
    ['copilot', '{"version": 1, "hooks": []}', '.github/hooks/qualor.json'],
    ['copilot', '{"version": 1, "hooks": {"Stop": {}}}', '.github/hooks/qualor.json'],
  ] as const)('names the %s file it cannot extend: %s', (agent, existing, file) => {
    let caught: unknown;
    try {
      mergeHookConfig(agent, existing);
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(CliError);
    expect((caught as CliError).exitCode).toBe(EXIT.USAGE);
    expect((caught as CliError).message).toContain(file);
  });

  it('throws CliError(EXIT.USAGE) on malformed JSON or invalid hook container types', () => {
    for (const bad of ['{broken', '', '[]', '"text"', '{"hooks": []}', '{"hooks": {"Stop": {}}}']) {
      let caught: unknown;
      try {
        mergeHookConfig('claude', bad);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(CliError);
      expect((caught as CliError).exitCode).toBe(EXIT.USAGE);
    }

    for (const badOh of ['{broken', '{"stop": "bad"}']) {
      let caught: unknown;
      try {
        mergeHookConfig('openhands', badOh);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(CliError);
      expect((caught as CliError).exitCode).toBe(EXIT.USAGE);
    }
  });

  it('rejects unsafe --base values that could inject shell commands or git flags', () => {
    for (const badBase of [
      '',
      '   ',
      '-evil',
      '--upload-pack=sh',
      'main;rm -rf /',
      'main&&whoami',
      'main|cat',
      '$(whoami)',
      '`id`',
      'main\necho hi',
      'main branch',
      'a..b',
    ]) {
      let caught: unknown;
      try {
        mergeHookConfig('claude', null, { base: badBase });
      } catch (err) {
        caught = err;
      }
      expect(caught, `expected CliError for ${JSON.stringify(badBase)}`).toBeInstanceOf(CliError);
      expect((caught as CliError).exitCode).toBe(EXIT.USAGE);
    }
  });
});

describe('runHookInit', () => {
  it('writes .claude/settings.json atomically and warms engines unless --offline', async () => {
    const dir = tmp();
    const discoverMock = vi.fn(async () => fakeEngines());
    const c1 = captureIO({ cwd: dir, env: {} });

    const code1 = await runHookInit({ agent: 'claude', offline: false }, c1.io, silentLogger, {
      discoverEngines: discoverMock,
    });
    expect(code1).toBe(EXIT.OK);
    expect(discoverMock).toHaveBeenCalledTimes(1);
    const settingsPath = path.join(dir, '.claude', 'settings.json');
    expect(existsSync(settingsPath)).toBe(true);
    expect(JSON.parse(readFileSync(settingsPath, 'utf8'))).toMatchObject({
      hooks: {
        Stop: [
          {
            hooks: [
              { type: 'command', command: 'qualor check --format claude-hook', timeout: 180 },
            ],
          },
        ],
      },
    });

    // Second run with --offline is idempotent and skips discoverEngines
    const c2 = captureIO({ cwd: dir, env: {} });
    const code2 = await runHookInit({ agent: 'claude', offline: true }, c2.io, silentLogger, {
      discoverEngines: discoverMock,
    });
    expect(code2).toBe(EXIT.OK);
    expect(discoverMock).toHaveBeenCalledTimes(1);
  });

  it('writes .openhands/hooks.json into --dir with --base and refuses corrupt existing config', async () => {
    const dir = tmp();
    const c1 = captureIO({ cwd: tmp(), env: {} });
    const code1 = await runHookInit(
      { agent: 'openhands', dir, base: 'main', offline: true },
      c1.io,
      silentLogger,
    );
    expect(code1).toBe(EXIT.OK);
    const hooksPath = path.join(dir, '.openhands', 'hooks.json');
    expect(JSON.parse(readFileSync(hooksPath, 'utf8'))).toEqual({
      stop: [
        {
          matcher: '*',
          hooks: [
            {
              type: 'command',
              command: 'qualor check --format openhands-hook --base main',
              timeout: 180,
            },
          ],
        },
      ],
    });

    const corruptDir = tmp();
    writeTree(corruptDir, { '.claude/settings.json': '{not json' });
    const corruptIo = captureIO({ cwd: corruptDir, env: {} });
    await expect(
      runHookInit({ agent: 'claude', offline: true }, corruptIo.io, silentLogger),
    ).rejects.toMatchObject({ exitCode: EXIT.USAGE });
    expect(readFileSync(path.join(corruptDir, '.claude', 'settings.json'), 'utf8')).toBe(
      '{not json',
    );

    if (process.platform !== 'win32') {
      chmodSync(hooksPath, 0o644);
    }
  });

  it('writes .codex/hooks.json and says that Codex needs the hook trusted', async () => {
    const dir = tmp();
    const first = captureIO({ cwd: dir, env: {} });
    await runHookInit({ agent: 'codex', offline: true }, first.io, silentLogger);
    const file = path.join(dir, '.codex', 'hooks.json');
    expect(readFileSync(file, 'utf8')).toBe(mergeHookConfig('codex', null).json);
    expect(first.stdout()).toBe(
      `Configured Qualor Codex Stop hook in ${file}\n` +
        'Open Codex in this repository, run /hooks and trust the hook. Codex skips it until then.\n',
    );

    const second = captureIO({ cwd: dir, env: {} });
    await runHookInit({ agent: 'codex', offline: true }, second.io, silentLogger);
    expect(second.stdout()).toBe(`Qualor Codex Stop hook is already configured in ${file}\n`);
  });

  it('writes .github/hooks/qualor.json and says what it adds to .claude/settings.json', async () => {
    const plain = tmp();
    const alone = captureIO({ cwd: plain, env: {} });
    await runHookInit({ agent: 'copilot', offline: true }, alone.io, silentLogger);
    const file = path.join(plain, '.github', 'hooks', 'qualor.json');
    expect(readFileSync(file, 'utf8')).toBe(mergeHookConfig('copilot', null).json);
    expect(alone.stdout()).toBe(`Configured Qualor GitHub Copilot Stop hook in ${file}\n`);

    const withClaude = tmp();
    writeTree(withClaude, { '.claude/settings.json': mergeHookConfig('claude', null).json });
    const both = captureIO({ cwd: withClaude, env: {} });
    await runHookInit({ agent: 'copilot', offline: true }, both.io, silentLogger);
    expect(both.stdout()).toContain(
      '\nCopilot CLI and VS Code already run the Qualor hook in .claude/settings.json. The new file adds the Copilot cloud agent.\n',
    );

    for (const settings of ['{not json', '{"hooks":{"Stop":[{"hooks":[]}]}}']) {
      const dir = tmp();
      writeTree(dir, { '.claude/settings.json': settings });
      const other = captureIO({ cwd: dir, env: {} });
      expect(await runHookInit({ agent: 'copilot', offline: true }, other.io, silentLogger)).toBe(
        EXIT.OK,
      );
      expect(other.stdout()).not.toContain('already run');
    }
  });

  it('forwards CA bundle loaded from QUALOR_CA_FILE when warming engines', async () => {
    const callerDir = tmp();
    const repoDir = tmp();
    writeTree(callerDir, { 'certs/proxy-ca.pem': TEST_CA_PEM });

    const discoverMock = vi.fn<typeof discoverEngines>(async () => fakeEngines());
    const cap = captureIO({
      cwd: callerDir,
      env: { QUALOR_CA_FILE: 'certs/proxy-ca.pem' },
    });

    const code = await runHookInit(
      { agent: 'claude', dir: repoDir, offline: false },
      cap.io,
      silentLogger,
      { discoverEngines: discoverMock },
    );

    expect(code).toBe(EXIT.OK);
    expect(discoverMock).toHaveBeenCalledTimes(1);
    const callArg = discoverMock.mock.calls[0]?.[0];
    expect(callArg?.ca).toBeDefined();
    expect(callArg?.ca).toContain(TEST_CA_PEM);
    expect(callArg!.ca!.length).toBeGreaterThan(1);
  });
});
