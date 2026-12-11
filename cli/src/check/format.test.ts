import { REDACTED } from '@qualor/shared';
import { describe, expect, it } from 'vitest';
import { EXIT } from '../errors';
import { prepareSecrets } from '../review/redact';
import {
  formatClaudeHookOutput,
  formatHookReason,
  formatJson,
  formatOpenhandsHookOutput,
  formatText,
  MAX_HOOK_FINDINGS,
  MAX_HOOK_REASON_BYTES,
} from './format';
import type { CheckFinding, CheckResult } from './types';

function makeFinding(over: Partial<CheckFinding> = {}): CheckFinding {
  return {
    engine: 'qualor',
    ruleId: 'js/sql-injection',
    ruleKey: 'qualor:js/sql-injection',
    message: 'Untrusted input flows into a raw SQL query.',
    severity: 'high',
    kind: 'issue',
    quality: 'security',
    scope: 'all',
    fileKind: 'main',
    fileLanguage: 'typescript',
    location: { path: 'src/api/orders.ts', startLine: 42 },
    lineHash: '1'.repeat(32),
    contextHash: '2'.repeat(32),
    fingerprint: 'f'.repeat(64),
    helpUri: 'https://qualor.dev/rules/js/sql-injection',
    cwe: [89],
    ...over,
  };
}

function makeResult(over: Partial<CheckResult> = {}): CheckResult {
  return {
    root: '/workspace/app',
    baseRevision: 'a'.repeat(40),
    changedFiles: 2,
    truncatedCount: 0,
    blocking: [],
    warnings: [],
    skipped: [],
    notices: [],
    connected: {
      enabled: false,
      serverUrl: null,
      projectKey: null,
      branchName: null,
      suppressedCount: 0,
      warning: null,
    },
    timingsMs: { qualor: 42 },
    totalMs: 65,
    ...over,
  };
}

describe('formatHookReason', () => {
  it('formats security/quality findings with location, severity, ruleKey, message, Action, and Docs when present', () => {
    const withDocs = makeFinding({
      action: 'Use parameterized query placeholders instead of string interpolation.',
    });
    const withoutDocs = makeFinding({
      engine: 'ruff',
      ruleId: 'S608',
      ruleKey: 'ruff:S608',
      message: 'Possible SQL injection vector through string-based query construction.',
      severity: 'medium',
      quality: 'security',
      location: { path: 'app/db.py', startLine: 19 },
      helpUri: null,
      cwe: [89],
    });

    const out = formatHookReason([withDocs, withoutDocs]);
    expect(out).toContain('Qualor check found 2 blocking issues');
    expect(out).toContain('1. src/api/orders.ts:42 [high] qualor:js/sql-injection');
    expect(out).toContain('Untrusted input flows into a raw SQL query.');
    expect(out).toContain(
      'Action: Use parameterized query placeholders instead of string interpolation.',
    );
    expect(out).toContain('Docs: https://qualor.dev/rules/js/sql-injection');

    expect(out).toContain('2. app/db.py:19 [medium] ruff:S608');
    expect(out).toContain('Action: ');
    expect(out.split('Docs:')).toHaveLength(2);
  });

  it('formats guard findings with explicit non-circumvention instructions and handles unlocated findings', () => {
    const guardFinding = makeFinding({
      engine: 'guard',
      ruleId: 'test-skipped',
      ruleKey: 'guard:test-skipped',
      message: 'Test "rejects negative totals" was skipped (.skip added).',
      severity: 'medium',
      quality: 'maintainability',
      location: { path: 'src/api/orders.test.ts', startLine: 18 },
      helpUri: null,
      cwe: [],
    });
    const unlocatedGuard = makeFinding({
      engine: 'guard',
      ruleId: 'analysis-config-changed',
      ruleKey: 'guard:analysis-config-changed',
      message: 'qualor.yml excludes files from analysis.',
      severity: 'medium',
      quality: 'maintainability',
      location: null,
      helpUri: null,
      cwe: [],
    });

    const out = formatHookReason([guardFinding, unlocatedGuard]);
    expect(out).toContain('1. src/api/orders.test.ts:18 [medium] guard:test-skipped');
    expect(out).toContain(
      'Do not skip tests, add suppression comments, or narrow analysis config to pass checks.',
    );
    expect(out).toContain('2. (repository) [medium] guard:analysis-config-changed');
  });

  it('truncates past MAX_HOOK_FINDINGS (25) with summary count and caps output at MAX_HOOK_REASON_BYTES (8 KiB) without splitting UTF-8 characters', () => {
    expect(MAX_HOOK_FINDINGS).toBe(25);
    const many = Array.from({ length: MAX_HOOK_FINDINGS + 5 }, (_, i) =>
      makeFinding({
        ruleId: `js/rule-${i + 1}`,
        ruleKey: `qualor:js/rule-${i + 1}`,
        location: { path: `src/file-${i + 1}.ts`, startLine: i + 1 },
        helpUri: null,
      }),
    );

    const outMany = formatHookReason(many);
    expect(outMany).toContain('25. src/file-25.ts:25');
    expect(outMany).not.toContain('26. src/file-26.ts:26');
    expect(outMany).toContain('... and 5 more blocking issues');
    expect(Buffer.byteLength(outMany, 'utf8')).toBeLessThanOrEqual(MAX_HOOK_REASON_BYTES);

    // Multi-byte UTF-8 stress test (4-byte emoji + 2-byte Cyrillic) exceeding 8 KiB
    const multiByteHeavy = Array.from({ length: 12 }, (_, i) =>
      makeFinding({
        ruleId: `js/unicode-${i + 1}`,
        ruleKey: `qualor:js/unicode-${i + 1}`,
        message: `${'😀тест'.repeat(180)}`,
        location: { path: `src/u-${i + 1}.ts`, startLine: i + 1 },
        helpUri: null,
      }),
    );
    const outUtf8 = formatHookReason(multiByteHeavy);
    expect(Buffer.byteLength(outUtf8, 'utf8')).toBeLessThanOrEqual(MAX_HOOK_REASON_BYTES);
    expect(Buffer.from(outUtf8, 'utf8').toString('utf8')).toBe(outUtf8);
    expect(outUtf8).not.toContain('\uFFFD');
    expect(outUtf8).toMatch(/\.\.\. and \d+ more blocking issues?$/);

    // Even a single oversized multi-byte finding stays <= 8 KiB without splitting surrogate pairs
    const singleHuge = makeFinding({
      message: '😀'.repeat(3_000),
      helpUri: null,
    });
    const outSingle = formatHookReason([singleHuge]);
    expect(Buffer.byteLength(outSingle, 'utf8')).toBeLessThanOrEqual(MAX_HOOK_REASON_BYTES);
    expect(Buffer.from(outSingle, 'utf8').toString('utf8')).toBe(outSingle);
    expect(outSingle).not.toContain('\uFFFD');
  });

  it('masks raw secrets using prepared/structured secrets and fails closed on guard messages when secrets.unknown is true', () => {
    const customSecret = ['super', '-secret-', 'value-9876'].join('');
    const ghToken = ['gh', 'p_', 'a1B2'.repeat(9)].join('');

    const finding = makeFinding({
      message: `Leaked ${customSecret} and ${ghToken}`,
      action: `Remove ${customSecret} from source`,
      helpUri: null,
    });

    const redactedWithStruct = formatHookReason([finding], {
      secrets: { texts: [customSecret], unknown: false },
      warnings: [`Note about ${customSecret}`],
    });
    expect(redactedWithStruct).not.toContain(customSecret);
    expect(redactedWithStruct).not.toContain(ghToken);
    expect(redactedWithStruct).toContain(REDACTED);

    const redactedWithPrepared = formatHookReason([finding], {
      secrets: prepareSecrets([customSecret]),
    });
    expect(redactedWithPrepared).not.toContain(customSecret);
    expect(redactedWithPrepared).not.toContain(ghToken);

    const guardRaw = makeFinding({
      engine: 'guard',
      ruleId: 'suppression-added',
      ruleKey: 'guard:suppression-added',
      message: `Added suppression on line with ${customSecret}`,
      helpUri: null,
      cwe: [],
    });
    const failClosedOut = formatHookReason([guardRaw], {
      secrets: { texts: [], unknown: true },
    });
    expect(failClosedOut).not.toContain(customSecret);
    expect(failClosedOut).toContain('guard:suppression-added');
    expect(failClosedOut).toContain('A comment, annotation, attribute or marker');
  });
});

describe('formatClaudeHookOutput', () => {
  it('emits decision block JSON, systemMessage JSON, or empty string', () => {
    expect(
      JSON.parse(formatClaudeHookOutput({ action: 'block', reason: 'Fix SQL injection' })),
    ).toEqual({
      decision: 'block',
      reason: 'Fix SQL injection',
    });

    expect(
      JSON.parse(
        formatClaudeHookOutput({
          action: 'allow',
          systemMessage: 'Qualor check stopped blocking after 2 attempt(s) (max_retries).',
        }),
      ),
    ).toEqual({
      systemMessage: 'Qualor check stopped blocking after 2 attempt(s) (max_retries).',
    });

    expect(formatClaudeHookOutput({ action: 'allow' })).toBe('');
    expect(formatClaudeHookOutput({ action: 'allow', systemMessage: '' })).toBe('');
  });
});

describe('formatOpenhandsHookOutput', () => {
  it('emits decision deny + exitCode 2 when blocking, and exitCode 0 when allowing', () => {
    const blocked = formatOpenhandsHookOutput({ action: 'block', reason: 'Fix guard issue' });
    expect(blocked.exitCode).toBe(2);
    expect(blocked.stderr).toBe('');
    expect(JSON.parse(blocked.stdout)).toEqual({
      decision: 'deny',
      reason: 'Fix guard issue',
    });

    expect(formatOpenhandsHookOutput({ action: 'allow' })).toEqual({
      stdout: '',
      stderr: '',
      exitCode: EXIT.OK,
    });

    expect(
      formatOpenhandsHookOutput({
        action: 'allow',
        warning: 'Qualor check stopped blocking after 2 attempt(s) (max_retries).',
      }),
    ).toEqual({
      stdout: '',
      stderr: 'Qualor check stopped blocking after 2 attempt(s) (max_retries).\n',
      exitCode: EXIT.OK,
    });
  });
});

describe('formatText and formatJson', () => {
  it('formats human-readable text and stable machine JSON with secret masking', () => {
    const secretVal = ['top', '-secret-', 'credential12'].join('');
    const result = makeResult({
      blocking: [makeFinding({ message: `Found ${secretVal}` })],
      warnings: [
        makeFinding({
          kind: 'hotspot',
          ruleKey: 'qualor:js/regex',
          severity: 'low',
          message: 'Review regex complexity',
          location: { path: 'src/util.ts', startLine: 7 },
        }),
      ],
      skipped: [{ engine: 'pmd', reason: 'Java toolchain not found' }],
      notices: [`Checked with ${secretVal}`],
    });

    const text = formatText(result, { secrets: { texts: [secretVal], unknown: false } });
    expect(text).toContain('1 blocking');
    expect(text).toContain('src/api/orders.ts:42 [high] qualor:js/sql-injection');
    expect(text).toContain('src/util.ts:7 [low] qualor:js/regex');
    expect(text).toContain('pmd: Java toolchain not found');
    expect(text).not.toContain(secretVal);
    expect(text).toContain(REDACTED);

    const cleanText = formatText(makeResult({ changedFiles: 0, blocking: [], warnings: [] }));
    expect(cleanText).toContain('clean');

    const jsonText = formatJson(result, { secrets: { texts: [secretVal], unknown: false } });
    expect(jsonText).not.toContain(secretVal);
    const parsed = JSON.parse(jsonText) as CheckResult & { status: string };
    expect(parsed.status).toBe('failed');
    expect(parsed.blocking).toHaveLength(1);
    expect(parsed.warnings).toHaveLength(1);
    expect(parsed.timingsMs).toEqual({ qualor: 42 });
  });

  it('scrubs token-shaped filenames via redactLongText even when policy.masks is empty', () => {
    const ghToken = ['gh', 'p_', 'a1B2'.repeat(9)].join('');
    const finding = makeFinding({
      location: { path: `keys/${ghToken}/config.ts`, startLine: 3 },
      message: 'Hardcoded configuration path',
      helpUri: null,
    });

    const hookReason = formatHookReason([finding]);
    expect(hookReason).not.toContain(ghToken);
    expect(hookReason).toContain(REDACTED);

    const textOut = formatText(makeResult({ blocking: [finding] }));
    expect(textOut).not.toContain(ghToken);
    expect(textOut).toContain(REDACTED);

    const jsonOut = formatJson(makeResult({ blocking: [finding] }));
    expect(jsonOut).not.toContain(ghToken);
    expect(jsonOut).toContain(REDACTED);
  });
});
