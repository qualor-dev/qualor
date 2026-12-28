import { ARCHITECTURE_ENGINE } from '@qualor/shared';
import { EXIT, type ExitCode } from '../errors';
import { GUARD_RULES } from '../guard/findings';
import { maskSecrets, prepareSecrets, redactLongText } from '../review/redact';
import type { CheckFinding, CheckResult } from './types';

export const MAX_HOOK_FINDINGS = 25;
export const MAX_HOOK_REASON_BYTES = 8 * 1024;

export type FormatSecretsInput =
  readonly string[] | { texts: readonly string[]; unknown?: boolean };

const GUARD_ACTION =
  'Do not skip tests, add suppression comments, or narrow analysis config to pass checks. Fix the underlying failure or leave it for a human to review.';

const ARCHITECTURE_ACTION =
  'Move the code to the layer it belongs to, or put an interface into a layer that is allowed and implement it in the other layer. Do not change the rules in qualor.yml to pass.';

const GITLEAKS_ACTION =
  'Remove the secret from source code, rotate or revoke it if exposed, and load credentials from environment variables or a secret store.';

const GUARD_STATIC_DESCRIPTIONS = new Map(
  GUARD_RULES.map((r) => [r.id, r.shortDescription ?? r.id]),
);

const SQL_ACTION =
  'Use parameterized queries or prepared statements instead of string concatenation or interpolation.';
const COMMAND_ACTION =
  'Avoid shell interpolation; pass arguments as an explicit array to safe process APIs and validate inputs.';
const XSS_ACTION =
  'Escape or sanitize untrusted data for the target output context instead of inserting raw HTML or script.';
const TRAVERSAL_ACTION =
  'Validate and normalize file paths against an allowed base directory before accessing the filesystem.';
const SSRF_ACTION =
  'Validate target URLs against an allowlist of schemes and hosts and block private or loopback network ranges.';

const CWE_ACTIONS: ReadonlyArray<readonly [number, string]> = [
  [89, SQL_ACTION],
  [78, COMMAND_ACTION],
  [79, XSS_ACTION],
  [22, TRAVERSAL_ACTION],
  [918, SSRF_ACTION],
  [798, 'Move credentials out of source code into environment variables or a secret store.'],
  [
    502,
    'Avoid deserializing untrusted input; use safe data formats such as JSON with schema validation.',
  ],
  [
    327,
    'Replace weak cryptographic algorithms with modern standards such as AES-GCM, SHA-256, or Argon2/bcrypt.',
  ],
  [
    328,
    'Replace weak hash algorithms with SHA-256 or a password hashing function such as Argon2 or bcrypt.',
  ],
  [
    94,
    'Avoid dynamic code evaluation on untrusted input; use safe declarative dispatch or parsers.',
  ],
  [
    95,
    'Avoid dynamic code evaluation on untrusted input; use safe declarative dispatch or parsers.',
  ],
];

const QUALITY_ACTIONS: Readonly<Record<CheckFinding['quality'], string>> = {
  security:
    'Eliminate the untrusted data flow or insecure API usage flagged by this rule and verify the fix.',
  reliability:
    'Handle the error, edge case, or invalid state explicitly so the code cannot fail silently or crash.',
  maintainability:
    'Refactor the flagged code to resolve the rule violation cleanly without adding suppression comments.',
};

interface SecretPolicy {
  masks: readonly string[];
  unknown: boolean;
}

function resolveSecretPolicy(secrets?: FormatSecretsInput): SecretPolicy {
  if (secrets === undefined) return { masks: [], unknown: false };
  if (Array.isArray(secrets)) return { masks: prepareSecrets(secrets), unknown: false };
  const structured = secrets as { texts: readonly string[]; unknown?: boolean };
  return {
    masks: prepareSecrets(structured.texts),
    unknown: structured.unknown === true,
  };
}

function redactTextValue(text: string, masks: readonly string[]): string {
  const masked = masks.length > 0 ? maskSecrets(text, masks).text : text;
  return redactLongText(masked).text;
}

function redactFinding(f: CheckFinding, policy: SecretPolicy): CheckFinding {
  const pathMasked =
    f.location === null
      ? f.location
      : { ...f.location, path: redactTextValue(f.location.path, policy.masks) };

  if (policy.unknown && f.engine === 'guard') {
    const staticMessage = GUARD_STATIC_DESCRIPTIONS.get(f.ruleId) ?? f.ruleId;
    return {
      ...f,
      location: pathMasked,
      message: staticMessage,
      action: GUARD_ACTION,
    };
  }

  return {
    ...f,
    location: pathMasked,
    message: redactTextValue(f.message, policy.masks),
    ...(f.action !== undefined && { action: redactTextValue(f.action, policy.masks) }),
  };
}

function remediationAction(f: CheckFinding): string {
  if (f.action !== undefined && f.action.trim() !== '') return f.action.trim();
  if (f.engine === 'guard') return GUARD_ACTION;
  if (f.engine === ARCHITECTURE_ENGINE) return ARCHITECTURE_ACTION;
  if (f.engine === 'gitleaks') return GITLEAKS_ACTION;
  for (const [cweId, hint] of CWE_ACTIONS) {
    if (f.cwe.includes(cweId)) return hint;
  }
  const key = f.ruleKey.toLowerCase();
  if (key.includes('sql')) return SQL_ACTION;
  if (key.includes('command') || key.includes('exec')) return COMMAND_ACTION;
  if (key.includes('xss')) return XSS_ACTION;
  if (key.includes('traversal')) return TRAVERSAL_ACTION;
  if (key.includes('ssrf')) return SSRF_ACTION;
  if (key.includes('secret') || key.includes('token') || key.includes('password')) {
    return GITLEAKS_ACTION;
  }
  return QUALITY_ACTIONS[f.quality];
}

function formatLocationLabel(f: CheckFinding): string {
  if (f.location === null) return '(repository)';
  return `${f.location.path}:${f.location.startLine}`;
}

function formatHookFindingBlock(index: number, f: CheckFinding): string {
  const lines = [
    `${index}. ${formatLocationLabel(f)} [${f.severity}] ${f.ruleKey}`,
    `   ${f.message}`,
    `   Action: ${remediationAction(f)}`,
  ];
  if (f.helpUri !== null && f.helpUri.trim() !== '') {
    lines.push(`   Docs: ${f.helpUri.trim()}`);
  }
  return lines.join('\n');
}

function truncateUtf8Bytes(text: string, maxBytes: number, suffix = '...'): string {
  if (maxBytes <= 0) return '';
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text;
  const suffixBytes = Buffer.byteLength(suffix, 'utf8');
  const includeSuffix = maxBytes > suffixBytes;
  const budget = includeSuffix ? maxBytes - suffixBytes : maxBytes;
  let out = '';
  let used = 0;
  for (const cp of text) {
    const cpBytes = Buffer.byteLength(cp, 'utf8');
    if (used + cpBytes > budget) break;
    out += cp;
    used += cpBytes;
  }
  return includeSuffix ? out + suffix : out;
}

function fitHookBlocks(header: string, blocks: readonly string[], totalCount: number): string {
  const trailerFor = (shown: number): string => {
    const remaining = totalCount - shown;
    if (remaining <= 0) return '';
    return `\n\n... and ${remaining} more blocking ${remaining === 1 ? 'issue' : 'issues'}`;
  };

  let body = header;
  let shown = 0;
  for (let i = 0; i < blocks.length; i++) {
    const candidate = `${body}\n\n${blocks[i]}`;
    if (Buffer.byteLength(candidate + trailerFor(i + 1), 'utf8') <= MAX_HOOK_REASON_BYTES) {
      body = candidate;
      shown = i + 1;
      continue;
    }
    if (shown === 0) {
      const prefix = `${header}\n\n`;
      const room = Math.max(
        0,
        MAX_HOOK_REASON_BYTES - Buffer.byteLength(prefix + trailerFor(1), 'utf8'),
      );
      const fitted = truncateUtf8Bytes(blocks[0] ?? '', room, '...');
      body = fitted.length > 0 ? prefix + fitted : header;
      shown = 1;
    }
    break;
  }
  return body + trailerFor(shown);
}

function appendHookWarnings(out: string, warnings: readonly string[]): string {
  if (warnings.length === 0) return out;
  const warnHeader = '\n\nWarnings:';
  if (Buffer.byteLength(out + warnHeader, 'utf8') > MAX_HOOK_REASON_BYTES) return out;
  let withWarnings = out + warnHeader;
  let addedWarning = false;
  for (const w of warnings) {
    const line = `\n- ${w}`;
    if (Buffer.byteLength(withWarnings + line, 'utf8') > MAX_HOOK_REASON_BYTES) break;
    withWarnings += line;
    addedWarning = true;
  }
  return addedWarning ? withWarnings : out;
}

export function formatHookReason(
  blocking: readonly CheckFinding[],
  opts?: { warnings?: readonly string[]; secrets?: FormatSecretsInput },
): string {
  if (blocking.length === 0) return '';
  const policy = resolveSecretPolicy(opts?.secrets);
  const redacted = blocking.map((f) => redactFinding(f, policy));
  const noun = redacted.length === 1 ? 'issue' : 'issues';
  const pronoun = redacted.length === 1 ? 'it' : 'them';
  const header = `Qualor check found ${redacted.length} blocking ${noun} in your changes. Fix ${pronoun} before finishing:`;

  const blocks = redacted
    .slice(0, MAX_HOOK_FINDINGS)
    .map((f, idx) => formatHookFindingBlock(idx + 1, f));
  const body = fitHookBlocks(header, blocks, redacted.length);
  const warnings = (opts?.warnings ?? [])
    .map((w) => redactTextValue(w, policy.masks).trim())
    .filter((w) => w !== '');
  return truncateUtf8Bytes(appendHookWarnings(body, warnings), MAX_HOOK_REASON_BYTES);
}

export function formatClaudeHookOutput(o: {
  action: 'allow' | 'block';
  reason?: string;
  systemMessage?: string;
}): string {
  if (o.action === 'block') {
    return JSON.stringify({ decision: 'block', reason: o.reason ?? '' });
  }
  if (o.systemMessage !== undefined && o.systemMessage !== '') {
    return JSON.stringify({ systemMessage: o.systemMessage });
  }
  return '';
}

export function formatOpenhandsHookOutput(o: {
  action: 'allow' | 'block';
  reason?: string;
  warning?: string;
  systemMessage?: string;
}): { stdout: string; stderr: string; exitCode: ExitCode } {
  if (o.action === 'block') {
    return {
      stdout: JSON.stringify({ decision: 'deny', reason: o.reason ?? '' }),
      stderr: '',
      // OpenHands stop hooks treat exit code 2 as a blocking denial.
      exitCode: 2,
    };
  }
  const notice = o.warning ?? o.systemMessage;
  return {
    stdout: '',
    stderr: notice !== undefined && notice !== '' ? `${notice}\n` : '',
    exitCode: EXIT.OK,
  };
}

function redactCheckResult(result: CheckResult, policy: SecretPolicy): CheckResult {
  return {
    ...result,
    blocking: result.blocking.map((f) => redactFinding(f, policy)),
    warnings: result.warnings.map((f) => redactFinding(f, policy)),
    skipped: result.skipped.map((s) => ({
      ...s,
      reason: redactTextValue(s.reason, policy.masks),
    })),
    notices: result.notices.map((n) => redactTextValue(n, policy.masks)),
    connected: {
      ...result.connected,
      warning:
        result.connected.warning === null
          ? null
          : redactTextValue(result.connected.warning, policy.masks),
    },
  };
}

function appendBulletSection(lines: string[], title: string, items: readonly string[]): void {
  if (items.length === 0) return;
  lines.push('', title);
  for (const item of items) lines.push(item);
}

export function formatText(result: CheckResult, opts?: { secrets?: FormatSecretsInput }): string {
  const policy = resolveSecretPolicy(opts?.secrets);
  const r = redactCheckResult(result, policy);
  const filesLabel = `${r.changedFiles} changed ${r.changedFiles === 1 ? 'file' : 'files'}`;
  const lines: string[] = [];

  if (r.blocking.length === 0 && r.warnings.length === 0) {
    lines.push(`Qualor check: clean (${filesLabel}, ${r.totalMs} ms)`);
  } else {
    const warnWord = r.warnings.length === 1 ? 'warning' : 'warnings';
    lines.push(
      `Qualor check: ${r.blocking.length} blocking, ${r.warnings.length} ${warnWord} (${filesLabel}, ${r.totalMs} ms)`,
    );
  }

  if (r.connected.enabled) {
    lines.push(
      `Connected: ${r.connected.projectKey ?? '(unbound)'} @ ${r.connected.serverUrl ?? ''} (branch: ${r.connected.branchName ?? 'none'}, suppressed: ${r.connected.suppressedCount})`,
    );
  }
  if (r.connected.warning !== null && r.connected.warning !== '') {
    lines.push(`Connected warning: ${r.connected.warning}`);
  }
  if (r.truncatedCount > 0) {
    lines.push(`Notice: ${r.truncatedCount} changed file(s) omitted (file limit reached).`);
  }

  appendBulletSection(
    lines,
    'Blocking issues:',
    r.blocking.map((f, idx) => formatHookFindingBlock(idx + 1, f)),
  );
  appendBulletSection(
    lines,
    'Warnings:',
    r.warnings.map(
      (f, idx) =>
        `${idx + 1}. ${formatLocationLabel(f)} [${f.severity}] ${f.ruleKey} (${f.kind}) — ${f.message}`,
    ),
  );
  appendBulletSection(
    lines,
    'Skipped engines:',
    r.skipped.map((s) => `- ${s.engine}: ${s.reason}`),
  );
  appendBulletSection(
    lines,
    'Notices:',
    r.notices.map((n) => `- ${n}`),
  );

  return `${lines.join('\n')}\n`;
}

export function formatJson(result: CheckResult, opts?: { secrets?: FormatSecretsInput }): string {
  const policy = resolveSecretPolicy(opts?.secrets);
  const redacted = redactCheckResult(result, policy);
  return `${JSON.stringify(
    {
      status: redacted.blocking.length === 0 ? 'passed' : 'failed',
      ...redacted,
    },
    null,
    2,
  )}\n`;
}
