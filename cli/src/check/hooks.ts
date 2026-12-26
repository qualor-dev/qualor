import { createHash, randomUUID } from 'node:crypto';
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  type Stats,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { compareCodeUnits } from '@qualor/shared';
import { refNameProblem } from '../args';
import { CliError, EXIT, type ExitCode } from '../errors';
import { VERSION } from '../index';
import type { CliIO } from '../io';
import type { Logger } from '../log';
import { trustedDownloadCa } from './download-ca';
import { discoverEngines } from './engines';
import type { CheckFinding, HookAgent, HookInitFlags, HookStdin, LoopState } from './types';

const SESSIONLESS_TTL_MS = 15 * 60 * 1000;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const STATE_PRUNE_AGE_MS = 24 * 60 * 60 * 1000;
const STALE_TMP_AGE_MS = 60 * 60 * 1000;
const MAX_STATE_BYTES = 4 * 1024;
const HOOK_TIMEOUT_SECONDS = 180;
/** Longer than the longest check: a 300 s `--timeout` after a 120 s engine download. */
const LOCK_MAX_AGE_MS = 480_000;
/** How long a lock without readable content may still be on its way to the disk. */
const LOCK_WRITE_MS = 5_000;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const SAFE_BASE_REF = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$/;

export interface HookInitDeps {
  discoverEngines?: typeof discoverEngines;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function canonicalRoot(dir: string): string {
  const abs = path.resolve(dir);
  try {
    return realpathSync.native(abs);
  } catch {
    return abs;
  }
}

function removeFileQuietly(filePath: string): void {
  try {
    rmSync(filePath, { force: true });
  } catch {
    // Best-effort cleanup of hook state or temp files.
  }
}

function writeFileAtomically(filePath: string, content: string, mode: number): void {
  const dir = path.dirname(filePath);
  mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `.${path.basename(filePath)}.${process.pid}.${randomUUID()}.tmp`);
  try {
    writeFileSync(tmpPath, content, { encoding: 'utf8', mode, flag: 'wx' });
    chmodSync(tmpPath, mode);
    renameSync(tmpPath, filePath);
  } finally {
    removeFileQuietly(tmpPath);
  }
}

export function parseHookStdin(raw: string): HookStdin {
  if (raw.trim() === '') return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {};
  }
  if (!isPlainObject(parsed)) return {};
  const out: HookStdin = {};
  if (typeof parsed['session_id'] === 'string' && parsed['session_id'].trim() !== '') {
    out.session_id = parsed['session_id'];
  }
  if (typeof parsed['cwd'] === 'string' && parsed['cwd'].trim() !== '') {
    out.cwd = parsed['cwd'];
  }
  if (typeof parsed['stop_hook_active'] === 'boolean') {
    out.stop_hook_active = parsed['stop_hook_active'];
  }
  if (typeof parsed['stop_reason'] === 'string') out.stop_reason = parsed['stop_reason'];
  if (typeof parsed['timestamp'] === 'string') out.timestamp = parsed['timestamp'];
  out.stop = sha256Hex(raw);
  return out;
}

export function blockingFingerprintHash(blocking: readonly CheckFinding[]): string {
  const entries = blocking
    .map((f) => `${f.ruleKey}\u0000${f.location?.path ?? ''}\u0000${f.fingerprint}`)
    .sort(compareCodeUnits);
  return sha256Hex(entries.join('\u0001'));
}

function readLoopState(stateFile: string, nowMs: number, ttlMs: number): LoopState | null {
  let stat;
  try {
    stat = lstatSync(stateFile);
  } catch {
    return null;
  }
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > MAX_STATE_BYTES) {
    removeFileQuietly(stateFile);
    return null;
  }
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(stateFile, 'utf8'));
  } catch {
    removeFileQuietly(stateFile);
    return null;
  }
  if (!isPlainObject(raw)) {
    removeFileQuietly(stateFile);
    return null;
  }
  const attempts = raw['attempts'];
  const lastFingerprintHash = raw['lastFingerprintHash'];
  const updatedAt = raw['updatedAt'];
  if (
    typeof attempts !== 'number' ||
    !Number.isInteger(attempts) ||
    attempts < 0 ||
    typeof lastFingerprintHash !== 'string' ||
    !SHA256_HEX.test(lastFingerprintHash) ||
    typeof updatedAt !== 'number' ||
    !Number.isFinite(updatedAt)
  ) {
    removeFileQuietly(stateFile);
    return null;
  }
  if (nowMs - updatedAt > ttlMs) {
    removeFileQuietly(stateFile);
    return null;
  }
  return {
    attempts,
    lastFingerprintHash,
    updatedAt,
    ...(typeof raw['stop'] === 'string' && { stop: raw['stop'] }),
    ...(raw['released'] === true && { released: true }),
  };
}

function isStaleStateJson(full: string, nowMs: number): boolean {
  try {
    const parsed = JSON.parse(readFileSync(full, 'utf8')) as unknown;
    return (
      isPlainObject(parsed) &&
      typeof parsed['updatedAt'] === 'number' &&
      Number.isFinite(parsed['updatedAt']) &&
      nowMs - parsed['updatedAt'] > STATE_PRUNE_AGE_MS
    );
  } catch {
    return false;
  }
}

function shouldPruneStateEntry(
  name: string,
  full: string,
  stat: Stats,
  wallNow: number,
  nowMs: number,
  explicitNow: boolean,
): boolean {
  if (!stat.isFile() || stat.isSymbolicLink()) return false;
  if (name.endsWith('.tmp')) {
    return wallNow - stat.mtimeMs > STALE_TMP_AGE_MS || nowMs - stat.mtimeMs > STALE_TMP_AGE_MS;
  }
  if (!name.endsWith('.json') && !name.endsWith('.lock')) return false;
  if (wallNow - stat.mtimeMs > STATE_PRUNE_AGE_MS || nowMs - stat.mtimeMs > STATE_PRUNE_AGE_MS) {
    return true;
  }
  return explicitNow && stat.size <= MAX_STATE_BYTES && isStaleStateJson(full, nowMs);
}

function pruneOldStateFiles(
  stateDir: string,
  currentStateFile: string,
  nowMs: number,
  explicitNow: boolean,
): void {
  let entries: string[];
  try {
    entries = readdirSync(stateDir);
  } catch {
    return;
  }
  const wallNow = Date.now();
  for (const name of entries) {
    const full = path.join(stateDir, name);
    if (full === currentStateFile) continue;
    let stat: Stats;
    try {
      stat = lstatSync(full);
    } catch {
      continue;
    }
    if (shouldPruneStateEntry(name, full, stat, wallNow, nowMs, explicitNow)) {
      removeFileQuietly(full);
    }
  }
}

function defaultHookStateDir(): string {
  const uidSuffix = typeof process.getuid === 'function' ? `-${process.getuid()}` : '';
  return path.join(os.tmpdir(), `qualor-check-state${uidSuffix}`);
}

function isSafeStateDir(stat: Stats): boolean {
  if (stat.isSymbolicLink() || !stat.isDirectory()) return false;
  return typeof process.getuid !== 'function' || stat.uid === process.getuid();
}

function prepareStateDir(stateDir: string, create: boolean): boolean {
  let stat: Stats | null = null;
  try {
    stat = lstatSync(stateDir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw new Error(
        `cannot inspect hook state directory ${stateDir}: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
  }
  if (stat !== null) {
    if (!isSafeStateDir(stat)) {
      throw new Error(`refusing unsafe hook state directory: ${stateDir}`);
    }
    return true;
  }
  if (!create) return false;
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const createdStat = lstatSync(stateDir);
  if (!isSafeStateDir(createdStat)) {
    throw new Error(`refusing unsafe hook state directory: ${stateDir}`);
  }
  return true;
}

function cleanupLoopState(
  stateDir: string,
  stateFile: string,
  nowMs: number,
  explicitNow: boolean,
): void {
  if (!prepareStateDir(stateDir, false)) return;
  removeFileQuietly(stateFile);
  pruneOldStateFiles(stateDir, stateFile, nowMs, explicitNow);
}

export type LoopStopReason =
  'clean' | 'duplicate' | 'max_retries' | 'no_progress' | 'released' | 'warn_only';

/** The session the agent named; an empty name is none. */
function sessionOf(stdin: HookStdin): string | undefined {
  return stdin.session_id?.trim() === '' ? undefined : stdin.session_id;
}

/** The path, without extension, of what one session keeps for one repository and scope. */
function hookStateBase(
  stateDir: string,
  root: string,
  sessionId: string | undefined,
  scope: string | undefined,
): string {
  const parts = [
    ...(sessionId !== undefined ? [sessionId] : []),
    canonicalRoot(root),
    ...(scope !== undefined ? [scope] : []),
  ];
  return path.join(stateDir, sha256Hex(parts.join('\u0000')));
}

/**
 * Whether another copy of the hook already answered this very stop. Without a timestamp in it, the
 * input of a later stop can be the same: an agent that repeats its last message. That stop starts
 * after the answer, while agents that send no timestamp start all copies at once.
 */
function isAnswered(state: LoopState, stdin: HookStdin, startedAt: number): boolean {
  if (stdin.stop === undefined || state.stop !== stdin.stop) return false;
  return stdin.timestamp !== undefined || startedAt < state.updatedAt;
}

/**
 * Why a `claude-hook` run must not block: another copy of the hook already answered this stop, or
 * Qualor released the agent earlier in this turn.
 */
function allowReason(
  state: LoopState | null,
  stdin: HookStdin,
  fingerprintHash: string,
  startedAt: number,
): 'duplicate' | 'released' | null {
  if (state === null) return null;
  if (state.lastFingerprintHash === fingerprintHash && isAnswered(state, stdin, startedAt)) {
    return 'duplicate';
  }
  return stdin.stop_hook_active === true && state.released === true ? 'released' : null;
}

/** Why the hook blocks nothing at all: no findings, or it only warns. */
function passReason(
  blocking: readonly CheckFinding[],
  maxRetries: number,
): 'clean' | 'warn_only' | null {
  if (blocking.length === 0) return 'clean';
  return maxRetries <= 0 ? 'warn_only' : null;
}

/** Why the agent gets no further attempt: the same findings again, or all its attempts are used. */
function giveUpReason(
  previous: LoopState | null,
  fingerprintHash: string,
  maxRetries: number,
): 'no_progress' | 'max_retries' | null {
  if (previous === null) return null;
  if (previous.lastFingerprintHash === fingerprintHash) return 'no_progress';
  return previous.attempts >= maxRetries ? 'max_retries' : null;
}

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/** Whether another live check of the same stop holds the lock. */
function isLockHeld(
  lockFile: string,
  stop: string | undefined,
  now: number,
  isAlive: (pid: number) => boolean,
): boolean {
  let stat: Stats;
  try {
    stat = lstatSync(lockFile);
  } catch {
    return false;
  }
  if (!stat.isFile() || stat.size > MAX_STATE_BYTES) return false;
  try {
    const raw = JSON.parse(readFileSync(lockFile, 'utf8')) as Record<string, unknown>;
    const { pid, at } = raw;
    if (typeof pid === 'number' && Number.isInteger(pid) && pid > 0 && typeof at === 'number') {
      return raw['stop'] === stop && now - at <= LOCK_MAX_AGE_MS && isAlive(pid);
    }
  } catch {
    // Its owner may be writing it this very moment, see below.
  }
  return Date.now() - stat.mtimeMs < LOCK_WRITE_MS;
}

function createLock(lockFile: string, content: string): boolean {
  try {
    writeFileSync(lockFile, content, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') return false;
    throw err;
  }
}

/**
 * Takes one agent stop for this process: agents run all their Stop hooks at once, and two Qualor
 * hooks would analyse the same change twice. `null` means another live check has it. A check of an
 * earlier stop that outlived its hook does not count. A run without a session, or one that cannot
 * write the lock, is never refused.
 */
export function claimStop(o: {
  root: string;
  stdin: HookStdin;
  scope?: string;
  stateDir?: string;
  now?: () => number;
  isAlive?: (pid: number) => boolean;
}): { release: () => void } | null {
  const unclaimed = { release: () => {} };
  const sessionId = sessionOf(o.stdin);
  if (sessionId === undefined) return unclaimed;
  const now = (o.now ?? (() => Date.now()))();
  const isAlive = o.isAlive ?? isProcessAlive;
  const stateDir = o.stateDir ?? defaultHookStateDir();
  const lockFile = `${hookStateBase(stateDir, o.root, sessionId, o.scope)}.lock`;
  const content = JSON.stringify({
    pid: process.pid,
    at: now,
    stop: o.stdin.stop,
    id: randomUUID(),
  });
  try {
    prepareStateDir(stateDir, true);
    if (!createLock(lockFile, content)) {
      if (isLockHeld(lockFile, o.stdin.stop, now, isAlive)) return null;
      removeFileQuietly(lockFile);
      if (!createLock(lockFile, content)) {
        // Another copy was quicker, or the dead lock cannot be removed.
        return isLockHeld(lockFile, o.stdin.stop, now, isAlive) ? null : unclaimed;
      }
    }
  } catch {
    return unclaimed;
  }
  return {
    release: () => {
      try {
        if (readFileSync(lockFile, 'utf8') === content) removeFileQuietly(lockFile);
      } catch {
        // The lock is gone, or another run holds it now.
      }
    },
  };
}

/** What one hook remembers of its earlier runs in this session, and the time of this run. */
function loopStore(o: {
  root: string;
  stdin: HookStdin;
  scope?: string;
  stateDir?: string;
  now?: () => number;
}) {
  const explicitNow = o.now !== undefined;
  const nowMs = (o.now ?? (() => Date.now()))();
  const dir = o.stateDir ?? defaultHookStateDir();
  const sessionId = sessionOf(o.stdin);
  const file = `${hookStateBase(dir, o.root, sessionId, o.scope)}.json`;
  const ttlMs = sessionId !== undefined ? SESSION_TTL_MS : SESSIONLESS_TTL_MS;
  return {
    nowMs,
    read: () => (prepareStateDir(dir, false) ? readLoopState(file, nowMs, ttlMs) : null),
    write: (state: LoopState) => {
      prepareStateDir(dir, true);
      writeFileAtomically(file, JSON.stringify(state), 0o600);
    },
    remove: () => removeFileQuietly(file),
    clean: () => cleanupLoopState(dir, file, nowMs, explicitNow),
    prune: () => pruneOldStateFiles(dir, file, nowMs, explicitNow),
  };
}

export function evaluateLoopBreaker(o: {
  format: 'claude-hook' | 'openhands-hook';
  root: string;
  stdin: HookStdin;
  blocking: readonly CheckFinding[];
  maxRetries: number;
  /** When this run began, in epoch milliseconds. */
  startedAt?: number;
  /** The hook's flags: hooks that differ in them each keep a counter of their own. */
  scope?: string;
  stateDir?: string;
  now?: () => number;
}): {
  action: 'allow' | 'block';
  attempts: number;
  stopReason?: LoopStopReason;
} {
  const store = loopStore(o);
  const passes = passReason(o.blocking, o.maxRetries);
  if (passes !== null) {
    store.clean();
    return { action: 'allow', attempts: 0, stopReason: passes };
  }

  const state = store.read();
  const isClaude = o.format === 'claude-hook';
  const seen = {
    lastFingerprintHash: blockingFingerprintHash(o.blocking),
    updatedAt: store.nowMs,
    ...(isClaude && o.stdin.stop !== undefined && { stop: o.stdin.stop }),
  };

  if (isClaude && state !== null) {
    const startedAt = o.startedAt ?? store.nowMs;
    const reason = allowReason(state, o.stdin, seen.lastFingerprintHash, startedAt);
    // The person hears about these findings now, and a second copy of the hook stays silent.
    if (reason === 'released') store.write({ ...state, ...seen });
    if (reason !== null) return { action: 'allow', attempts: state.attempts, stopReason: reason };
  }

  const previous = isClaude && o.stdin.stop_hook_active !== true ? null : state;
  const stopReason = giveUpReason(previous, seen.lastFingerprintHash, o.maxRetries);
  if (previous !== null && stopReason !== null) {
    if (isClaude) store.write({ ...seen, attempts: previous.attempts, released: true });
    else store.remove();
    store.prune();
    return { action: 'allow', attempts: previous.attempts, stopReason };
  }

  const attempts = (previous?.attempts ?? 0) + 1;
  store.write({ ...seen, attempts });
  store.prune();
  return { action: 'block', attempts };
}

function validateBaseRef(base: string): string {
  if (!SAFE_BASE_REF.test(base) || refNameProblem(base) !== null) {
    throw new CliError(
      EXIT.USAGE,
      `invalid --base reference ${JSON.stringify(base)}: expected a safe git branch, tag, or commit ref without spaces or shell characters`,
    );
  }
  return base;
}

type HookFormatFlag = 'claude-hook' | 'openhands-hook';

const HOOK_AGENTS: Record<HookAgent, { label: string; file: string; format: HookFormatFlag }> = {
  claude: { label: 'Claude Code', file: '.claude/settings.json', format: 'claude-hook' },
  codex: { label: 'Codex', file: '.codex/hooks.json', format: 'claude-hook' },
  copilot: { label: 'GitHub Copilot', file: '.github/hooks/qualor.json', format: 'claude-hook' },
  openhands: { label: 'OpenHands', file: '.openhands/hooks.json', format: 'openhands-hook' },
};

function isQualorHookCommand(command: unknown, formatFlag: HookFormatFlag): boolean {
  if (typeof command !== 'string') return false;
  const trimmed = command.trim();
  if (!/^qualor(?:\.exe)?\s+check\b/.test(trimmed)) return false;
  return new RegExp(`(?:^|\\s)--format(?:=|\\s+)${formatFlag}(?:\\s|$)`).test(trimmed);
}

interface QualorHook {
  format: HookFormatFlag;
  command: string;
  timeoutKey: 'timeout' | 'timeoutSec';
}

type HookUpdate = { matched: false } | { matched: true; changed: boolean; entry: unknown };

function updateHook(item: unknown, hook: QualorHook): HookUpdate {
  if (!isPlainObject(item) || item['type'] !== 'command') return { matched: false };
  if (!isQualorHookCommand(item['command'], hook.format)) return { matched: false };
  if (item['command'] === hook.command) return { matched: true, changed: false, entry: item };
  // Copilot takes `timeout` as another name for `timeoutSec`.
  const hasTimeout =
    typeof item[hook.timeoutKey] === 'number' || typeof item['timeout'] === 'number';
  const entry = {
    ...item,
    command: hook.command,
    ...(!hasTimeout && { [hook.timeoutKey]: HOOK_TIMEOUT_SECONDS }),
  };
  return { matched: true, changed: true, entry };
}

/** Every agent but GitHub Copilot keeps its hooks in groups: `{"hooks": [...]}`. */
function updateHookInGroup(group: unknown, hook: QualorHook): HookUpdate {
  if (!isPlainObject(group) || !Array.isArray(group['hooks'])) return { matched: false };
  const merged = replaceFirstHook(group['hooks'], (item) => updateHook(item, hook));
  if (merged === null) return { matched: false };
  return { matched: true, changed: merged.changed, entry: { ...group, hooks: merged.entries } };
}

function replaceFirstHook(
  entries: readonly unknown[],
  update: (entry: unknown) => HookUpdate,
): { entries: unknown[]; changed: boolean } | null {
  for (const [i, entry] of entries.entries()) {
    const updated = update(entry);
    if (!updated.matched) continue;
    return { entries: entries.with(i, updated.entry), changed: updated.changed };
  }
  return null;
}

function mergeHookEntries(
  agent: HookAgent,
  entries: readonly unknown[],
  command: string,
): { entries: unknown[]; changed: boolean } {
  const flat = agent === 'copilot';
  const timeoutKey = flat ? 'timeoutSec' : 'timeout';
  const hook: QualorHook = { format: HOOK_AGENTS[agent].format, command, timeoutKey };
  const update = flat ? updateHook : updateHookInGroup;
  const merged = replaceFirstHook(entries, (entry) => update(entry, hook));
  if (merged !== null) return merged;

  const item = { type: 'command', command, [timeoutKey]: HOOK_TIMEOUT_SECONDS };
  const group = agent === 'openhands' ? { matcher: '*', hooks: [item] } : { hooks: [item] };
  return { entries: [...entries, flat ? item : group], changed: true };
}

function parseExistingHookRoot(existingJson: string | null): Record<string, unknown> {
  if (existingJson === null) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(existingJson);
  } catch (err) {
    throw new CliError(
      EXIT.USAGE,
      `existing hook configuration is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!isPlainObject(parsed)) {
    throw new CliError(EXIT.USAGE, 'existing hook configuration must be a JSON object');
  }
  return { ...parsed };
}

/** The entries of one event; `field` is its path in the file, for the error. */
function stopEntries(value: unknown, field: string, file: string): readonly unknown[] {
  if (value === undefined) return [];
  if (Array.isArray(value)) return value;
  throw new CliError(EXIT.USAGE, `existing "${field}" field in ${file} must be an array`);
}

export function mergeHookConfig(
  agent: HookAgent,
  existingJson: string | null,
  o?: { base?: string },
): { json: string; changed: boolean } {
  const { file, format } = HOOK_AGENTS[agent];
  const basePart = o?.base !== undefined ? ` --base ${validateBaseRef(o.base)}` : '';
  const command = `qualor check --format ${format}${basePart}`;
  const existing = parseExistingHookRoot(existingJson);
  const result = (
    merged: { entries: unknown[]; changed: boolean },
    root: Record<string, unknown>,
  ): { json: string; changed: boolean } =>
    !merged.changed && existingJson !== null
      ? { json: existingJson, changed: false }
      : { json: `${JSON.stringify(root, null, 2)}\n`, changed: true };

  if (agent === 'openhands') {
    const merged = mergeHookEntries(agent, stopEntries(existing['stop'], 'stop', file), command);
    return result(merged, { ...existing, stop: merged.entries });
  }

  const lacksVersion = agent === 'copilot' && existing['version'] === undefined;
  if (agent === 'copilot' && !lacksVersion && existing['version'] !== 1) {
    throw new CliError(EXIT.USAGE, `existing "version" field in ${file} must be 1`);
  }
  const hooks = existing['hooks'] ?? {};
  if (!isPlainObject(hooks)) {
    throw new CliError(EXIT.USAGE, `existing "hooks" field in ${file} must be an object`);
  }
  const merged = mergeHookEntries(agent, stopEntries(hooks['Stop'], 'hooks.Stop', file), command);
  return result(
    { ...merged, changed: merged.changed || lacksVersion },
    {
      ...(lacksVersion && { version: 1 }),
      ...existing,
      hooks: { ...hooks, Stop: merged.entries },
    },
  );
}

/** Copilot CLI and VS Code also run the hooks of `.claude/settings.json`. */
function claudeSettingsRunQualor(targetDir: string): boolean {
  try {
    const settings = readExistingHookFile(path.join(targetDir, HOOK_AGENTS.claude.file));
    return settings !== null && holdsQualorStopHook(parseExistingHookRoot(settings));
  } catch {
    return false;
  }
}

function holdsQualorStopHook(root: Record<string, unknown>): boolean {
  const hooks = root['hooks'];
  const groups = isPlainObject(hooks) ? hooks['Stop'] : undefined;
  return (
    Array.isArray(groups) &&
    groups.some(
      (group) =>
        isPlainObject(group) &&
        Array.isArray(group['hooks']) &&
        group['hooks'].some(
          (item) => isPlainObject(item) && isQualorHookCommand(item['command'], 'claude-hook'),
        ),
    )
  );
}

function hookInitHint(agent: HookAgent, targetDir: string): string {
  if (agent === 'codex') {
    return 'Open Codex in this repository, run /hooks and trust the hook. Codex skips it until then.\n';
  }
  if (agent === 'copilot' && claudeSettingsRunQualor(targetDir)) {
    return 'Copilot CLI and VS Code already run the Qualor hook in .claude/settings.json. The new file adds the Copilot cloud agent.\n';
  }
  return '';
}

function readExistingHookFile(configPath: string): string | null {
  let existingStat: Stats;
  try {
    existingStat = lstatSync(configPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw err;
  }
  if (!existingStat.isFile()) {
    throw new CliError(EXIT.USAGE, `hook configuration path is not a regular file: ${configPath}`);
  }
  return readFileSync(configPath, 'utf8');
}

function assertHookTargetDir(targetDir: string): void {
  let dirStat: Stats;
  try {
    dirStat = statSync(targetDir);
  } catch {
    throw new CliError(EXIT.USAGE, `target directory does not exist: ${targetDir}`);
  }
  if (!dirStat.isDirectory()) {
    throw new CliError(EXIT.USAGE, `target path is not a directory: ${targetDir}`);
  }
}

async function warmHookEngines(
  targetDir: string,
  io: CliIO,
  log: Logger,
  deps: HookInitDeps,
): Promise<void> {
  const ca = trustedDownloadCa({ env: io.env, cwd: io.cwd });
  const discover = deps.discoverEngines ?? discoverEngines;
  await discover({
    root: targetDir,
    version: VERSION,
    offline: false,
    ...(ca !== undefined && { ca }),
    env: io.env,
    log,
  });
}

export async function runHookInit(
  flags: HookInitFlags,
  io: CliIO,
  log: Logger,
  deps: HookInitDeps = {},
): Promise<ExitCode> {
  const targetDir =
    flags.dir !== undefined ? path.resolve(io.cwd, flags.dir) : path.resolve(io.cwd);
  assertHookTargetDir(targetDir);

  const { label, file } = HOOK_AGENTS[flags.agent];
  const configPath = path.join(targetDir, file);
  const existingJson = readExistingHookFile(configPath);
  const merged = mergeHookConfig(
    flags.agent,
    existingJson,
    flags.base === undefined ? undefined : { base: flags.base },
  );

  if (merged.changed) writeFileAtomically(configPath, merged.json, 0o644);
  if (!flags.offline) await warmHookEngines(targetDir, io, log, deps);

  io.stdout(
    merged.changed
      ? `Configured Qualor ${label} Stop hook in ${configPath}\n${hookInitHint(flags.agent, targetDir)}`
      : `Qualor ${label} Stop hook is already configured in ${configPath}\n`,
  );
  return EXIT.OK;
}
