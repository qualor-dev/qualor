import { spawnSync } from 'node:child_process';
import { accessSync, constants, lstatSync, realpathSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const MAX_STDIN_BYTES = 1024 * 1024;
const ALLOWED_WIN_EXTS = new Set(['.exe', '.com', '.cmd', '.bat']);
const DEFAULT_WIN_EXTS = ['.exe', '.com', '.cmd', '.bat'];
const UNSAFE_CMD_CHARS = /["%\r\n!\0]/;
const NOT_INSTALLED_MESSAGE =
  'Qualor plugin is active, but the `qualor` CLI is not on PATH. Install it from https://qualor.dev/docs/agent-hooks';

function stripLongPrefix(value) {
  if (process.platform !== 'win32') return value;
  if (/^\\\\\?\\UNC\\/i.test(value)) return `\\\\${value.slice(8)}`;
  if (value.startsWith('\\\\?\\')) return value.slice(4);
  return value;
}

function realOf(p) {
  if (process.platform !== 'win32') return realpathSync(p);
  try {
    return stripLongPrefix(realpathSync.native(p));
  } catch {
    return stripLongPrefix(realpathSync(p));
  }
}

function real(p) {
  const abs = stripLongPrefix(path.resolve(p));
  const rest = [];
  let current = abs;
  for (;;) {
    try {
      return path.join(realOf(current), ...rest);
    } catch {
      const parent = path.dirname(current);
      if (parent === current) return abs;
      rest.unshift(path.basename(current));
      current = parent;
    }
  }
}

function normalizeForCompare(p) {
  let resolved = path.normalize(stripLongPrefix(path.resolve(p)));
  if (process.platform === 'win32' || process.platform === 'darwin') {
    resolved = resolved.toLowerCase();
  }
  return resolved;
}

function within(root, candidate) {
  const rel = path.relative(normalizeForCompare(root), normalizeForCompare(candidate));
  if (rel === '') return true;
  if (path.isAbsolute(rel)) return false;
  return rel !== '..' && !rel.startsWith(`..${path.sep}`);
}

function isInside(root, candidate) {
  return within(root, candidate) || within(real(root), real(candidate));
}

function isInsideAny(roots, candidate) {
  return roots.some((root) => isInside(root, candidate));
}

function envValue(env, name) {
  if (typeof env[name] === 'string') return env[name];
  const target = name.toLowerCase();
  const key = Object.keys(env).find((k) => k.toLowerCase() === target);
  return key === undefined ? undefined : env[key];
}

function isDirectory(dirPath) {
  try {
    return statSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

function isExecutableFile(filePath) {
  try {
    if (!statSync(filePath).isFile()) return false;
    if (process.platform === 'win32') return true;
    accessSync(filePath, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function findGitRoot(startDir) {
  let current = path.resolve(startDir);
  for (;;) {
    try {
      lstatSync(path.join(current, '.git'));
      return current;
    } catch {
      const parent = path.dirname(current);
      if (parent === current) return null;
      current = parent;
    }
  }
}

function collectForbiddenRoots(cwd) {
  const roots = [];
  const seen = new Set();
  const add = (dir) => {
    if (!dir) return;
    const key = normalizeForCompare(dir);
    if (seen.has(key)) return;
    seen.add(key);
    roots.push(dir);
  };

  add(cwd);
  const realCwd = real(cwd);
  add(realCwd);
  add(findGitRoot(cwd));
  add(findGitRoot(realCwd));
  return roots;
}

function windowsExtensions(env) {
  const raw = envValue(env, 'PATHEXT');
  if (typeof raw !== 'string' || raw.trim() === '') return DEFAULT_WIN_EXTS;
  const exts = [];
  const seen = new Set();
  for (const part of raw.split(';')) {
    const trimmed = part.trim().toLowerCase();
    if (trimmed === '') continue;
    const dot = trimmed.startsWith('.') ? trimmed : `.${trimmed}`;
    if (ALLOWED_WIN_EXTS.has(dot) && !seen.has(dot)) {
      seen.add(dot);
      exts.push(dot);
    }
  }
  return exts.length > 0 ? exts : DEFAULT_WIN_EXTS;
}

function pathEntries(env) {
  const raw = envValue(env, 'PATH');
  if (typeof raw !== 'string' || raw === '') return [];
  const out = [];
  for (const entry of raw.split(path.delimiter)) {
    let dir = entry.trim();
    if (
      process.platform === 'win32' &&
      dir.length >= 2 &&
      dir.startsWith('"') &&
      dir.endsWith('"')
    ) {
      dir = dir.slice(1, -1);
    }
    if (dir === '' || !path.isAbsolute(stripLongPrefix(dir))) continue;
    out.push(dir);
  }
  return out;
}

function resolveUserHome(env) {
  if (process.platform === 'win32') {
    const profile = envValue(env, 'USERPROFILE') ?? envValue(env, 'HOME');
    if (profile !== undefined) return profile.trim();
    return os.homedir();
  }
  if (env.HOME !== undefined) return env.HOME.trim();
  return os.homedir();
}

function standardInstallCandidates(env) {
  const candidates = [];
  const home = resolveUserHome(env);
  if (process.platform === 'win32') {
    const localAppData = envValue(env, 'LOCALAPPDATA')?.trim();
    if (localAppData && path.isAbsolute(stripLongPrefix(localAppData))) {
      candidates.push(path.join(localAppData, 'Qualor', 'bin', 'qualor.exe'));
    }
    if (home && path.isAbsolute(stripLongPrefix(home))) {
      candidates.push(path.join(home, '.local', 'bin', 'qualor.exe'));
    }
    return candidates;
  }
  if (home && path.isAbsolute(home)) {
    candidates.push(path.join(home, '.local', 'bin', 'qualor'));
  }
  return candidates;
}

function findQualorBinary(forbiddenRoots, env) {
  const names =
    process.platform === 'win32' ? windowsExtensions(env).map((ext) => `qualor${ext}`) : ['qualor'];

  for (const dir of pathEntries(env)) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      if (isExecutableFile(candidate) && !isInsideAny(forbiddenRoots, candidate)) {
        return candidate;
      }
    }
  }

  for (const candidate of standardInstallCandidates(env)) {
    if (isExecutableFile(candidate) && !isInsideAny(forbiddenRoots, candidate)) {
      return candidate;
    }
  }

  return null;
}

function readStdinBounded(maxBytes) {
  const stdin = process.stdin;
  if (
    stdin.isTTY === true ||
    stdin.destroyed === true ||
    stdin.readableEnded === true ||
    stdin.readable === false
  ) {
    return Promise.resolve(Buffer.alloc(0));
  }

  return new Promise((resolve) => {
    const chunks = [];
    let totalBytes = 0;
    let settled = false;
    let overflowed = false;

    const cleanup = () => {
      stdin.removeListener('data', onData);
      stdin.removeListener('end', onEnd);
      stdin.removeListener('close', onEnd);
      stdin.removeListener('error', onError);
      try {
        stdin.pause();
      } catch {
        // Ignore pause errors on closed or custom streams.
      }
    };

    const finish = (buf) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(buf);
    };

    const onData = (chunk) => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        overflowed = true;
        finish(Buffer.alloc(0));
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      finish(overflowed ? Buffer.alloc(0) : Buffer.concat(chunks));
    };

    const onError = () => {
      finish(Buffer.alloc(0));
    };

    stdin.on('data', onData);
    stdin.on('end', onEnd);
    stdin.on('close', onEnd);
    stdin.on('error', onError);
  });
}

function resolveEffectiveCwd(rawStdin) {
  const fallback = process.cwd();
  if (rawStdin.length === 0) return fallback;
  let parsed;
  try {
    parsed = JSON.parse(rawStdin.toString('utf8'));
  } catch {
    return fallback;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return fallback;
  const candidate = parsed.cwd;
  if (typeof candidate !== 'string' || candidate === '') return fallback;
  const normalized = stripLongPrefix(candidate);
  if (!path.isAbsolute(normalized)) return fallback;
  return isDirectory(normalized) ? normalized : fallback;
}

function buildChildEnv(baseEnv) {
  const env = {};
  for (const [key, value] of Object.entries(baseEnv)) {
    if (value === undefined || key.toUpperCase() === 'QUALOR_TELEMETRY') continue;
    env[key] = value;
  }
  env.QUALOR_TELEMETRY = 'false';
  return env;
}

function resolveComSpec(env, forbiddenRoots) {
  const explicit = envValue(env, 'ComSpec')?.trim();
  const systemRoot = envValue(env, 'SystemRoot')?.trim() || 'C:\\Windows';
  const fallback = path.join(systemRoot, 'System32', 'cmd.exe');
  for (const candidate of [explicit, fallback]) {
    if (
      candidate &&
      path.isAbsolute(stripLongPrefix(candidate)) &&
      isExecutableFile(candidate) &&
      !isInsideAny(forbiddenRoots, candidate)
    ) {
      return candidate;
    }
  }
  return null;
}

/**
 * Lets the agent stop and tells the person something. GitHub Copilot does not show `systemMessage`: it
 * shows the stderr of a hook that exits 2. An agent started from Copilot's shell inherits the variable
 * but sends no `stop_reason`, and there exit 2 would block the stop.
 */
function writeNotice(message, rawStdin) {
  let fromCopilot = false;
  if (process.env.COPILOT_CLI === '1') {
    try {
      fromCopilot = typeof JSON.parse(rawStdin.toString('utf8'))?.stop_reason === 'string';
    } catch {
      // Not an answer from Copilot.
    }
  }
  if (fromCopilot) process.stderr.write(`${message}\n`);
  else process.stdout.write(`${JSON.stringify({ systemMessage: message })}\n`);
  process.exitCode = fromCopilot ? 2 : 0;
}

function spawnQualor(binPath, cwd, rawStdin, env, forbiddenRoots) {
  if (process.platform === 'win32' && /\.(?:cmd|bat)$/i.test(binPath)) {
    if (UNSAFE_CMD_CHARS.test(binPath)) {
      return { error: new Error(`refused unsafe characters in batch wrapper path: ${binPath}`) };
    }
    const comspec = resolveComSpec(env, forbiddenRoots);
    if (comspec === null) {
      return { error: new Error('cmd.exe is unavailable or inside workspace') };
    }
    return spawnSync(comspec, ['/d', '/s', '/c', `""${binPath}" check --format claude-hook"`], {
      cwd,
      env,
      input: rawStdin,
      stdio: ['pipe', 'inherit', 'inherit'],
      shell: false,
      windowsVerbatimArguments: true,
    });
  }

  return spawnSync(binPath, ['check', '--format', 'claude-hook'], {
    cwd,
    env,
    input: rawStdin,
    stdio: ['pipe', 'inherit', 'inherit'],
    shell: false,
  });
}

async function main() {
  const rawStdin = await readStdinBounded(MAX_STDIN_BYTES);
  const effectiveCwd = resolveEffectiveCwd(rawStdin);
  const forbiddenRoots = collectForbiddenRoots(effectiveCwd);
  const binPath = findQualorBinary(forbiddenRoots, process.env);

  if (binPath === null) {
    writeNotice(NOT_INSTALLED_MESSAGE, rawStdin);
    return;
  }

  const childEnv = buildChildEnv(process.env);
  const result = spawnQualor(binPath, effectiveCwd, rawStdin, childEnv, forbiddenRoots);

  if (result.error || result.status === null) {
    const detail = result.error ? result.error.message : `signal ${result.signal ?? 'unknown'}`;
    writeNotice(`Qualor plugin failed to run \`qualor\` (failing open): ${detail}`, rawStdin);
    return;
  }

  process.exitCode = result.status;
}

await main();
