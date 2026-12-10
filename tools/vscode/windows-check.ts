import { X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { releaseBinaryName } from '../../cli/scripts/targets';
import { REPO_ROOT, run } from '../deploy/stack';
import { ARTIFACT_SIGNING, THROWAWAY_SUBJECT } from '../release/authenticode';
import { currentVersion, type Version } from '../release/version';
import { zipListing } from '../release/vsix';
import { OPENGREP_WINDOWS_DLLS } from './pins';
import { exe, vscodeVsixName } from './targets';
import { ENGINE_PROGRAMS, type EnginesManifest } from './verify';

/**
 * The Windows check (D9): on Windows, each Windows program of a release (the five engines of the
 * win32 VSIX and the standalone CLI) has a Valid Authenticode signature from the expected subject,
 * timestamped when the signer timestamps, and its version command runs.
 */

/** Each program's version command, by file name. */
export const VERSION_ARGS: Readonly<Record<string, readonly string[]>> = {
  'opengrep.exe': ['--version'],
  'gitleaks.exe': ['version'],
  'ruff.exe': ['--version'],
  'ast-grep.exe': ['--version'],
  'staticcheck.exe': ['-version'],
  'qualor.exe': ['version'],
};

export interface WindowsProgram {
  file: string;
  args: readonly string[];
  /** A substring of the version command's output. */
  expect: string;
  /** Companion DLLs beside `file` whose Authenticode signatures must also validate. */
  companions?: readonly string[];
}

const MANIFEST_KEY = {
  opengrep: 'opengrep',
  gitleaks: 'gitleaks',
  ruff: 'ruff',
  'ast-grep': 'astGrep',
  staticcheck: 'staticcheck',
} as const satisfies Record<(typeof ENGINE_PROGRAMS)[number], keyof EnginesManifest>;

/** The programs to check; the VSIX's five engines are unpacked into `into`. */
export function windowsPrograms(o: {
  win32Vsix: Buffer | null;
  cliFile: string | null;
  version: Version;
  into: string;
}): WindowsProgram[] {
  const programs: WindowsProgram[] = [];
  if (o.win32Vsix !== null) {
    const entries = new Map(zipListing(o.win32Vsix).map((e) => [e.name, e]));
    const manifestEntry = entries.get('extension/engines/manifest.json');
    if (manifestEntry === undefined) throw new Error('the win32 VSIX has no engines/manifest.json');
    const manifest = JSON.parse(manifestEntry.data().toString('utf8')) as EnginesManifest;
    mkdirSync(o.into, { recursive: true });
    for (const program of ENGINE_PROGRAMS) {
      const name = exe(program, 'win32-x64');
      const entry = entries.get(`extension/engines/${name}`);
      if (entry === undefined) throw new Error(`the win32 VSIX has no engines/${name}`);
      const file = path.join(o.into, name);
      writeFileSync(file, entry.data());
      let companions: string[] | undefined;
      if (program === 'opengrep') {
        companions = [];
        for (const dll of OPENGREP_WINDOWS_DLLS) {
          const dllEntry = entries.get(`extension/engines/${dll}`);
          if (dllEntry === undefined) throw new Error(`the win32 VSIX has no engines/${dll}`);
          const dllFile = path.join(o.into, dll);
          writeFileSync(dllFile, dllEntry.data());
          companions.push(dllFile);
        }
      }
      programs.push({
        file,
        args: VERSION_ARGS[name] ?? [],
        expect: manifest[MANIFEST_KEY[program]].version,
        ...(companions !== undefined && { companions }),
      });
    }
  }
  if (o.cliFile !== null) {
    programs.push({
      file: o.cliFile,
      args: VERSION_ARGS['qualor.exe'] ?? [],
      expect: `qualor ${o.version.text} `,
    });
  }
  return programs;
}

export interface AuthenticodeStatus {
  status: string;
  subject: string | null;
  timestamper: string | null;
}

/** Get-AuthenticodeSignature's selected fields as ConvertTo-Json writes them. */
export function parseSignatureJson(json: string): AuthenticodeStatus {
  const p = JSON.parse(json) as { Status?: unknown; Subject?: unknown; TimeStamper?: unknown };
  const text = (v: unknown): string | null => (typeof v === 'string' ? v : null);
  return {
    status: text(p.Status) ?? 'Unknown',
    subject: text(p.Subject),
    timestamper: text(p.TimeStamper),
  };
}

export function signatureProblems(
  file: string,
  s: AuthenticodeStatus,
  o: { subject: string; timestamp: boolean },
): string[] {
  const name = path.basename(file);
  if (s.status !== 'Valid') return [`${name}: Authenticode status ${s.status}, not Valid`];
  const problems: string[] = [];
  if (s.subject !== o.subject) {
    problems.push(`${name} is signed by ${s.subject ?? '(nobody)'}, not ${o.subject}`);
  }
  if (o.timestamp && s.timestamper === null) problems.push(`${name} has no RFC 3161 timestamp`);
  return problems;
}

const query = (file: string): string =>
  `Get-AuthenticodeSignature -LiteralPath '${file.replaceAll("'", "''")}' | ` +
  "Select-Object @{n='Status';e={$_.Status.ToString()}},@{n='Subject';e={$_.SignerCertificate.Subject}}," +
  "@{n='TimeStamper';e={$_.TimeStamperCertificate.Subject}} | ConvertTo-Json";

/**
 * Windows PowerShell's own module directories. Started from pwsh 7 (a GitHub Actions `pwsh` step),
 * powershell.exe inherits pwsh 7's PSModulePath, loads no Microsoft.PowerShell.Security and has no
 * Cert: drive, so the check gives it this path instead.
 */
export function windowsPowerShellModulePath(env: NodeJS.ProcessEnv): string {
  const programFiles = env['ProgramFiles'] ?? 'C:\\Program Files';
  const systemRoot = env['SystemRoot'] ?? 'C:\\Windows';
  return [
    path.win32.join(programFiles, 'WindowsPowerShell', 'Modules'),
    path.win32.join(systemRoot, 'system32', 'WindowsPowerShell', 'v1.0', 'Modules'),
  ].join(';');
}

function powershell(command: string): string {
  const r = run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command], {
    timeoutMs: 120_000,
    env: { PSModulePath: windowsPowerShellModulePath(process.env) },
  });
  if (r.code !== 0) throw new Error(`powershell failed (exit ${r.code}): ${r.stderr.trim()}`);
  return r.stdout;
}

const STORES = ['Root', 'TrustedPublisher'] as const;

const thumbprint = (cert: string): string =>
  new X509Certificate(readFileSync(cert)).fingerprint.replaceAll(':', '').toUpperCase();

function programProblems(
  p: WindowsProgram,
  expected: { subject: string; timestamp: boolean },
): string[] {
  const problems = signatureProblems(
    p.file,
    parseSignatureJson(powershell(query(p.file))),
    expected,
  );
  for (const companion of p.companions ?? []) {
    problems.push(
      ...signatureProblems(companion, parseSignatureJson(powershell(query(companion))), expected),
    );
  }
  const name = path.basename(p.file);
  const r = run(p.file, p.args, { timeoutMs: 120_000 });
  if (r.code !== 0) {
    problems.push(`${name} ${p.args.join(' ')} exited ${String(r.code)}`);
  } else if (!`${r.stdout}\n${r.stderr}`.includes(p.expect)) {
    const first = `${r.stdout}\n${r.stderr}`.split(/\r?\n/).find((l) => l.trim() !== '') ?? '';
    problems.push(`${name} printed "${first}", not ${p.expect}`);
  }
  return problems;
}

/** The win32 VSIX and the Windows CLI to check; each one asked for and not there is a problem. */
function findInputs(o: { vsixDir: string | null; cliDir: string | null; version: Version }): {
  win32Vsix: Buffer | null;
  cliFile: string | null;
  problems: string[];
} {
  const problems: string[] = [];
  let win32Vsix: Buffer | null = null;
  if (o.vsixDir !== null) {
    const vsix = path.join(o.vsixDir, vscodeVsixName(o.version, 'win32-x64'));
    if (existsSync(vsix)) win32Vsix = readFileSync(vsix);
    else problems.push(`${vsix} is missing`);
  }
  let cliFile: string | null = null;
  if (o.cliDir !== null) {
    cliFile = path.join(o.cliDir, 'cli', releaseBinaryName(o.version.text, 'windows-x64'));
    if (!existsSync(cliFile)) {
      problems.push(`${cliFile} is missing`);
      cliFile = null;
    }
  }
  return { win32Vsix, cliFile, problems };
}

/** The throwaway certificate, trusted for the machine while the check runs. */
function trustCertificate(cert: string): void {
  for (const store of STORES) {
    powershell(
      `Import-Certificate -FilePath '${cert}' -CertStoreLocation Cert:\\LocalMachine\\${store} | Out-Null`,
    );
  }
}

/** Takes the throwaway certificate back out of every store it went into. */
function untrustCertificate(trusted: string): void {
  for (const store of STORES) {
    try {
      powershell(`Remove-Item -LiteralPath 'Cert:\\LocalMachine\\${store}\\${trusted}'`);
    } catch {
      // Never hides the check's own error.
    }
  }
}

/** Every problem of the Windows programs in `vsixDir` and `cliDir`; throws off Windows. */
export async function windowsCheck(o: {
  vsixDir: string | null;
  cliDir: string | null;
  version: Version;
  throwawayCert: string | null;
  platform?: NodeJS.Platform;
}): Promise<string[]> {
  if ((o.platform ?? process.platform) !== 'win32') {
    throw new Error('pnpm vscode:windows-check runs on Windows only');
  }
  const { win32Vsix, cliFile, problems } = findInputs(o);
  mkdirSync(path.join(REPO_ROOT, '.tmp'), { recursive: true });
  const work = mkdtempSync(path.join(REPO_ROOT, '.tmp', 'windows-check-'));
  const cert = o.throwawayCert;
  const trusted = cert === null ? null : thumbprint(cert);
  try {
    if (cert !== null) trustCertificate(cert);
    const expected =
      cert === null
        ? { subject: ARTIFACT_SIGNING.subject, timestamp: true }
        : { subject: THROWAWAY_SUBJECT, timestamp: false };
    for (const p of windowsPrograms({ win32Vsix, cliFile, version: o.version, into: work })) {
      const found = programProblems(p, expected);
      process.stdout.write(`${path.basename(p.file)}: ${found.length === 0 ? 'ok' : 'FAILED'}\n`);
      problems.push(...found);
    }
  } finally {
    if (trusted !== null) untrustCertificate(trusted);
    rmSync(work, { recursive: true, force: true });
  }
  return problems;
}

const USAGE =
  'usage: pnpm vscode:windows-check [--vsix-dir <dir>] [--cli-dir <dir>] [--throwaway <cer>]';

export function windowsCheckArguments(args: readonly string[]): {
  vsixDir: string | null;
  cliDir: string | null;
  throwawayCert: string | null;
} {
  const rest = args.filter((a) => a !== '--');
  const o = {
    vsixDir: null as string | null,
    cliDir: null as string | null,
    throwawayCert: null as string | null,
  };
  for (let i = 0; i < rest.length; i += 2) {
    const flag = rest[i];
    const value = rest[i + 1];
    if (value === undefined || value.startsWith('--')) throw new Error(USAGE);
    if (flag === '--vsix-dir') o.vsixDir = path.resolve(value);
    else if (flag === '--cli-dir') o.cliDir = path.resolve(value);
    else if (flag === '--throwaway') o.throwawayCert = path.resolve(value);
    else throw new Error(USAGE);
  }
  if (o.vsixDir === null && o.cliDir === null) throw new Error(USAGE);
  return o;
}

if (/[\\/]vscode[\\/]windows-check\.ts$/.test(process.argv[1] ?? '')) {
  (async () => {
    const problems = await windowsCheck({
      ...windowsCheckArguments(process.argv.slice(2)),
      version: currentVersion(),
    });
    if (problems.length > 0) {
      process.stderr.write(`${problems.join('\n')}\n`);
      process.exitCode = 1;
    }
  })().catch((error: unknown) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  });
}
