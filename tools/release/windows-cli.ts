import { createHash } from 'node:crypto';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { releaseBinaryName } from '../../cli/scripts/targets';
import { REPO_ROOT } from '../deploy/stack';
import { VSCODE_CACHE } from '../vscode/package';
import {
  assertSignerRunsHere,
  peSecurityDirectory,
  signerKindArgument,
  signPe,
  type SignerKind,
  type SigningRecord,
} from './authenticode';
import { binaryFormat } from './binary';
import { buildCliRelease } from './cli';
import { currentVersion, type Version } from './version';

/**
 * `pnpm release:windows-cli [--sign artifact-signing|throwaway]` (D9, release.md §4): the
 * standalone `qualor-<version>-windows-x64.exe`, built and Authenticode-signed before the dry run,
 * which takes it as it takes the VS Code VSIX files. release.yml's sign-windows job signs it with
 * Artifact Signing; a dry run, a test and CI with a throwaway certificate.
 */

/** `<out>/cli/qualor-<version>-windows-x64.exe` and `<out>/signing.json`. */
export const WINDOWS_CLI_OUT = path.join(REPO_ROOT, '.tmp', 'windows-cli');
/** The SigningRecord beside cli/; its one file is `cli/<name>`, relative to the folder. */
export const SIGNING_RECORD = 'signing.json';
/** The jsign jar and, for a throwaway, the keystore, for the length of one run. */
const WINDOWS_CLI_WORK = path.join(REPO_ROOT, '.tmp', 'windows-cli-work');
const TARGET = 'windows-x64';
const COMMAND = 'run pnpm release:windows-cli';
const USAGE = 'usage: pnpm release:windows-cli [--sign artifact-signing|throwaway]';

const sha256 = (data: Buffer): string => createHash('sha256').update(data).digest('hex');

/** Whether `child` lies inside `parent` (both absolute) and is not `parent` itself. */
function inside(parent: string, child: string): boolean {
  const rel = path.relative(parent, child);
  return rel !== '' && !path.isAbsolute(rel) && rel !== '..' && !rel.startsWith(`..${path.sep}`);
}

/** The command line; refuses Artifact Signing on Windows (PF18) and any other argument. */
export function windowsCliArguments(
  args: readonly string[],
  platform: NodeJS.Platform = process.platform,
): { signer: SignerKind } {
  const rest = args.filter((a) => a !== '--');
  if (rest.length > 0 && (rest.length !== 2 || rest[0] !== '--sign')) throw new Error(USAGE);
  const signer = signerKindArgument(rest);
  assertSignerRunsHere(signer, platform);
  return { signer };
}

/**
 * Builds the Windows binary into `<out>/cli/` with the release's own build (its header checked),
 * signs it in place and writes `<out>/signing.json`. A run that fails leaves neither file behind.
 */
export async function buildWindowsCli(
  v: Version,
  o: { signer: SignerKind; out?: string; workDir?: string; token?: () => string },
): Promise<{ file: string; record: SigningRecord }> {
  assertSignerRunsHere(o.signer);
  const tmp = path.join(REPO_ROOT, '.tmp');
  const out = path.resolve(o.out ?? WINDOWS_CLI_OUT);
  const workDir = path.resolve(o.workDir ?? WINDOWS_CLI_WORK);
  for (const dir of [out, workDir]) {
    if (!inside(tmp, dir)) {
      throw new Error(
        `${dir} is not under ${tmp}: the program and its keystore live in .tmp/ only`,
      );
    }
  }
  const name = releaseBinaryName(v.text, TARGET);
  const file = path.join(out, 'cli', name);
  const recordFile = path.join(out, SIGNING_RECORD);
  rmSync(file, { force: true });
  rmSync(recordFile, { force: true });
  rmSync(workDir, { recursive: true, force: true });
  try {
    // Never run on the build host (ruling R-cli): release.yml builds it on Linux, where it is
    // never run; the signed program is run by `pnpm vscode:windows-check --cli-dir` in
    // release.yml's check-windows job on a Windows runner; and Smart App Control on a developer's
    // Windows machine blocks an unsigned or throwaway-signed fresh build.
    await buildCliRelease(v, out, ['windows-x64'], { runVersion: false });
    const signed = await signPe({
      kind: o.signer,
      files: [file],
      workDir,
      cacheDir: VSCODE_CACHE,
      ...(o.token ? { token: o.token } : {}),
    });
    // Relative to `out`: the record travels with the folder (release.yml's signed-programs).
    const record: SigningRecord = {
      ...signed,
      files: signed.files.map((f) => ({ file: `cli/${name}`, sha256: f.sha256 })),
    };
    writeFileSync(recordFile, `${JSON.stringify(record, null, 2)}\n`);
    return { file, record };
  } catch (error) {
    rmSync(file, { force: true });
    rmSync(recordFile, { force: true });
    throw error;
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

const isRecord = (x: unknown): x is Record<string, unknown> =>
  typeof x === 'object' && x !== null && !Array.isArray(x);

/** Who signed the program, from `recordFile`, when the record names it with these bytes. */
function recordedSigner(file: string, recordFile: string, name: string, data: Buffer): SignerKind {
  if (!existsSync(recordFile)) throw new Error(`${recordFile} is missing: ${COMMAND}`);
  let record: unknown;
  try {
    record = JSON.parse(readFileSync(recordFile, 'utf8'));
  } catch {
    throw new Error(`${recordFile} is not JSON: ${COMMAND}`);
  }
  const signer = isRecord(record) ? record['signer'] : undefined;
  if (signer !== 'artifact-signing' && signer !== 'throwaway') {
    throw new Error(`${recordFile} names no signer: ${COMMAND}`);
  }
  const files = isRecord(record) && Array.isArray(record['files']) ? record['files'] : [];
  const entry: unknown = files.find((f) => isRecord(f) && f['file'] === `cli/${name}`);
  if (!isRecord(entry) || entry['sha256'] !== sha256(data)) {
    throw new Error(`${file} does not match ${recordFile}`);
  }
  return signer;
}

/**
 * The signed Windows CLI of `v` in `from` (what `pnpm release:windows-cli` wrote): its bytes, as
 * checked, are what the dry run writes into the release.
 */
export function readWindowsCli(
  v: Version,
  from: string = WINDOWS_CLI_OUT,
): { name: string; data: Buffer; signer: SignerKind } {
  const name = releaseBinaryName(v.text, TARGET);
  const file = path.join(from, 'cli', name);
  if (!existsSync(file)) {
    throw new Error(`${file} is missing: ${COMMAND} (after pnpm release:version)`);
  }
  const data = readFileSync(file);
  const format = binaryFormat(data.subarray(0, 4096));
  if (format?.format !== 'pe' || format.arch !== 'x64') {
    throw new Error(`${file} is not a Windows x64 program: ${COMMAND}`);
  }
  const table = peSecurityDirectory(data);
  if (table === null || table.offset === 0 || table.size === 0) {
    throw new Error(`${file} is not signed: ${COMMAND}`);
  }
  const signer = recordedSigner(file, path.join(from, SIGNING_RECORD), name, data);
  return { name, data, signer };
}

if (process.argv[1]?.endsWith('windows-cli.ts')) {
  (async () => {
    const { signer } = windowsCliArguments(process.argv.slice(2));
    const { file, record } = await buildWindowsCli(currentVersion(), { signer });
    process.stdout.write(
      `${path.relative(REPO_ROOT, file)}: signed by ${record.signer} (${record.subject})\n`,
    );
  })().catch((error: unknown) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  });
}
