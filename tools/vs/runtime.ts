import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { REPO_ROOT } from '../deploy/stack';
import type { SignerKind } from '../release/authenticode';
import { peSecurityDirectory } from '../release/authenticode';
import { binaryFormat } from '../release/binary';
import { currentVersion, type Version } from '../release/version';
import { zipListing } from '../release/vsix';
import { fetchPinned, type Get } from '../vscode/fetch';
import { VSCODE_OUT } from '../vscode/targets';
import { readPins, readVscodeVsixes } from '../vscode/verify';
import { NODE_WIN_X64, VS_CACHE, VS_OUT, vsRuntimeName, vsRuntimeUrl } from './targets';
import { runtimeManifestMatchesZip, vsRuntimeProblems, type RuntimeManifestJson } from './verify';
import { writeZip, type ZipInput } from './zip';

const NODE_LICENSE_PATH = 'deploy/scanner/licenses/NODE-LICENSE.txt';
const HEAD_BYTES = 4096;
const USAGE = 'usage: pnpm vs:runtime [--vsix-dir <dir>] [--out-dir <dir>]';

const sha256 = (data: Uint8Array): string => createHash('sha256').update(data).digest('hex');

export function parseRuntimeArgs(argv: readonly string[]): { vsixDir: string; outDir: string } {
  const rest = argv.filter((a) => a !== '--');
  let vsixDir = VSCODE_OUT;
  let outDir = VS_OUT;
  for (let i = 0; i < rest.length; i += 2) {
    const flag = rest[i];
    const value = rest[i + 1];
    if (!value || value.startsWith('--')) throw new Error(USAGE);
    if (flag === '--vsix-dir') vsixDir = path.resolve(value);
    else if (flag === '--out-dir') outDir = path.resolve(value);
    else throw new Error(USAGE);
  }
  return { vsixDir, outDir };
}

/** Appends Node.js's MIT notice to the VS Code win32 `THIRD-PARTY-NOTICES.txt`. */
export function vsRuntimeNotices(
  baseNotices: string,
  nodeLicence: string,
  nodeVersion: string = NODE_WIN_X64.version,
): string {
  const bar = '='.repeat(72);
  return [
    baseNotices.trimEnd(),
    '',
    bar,
    `Node.js ${nodeVersion} (node.exe)`,
    bar,
    '',
    `Official Windows x64 binary from https://nodejs.org/dist/v${nodeVersion}/ (SHA-256 verified).`,
    '',
    nodeLicence.trim(),
    '',
  ].join('\n');
}

/** Extracts `node.exe` from the official Node.js zip and verifies it is PE x64 + Authenticode-signed. */
export function extractPinnedNodeExe(zip: Buffer): Buffer {
  const entry = zipListing(zip).find((e) => e.name.replaceAll('\\', '/') === NODE_WIN_X64.member);
  if (!entry) throw new Error(`${NODE_WIN_X64.member} missing from Node.js zip`);
  const nodeExe = entry.data();
  const fmt = binaryFormat(nodeExe.subarray(0, HEAD_BYTES));
  if (fmt?.format !== 'pe' || fmt.arch !== 'x64') {
    throw new Error('node.exe is not a Windows x64 PE executable');
  }
  const sec = peSecurityDirectory(nodeExe.subarray(0, HEAD_BYTES));
  if (sec === null || sec.offset === 0 || sec.size === 0) {
    throw new Error('node.exe is not signed (no Authenticode certificate table)');
  }
  return nodeExe;
}

/** Builds the `runtime-manifest.json` object matching `runtimeZip`. */
export function buildRuntimeManifest(v: Version, runtimeZip: Buffer): RuntimeManifestJson {
  return {
    version: v.text,
    url: vsRuntimeUrl(v),
    sha256: sha256(runtimeZip),
    sizeBytes: runtimeZip.length,
  };
}

/** Placeholder manifest for dry-run Windows CI jobs that build `.vsix` independently from Linux `vs:runtime`. */
export function dryRunRuntimeManifest(v: Version): RuntimeManifestJson {
  return {
    version: v.text,
    url: vsRuntimeUrl(v),
    sha256: sha256(Buffer.from(`dry-run-vs-runtime-${v.text}`)),
    sizeBytes: 1,
  };
}

/**
 * Builds `qualor-vs-runtime-<version>-win32-x64.zip` and `runtime-manifest.json` from the
 * verified `win32-x64` VS Code VSIX plus the SHA-256-verified official OpenJS-signed `node.exe`.
 */
export async function buildVsRuntime(o: {
  version: Version;
  vsixDir?: string;
  outDir?: string;
  cacheDir?: string;
  root?: string;
  get?: Get;
}): Promise<{
  zipFile: string;
  manifestFile: string;
  manifest: RuntimeManifestJson;
  signing: SignerKind;
}> {
  const root = path.resolve(o.root ?? REPO_ROOT);
  const outDir = path.resolve(o.outDir ?? VS_OUT);
  const cacheDir = path.resolve(o.cacheDir ?? VS_CACHE);

  const [win32Vsix] = readVscodeVsixes(o.version, ['win32-x64'], o.vsixDir ?? VSCODE_OUT);
  if (!win32Vsix) throw new Error('win32-x64 VS Code VSIX missing');
  if (!win32Vsix.signing) {
    throw new Error('win32-x64 VS Code VSIX has no recorded Windows signer');
  }

  const nodeZip = await fetchPinned({
    url: NODE_WIN_X64.url,
    sha256: NODE_WIN_X64.sha256,
    pinName: 'NODE_WIN_X64.sha256',
    pinFile: 'tools/vs/targets.ts',
    cacheDir,
    ...(o.get ? { get: o.get } : {}),
  });
  const nodeExe = extractPinnedNodeExe(nodeZip);
  const nodeLicence = readFileSync(path.join(root, NODE_LICENSE_PATH), 'utf8');

  const inputs: ZipInput[] = [{ name: 'node.exe', data: nodeExe }];
  let baseNotices: string | null = null;
  for (const e of zipListing(win32Vsix.data)) {
    const name = e.name.replaceAll('\\', '/');
    if (name.endsWith('/')) continue;
    if (name.startsWith('extension/engines/') || name.startsWith('extension/rules/')) {
      inputs.push({ name: name.slice('extension/'.length), data: e.data() });
    } else if (name === 'extension/THIRD-PARTY-NOTICES.txt') {
      baseNotices = e.data().toString('utf8');
    }
  }
  if (baseNotices === null) {
    throw new Error(`${win32Vsix.name} is missing extension/THIRD-PARTY-NOTICES.txt`);
  }
  inputs.push({
    name: 'THIRD-PARTY-NOTICES.txt',
    data: Buffer.from(vsRuntimeNotices(baseNotices, nodeLicence)),
  });

  const zipBuf = writeZip(inputs);
  const manifest = buildRuntimeManifest(o.version, zipBuf);
  const problems = [
    ...runtimeManifestMatchesZip(manifest, zipBuf),
    ...vsRuntimeProblems(zipBuf, {
      version: o.version,
      pins: readPins(root),
      expectedSigning: win32Vsix.signing,
    }),
  ];
  if (problems.length > 0) {
    throw new Error(`qualor-vs-runtime validation failed:\n  ${problems.join('\n  ')}`);
  }

  mkdirSync(outDir, { recursive: true });
  const zipFile = path.join(outDir, vsRuntimeName(o.version));
  const manifestFile = path.join(outDir, 'runtime-manifest.json');
  writeFileSync(zipFile, zipBuf);
  writeFileSync(manifestFile, `${JSON.stringify(manifest, null, 2)}\n`);
  return { zipFile, manifestFile, manifest, signing: win32Vsix.signing };
}

if (/[\\/]vs[\\/]runtime\.ts$/.test(process.argv[1] ?? '')) {
  const { vsixDir, outDir } = parseRuntimeArgs(process.argv.slice(2));
  const v = currentVersion();
  buildVsRuntime({ version: v, vsixDir, outDir }).then(
    ({ zipFile, manifest }) => {
      const mib = (manifest.sizeBytes / 1048576).toFixed(2);
      process.stdout.write(`${path.relative(REPO_ROOT, zipFile)}  ${mib} MiB\n`);
    },
    (error: unknown) => {
      process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    },
  );
}
