import { createHash, X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { wasmFiles } from '../../cli/scripts/build-node';
import { ENGINE_BINARIES } from '../../cli/src/lsp/analyze-file';
import { PMD_EDITOR_JARS } from '../../cli/src/lsp/pmd-launcher';
import { qualorRulesPins } from '../../cli/test/install-pins';
import { qualorManifestSchema } from '../../packages/shared/src/rules/qualor';
import { REPO_ROOT, run } from '../deploy/stack';
import {
  ARTIFACT_SIGNING,
  peSecurityDirectory,
  THROWAWAY_SUBJECT,
  type SignerKind,
} from '../release/authenticode';
import { binaryFormat } from '../release/binary';
import { currentVersion, type Version } from '../release/version';
import { identity, zipListing, type ZipEntry } from '../release/vsix';
import { SONARJS_FILES, treeSha256, type TreeFile } from '../vscode/engine-folders';
import { OPENGREP_WINDOWS_DLLS } from '../vscode/pins';
import {
  ENGINE_PROGRAMS,
  pinnedManifest,
  readPins,
  type EnginesManifest,
  type PinInputs,
} from '../vscode/verify';
import { windowsPowerShellModulePath } from '../vscode/windows-check';
import {
  VS_EDITION_TARGETS,
  VS_EXTENSION_ID,
  VS_OUT,
  VS_PUBLISHER,
  VS_TARGET_ARCH,
  VS_TARGET_RANGE,
  VS_THROWAWAY_CERT_FILE,
  VS_VSIX_SIZE_LIMIT,
  VS_VSIX_SIZE_WARNING,
  vsRuntimeName,
  vsRuntimeUrl,
  vsVsixName,
} from './targets';

export interface RuntimeManifestJson {
  version: string;
  url: string;
  sha256: string;
  sizeBytes: number;
}

export interface VsRuntimeExpectation {
  version: Version;
  pins?: PinInputs;
  expectedSigning?: SignerKind;
}

export interface VsVsixExpectation {
  version: Version;
  runtimeZip?: Buffer;
  requireSigning?: boolean;
  allowMissingPkgdef?: boolean;
}

const SHA256_HEX = /^[0-9a-f]{64}$/;
const HEAD_BYTES = 4096;
const DIRECTORY_BINARIES: ReadonlySet<string> = new Set(['pmd/lib']);

/** Exact set of .NET assemblies permitted inside `qualor-vs-<version>.vsix`. */
export const VS_ALLOWED_ASSEMBLIES: ReadonlySet<string> = new Set([
  'Qualor.VisualStudio.dll',
  'Qualor.VisualStudio.Core.dll',
  'Markdig.dll',
]);

const isPeFilename = (name: string): boolean => /\.(?:dll|exe)$/i.test(name);
const isSpecificallyBannedPe = (name: string): boolean =>
  name === 'node.exe' ||
  name.startsWith('engines/') ||
  path.posix.basename(name) === 'System.Text.Encodings.Web.dll';

/** Lists every `.dll`, `.exe`, or PE-header binary inside a VSIX zip (skipping directories and unsafe paths). */
export function vsixPeCandidates(
  entries: readonly ZipEntry[],
  readData: (entry: ZipEntry) => Buffer = (e) => e.data(),
): { name: string; data: Buffer }[] {
  const out: { name: string; data: Buffer }[] = [];
  for (const entry of entries) {
    const norm = entry.name.replaceAll('\\', '/');
    if (norm.endsWith('/') || unsafeZipEntry(norm)) continue;
    const data = readData(entry);
    const hasPeHeader =
      data.length >= 0x40 && peSecurityDirectory(data.subarray(0, HEAD_BYTES)) !== null;
    if (isPeFilename(norm) || hasPeHeader) out.push({ name: norm, data });
  }
  return out;
}

const PROGRAM_KEY = {
  opengrep: 'opengrep',
  gitleaks: 'gitleaks',
  ruff: 'ruff',
  'ast-grep': 'astGrep',
  staticcheck: 'staticcheck',
} as const;

const sha256 = (data: Uint8Array | string): string =>
  createHash('sha256').update(data).digest('hex');

const mib = (bytes: number): string => (bytes / 1048576).toFixed(2);
const isRecord = (x: unknown): x is Record<string, unknown> =>
  typeof x === 'object' && x !== null && !Array.isArray(x);

/** Checks `.vsix` byte size against Visual Studio Marketplace limits (< 25 MiB; warn >= 15 MiB). */
export function vsSizeCheck(
  file: string,
  bytes: number,
): { problem: string | null; warning: string | null } {
  if (bytes >= VS_VSIX_SIZE_LIMIT) {
    return {
      problem: `${file}: ${mib(bytes)} MiB reaches the ${VS_VSIX_SIZE_LIMIT / 1048576} MiB limit for Visual Studio Marketplace`,
      warning: null,
    };
  }
  if (bytes >= VS_VSIX_SIZE_WARNING) {
    return {
      problem: null,
      warning: `${file}: ${mib(bytes)} MiB, above ${VS_VSIX_SIZE_WARNING / 1048576} MiB of the ${VS_VSIX_SIZE_LIMIT / 1048576} MiB limit`,
    };
  }
  return { problem: null, warning: null };
}

/** Validates the schema of `runtime-manifest.json` (mirroring `RuntimeManifest.cs`). */
export function parseRuntimeManifest(raw: unknown, v?: Version): RuntimeManifestJson {
  if (!isRecord(raw)) throw new Error('runtime-manifest.json is not a JSON object');
  const version = typeof raw['version'] === 'string' ? raw['version'].trim() : '';
  if (version === '' || /[/\\:\0<>'"|*?]|^\.\.?$/.test(version) || version.includes('..')) {
    throw new Error('runtime-manifest.json has an invalid version');
  }
  if (v !== undefined && version !== v.text) {
    throw new Error(`runtime-manifest.json version is ${version}, not ${v.text}`);
  }
  const url = typeof raw['url'] === 'string' ? raw['url'].trim() : '';
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error('runtime-manifest.json url is not a valid URL');
  }
  if (parsed.protocol !== 'https:' || parsed.username !== '' || parsed.password !== '') {
    throw new Error(`runtime-manifest.json url must be https:// without credentials: ${url}`);
  }
  if (v !== undefined && url !== vsRuntimeUrl(v)) {
    throw new Error(`runtime-manifest.json url is ${url}, not ${vsRuntimeUrl(v)}`);
  }
  const digest = typeof raw['sha256'] === 'string' ? raw['sha256'].trim().toLowerCase() : '';
  if (!SHA256_HEX.test(digest)) {
    throw new Error('runtime-manifest.json sha256 must be 64 hex characters');
  }
  const sizeBytes = raw['sizeBytes'];
  if (typeof sizeBytes !== 'number' || !Number.isInteger(sizeBytes) || sizeBytes <= 0) {
    throw new Error('runtime-manifest.json sizeBytes must be a positive integer');
  }
  return { version, url, sha256: digest, sizeBytes };
}

/** Checks that a runtime manifest's SHA-256 and size match the actual runtime archive bytes. */
export function runtimeManifestMatchesZip(
  manifest: RuntimeManifestJson,
  runtimeZip: Buffer,
): string[] {
  const problems: string[] = [];
  const name = `qualor-vs-runtime-${manifest.version}-win32-x64.zip`;
  if (sha256(runtimeZip) !== manifest.sha256) {
    problems.push(`runtime-manifest.json sha256 does not match ${name}`);
  }
  if (runtimeZip.length !== manifest.sizeBytes) {
    problems.push(`runtime-manifest.json sizeBytes does not match ${name}`);
  }
  return problems;
}

class ZipReader {
  readonly entries: Map<string, ZipEntry>;
  private readonly cache = new Map<string, Buffer>();
  constructor(list: ZipEntry[]) {
    this.entries = new Map(list.map((e) => [e.name.replaceAll('\\', '/'), e]));
  }
  has(name: string): boolean {
    return this.entries.has(name);
  }
  bytes(name: string): Buffer | null {
    const hit = this.cache.get(name);
    if (hit) return hit;
    const entry = this.entries.get(name);
    if (!entry) return null;
    const data = entry.data();
    this.cache.set(name, data);
    return data;
  }
  json(name: string): unknown {
    const data = this.bytes(name);
    if (data === null) return undefined;
    try {
      return JSON.parse(data.toString('utf8'));
    } catch {
      return null;
    }
  }
  under(prefix: string): TreeFile[] {
    const out: TreeFile[] = [];
    for (const name of this.entries.keys()) {
      if (name.startsWith(prefix) && !name.endsWith('/')) {
        out.push({ path: name.slice(prefix.length), data: this.bytes(name) ?? Buffer.alloc(0) });
      }
    }
    return out;
  }
}

function unsafeZipEntry(name: string): boolean {
  if (name === '' || name.startsWith('/') || name.includes('\0')) return true;
  const parts = name.split('/');
  if (parts.some((p) => p === '..' || p === '.')) return true;
  return Boolean(parts[0]?.includes(':'));
}

function leaves(x: unknown, prefix = ''): [string, unknown][] {
  if (!isRecord(x)) return [[prefix, x]];
  return Object.entries(x).flatMap(([k, val]) => leaves(val, prefix === '' ? k : `${prefix}.${k}`));
}

function leaf(x: unknown, dotted: string): unknown {
  let at: unknown = x;
  for (const key of dotted.split('.')) {
    if (!isRecord(at)) return undefined;
    at = at[key];
  }
  return at;
}

function checkPeSigned(name: string, bytes: Buffer, add: (problem: string) => void): void {
  const fmt = binaryFormat(bytes.subarray(0, HEAD_BYTES));
  if (fmt?.format !== 'pe' || fmt.arch !== 'x64') {
    add(`${name} is not a Windows x64 program`);
    return;
  }
  const sec = peSecurityDirectory(bytes.subarray(0, HEAD_BYTES));
  if (sec === null || sec.offset === 0 || sec.size === 0) {
    add(`${name} is not signed (no Authenticode certificate table)`);
  }
}

function checkRuntimeEngineFiles(z: ZipReader, add: (p: string) => void): void {
  const programs = new Set([
    ...ENGINE_PROGRAMS.map((p) => `engines/${p}.exe`),
    ...OPENGREP_WINDOWS_DLLS.map((d) => `engines/${d}`),
  ]);
  const expectedFiles = new Set<string>([
    ...programs,
    'engines/manifest.json',
    ...Object.values(ENGINE_BINARIES)
      .filter((b) => !ENGINE_PROGRAMS.some((p) => p === b) && !DIRECTORY_BINARIES.has(b))
      .map((b) => `engines/${b}`),
  ]);
  for (const req of expectedFiles) {
    const data = z.bytes(req);
    if (data === null) {
      add(req === 'engines/manifest.json' ? `${req} is missing` : `no ${req} in runtime archive`);
      continue;
    }
    if (programs.has(req)) checkPeSigned(req, data, add);
  }
  for (const file of SONARJS_FILES) {
    if (!z.has(`engines/sonarjs/${file}`)) add(`engines/sonarjs/${file} is missing`);
  }
  for (const jar of PMD_EDITOR_JARS) {
    if (!z.has(`engines/pmd/lib/${jar}`)) add(`engines/pmd/lib/${jar} is missing`);
  }
  if (!z.has('engines/pmd/conf/simplelogger.properties')) {
    add('engines/pmd/conf/simplelogger.properties is missing');
  }
}

function checkRuntimeManifestPins(
  manifest: Record<string, unknown>,
  o: VsRuntimeExpectation,
  add: (p: string) => void,
): void {
  const signing = leaf(manifest, 'signing');
  if (signing !== 'artifact-signing' && signing !== 'throwaway') {
    add('engines/manifest.json names no signer for the Windows programs');
  } else if (o.expectedSigning && signing !== o.expectedSigning) {
    add(`engines/manifest.json signing is ${String(signing)}, not ${o.expectedSigning}`);
  }
  if (!o.pins) return;
  const pinned = pinnedManifest(o.pins, 'win32-x64', o.version);
  for (const [dotted, value] of leaves(pinned)) {
    if (dotted === 'golang') continue;
    if (leaf(manifest, dotted) !== value) {
      add(`engines/manifest.json: ${dotted} does not match repository pins`);
    }
  }
}

function checkRuntimeManifestHashes(
  z: ZipReader,
  manifest: Record<string, unknown>,
  add: (p: string) => void,
): void {
  for (const prog of ENGINE_PROGRAMS) {
    const data = z.bytes(`engines/${prog}.exe`);
    if (data !== null && leaf(manifest, `${PROGRAM_KEY[prog]}.sha256`) !== sha256(data)) {
      add(`engines/${prog}.exe does not match engines/manifest.json`);
    }
  }
  const opengrepDlls = leaf(manifest, 'opengrep.dlls');
  for (const dll of OPENGREP_WINDOWS_DLLS) {
    const data = z.bytes(`engines/${dll}`);
    if (data !== null && (!isRecord(opengrepDlls) || opengrepDlls[dll] !== sha256(data))) {
      add(`engines/${dll} does not match engines/manifest.json`);
    }
  }
  const golang = z.bytes('engines/golang/run.mjs');
  if (golang !== null && leaf(manifest, 'golang.sha256') !== sha256(golang)) {
    add('engines/golang/run.mjs does not match engines/manifest.json');
  }
  if (leaf(manifest, 'sonarjs.sha256') !== treeSha256(z.under('engines/sonarjs/'))) {
    add('engines/sonarjs does not match engines/manifest.json');
  }
  if (leaf(manifest, 'pmd.sha256') !== treeSha256(z.under('engines/pmd/'))) {
    add('engines/pmd does not match engines/manifest.json');
  }
}

function runtimeEnginesProblems(
  z: ZipReader,
  o: VsRuntimeExpectation,
  add: (p: string) => void,
): void {
  checkRuntimeEngineFiles(z, add);
  const manifest = z.json('engines/manifest.json');
  if (manifest === null) {
    add('engines/manifest.json is not valid JSON');
    return;
  }
  if (!isRecord(manifest)) return;
  checkRuntimeManifestPins(manifest, o, add);
  checkRuntimeManifestHashes(z, manifest, add);
}

function checkRulesPackPins(
  data: { version: string; opengrep: string },
  pins: PinInputs,
  add: (p: string) => void,
): void {
  const pinned = qualorRulesPins(pins.installSh);
  if (data.version !== pinned.version) {
    add(`rules/manifest.json is pack ${data.version}, not install.sh's ${pinned.version}`);
  }
  if (data.opengrep !== pinned.opengrep) {
    add(`rules/manifest.json is made for OpenGrep ${data.opengrep}, not ${pinned.opengrep}`);
  }
}

function runtimeRulesProblems(
  z: ZipReader,
  pins: PinInputs | undefined,
  add: (p: string) => void,
): void {
  const raw = z.json('rules/manifest.json');
  if (raw === undefined) add('rules/manifest.json is missing');
  for (const f of ['rules/LICENSE', 'rules/NOTICE']) {
    if (!z.has(f)) add(`${f} is missing`);
  }
  const parsed = qualorManifestSchema.safeParse(raw);
  if (!parsed.success) {
    if (raw !== undefined) add('rules/manifest.json is not a valid pack manifest');
    return;
  }
  if (pins) checkRulesPackPins(parsed.data, pins, add);
  const quality = Array.isArray(parsed.data.astGrepRules) ? parsed.data.astGrepRules : [];
  for (const r of [...parsed.data.rules, ...quality]) {
    const data = z.bytes(`rules/${r.path}`);
    if (data === null) add(`rules/${r.path} is missing`);
    else if (sha256(data) !== r.sha256) add(`rules/${r.path} does not match its manifest checksum`);
  }
}

/** Verifies the structure, layout, pins, checksums, and signatures of `qualor-vs-runtime-<v>-win32-x64.zip`. */
export function vsRuntimeProblems(zip: Buffer, o: VsRuntimeExpectation): string[] {
  let list: ZipEntry[];
  try {
    list = zipListing(zip);
  } catch {
    return ['not a zip file'];
  }
  const found = new Set<string>();
  const add = (p: string): void => {
    found.add(p);
  };
  for (const e of list) {
    if (unsafeZipEntry(e.name.replaceAll('\\', '/'))) {
      add(`unsafe entry path ${e.name}`);
    }
  }
  const z = new ZipReader(list);
  const nodeBytes = z.bytes('node.exe');
  if (nodeBytes === null) add('no node.exe in runtime archive');
  else checkPeSigned('node.exe', nodeBytes, add);

  runtimeEnginesProblems(z, o, add);
  runtimeRulesProblems(z, o.pins, add);

  const notices = z.bytes('THIRD-PARTY-NOTICES.txt')?.toString('utf8') ?? null;
  if (notices === null) add('THIRD-PARTY-NOTICES.txt is missing');
  else if (!/Node\.js/i.test(notices)) {
    add('THIRD-PARTY-NOTICES.txt does not include Node.js licence notice');
  }
  return [...found];
}

function installationTargetProblems(manifestXml: string, add: (p: string) => void): void {
  const targets = [
    ...manifestXml.matchAll(/<InstallationTarget\b([^>]*)>([\s\S]*?)<\/InstallationTarget>/g),
  ];
  for (const edition of VS_EDITION_TARGETS) {
    const matched = targets.find((m) => {
      const attrs = m[1] ?? '';
      return new RegExp(`\\bId="${edition}"`).test(attrs);
    });
    if (!matched) {
      add(`extension.vsixmanifest is missing InstallationTarget ${edition}`);
      continue;
    }
    const attrs = matched[1] ?? '';
    const inner = matched[2] ?? '';
    const version = /\bVersion="([^"]*)"/.exec(attrs)?.[1];
    if (version !== VS_TARGET_RANGE) {
      add(
        `InstallationTarget ${edition} Version is ${version ?? '(none)'}, not ${VS_TARGET_RANGE}`,
      );
    }
    const arch = /<ProductArchitecture>([^<]*)<\/ProductArchitecture>/.exec(inner)?.[1]?.trim();
    if (arch !== VS_TARGET_ARCH) {
      add(
        `InstallationTarget ${edition} ProductArchitecture is ${arch ?? '(none)'}, not ${VS_TARGET_ARCH}`,
      );
    }
  }
}

function checkVsixEntries(z: ZipReader, add: (p: string) => void): void {
  for (const name of z.entries.keys()) {
    if (unsafeZipEntry(name)) {
      add(`unsafe entry path ${name}`);
      continue;
    }
    if (name.endsWith('.pdb')) add(`${name}: VSIX must not carry debug symbols (.pdb)`);
    if (path.posix.basename(name) === 'System.Text.Encodings.Web.dll') {
      add('System.Text.Encodings.Web.dll must be suppressed from VSIX');
    }
    if (name === 'node.exe' || name.startsWith('engines/') || name.startsWith('rules/')) {
      add(`${name}: thin VSIX must not bundle engines/ or node.exe`);
    }
  }
}

const VS_VSIX_TAGS_MAX_LENGTH = 100;
const VS_VSIX_TAG_MAX_LENGTH = 50;

/** Validates a Visual Studio VSIX `<Tags>` value against Schema 2.0 and Marketplace limits. */
export function vsixTagsProblems(rawTags: string): string[] {
  const trimmed = rawTags.trim();
  const problems: string[] = [];
  if (trimmed.length > VS_VSIX_TAGS_MAX_LENGTH) {
    problems.push(
      `extension.vsixmanifest <Tags> is ${trimmed.length} characters, exceeding the ${VS_VSIX_TAGS_MAX_LENGTH}-character limit`,
    );
  }
  if (trimmed.includes(',')) {
    problems.push(
      'extension.vsixmanifest <Tags> must use semicolons (;), not commas (,), to separate tags',
    );
  }
  const tags = trimmed.split(';').map((t) => t.trim());
  if (tags.some((t) => t === '')) {
    problems.push('extension.vsixmanifest <Tags> contains an empty tag');
  }
  for (const tag of tags) {
    if (tag.length > VS_VSIX_TAG_MAX_LENGTH) {
      problems.push(
        `extension.vsixmanifest <Tags> tag '${tag}' is ${tag.length} characters, exceeding the ${VS_VSIX_TAG_MAX_LENGTH}-character limit`,
      );
    }
  }
  return problems;
}

function checkVsixManifest(z: ZipReader, version: Version, add: (p: string) => void): void {
  const manifestXml = z.bytes('extension.vsixmanifest')?.toString('utf8') ?? null;
  if (manifestXml === null) {
    add('no extension.vsixmanifest in it');
    return;
  }
  const { Id, Publisher, Version: manifestVersion } = identity(manifestXml);
  if (Id !== VS_EXTENSION_ID) {
    add(`extension.vsixmanifest Identity Id is ${Id ?? '(none)'}, not ${VS_EXTENSION_ID}`);
  }
  if (Publisher !== VS_PUBLISHER) {
    add(
      `extension.vsixmanifest Identity Publisher is ${Publisher ?? '(none)'}, not ${VS_PUBLISHER}`,
    );
  }
  const wantVer = `${version.major}.${version.minor}.${version.patch}`;
  if (manifestVersion !== wantVer) {
    add(`its version is ${manifestVersion ?? '(none)'}, not ${wantVer}`);
  }
  installationTargetProblems(manifestXml, add);
  const tagsMatch = /<Tags\b[^>]*>([^<]*)<\/Tags>/.exec(manifestXml);
  if (tagsMatch !== null) {
    for (const p of vsixTagsProblems(tagsMatch[1] ?? '')) add(p);
  }
}

function checkVsixRuntimeManifest(
  z: ZipReader,
  o: VsVsixExpectation,
  add: (p: string) => void,
): void {
  const rtRaw = z.json('runtime-manifest.json');
  if (rtRaw === null) {
    add('runtime-manifest.json is not valid JSON');
    return;
  }
  if (rtRaw === undefined) return;
  try {
    const parsed = parseRuntimeManifest(rtRaw, o.version);
    if (o.runtimeZip) {
      for (const p of runtimeManifestMatchesZip(parsed, o.runtimeZip)) add(p);
    }
  } catch (e) {
    add(e instanceof Error ? e.message : String(e));
  }
}

function checkVsixBinariesAndSignature(
  list: ZipEntry[],
  z: ZipReader,
  requireSigning: boolean,
  add: (p: string) => void,
): void {
  for (const { name, data } of vsixPeCandidates(
    list,
    (e) => z.bytes(e.name.replaceAll('\\', '/')) ?? e.data(),
  )) {
    if (!VS_ALLOWED_ASSEMBLIES.has(name) && !isSpecificallyBannedPe(name)) {
      add(`${name}: unexpected PE binary in thin VSIX`);
    }
    const sec = peSecurityDirectory(data.subarray(0, HEAD_BYTES));
    if (sec === null) {
      add(`${name} is not a valid PE binary`);
    } else if (requireSigning && (sec.offset === 0 || sec.size === 0)) {
      add(`${name} is not signed (no Authenticode certificate table)`);
    }
  }
  if (!requireSigning) return;
  const hasOrigin = z.has('package/services/digital-signature/origin.psdor');
  const xmlSigs = [...z.entries.keys()].filter(
    (n) =>
      n.startsWith('package/services/digital-signature/xml-signature/') && n.endsWith('.psdsxs'),
  );
  if (!hasOrigin || xmlSigs.length === 0) {
    add('VSIX has no OPC digital signature');
  }
}

/** Verifies the structure, manifest, thin payload, and signatures of `qualor-vs-<v>.vsix`. */
export function vsVsixProblems(zip: Buffer, o: VsVsixExpectation): string[] {
  let list: ZipEntry[];
  try {
    list = zipListing(zip);
  } catch {
    return ['not a zip file'];
  }
  const found = new Set<string>();
  const add = (p: string): void => {
    found.add(p);
  };
  const z = new ZipReader(list);

  checkVsixEntries(z, add);
  checkVsixManifest(z, o.version, add);

  const required = [
    '[Content_Types].xml',
    ...VS_ALLOWED_ASSEMBLIES,
    'Resources/Icon.png',
    'LICENSE.txt',
    'cli/qualor.mjs',
    'runtime-manifest.json',
    ...wasmFiles().map((w) => `cli/wasm/${w.name}`),
    ...(o.allowMissingPkgdef ? [] : ['Qualor.VisualStudio.pkgdef']),
  ];
  for (const req of required) {
    if (!z.has(req)) add(`no ${req} in it`);
  }

  checkVsixRuntimeManifest(z, o, add);
  checkVsixBinariesAndSignature(list, z, o.requireSigning !== false, add);
  return [...found];
}

function normalizeRdnMap(subject: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const part of subject.split(/\r?\n|,\s*/)) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const rawKey = part.slice(0, eq).trim().toUpperCase();
    const key = rawKey === 'ST' ? 'S' : rawKey;
    map.set(key, part.slice(eq + 1).trim());
  }
  return map;
}

function sameDn(a: string, b: string): boolean {
  const ma = normalizeRdnMap(a);
  const mb = normalizeRdnMap(b);
  if (ma.size === 0 || ma.size !== mb.size) return false;
  for (const [k, v] of ma) {
    if (mb.get(k) !== v) return false;
  }
  return true;
}

function signerFromXmlSignature(xml: string): SignerKind | null {
  for (const m of xml.matchAll(/<X509Certificate>([^<]+)<\/X509Certificate>/g)) {
    const b64 = (m[1] ?? '').replace(/\s+/g, '');
    if (b64 === '') continue;
    try {
      const cert = new X509Certificate(Buffer.from(b64, 'base64'));
      if (cert.ca) continue;
      if (sameDn(cert.subject, ARTIFACT_SIGNING.subject)) return 'artifact-signing';
      if (sameDn(cert.subject, THROWAWAY_SUBJECT)) return 'throwaway';
    } catch {
      // Ignore unparseable cert blobs
    }
  }
  return null;
}

/** Identifies the signer of `.vsix` from the X.509 certificate embedded in its OPC `.psdsxs` signature. */
export function vsVsixSigner(zip: Buffer): SignerKind | null {
  let entries: ZipEntry[];
  try {
    entries = zipListing(zip);
  } catch {
    return null;
  }
  for (const e of entries) {
    const name = e.name.replaceAll('\\', '/');
    if (
      !name.startsWith('package/services/digital-signature/xml-signature/') ||
      !name.endsWith('.psdsxs')
    ) {
      continue;
    }
    const found = signerFromXmlSignature(e.data().toString('utf8'));
    if (found !== null) return found;
  }
  return null;
}

/** Reads who signed the Windows programs inside `qualor-vs-runtime-<v>-win32-x64.zip`. */
export function vsRuntimeSigner(zip: Buffer): SignerKind | null {
  try {
    const manifestEntry = zipListing(zip).find(
      (e) => e.name.replaceAll('\\', '/') === 'engines/manifest.json',
    );
    if (!manifestEntry) return null;
    const m = JSON.parse(manifestEntry.data().toString('utf8')) as Partial<EnginesManifest>;
    return m.signing === 'artifact-signing' || m.signing === 'throwaway' ? m.signing : null;
  } catch {
    return null;
  }
}

/** Reads and verifies `qualor-vs-runtime-<v>-win32-x64.zip` from `from` (used by `release:dry-run`). */
export function readVsRuntime(
  v: Version,
  from: string = VS_OUT,
): { name: string; data: Buffer; sha256: string; sizeBytes: number; signing: SignerKind } {
  const name = vsRuntimeName(v);
  const file = path.join(from, name);
  if (!existsSync(file)) {
    throw new Error(`${file} is missing: run pnpm vs:runtime (after pnpm vscode:package)`);
  }
  const data = readFileSync(file);
  const problems = vsRuntimeProblems(data, { version: v, pins: readPins() });
  const signing = vsRuntimeSigner(data);
  if (signing === null) problems.push(`${name}: engines/manifest.json names no signer`);
  if (problems.length > 0) throw new Error(`${name}:\n  ${problems.join('\n  ')}`);
  return {
    name,
    data,
    sha256: sha256(data),
    sizeBytes: data.length,
    signing: signing as SignerKind,
  };
}

/** Reads and verifies `qualor-vs-<v>.vsix` from `from` (used by `release:dry-run`). */
export function readVsVsix(
  v: Version,
  from: string = VS_OUT,
  runtimeZip?: Buffer,
): { name: string; version: string; data: Buffer; signing: SignerKind } {
  const name = vsVsixName(v);
  const file = path.join(from, name);
  if (!existsSync(file)) {
    throw new Error(`${file} is missing: run pnpm vs:package (after pnpm release:version)`);
  }
  const data = readFileSync(file);
  const size = vsSizeCheck(name, data.length).problem;
  const problems = [
    ...vsVsixProblems(data, { version: v, runtimeZip, requireSigning: true }),
    ...(size === null ? [] : [size]),
  ];
  const signing = vsVsixSigner(data);
  if (signing === null) {
    problems.push(`${name}: OPC signature does not identify Artifact Signing or throwaway signer`);
  }
  if (problems.length > 0) throw new Error(`${name}:\n  ${problems.join('\n  ')}`);
  return {
    name,
    version: `${v.major}.${v.minor}.${v.patch}`,
    data,
    signing: signing as SignerKind,
  };
}

/** Reads and verifies both the Visual Studio runtime archive and thin `.vsix` from `from`. */
export function readVsArtifacts(
  v: Version,
  from: string = VS_OUT,
  o: { allowDryRunManifest?: boolean } = {},
): {
  runtime: { name: string; data: Buffer; sha256: string; sizeBytes: number; signing: SignerKind };
  vsix: { name: string; version: string; data: Buffer; signing: SignerKind };
} {
  const runtime = readVsRuntime(v, from);
  const vsix = readVsVsix(v, from, o.allowDryRunManifest ? undefined : runtime.data);
  return { runtime, vsix };
}

const VERIFY_USAGE =
  'usage: pnpm vs:verify [--out-dir <dir>] [--strict-signing] [--throwaway <cer>] [--allow-no-pkgdef] [--allow-no-runtime-zip]';

function requireVerifyOptionValue(rest: readonly string[], index: number): string {
  const next = rest[index];
  if (!next || next.startsWith('--')) throw new Error(VERIFY_USAGE);
  return next;
}

export function parseVerifyVsArgs(argv: readonly string[]): {
  outDir: string;
  strictSigning: boolean;
  throwawayCert: string | null;
  allowNoPkgdef: boolean;
  allowNoRuntimeZip: boolean;
} {
  const rest = argv.filter((a) => a !== '--');
  let outDir = VS_OUT;
  let strictSigning = false;
  let throwawayCert: string | null = null;
  let allowNoPkgdef = false;
  let allowNoRuntimeZip = false;
  let i = 0;
  while (i < rest.length) {
    const arg = rest[i];
    switch (arg) {
      case '--strict-signing':
        strictSigning = true;
        i += 1;
        break;
      case '--allow-no-pkgdef':
        allowNoPkgdef = true;
        i += 1;
        break;
      case '--allow-no-runtime-zip':
        allowNoRuntimeZip = true;
        i += 1;
        break;
      case '--out-dir':
        outDir = path.resolve(requireVerifyOptionValue(rest, i + 1));
        i += 2;
        break;
      case '--throwaway':
        throwawayCert = path.resolve(requireVerifyOptionValue(rest, i + 1));
        i += 2;
        break;
      default:
        throw new Error(VERIFY_USAGE);
    }
  }
  if (strictSigning && throwawayCert !== null) {
    throw new Error(`${VERIFY_USAGE}\n(--strict-signing and --throwaway exclude each other)`);
  }
  return { outDir, strictSigning, throwawayCert, allowNoPkgdef, allowNoRuntimeZip };
}

function powershell(command: string): string {
  const r = run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command], {
    timeoutMs: 120_000,
    env: { PSModulePath: windowsPowerShellModulePath(process.env) },
  });
  if (r.code !== 0) throw new Error(`powershell failed (exit ${r.code}): ${r.stderr.trim()}`);
  return r.stdout;
}

export interface PeAuthStatus {
  status: string;
  subject: string | null;
  timestamper: string | null;
  thumbprint: string | null;
  statusMessage: string | null;
}

export interface OpcAuthStatus {
  isSigned: boolean;
  verifyResult: string;
  subject: string | null;
  chainValid: boolean;
  thumbprint: string | null;
}

export function parsePeAuthJson(json: string): PeAuthStatus {
  const p = JSON.parse(json) as {
    Status?: unknown;
    Subject?: unknown;
    TimeStamper?: unknown;
    Thumbprint?: unknown;
    StatusMessage?: unknown;
  };
  const str = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);
  return {
    status: str(p.Status) ?? 'Unknown',
    subject: str(p.Subject),
    timestamper: str(p.TimeStamper),
    thumbprint: str(p.Thumbprint)?.toUpperCase() ?? null,
    statusMessage: str(p.StatusMessage),
  };
}

function peAuthStatus(filePath: string): PeAuthStatus {
  const esc = filePath.replaceAll("'", "''");
  const out = powershell(
    `Get-AuthenticodeSignature -LiteralPath '${esc}' | Select-Object @{n='Status';e={$_.Status.ToString()}},@{n='Subject';e={$_.SignerCertificate.Subject}},@{n='TimeStamper';e={$_.TimeStamperCertificate.Subject}},@{n='Thumbprint';e={$_.SignerCertificate.Thumbprint}},@{n='StatusMessage';e={$_.StatusMessage}} | ConvertTo-Json`,
  );
  return parsePeAuthJson(out);
}

function opcStatus(vsixPath: string, throwawayCertPath: string | null): OpcAuthStatus {
  const esc = vsixPath.replaceAll("'", "''");
  const certEsc = throwawayCertPath ? throwawayCertPath.replaceAll("'", "''") : '';
  const script = [
    'Add-Type -AssemblyName WindowsBase',
    `$pkg = [System.IO.Packaging.Package]::Open('${esc}', [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read)`,
    'try {',
    '  $mgr = New-Object System.IO.Packaging.PackageDigitalSignatureManager($pkg)',
    '  if (-not $mgr.IsSigned) { @{ IsSigned = $false; VerifyResult = "Unsigned"; Subject = $null; ChainValid = $false; Thumbprint = $null } | ConvertTo-Json; exit 0 }',
    '  $res = $mgr.VerifySignatures($false)',
    '  $sig = $mgr.Signatures[0]',
    '  $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain',
    '  $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck',
    ...(certEsc
      ? [
          `  $extra = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('${certEsc}')`,
          '  $null = $chain.ChainPolicy.ExtraStore.Add($extra)',
          '  $chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::AllowUnknownCertificateAuthority',
        ]
      : []),
    '  $chainOk = $chain.Build($sig.Signer)',
    '  @{ IsSigned = $true; VerifyResult = $res.ToString(); Subject = $sig.Signer.Subject; ChainValid = $chainOk; Thumbprint = $sig.Signer.Thumbprint } | ConvertTo-Json',
    '} finally { $pkg.Close() }',
  ].join('; ');
  const parsed = JSON.parse(powershell(script)) as {
    IsSigned?: boolean;
    VerifyResult?: string;
    Subject?: string | null;
    ChainValid?: boolean;
    Thumbprint?: string | null;
  };
  return {
    isSigned: Boolean(parsed.IsSigned),
    verifyResult: parsed.VerifyResult ?? 'Unknown',
    subject: typeof parsed.Subject === 'string' && parsed.Subject !== '' ? parsed.Subject : null,
    chainValid: Boolean(parsed.ChainValid),
    thumbprint:
      typeof parsed.Thumbprint === 'string' && parsed.Thumbprint !== ''
        ? parsed.Thumbprint.toUpperCase()
        : null,
  };
}

/** Validates a PE Authenticode status record, allowing non-admin untrusted-root match only for pinned throwaway certs. */
export function peAuthProblems(
  base: string,
  s: PeAuthStatus,
  o: {
    expectedSubject: string | RegExp;
    requireTimestamp: boolean;
    allowUntrustedThrowawayThumbprint: string | null;
  },
): string[] {
  const problems: string[] = [];
  const untrustedSelfSignedOk =
    o.allowUntrustedThrowawayThumbprint !== null &&
    s.status === 'UnknownError' &&
    s.thumbprint === o.allowUntrustedThrowawayThumbprint &&
    (s.statusMessage ?? '').toLowerCase().includes('not trusted by the trust provider');
  if (s.status !== 'Valid' && !untrustedSelfSignedOk) {
    problems.push(`${base}: Authenticode status ${s.status}, not Valid`);
    return problems;
  }
  const match =
    typeof o.expectedSubject === 'string'
      ? s.subject !== null && sameDn(s.subject, o.expectedSubject)
      : s.subject !== null && o.expectedSubject.test(s.subject);
  if (!match) {
    problems.push(
      `${base} is signed by ${s.subject ?? '(nobody)'}, not ${String(o.expectedSubject)}`,
    );
  }
  if (o.requireTimestamp && s.timestamper === null) {
    problems.push(`${base} has no RFC 3161 timestamp`);
  }
  return problems;
}

/** Validates an OPC VSIX digital signature record, matching pinned throwaway thumbprint if not store-trusted. */
export function opcAuthProblems(
  base: string,
  opc: OpcAuthStatus,
  o: {
    expectedSubject: string;
    requireThumbprint: string | null;
  },
): string[] {
  if (!opc.isSigned || opc.verifyResult !== 'Success') {
    return [`${base}: OPC signature invalid (${opc.verifyResult})`];
  }
  if (!opc.chainValid) {
    return [`${base}: OPC signer certificate chain did not validate`];
  }
  if (o.requireThumbprint !== null && opc.thumbprint !== o.requireThumbprint) {
    return [`${base}: OPC signer certificate does not match throwaway certificate`];
  }
  if (opc.subject === null || !sameDn(opc.subject, o.expectedSubject)) {
    return [`${base} is OPC-signed by ${opc.subject ?? '(nobody)'}, not ${o.expectedSubject}`];
  }
  return [];
}

function checkPeAuth(
  filePath: string,
  displayName: string,
  expectedSubject: string | RegExp,
  requireTimestamp: boolean,
  allowUntrustedThrowawayThumbprint: string | null,
  problems: string[],
): void {
  const s = peAuthStatus(filePath);
  problems.push(
    ...peAuthProblems(displayName, s, {
      expectedSubject,
      requireTimestamp,
      allowUntrustedThrowawayThumbprint,
    }),
  );
}

function certSha1Thumbprint(certFile: string): string {
  return new X509Certificate(readFileSync(certFile)).fingerprint.replaceAll(':', '').toUpperCase();
}

function tryImportLocalMachineThrowaway(
  certFile: string,
  thumb: string,
): { storeRoot: 'LocalMachine'; thumbprint: string } | null {
  const esc = certFile.replaceAll("'", "''");
  try {
    powershell(
      `$ErrorActionPreference = 'Stop'; Import-Certificate -FilePath '${esc}' -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null; Import-Certificate -FilePath '${esc}' -CertStoreLocation Cert:\\LocalMachine\\TrustedPublisher | Out-Null`,
    );
    return { storeRoot: 'LocalMachine', thumbprint: thumb };
  } catch {
    return null;
  }
}

function removeThrowawayCert(info: { storeRoot: string; thumbprint: string }): void {
  for (const store of ['Root', 'TrustedPublisher']) {
    try {
      powershell(
        `Remove-Item -LiteralPath 'Cert:\\${info.storeRoot}\\${store}\\${info.thumbprint}' -ErrorAction SilentlyContinue`,
      );
    } catch {
      // Never hide verification errors
    }
  }
}

function verifyWindowsRuntimeBinaries(
  rtData: Buffer,
  work: string,
  strictSigning: boolean,
  problems: string[],
): void {
  const rtEntries = zipListing(rtData);
  const nodeEntry = rtEntries.find((e) => e.name.replaceAll('\\', '/') === 'node.exe');
  if (nodeEntry) {
    const outNode = path.join(work, 'node.exe');
    writeFileSync(outNode, nodeEntry.data());
    checkPeAuth(outNode, 'node.exe', /^CN=OpenJS Foundation\b/, true, null, problems);
  }
  const rtSigner = vsRuntimeSigner(rtData);
  const engineSubject =
    rtSigner === 'throwaway' && !strictSigning ? THROWAWAY_SUBJECT : ARTIFACT_SIGNING.subject;
  const engineTs = rtSigner === 'artifact-signing' || strictSigning;
  for (const bin of [...ENGINE_PROGRAMS.map((p) => `${p}.exe`), ...OPENGREP_WINDOWS_DLLS]) {
    const entry = rtEntries.find((e) => e.name.replaceAll('\\', '/') === `engines/${bin}`);
    if (!entry) continue;
    const outBin = path.join(work, bin);
    writeFileSync(outBin, entry.data());
    checkPeAuth(outBin, bin, engineSubject, engineTs, null, problems);
  }
}

function verifyWindowsSignatures(
  vsixPath: string,
  vsixData: Buffer,
  rtData: Buffer | undefined,
  o: { outDir: string; strictSigning: boolean; throwawayCert: string | null },
  problems: string[],
): void {
  const certPath =
    o.throwawayCert ??
    (!o.strictSigning && existsSync(path.join(o.outDir, VS_THROWAWAY_CERT_FILE))
      ? path.join(o.outDir, VS_THROWAWAY_CERT_FILE)
      : null);
  const expectedSubject = certPath !== null ? THROWAWAY_SUBJECT : ARTIFACT_SIGNING.subject;
  const requireTimestamp = certPath === null;

  mkdirSync(path.join(REPO_ROOT, '.tmp'), { recursive: true });
  const work = mkdtempSync(path.join(REPO_ROOT, '.tmp', 'vs-verify-'));
  let trusted: { storeRoot: 'LocalMachine'; thumbprint: string } | null = null;
  let untrustedThrowawayThumb: string | null = null;
  try {
    if (certPath !== null) {
      const thumb = certSha1Thumbprint(certPath);
      trusted = tryImportLocalMachineThrowaway(certPath, thumb);
      if (trusted === null) untrustedThrowawayThumb = thumb;
    }

    const opc = opcStatus(vsixPath, untrustedThrowawayThumb !== null ? certPath : null);
    problems.push(
      ...opcAuthProblems(path.basename(vsixPath), opc, {
        expectedSubject,
        requireThumbprint: untrustedThrowawayThumb,
      }),
    );

    for (const { name, data } of vsixPeCandidates(zipListing(vsixData))) {
      const outFile = path.join(work, ...name.split('/'));
      mkdirSync(path.dirname(outFile), { recursive: true });
      writeFileSync(outFile, data);
      checkPeAuth(
        outFile,
        name,
        expectedSubject,
        requireTimestamp,
        untrustedThrowawayThumb,
        problems,
      );
    }

    if (rtData !== undefined) {
      verifyWindowsRuntimeBinaries(rtData, work, o.strictSigning, problems);
    }
  } finally {
    if (trusted !== null) removeThrowawayCert(trusted);
    rmSync(work, { recursive: true, force: true });
  }
}

/** Full cross-platform + Windows Authenticode/OPC verification for `pnpm vs:verify`. */
export function verifyVsOutput(o: {
  version: Version;
  outDir: string;
  strictSigning: boolean;
  throwawayCert: string | null;
  allowNoPkgdef: boolean;
  allowNoRuntimeZip: boolean;
}): string[] {
  const vsixPath = path.join(o.outDir, vsVsixName(o.version));
  if (!existsSync(vsixPath)) return [`${vsixPath} is missing`];
  const vsixData = readFileSync(vsixPath);

  const rtPath = path.join(o.outDir, vsRuntimeName(o.version));
  let rtData: Buffer | undefined;
  const problems: string[] = [];
  if (existsSync(rtPath)) {
    rtData = readFileSync(rtPath);
    problems.push(
      ...vsRuntimeProblems(rtData, {
        version: o.version,
        pins: readPins(),
        ...(o.strictSigning ? { expectedSigning: 'artifact-signing' } : {}),
      }),
    );
  } else if (!o.allowNoRuntimeZip) {
    problems.push(
      `${rtPath} is missing (pass --allow-no-runtime-zip only for standalone dry runs)`,
    );
  }

  const size = vsSizeCheck(path.basename(vsixPath), vsixData.length);
  if (size.warning) process.stdout.write(`warning: ${size.warning}\n`);
  if (size.problem) problems.push(size.problem);

  problems.push(
    ...vsVsixProblems(vsixData, {
      version: o.version,
      runtimeZip: rtData,
      requireSigning: true,
      allowMissingPkgdef: o.allowNoPkgdef,
    }),
  );

  if (process.platform === 'win32') {
    verifyWindowsSignatures(vsixPath, vsixData, rtData, o, problems);
  }
  return problems;
}

if (/[\\/]vs[\\/]verify\.ts$/.test(process.argv[1] ?? '')) {
  const args = parseVerifyVsArgs(process.argv.slice(2));
  const problems = verifyVsOutput({ ...args, version: currentVersion() });
  if (problems.length > 0) {
    process.stderr.write(`${problems.join('\n')}\n`);
    process.exitCode = 1;
  } else {
    process.stdout.write(`verified ${vsVsixName(currentVersion())}\n`);
  }
}
