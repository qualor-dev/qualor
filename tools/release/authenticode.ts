import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { must, REPO_ROOT, run } from '../deploy/stack';
import { fetchPinned } from '../vscode/fetch';
import { hostUser } from './toolbox';

/**
 * Authenticode signing of Windows programs with jsign (D9). A release is signed with Azure
 * Artifact Signing; dry runs, tests and CI with a throwaway self-signed certificate made at run
 * time. jsign runs in the scanner's own Temurin JRE. No keystore, certificate, token or password
 * is ever committed, logged or passed as an argument: the password and the token reach the
 * container only as environment variables, and the throwaway keystore lives under `workDir` (in
 * `.tmp/`) for the length of one run.
 */

// jsign 7.6, released 2026-10-12. SHA-256 of jsign-7.6.jar, checked on 2026-12-01 against both
// sources, which agree: the GitHub release asset's digest (gh api repos/ebourg/jsign/releases/latest)
// and the Maven Central jar (https://repo1.maven.org/maven2/net/jsign/jsign/7.6/jsign-7.6.jar).
export const JSIGN_VERSION = '7.6';
export const JSIGN_SHA256 = '6cf58aa080e7ff82656f320cff8d4a3bff30408df8766806dcba3740dd839fa5';

export const jsignUrl = (version: string): string =>
  `https://github.com/ebourg/jsign/releases/download/${version}/jsign-${version}.jar`;

export const ARTIFACT_SIGNING = {
  keystore: 'eus.codesigning.azure.net',
  account: 'Qualor',
  profile: 'qualor',
  subject: 'CN=Gurfing Oy, O=Gurfing Oy, L=Espoo, S=Uusimaa, C=FI',
  // http on purpose: Microsoft documents this RFC 3161 endpoint for Artifact Signing over http, and
  // the timestamp token it returns is signed by the time-stamping authority, not by the transport.
  timestampUrl: 'http://timestamp.acs.microsoft.com',
  resource: 'https://codesigning.azure.net',
} as const;

export const THROWAWAY_SUBJECT = 'CN=Qualor throwaway signing';

export type SignerKind = 'artifact-signing' | 'throwaway';

const PASSWORD_VAR = 'QUALOR_THROWAWAY_PASSWORD';
const TOKEN_VAR = 'QUALOR_ARTIFACT_SIGNING_TOKEN';
const DOCKERFILE = 'deploy/scanner/Dockerfile';

/** `--sign <kind>` of a command line; the throwaway when it is absent. */
export function signerKindArgument(args: readonly string[]): SignerKind {
  const at = args.indexOf('--sign');
  if (at < 0) return 'throwaway';
  const value = args[at + 1];
  if (value === 'artifact-signing' || value === 'throwaway') return value;
  throw new Error(`--sign takes artifact-signing or throwaway, not ${value ?? ''}`);
}

/** Throws where Artifact Signing may not run: Windows (release.yml runs it on Linux). */
export function assertSignerRunsHere(
  kind: SignerKind,
  platform: NodeJS.Platform = process.platform,
): void {
  if (kind === 'artifact-signing' && platform === 'win32') {
    throw new Error(
      '--sign artifact-signing runs where release.yml runs it (Linux, after azure/login); on Windows, sign by hand with signtool',
    );
  }
}

/** The image of the Dockerfile's `jre` stage. */
export function jreImage(dockerfile: string): string {
  const image = /^FROM\s+(\S+)\s+AS\s+jre\s*$/im.exec(dockerfile)?.[1];
  if (image === undefined) throw new Error(`${DOCKERFILE} has no jre stage`);
  return image;
}

/** The arguments after `java -jar jsign-<v>.jar`; `files` are the paths inside the container. */
export function jsignArgs(kind: SignerKind, files: readonly string[]): string[] {
  if (kind === 'artifact-signing') {
    const a = ARTIFACT_SIGNING;
    return [
      '--storetype',
      'TRUSTEDSIGNING',
      '--keystore',
      a.keystore,
      '--storepass',
      `env:${TOKEN_VAR}`,
      '--alias',
      `${a.account}/${a.profile}`,
      '--alg',
      'SHA-256',
      '--tsaurl',
      a.timestampUrl,
      '--tsmode',
      'RFC3161',
      ...files,
    ];
  }
  return [
    '--storetype',
    'PKCS12',
    '--keystore',
    '/work/throwaway.p12',
    '--storepass',
    `env:${PASSWORD_VAR}`,
    '--alias',
    'throwaway',
    '--alg',
    'SHA-256',
    ...files,
  ];
}

export interface Signed {
  file: string;
  sha256: string;
}

export interface SigningRecord {
  signer: SignerKind;
  subject: string;
  files: Signed[];
  /** The throwaway's certificate (PEM); null for Artifact Signing. */
  certificate: string | null;
}

/** An access token for Artifact Signing from the Azure CLI; never logged. */
export function azAccessToken(): string {
  const args = [
    'account',
    'get-access-token',
    '--resource',
    ARTIFACT_SIGNING.resource,
    '--query',
    'accessToken',
    '-o',
    'tsv',
  ];
  let result: { code: number; stdout: string; stderr: string };
  try {
    result = run('az', args);
  } catch (e) {
    result = { code: 1, stdout: '', stderr: e instanceof Error ? e.message : String(e) };
  }
  const token = result.stdout.trim();
  if (result.code !== 0 || token === '') {
    throw new Error(
      `--sign artifact-signing needs the Azure CLI signed in (azure/login in release.yml): az account get-access-token failed: ${result.stderr.trim().slice(-500)}`,
    );
  }
  return token;
}

/** The certificate table (data directory 4) of a PE file; null when it is not a PE file. */
export function peSecurityDirectory(b: Uint8Array): { offset: number; size: number } | null {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  if (b.length < 0x40 || b[0] !== 0x4d || b[1] !== 0x5a) return null;
  const pe = v.getUint32(0x3c, true);
  if (pe + 28 > b.length) return null;
  if (v.getUint32(pe, true) !== 0x00004550) return null;
  const optional = pe + 24;
  const magic = v.getUint16(optional, true);
  // The data directories follow the optional header's fixed part: 112 bytes in PE32+, 96 in PE32.
  let fixedPart = -1;
  if (magic === 0x20b) fixedPart = 112;
  else if (magic === 0x10b) fixedPart = 96;
  const directories = optional + fixedPart;
  if (directories < optional) return null;
  const at = directories + 4 * 8;
  if (at + 8 > b.length) return null;
  return { offset: v.getUint32(at, true), size: v.getUint32(at + 4, true) };
}

/**
 * The `docker run` arguments and environment of one signing run. The secret (the throwaway's
 * password or the Artifact Signing token) goes into `env` only; the arguments name the variable.
 * Only the throwaway run has no network.
 */
export function signerContainer(
  kind: SignerKind,
  o: {
    image: string;
    workDir: string;
    jarDir: string;
    signDir: string;
    user: string | null;
    /** The paths of the programs inside the container. */
    files: readonly string[];
    secret: string;
  },
): { args: string[]; env: Record<string, string> } {
  const jsign = ['java', '-jar', `/jsign/jsign-${JSIGN_VERSION}.jar`, ...jsignArgs(kind, o.files)];
  const storepass = `-storepass:env ${PASSWORD_VAR}`;
  const throwaway = kind === 'throwaway';
  const secretVar = throwaway ? PASSWORD_VAR : TOKEN_VAR;
  const script = throwaway
    ? [
        `keytool -genkeypair -alias throwaway -keyalg RSA -keysize 3072 -sigalg SHA256withRSA -dname "${THROWAWAY_SUBJECT}" -validity 2 -ext EKU=codeSigning -ext KU=digitalSignature -storetype PKCS12 -keystore /work/throwaway.p12 ${storepass} -keypass:env ${PASSWORD_VAR}`,
        `keytool -exportcert -rfc -alias throwaway -keystore /work/throwaway.p12 ${storepass} -file /work/throwaway.cer`,
        jsign.join(' '),
      ].join(' && ')
    : jsign.join(' ');
  const args = [
    'run',
    '--rm',
    ...(throwaway ? ['--network', 'none'] : []),
    ...(o.user ? ['--user', o.user] : []),
    '--tmpfs',
    '/tmp',
    '-e',
    'HOME=/tmp',
    // The name only: docker takes the value from run's environment.
    '-e',
    secretVar,
    '-v',
    `${o.workDir}:/work`,
    '-v',
    `${o.jarDir}:/jsign:ro`,
    '-v',
    `${o.signDir}:/sign`,
    o.image,
    'sh',
    '-c',
    script,
  ];
  return { args, env: { [secretVar]: o.secret, MSYS_NO_PATHCONV: '1' } };
}

/** Signs the programs in place; `files` lie in one directory. */
export async function signPe(o: {
  kind: SignerKind;
  files: readonly string[];
  workDir: string;
  cacheDir: string;
  root?: string;
  platform?: NodeJS.Platform;
  token?: () => string;
  /** uid:gid for the container; default hostUser(). */
  user?: string;
}): Promise<SigningRecord> {
  assertSignerRunsHere(o.kind, o.platform);
  const root = o.root ?? REPO_ROOT;
  const files = o.files.map((f) => path.resolve(f));
  const dirs = new Set(files.map((f) => path.dirname(f)));
  const signDir = [...dirs][0];
  if (signDir === undefined || dirs.size !== 1) {
    throw new Error('the files to sign must lie in one directory');
  }
  const workDir = path.resolve(o.workDir);
  const image = jreImage(readFileSync(path.join(root, DOCKERFILE), 'utf8'));
  const jar = await fetchPinned({
    url: jsignUrl(JSIGN_VERSION),
    sha256: JSIGN_SHA256,
    pinName: 'JSIGN_SHA256',
    pinFile: 'tools/release/authenticode.ts',
    cacheDir: path.resolve(o.cacheDir),
  });
  const jarDir = path.join(workDir, 'jsign');
  mkdirSync(jarDir, { recursive: true });
  writeFileSync(path.join(jarDir, `jsign-${JSIGN_VERSION}.jar`), jar);

  const p12 = path.join(workDir, 'throwaway.p12');
  const cer = path.join(workDir, 'throwaway.cer');
  const secret =
    o.kind === 'throwaway' ? randomBytes(32).toString('hex') : (o.token ?? azAccessToken)();
  const { args, env } = signerContainer(o.kind, {
    image,
    workDir,
    jarDir,
    signDir,
    user: o.user ?? hostUser() ?? null,
    files: files.map((f) => `/sign/${path.basename(f)}`),
    secret,
  });
  try {
    must(run('docker', args, { env, timeoutMs: 10 * 60_000 }), 'docker run (jsign)');
    const certificate = o.kind === 'throwaway' ? readFileSync(cer, 'utf8') : null;
    const signed: Signed[] = [];
    for (const [i, file] of o.files.entries()) {
      const bytes = readFileSync(files[i] ?? file);
      if ((peSecurityDirectory(bytes)?.size ?? 0) === 0) {
        throw new Error(`${file} is still unsigned after jsign`);
      }
      signed.push({ file, sha256: createHash('sha256').update(bytes).digest('hex') });
    }
    return {
      signer: o.kind,
      subject: o.kind === 'throwaway' ? THROWAWAY_SUBJECT : ARTIFACT_SIGNING.subject,
      files: signed,
      certificate,
    };
  } finally {
    rmSync(p12, { force: true });
    rmSync(cer, { force: true });
  }
}
