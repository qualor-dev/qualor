import { randomBytes } from 'node:crypto';
import {
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { wasmFiles } from '../../cli/scripts/build-node';
import { must, REPO_ROOT, run } from '../deploy/stack';
import {
  ARTIFACT_SIGNING,
  signerKindArgument,
  THROWAWAY_SUBJECT,
  type SignerKind,
} from '../release/authenticode';
import { currentVersion, type Version } from '../release/version';
import { zipListing } from '../release/vsix';
import { fetchPinned } from '../vscode/fetch';
import { dryRunRuntimeManifest } from './runtime';
import {
  SIGN_CLI,
  VS_CACHE,
  VS_OUT,
  VS_PROJECT_REL,
  VS_THROWAWAY_CERT_FILE,
  VS_WORK,
  vsRuntimeName,
  vsVsixName,
} from './targets';
import { parseRuntimeManifest, verifyVsOutput, type RuntimeManifestJson } from './verify';

const USAGE =
  'usage: pnpm vs:package [--sign artifact-signing|throwaway] [--runtime-manifest <path>] [--dry-run-manifest] [--no-pkgdef] [--msbuild <path>]';

export interface PackageVsOptions {
  version: Version;
  signer: SignerKind;
  outDir: string;
  workDir: string;
  cacheDir: string;
  runtimeManifest: string | null;
  dryRunManifest: boolean;
  noPkgdef: boolean;
  msbuildPath: string | null;
  root?: string;
}

function requireOptionValue(rest: readonly string[], index: number): string {
  const val = rest[index];
  if (!val || val.startsWith('--')) throw new Error(USAGE);
  return val;
}

export function parsePackageVsArgs(
  argv: readonly string[],
): Omit<PackageVsOptions, 'version' | 'root'> {
  const rest = argv.filter((a) => a !== '--');
  let signer: SignerKind = 'throwaway';
  let outDir = VS_OUT;
  let runtimeManifest: string | null = null;
  let dryRunManifest = false;
  let noPkgdef = false;
  let msbuildPath: string | null = null;

  let i = 0;
  while (i < rest.length) {
    const arg = rest[i];
    switch (arg) {
      case '--dry-run-manifest':
        dryRunManifest = true;
        i += 1;
        break;
      case '--no-pkgdef':
        noPkgdef = true;
        i += 1;
        break;
      case '--sign':
        signer = signerKindArgument(['--sign', requireOptionValue(rest, i + 1)]);
        i += 2;
        break;
      case '--runtime-manifest':
        runtimeManifest = path.resolve(requireOptionValue(rest, i + 1));
        i += 2;
        break;
      case '--out-dir':
        outDir = path.resolve(requireOptionValue(rest, i + 1));
        i += 2;
        break;
      case '--msbuild':
        msbuildPath = path.resolve(requireOptionValue(rest, i + 1));
        i += 2;
        break;
      default:
        throw new Error(USAGE);
    }
  }
  return {
    signer,
    outDir,
    workDir: VS_WORK,
    cacheDir: VS_CACHE,
    runtimeManifest,
    dryRunManifest,
    noPkgdef,
    msbuildPath,
  };
}

/** Locates built `cli/dist-node/qualor.mjs` (or `integrations/vscode/dist-ext/cli`) with all WASM files. */
export function cliBundleDir(root: string = REPO_ROOT): string {
  const candidates = [
    path.join(root, 'cli', 'dist-node'),
    path.join(root, 'integrations', 'vscode', 'dist-ext', 'cli'),
  ];
  const found = candidates.find((d) => existsSync(path.join(d, 'qualor.mjs')));
  if (!found) {
    throw new Error('cli/dist-node/qualor.mjs is missing: run pnpm cli:build-node');
  }
  for (const w of wasmFiles()) {
    const file = path.join(found, 'wasm', w.name);
    if (!existsSync(file)) {
      throw new Error(`${path.relative(root, file)} is missing: run pnpm cli:build-node`);
    }
  }
  return found;
}

export function msbuildArgs(csprojPath: string, o: { noPkgdef: boolean }): string[] {
  return [
    csprojPath,
    '/restore',
    '/t:Build',
    '/p:Configuration=Release',
    '/p:Platform=AnyCPU',
    '/p:DeployExtension=false',
    '/p:UseSharedCompilation=false',
    '/nr:false',
    ...(o.noPkgdef ? ['/p:GeneratePkgDefFile=false'] : []),
    '/m',
    '/v:minimal',
  ];
}

/** Arguments passed to Microsoft Sign CLI (`dotnet sign.dll ...`) to sign nested DLLs and the OPC `.vsix`. */
export function signCliArgs(
  kind: SignerKind,
  o: { vsixFile: string; pfxFile?: string; password?: string },
): string[] {
  const metadata = [
    '-t',
    ARTIFACT_SIGNING.timestampUrl,
    '-d',
    'Qualor for Visual Studio',
    '-u',
    'https://qualor.dev/docs/visual-studio',
  ];
  if (kind === 'artifact-signing') {
    return [
      'code',
      'artifact-signing',
      '-ase',
      `https://${ARTIFACT_SIGNING.keystore}`,
      '-asa',
      ARTIFACT_SIGNING.account,
      '-ascp',
      ARTIFACT_SIGNING.profile,
      '-act',
      'azure-cli',
      ...metadata,
      o.vsixFile,
    ];
  }
  return [
    'code',
    'certificate-store',
    '-cf',
    o.pfxFile ?? '',
    '-p',
    o.password ?? '',
    ...metadata,
    o.vsixFile,
  ];
}

function findMsbuild(explicit: string | null): string {
  if (explicit) {
    if (!existsSync(explicit)) throw new Error(`MSBuild not found at ${explicit}`);
    return explicit;
  }
  if (process.env['MSBUILD_EXE'] && existsSync(process.env['MSBUILD_EXE'])) {
    return process.env['MSBUILD_EXE'];
  }
  const vswhere = 'C:\\Program Files (x86)\\Microsoft Visual Studio\\Installer\\vswhere.exe';
  if (existsSync(vswhere)) {
    const r = run(vswhere, [
      '-latest',
      '-prerelease',
      '-products',
      '*',
      '-requires',
      'Microsoft.Component.MSBuild',
      '-find',
      'MSBuild\\**\\Bin\\MSBuild.exe',
    ]);
    const hit = r.stdout
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l !== '' && existsSync(l));
    if (hit) return hit;
  }
  for (const year of ['18', '2022', '17']) {
    for (const sku of ['Enterprise', 'Professional', 'Community', 'BuildTools']) {
      const candidate = `C:\\Program Files\\Microsoft Visual Studio\\${year}\\${sku}\\MSBuild\\Current\\Bin\\MSBuild.exe`;
      if (existsSync(candidate)) return candidate;
    }
  }
  throw new Error('MSBuild.exe not found (install Visual Studio 2022/2026 or pass --msbuild)');
}

function createThrowawayCert(pfxFile: string, cerFile: string, password: string): void {
  const pfxEsc = pfxFile.replaceAll("'", "''");
  const cerEsc = cerFile.replaceAll("'", "''");
  const script = [
    '$rsa = [System.Security.Cryptography.RSA]::Create(3072)',
    `try {`,
    `  $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('${THROWAWAY_SUBJECT}', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)`,
    '  $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $false))',
    '  $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))',
    '  $eku = New-Object System.Security.Cryptography.OidCollection',
    "  $null = $eku.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3', 'Code Signing'))",
    '  $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku, $false))',
    '  $now = [DateTimeOffset]::UtcNow',
    '  $cert = $req.CreateSelfSigned($now.AddMinutes(-5), $now.AddDays(2))',
    `  [System.IO.File]::WriteAllBytes('${pfxEsc}', $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $env:QUALOR_THROWAWAY_PASSWORD))`,
    "  $b64 = [Convert]::ToBase64String($cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert), 'InsertLineBreaks')",
    `  [System.IO.File]::WriteAllText('${cerEsc}', "-----BEGIN CERTIFICATE-----\`n$b64\`n-----END CERTIFICATE-----\`n")`,
    '} finally { $rsa.Dispose() }',
  ].join('; ');
  must(
    run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
      env: { QUALOR_THROWAWAY_PASSWORD: password },
      timeoutMs: 60_000,
    }),
    'create throwaway signing cert',
  );
}

async function prepareSignCli(cacheDir: string, workDir: string): Promise<string> {
  const nupkg = await fetchPinned({
    url: SIGN_CLI.url,
    sha256: SIGN_CLI.sha256,
    pinName: 'SIGN_CLI.sha256',
    pinFile: 'tools/vs/targets.ts',
    cacheDir,
  });
  const signDir = path.join(workDir, 'sign-cli');
  rmSync(signDir, { recursive: true, force: true });
  for (const e of zipListing(nupkg)) {
    const name = e.name.replaceAll('\\', '/');
    if (!name.startsWith('tools/') || name.endsWith('/')) continue;
    const dest = path.join(signDir, ...name.split('/'));
    mkdirSync(path.dirname(dest), { recursive: true });
    writeFileSync(dest, e.data());
  }
  const dll = path.join(signDir, ...SIGN_CLI.dllMember.split('/'));
  if (!existsSync(dll)) throw new Error(`${SIGN_CLI.dllMember} missing from sign NuGet`);
  return dll;
}

function resolveRuntimeManifest(o: PackageVsOptions): RuntimeManifestJson {
  if (o.dryRunManifest) return dryRunRuntimeManifest(o.version);
  const manifestPath = o.runtimeManifest ?? path.join(o.outDir, 'runtime-manifest.json');
  if (!existsSync(manifestPath)) {
    throw new Error(
      `${manifestPath} is missing: run pnpm vs:runtime first (or pass --dry-run-manifest)`,
    );
  }
  const parsed = parseRuntimeManifest(JSON.parse(readFileSync(manifestPath, 'utf8')), o.version);
  const zipPath = path.join(path.dirname(manifestPath), vsRuntimeName(o.version));
  if (existsSync(zipPath)) {
    const zipData = readFileSync(zipPath);
    if (zipData.length !== parsed.sizeBytes) {
      throw new Error(`${zipPath} sizeBytes (${zipData.length}) does not match ${manifestPath}`);
    }
  }
  return parsed;
}

/** Packages, signs, and verifies `qualor-vs-<version>.vsix` into `outDir`. */
export async function packageVsix(o: PackageVsOptions): Promise<{
  file: string;
  bytes: number;
  signer: SignerKind;
  certificate: string | null;
}> {
  if (process.platform !== 'win32') {
    throw new Error('pnpm vs:package runs on Windows only');
  }
  const root = path.resolve(o.root ?? REPO_ROOT);
  const bundleDir = cliBundleDir(root);
  const manifest = resolveRuntimeManifest(o);
  const msbuild = findMsbuild(o.msbuildPath);
  const projectDir = path.join(root, ...VS_PROJECT_REL.split('/'));
  const csproj = path.join(projectDir, 'Qualor.VisualStudio.csproj');
  const stageCli = path.join(projectDir, 'cli');
  const stageManifest = path.join(projectDir, 'runtime-manifest.json');

  const workDir = path.resolve(o.workDir);
  const outDir = path.resolve(o.outDir);
  mkdirSync(workDir, { recursive: true });
  mkdirSync(outDir, { recursive: true });
  const signDll = await prepareSignCli(o.cacheDir, workDir);

  const builtVsix = path.join(projectDir, 'bin', 'Release', 'Qualor.VisualStudio.vsix');
  const stagedOutVsix = path.join(outDir, vsVsixName(o.version));
  const throwawayCerOut = path.join(outDir, VS_THROWAWAY_CERT_FILE);
  rmSync(stagedOutVsix, { force: true });
  rmSync(throwawayCerOut, { force: true });

  const pfxFile = path.join(workDir, 'throwaway.pfx');
  const cerFile = path.join(workDir, 'throwaway.cer');
  const workVsix = path.join(workDir, vsVsixName(o.version));

  try {
    rmSync(stageCli, { recursive: true, force: true });
    mkdirSync(path.join(stageCli, 'wasm'), { recursive: true });
    copyFileSync(path.join(bundleDir, 'qualor.mjs'), path.join(stageCli, 'qualor.mjs'));
    cpSync(path.join(bundleDir, 'wasm'), path.join(stageCli, 'wasm'), { recursive: true });
    writeFileSync(stageManifest, `${JSON.stringify(manifest, null, 2)}\n`);

    must(
      run(msbuild, msbuildArgs(csproj, { noPkgdef: o.noPkgdef }), {
        cwd: projectDir,
        timeoutMs: 20 * 60_000,
      }),
      'MSBuild Qualor.VisualStudio.csproj',
    );
    if (!existsSync(builtVsix)) {
      throw new Error(`MSBuild did not emit ${builtVsix}`);
    }
    copyFileSync(builtVsix, workVsix);

    let certificate: string | null = null;
    if (o.signer === 'throwaway') {
      const password = randomBytes(24).toString('hex');
      createThrowawayCert(pfxFile, cerFile, password);
      certificate = readFileSync(cerFile, 'utf8');
      must(
        run(
          'dotnet',
          [signDll, ...signCliArgs('throwaway', { vsixFile: workVsix, pfxFile, password })],
          {
            timeoutMs: 5 * 60_000,
          },
        ),
        'sign VSIX (throwaway)',
      );
      writeFileSync(throwawayCerOut, certificate);
    } else {
      must(
        run('dotnet', [signDll, ...signCliArgs('artifact-signing', { vsixFile: workVsix })], {
          timeoutMs: 10 * 60_000,
        }),
        'sign VSIX (artifact-signing)',
      );
    }

    copyFileSync(workVsix, stagedOutVsix);
    const problems = verifyVsOutput({
      version: o.version,
      outDir,
      strictSigning: o.signer === 'artifact-signing',
      throwawayCert: o.signer === 'throwaway' ? throwawayCerOut : null,
      allowNoPkgdef: o.noPkgdef,
      allowNoRuntimeZip: o.dryRunManifest,
    });
    if (problems.length > 0) {
      rmSync(stagedOutVsix, { force: true });
      throw new Error(`${vsVsixName(o.version)} failed verification:\n  ${problems.join('\n  ')}`);
    }
    const bytes = readFileSync(stagedOutVsix).length;
    return { file: stagedOutVsix, bytes, signer: o.signer, certificate };
  } finally {
    rmSync(stageCli, { recursive: true, force: true });
    rmSync(stageManifest, { force: true });
    rmSync(pfxFile, { force: true });
    rmSync(cerFile, { force: true });
    rmSync(workVsix, { force: true });
  }
}

if (/[\\/]vs[\\/]package\.ts$/.test(process.argv[1] ?? '')) {
  const opts = parsePackageVsArgs(process.argv.slice(2));
  const v = currentVersion();
  packageVsix({ ...opts, version: v }).then(
    ({ file, bytes, signer }) => {
      process.stdout.write(
        `${path.relative(REPO_ROOT, file)}  ${(bytes / 1048576).toFixed(2)} MiB (${signer})\n`,
      );
    },
    (error: unknown) => {
      process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    },
  );
}
