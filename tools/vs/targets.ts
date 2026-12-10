import path from 'node:path';
import { REPO_ROOT } from '../deploy/stack';
import type { Version } from '../release/version';

/** Visual Studio Marketplace identity for Qualor for Visual Studio (`qualor.qualor-vs`). */
export const VS_PUBLISHER = 'qualor';
export const VS_INTERNAL_NAME = 'qualor-vs';
export const VS_EXTENSION_ID = `${VS_PUBLISHER}.${VS_INTERNAL_NAME}`;

/** Folder inside `.tmp/release/<version>/` for Visual Studio release assets. */
export const VS_DIR = 'vs';
export const VS_OUT = path.join(REPO_ROOT, '.tmp', 'vs', 'out');
export const VS_CACHE = path.join(REPO_ROOT, '.tmp', 'vs', 'downloads');
export const VS_WORK = path.join(REPO_ROOT, '.tmp', 'vs', 'work');

export const VS_PROJECT_REL = 'integrations/visual-studio/src/Qualor.VisualStudio';
export const VS_TESTS_REL =
  'integrations/visual-studio/tests/Qualor.VisualStudio.Core.Tests/Qualor.VisualStudio.Core.Tests.csproj';

export const VS_TARGET_RANGE = '[17.0,19.0)';
export const VS_TARGET_ARCH = 'amd64';
export const VS_EDITION_TARGETS = [
  'Microsoft.VisualStudio.Community',
  'Microsoft.VisualStudio.Pro',
  'Microsoft.VisualStudio.Enterprise',
] as const;

export const VS_THROWAWAY_CERT_FILE = 'throwaway-signing.cer';

/** Visual Studio Marketplace default `.vsix` size ceiling (< 25 MiB) and warning threshold (15 MiB). */
export const VS_VSIX_SIZE_LIMIT = 25 * 1024 * 1024;
export const VS_VSIX_SIZE_WARNING = 15 * 1024 * 1024;

/**
 * Official Node.js 22 LTS Windows x64 archive (matches `deploy/scanner/Dockerfile` & `deploy/server/Dockerfile`).
 * SHA-256 verified from https://nodejs.org/dist/v22.23.4/SHASUMS256.txt (`node-v22.23.4-win-x64.zip`).
 */
export const NODE_WIN_X64 = {
  version: '22.23.4',
  url: 'https://nodejs.org/dist/v22.23.4/node-v22.23.4-win-x64.zip',
  sha256: 'cbc74b5e0982c9dbb41525fd8fb5dcd32fbee237863f7829072f4639a1ce5f20',
  member: 'node-v22.23.4-win-x64/node.exe',
} as const;

/**
 * Official Cosign Windows amd64 binary (matches `COSIGN_VERSION=3.1.3` in `tools/release/install-tools.sh`).
 * SHA-256 verified from https://github.com/sigstore/cosign/releases/download/v3.1.3/cosign_checksums.txt.
 */
export const COSIGN_WIN_X64 = {
  version: '3.1.3',
  url: 'https://github.com/sigstore/cosign/releases/download/v3.1.3/cosign-windows-amd64.exe',
  sha256: '9fe59be0eca1271873ce019061335eb1ac419b7059202e797828467ddabe33be',
} as const;

/**
 * Pinned Microsoft Sign CLI NuGet package (`dotnet sign.dll` signs PE assemblies + VSIX OPC container).
 * SHA-256 verified from NuGet flatcontainer download of `sign.0.9.1-beta.26608.1.nupkg`.
 */
export const SIGN_CLI = {
  version: '0.9.1-beta.26608.1',
  url: 'https://api.nuget.org/v3-flatcontainer/sign/0.9.1-beta.26608.1/sign.0.9.1-beta.26608.1.nupkg',
  sha256: 'e3672789f81dabb0635dd2c5eb81c52105254253e6fe7e3bf29c7744d96ec2b0',
  dllMember: 'tools/net10.0/any/sign.dll',
} as const;

/**
 * Pinned Microsoft.VSSDK.BuildTools NuGet package (`VsixPublisher.exe` supporting `-oidc` trusted publishing).
 * SHA-256 verified from NuGet flatcontainer download of `microsoft.vssdk.buildtools.18.13.1091.nupkg`.
 */
export const VSSDK_BUILD_TOOLS = {
  version: '18.13.1091',
  url: 'https://api.nuget.org/v3-flatcontainer/microsoft.vssdk.buildtools/18.13.1091/microsoft.vssdk.buildtools.18.13.1091.nupkg',
  sha256: 'f6c274341770a5b1ae8ab12122157c37b6df5d6e03cc44e28e9efdb7aa737207',
  vsixPublisherMember: 'tools/vssdk/bin/VsixPublisher.exe',
} as const;

export const vsVsixName = (v: Version): string => `qualor-vs-${v.text}.vsix`;
export const vsRuntimeName = (v: Version): string => `qualor-vs-runtime-${v.text}-win32-x64.zip`;
export const vsRuntimeUrl = (v: Version): string =>
  `https://github.com/qualor-dev/qualor/releases/download/v${v.text}/${vsRuntimeName(v)}`;
