import type { VsixTarget } from './targets';

export type PinnedEngine = 'opengrep' | 'ruff' | 'ast-grep';

/** Companion DLLs extracted beside `opengrep.exe` from `opengrep-core_windows_x86.zip` on Windows. */
export const OPENGREP_WINDOWS_DLLS = [
  'libgcc_s_seh-1.dll',
  'libgmp-10.dll',
  'libpcre2-8-0.dll',
  'libstdc++-6.dll',
  'libwinpthread-1.dll',
  'libzstd-1.dll',
] as const;

export interface AssetPin {
  engine: PinnedEngine;
  version: string;
  asset: string;
  url: string;
  sha256: string;
  /** The install.sh variable holding the SHA-256. */
  pinName: string;
  /** The archive path of the program, or null for a raw binary. */
  member: string | null;
  /** Extra companion files extracted from the same archive beside the program (Windows OpenGrep DLLs). */
  companions?: readonly string[];
}

interface Row {
  triple: string;
  opengrep: string;
  suffix: string;
}

const ROWS: Record<VsixTarget, Row> = {
  'linux-x64': {
    triple: 'x86_64-unknown-linux-gnu',
    opengrep: 'opengrep_manylinux_x86',
    suffix: 'X64',
  },
  'linux-arm64': {
    triple: 'aarch64-unknown-linux-gnu',
    opengrep: 'opengrep_manylinux_aarch64',
    suffix: 'ARM64',
  },
  'darwin-arm64': {
    triple: 'aarch64-apple-darwin',
    opengrep: 'opengrep_osx_arm64',
    suffix: 'DARWIN_ARM64',
  },
  'darwin-x64': {
    triple: 'x86_64-apple-darwin',
    opengrep: 'opengrep_osx_x86',
    suffix: 'DARWIN_X64',
  },
  'win32-x64': {
    triple: 'x86_64-pc-windows-msvc',
    opengrep: 'opengrep-core_windows_x86.zip',
    suffix: 'WINDOWS_X64',
  },
};

function variable(installSh: string, name: string): string {
  const m = new RegExp(`^${name}=([^\\s#]+)`, 'm').exec(installSh);
  if (!m?.[1]) throw new Error(`tools/analyzers/install.sh has no ${name}`);
  return m[1];
}

/** The release assets of OpenGrep, Ruff and ast-grep that the VSIX of `target` bundles, from install.sh's text. */
export function editorPins(installSh: string, target: VsixTarget): Record<PinnedEngine, AssetPin> {
  const r = ROWS[target];
  const win = target === 'win32-x64';
  const pin = (
    engine: PinnedEngine,
    prefix: string,
    versionVar: string,
    repoPath: (v: string) => string,
    asset: string,
    member: string | null,
    companions?: readonly string[],
  ): AssetPin => {
    const version = variable(installSh, versionVar);
    const pinName = `${prefix}_SHA256_${r.suffix}`;
    return {
      engine,
      version,
      asset,
      url: `https://github.com/${repoPath(version)}/${asset}`,
      sha256: variable(installSh, pinName),
      pinName,
      member,
      ...(companions !== undefined && { companions }),
    };
  };
  return {
    opengrep: pin(
      'opengrep',
      'OPENGREP',
      'OPENGREP_VERSION',
      (v) => `opengrep/opengrep/releases/download/v${v}`,
      r.opengrep,
      win ? 'opengrep-core.exe' : null,
      win ? OPENGREP_WINDOWS_DLLS : undefined,
    ),
    ruff: pin(
      'ruff',
      'RUFF',
      'RUFF_VERSION',
      (v) => `astral-sh/ruff/releases/download/${v}`,
      win ? `ruff-${r.triple}.zip` : `ruff-${r.triple}.tar.gz`,
      win ? 'ruff.exe' : `ruff-${r.triple}/ruff`,
    ),
    'ast-grep': pin(
      'ast-grep',
      'AST_GREP',
      'AST_GREP_VERSION',
      (v) => `ast-grep/ast-grep/releases/download/${v}`,
      `app-${r.triple}.zip`,
      win ? 'ast-grep.exe' : 'ast-grep',
    ),
  };
}
