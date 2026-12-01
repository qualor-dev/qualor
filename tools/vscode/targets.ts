import path from 'node:path';
import { REPO_ROOT } from '../deploy/stack';
import { EXPECTED_FORMAT, type BinaryFormat } from '../release/binary';
import type { Version } from '../release/version';

export { EXTENSION_ID as VSCODE_EXTENSION_ID } from '../../integrations/vscode/src/constants';

export type VsixTarget = 'win32-x64' | 'darwin-arm64' | 'darwin-x64' | 'linux-x64' | 'linux-arm64';
export type VsixKind = VsixTarget | 'universal';

export const VSIX_TARGETS: readonly VsixTarget[] = [
  'win32-x64',
  'darwin-arm64',
  'darwin-x64',
  'linux-x64',
  'linux-arm64',
];
export const VSIX_KINDS: readonly VsixKind[] = [...VSIX_TARGETS, 'universal'];

/** What each platform's engine programs must be, by header (the release binaries' table). */
export const TARGET_FORMAT: Record<VsixTarget, BinaryFormat> = {
  'win32-x64': EXPECTED_FORMAT['windows-x64'],
  'darwin-arm64': EXPECTED_FORMAT['darwin-arm64'],
  'darwin-x64': EXPECTED_FORMAT['darwin-x64'],
  'linux-x64': EXPECTED_FORMAT['linux-x64'],
  'linux-arm64': EXPECTED_FORMAT['linux-arm64'],
};

/** The release directory's subfolder of the VSIX files. */
export const VSCODE_DIR = 'vscode';
export const VSCODE_OUT = path.join(REPO_ROOT, '.tmp', 'vscode', 'out');

export const exe = (base: string, t: VsixTarget): string =>
  t.startsWith('win32-') ? `${base}.exe` : base;

export const vscodeVsixName = (v: Version, kind: VsixKind): string =>
  `qualor-vscode-${v.text}-${kind}.vsix`;

export function parseKinds(list: string): VsixKind[] {
  if (list.trim() === 'all') return [...VSIX_KINDS];
  return list
    .split(',')
    .map((s) => s.trim())
    .map((s) => {
      const kind = VSIX_KINDS.find((k) => k === s);
      if (!kind) throw new Error(`unknown VSIX target ${s}; expected ${VSIX_KINDS.join(', ')}`);
      return kind;
    });
}

export function hostKinds(platform: NodeJS.Platform = process.platform): VsixKind[] {
  return platform === 'win32' ? ['win32-x64', 'universal'] : [...VSIX_KINDS];
}

export function hostKindProblem(
  kind: VsixKind,
  platform: NodeJS.Platform = process.platform,
): string | null {
  if (hostKinds(platform).includes(kind)) return null;
  return `${kind}: build the darwin and linux VSIX files on Linux or macOS; on Windows their programs lose the executable bit`;
}
