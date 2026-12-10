import { readFileSync } from 'node:fs';
import path from 'node:path';
import type { Flavour } from '../deploy/release';
import type { VsixKind } from '../vscode/targets';
import type { SignerKind } from './authenticode';
import { compareCodeUnits } from '../../packages/shared/src/rules/dedupe';

/** release.md §3: what a release directory holds, written before SHA256SUMS so it is signed too. */
export interface ImageRecord {
  image: Flavour;
  refs: string[];
  /** The digest in the dry-run registry (the same manifest is pushed to Docker Hub). */
  digest: string;
  /** The SBOM file, for the images that ship software. */
  sbom: string | null;
}

export interface ReleaseManifest {
  version: string;
  gitCommit: string;
  createdAt: string;
  dryRun: boolean;
  targets: string[];
  cliSources: boolean;
  images: ImageRecord[];
  chart: { file: string; digest: string | null };
  /** The Azure DevOps extension's VSIX and the version its manifest holds (x.y.z, numbers only). */
  extension: { file: string; version: string };
  /**
   * The VS Code VSIX files (`vscode/<name>`), the extension's version (x.y.z, numbers only) and
   * the rules pack the platform ones carry (null with the universal one alone).
   */
  vscode: { version: string; rules: string | null; files: { kind: VsixKind; file: string }[] };
  /** The Visual Studio VSIX (`vs/<name>`) and its companion runtime archive (`vs/<name>`). */
  vs: {
    file: string;
    version: string;
    runtimeFile: string;
    runtimeSha256: string;
    runtimeSizeBytes: number;
    signing: SignerKind;
  };
  /** Who signed the Windows programs the release holds (D9); null when it holds none. */
  windowsSigning: SignerKind | null;
  files: string[];
}

export function buildManifest(
  input: Omit<ReleaseManifest, 'files'>,
  files: string[],
): ReleaseManifest {
  return { ...input, files: [...files].sort(compareCodeUnits) };
}

export function readManifest(dir: string): ReleaseManifest {
  return JSON.parse(
    readFileSync(path.join(dir, 'release-manifest.json'), 'utf8'),
  ) as ReleaseManifest;
}
