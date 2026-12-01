import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { resolveEngine } from '../../cli/src/lsp/engines';
import { pmdEngineProblem } from '../../cli/src/lsp/pmd-launcher';
import { qualorRulesPins } from '../../cli/test/install-pins';
import { must, REPO_ROOT, run } from '../deploy/stack';
import { peSecurityDirectory } from '../release/authenticode';
import { currentVersion } from '../release/version';
import { zipListing } from '../release/vsix';
import { zipFiles } from './archive';
import { packageVsixes, THROWAWAY_CERT_FILE, VSCODE_CACHE, type PackagedVsix } from './package';
import { exe, hostKinds, VSIX_TARGETS, type VsixTarget } from './targets';
import {
  ENGINE_PROGRAMS,
  readPins,
  sizeCheck,
  vscodeVsixProblems,
  type EnginesManifest,
} from './verify';

/**
 * `pnpm vscode:package` for real (release-tools: `pnpm release:test tools/vscode/package`): this
 * host's VSIX files with the pinned engines, the Go and sonarjs builds in their containers and the
 * throwaway signer, each checked by the verifier.
 */

const base = path.join(REPO_ROOT, '.tmp', 'vscode-package-tools');
mkdirSync(base, { recursive: true });
const dir = mkdtempSync(path.join(base, 'run-'));
afterAll(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }));

const version = currentVersion();
const outDir = path.join(dir, 'out');
let built: PackagedVsix[] = [];

const sha256 = (data: Buffer): string => createHash('sha256').update(data).digest('hex');
const mib = (bytes: number): string => (bytes / 1048576).toFixed(1);

/** The compressed MiB of each part of a VSIX: each engine, the rules, the CLI, the rest. */
function parts(zip: Buffer): string {
  const sizes = new Map<string, number>();
  for (const e of zipListing(zip)) {
    const m = /^extension\/(engines\/[^/]+|rules|cli|dist)(?:\/|$)/.exec(e.name);
    const part = (m?.[1] ?? 'other').replace(/\.exe$/, '');
    sizes.set(part, (sizes.get(part) ?? 0) + e.compressedSize);
  }
  return [...sizes]
    .sort((a, b) => b[1] - a[1])
    .map(([part, bytes]) => `${part} ${mib(bytes)}`)
    .join(', ');
}

/**
 * The platform VSIX of this host's platform and architecture (win32-x64 on Windows x64, linux-x64
 * on an x64 Linux runner, darwin-arm64 on Apple silicon): its programs are the ones the CLI can
 * resolve here, by name and, outside Windows, by the executable bit.
 */
function hostVsix(): PackagedVsix & { kind: VsixTarget } {
  const host = `${process.platform}-${process.arch}`;
  const kind = VSIX_TARGETS.find((t) => t === host);
  if (kind === undefined) {
    throw new Error(
      `no platform VSIX is made for ${host}; the targets are ${VSIX_TARGETS.join(', ')}`,
    );
  }
  const found = built.find((b): b is PackagedVsix & { kind: VsixTarget } => b.kind === kind);
  if (!found) throw new Error(`the ${kind} VSIX of this host was not built`);
  return found;
}

describe('pnpm vscode:package, for real', () => {
  beforeAll(async () => {
    // What `pnpm vscode:build` runs, without a shell (pnpm is a .cmd on Windows).
    must(
      run(process.execPath, ['--import', 'tsx', 'scripts/build.ts'], {
        cwd: path.join(REPO_ROOT, 'integrations', 'vscode'),
      }),
      'pnpm vscode:build',
    );
    built = await packageVsixes({
      version,
      kinds: hostKinds(),
      signer: 'throwaway',
      outDir,
      workDir: path.join(dir, 'work'),
      cacheDir: VSCODE_CACHE,
    });
  }, 45 * 60_000);

  it('empties the stage between targets', async () => {
    const workDir = path.join(dir, 'stray-work');
    const stray = path.join(workDir, 'stage', 'universal', 'bin', 'qualor');
    mkdirSync(path.dirname(stray), { recursive: true });
    writeFileSync(stray, 'a CLI binary left from another target');
    const [vsix] = await packageVsixes({
      version,
      kinds: ['universal'],
      signer: 'throwaway',
      outDir: path.join(dir, 'stray-out'),
      workDir,
      cacheDir: VSCODE_CACHE,
    });
    const names = zipListing(readFileSync(vsix?.file ?? '')).map((e) => e.name);
    expect(names).toContain('extension/cli/qualor.mjs');
    expect(names.filter((n) => n.startsWith('extension/bin/'))).toEqual([]);
    expect(existsSync(stray)).toBe(false);
  });

  it('builds this host’s VSIX files without problems and under the limit', () => {
    expect(built.map((b) => b.kind)).toEqual(hostKinds());
    const pins = readPins();
    for (const b of built) {
      const data = readFileSync(b.file);
      // process.stdout, not console: vitest keeps a passing test's console output to itself.
      process.stdout.write(`${path.basename(b.file)}: ${mib(data.length)} MiB (${parts(data)})\n`);
      expect(b.bytes).toBe(data.length);
      expect(vscodeVsixProblems(data, { kind: b.kind, version, pins }), b.kind).toEqual([]);
      expect(sizeCheck(b.file, data.length).problem).toBeNull();
      expect(b.rules).toBe(b.kind === 'universal' ? null : qualorRulesPins().version);
    }
  });

  it('stages every engine the CLI looks for', () => {
    const vsix = hostVsix();
    const into = path.join(dir, 'unpacked', vsix.kind);
    for (const f of zipFiles(readFileSync(vsix.file))) {
      const file = path.join(into, ...f.name.split('/'));
      mkdirSync(path.dirname(file), { recursive: true });
      writeFileSync(file, f.data, { mode: f.mode });
    }
    const engines = path.join(into, 'extension', 'engines');
    const workspace = path.join(dir, 'workspace');
    mkdirSync(workspace, { recursive: true });
    expect(pmdEngineProblem(engines)).toBeNull();
    for (const name of ENGINE_PROGRAMS) {
      expect(resolveEngine(engines, name, { root: workspace }), name).toBe(
        path.join(engines, exe(name, vsix.kind)),
      );
    }
    expect(existsSync(path.join(engines, 'sonarjs', 'worker.mjs'))).toBe(true);
    expect(existsSync(path.join(engines, 'golang', 'run.mjs'))).toBe(true);
  });

  it.runIf(hostKinds().includes('win32-x64'))(
    'signs the win32 programs before it writes the manifest',
    () => {
      const vsix = built.find((b) => b.kind === 'win32-x64');
      expect(vsix?.signing).toBe('throwaway');
      const entries = new Map(
        zipListing(readFileSync(vsix?.file ?? '')).map((e) => [e.name, e] as const),
      );
      const manifest = JSON.parse(
        entries.get('extension/engines/manifest.json')?.data().toString('utf8') ?? '{}',
      ) as EnginesManifest;
      expect(manifest.signing).toBe('throwaway');
      const recorded = {
        opengrep: manifest.opengrep.sha256,
        gitleaks: manifest.gitleaks.sha256,
        ruff: manifest.ruff.sha256,
        'ast-grep': manifest.astGrep.sha256,
        staticcheck: manifest.staticcheck.sha256,
      };
      for (const program of ENGINE_PROGRAMS) {
        const bytes = entries.get(`extension/engines/${exe(program, 'win32-x64')}`)?.data();
        expect(peSecurityDirectory(bytes ?? Buffer.alloc(0))?.size, program).toBeGreaterThan(0);
        expect(sha256(bytes ?? Buffer.alloc(0)), program).toBe(recorded[program]);
      }
      const cer = readFileSync(path.join(outDir, THROWAWAY_CERT_FILE), 'utf8');
      expect(cer.startsWith('-----BEGIN CERTIFICATE-----')).toBe(true);
    },
  );
});
