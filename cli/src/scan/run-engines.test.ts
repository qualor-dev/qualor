import { readdirSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { bundleWith } from '../../test/engine-bundle';
import { commitAll, initRepo, SCAN_TEST_ENV } from '../../test/git';
import { captureIO } from '../../test/io';
import { TEST_CA_PEM } from '../../test/tls';
import { useTempDirs, writeTree } from '../../test/tmp';
import { withoutTool } from '../../test/without-tool';
import type { Analyzer } from '../analyzers/types';
import { parseCommandLine } from '../args';
import type { DiscoverEnginesInput } from '../check/engines';
import { VERSION } from '../index';
import { createLogger } from '../log';
import { runScan, type ScanDeps } from './run';

vi.mock('node:fs', async (original) =>
  (await import('../../test/no-image')).withoutImage(await original()),
);

const tmp = useTempDirs();

/** A Gitleaks that only records which binary it would run. */
function recordingGitleaks(): { analyzer: Analyzer; binaries: (string | null)[] } {
  const binaries: (string | null)[] = [];
  const analyzer: Analyzer = {
    id: 'gitleaks',
    languages: [],
    prepare: (ctx) => {
      const binary = ctx.resolveBinary('gitleaks');
      binaries.push(binary);
      return Promise.resolve(
        binary === null
          ? { unavailable: 'Gitleaks is not installed' }
          : { collected: { sarif: { version: '2.1.0', runs: [] }, version: null } },
      );
    },
  };
  return { analyzer, binaries };
}

async function scan(o: {
  argv?: string[];
  yml?: string;
  files?: Record<string, string>;
  deps?: ScanDeps;
  env?: Record<string, string>;
}): Promise<{ code: number; stderr: string; root: string }> {
  const root = path.join(tmp(), 'repo');
  writeTree(root, { 'qualor.yml': o.yml ?? 'version: 1\n', 'src/a.py': 'a = 1\n', ...o.files });
  initRepo(root);
  commitAll(root, 'init');
  const env = { ...withoutTool('gitleaks', SCAN_TEST_ENV), ...o.env };
  const c = captureIO({ cwd: root, env });
  const command = parseCommandLine([
    'scan',
    '--dry-run',
    '--output',
    path.join(root, '..', 'r.json.gz'),
    '--project-key',
    'acme/app',
    ...(o.argv ?? []),
  ]);
  if (command.name !== 'scan') throw new Error('not a scan');
  const code = await runScan(command.flags, c.io, createLogger('info', c.io.stderr), o.deps);
  return { code, stderr: c.stderr(), root };
}

/** Engine discovery that answers with a bundle holding only `gitleaks`, or none. */
function discovery(gitleaks: string | null): {
  discoverEngines: NonNullable<ScanDeps['discoverEngines']>;
  asked: DiscoverEnginesInput[];
} {
  const asked: DiscoverEnginesInput[] = [];
  return {
    asked,
    discoverEngines: (i) => {
      asked.push(i);
      return Promise.resolve(
        gitleaks === null ? bundleWith({ layout: 'path' }) : bundleWith({ gitleaks }),
      );
    },
  };
}

const TOOL = path.join(path.parse(process.cwd()).root, 'cache', 'engines', 'gitleaks');

describe('qualor scan: the engine bundle', { timeout: 60_000 }, () => {
  it('takes missing engines from the bundle', async () => {
    const { analyzer, binaries } = recordingGitleaks();
    const d = discovery(TOOL);
    const r = await scan({ deps: { analyzers: [analyzer], discoverEngines: d.discoverEngines } });
    expect(r.code, r.stderr).toBe(0);
    expect(binaries).toEqual([TOOL]);
    expect(d.asked).toHaveLength(1);
    expect(d.asked[0]).toMatchObject({ version: VERSION, offline: false });
    expect(path.basename(d.asked[0]?.root ?? '')).toBe('repo');
    expect(d.asked[0]).not.toHaveProperty('ca');
    expect(r.stderr).toContain("using Qualor's engine bundle in /cache/engines for gitleaks");
  });

  it('forbids the download with --offline', async () => {
    const { analyzer } = recordingGitleaks();
    const d = discovery(TOOL);
    await scan({
      argv: ['--offline'],
      deps: { analyzers: [analyzer], discoverEngines: d.discoverEngines },
    });
    expect(d.asked[0]).toMatchObject({ offline: true });
  });

  it('asks for nothing in a tag scan', async () => {
    const { analyzer, binaries } = recordingGitleaks();
    const d = discovery(TOOL);
    const r = await scan({
      argv: ['--tag', 'v1'],
      deps: { analyzers: [analyzer], discoverEngines: d.discoverEngines },
    });
    expect(r.code, r.stderr).toBe(0);
    expect(d.asked).toEqual([]);
    expect(binaries).toEqual([]);
  });

  it('goes on when no bundle is found: Gitleaks is missing, exit 3', async () => {
    const d = discovery(null);
    const r = await scan({ deps: { discoverEngines: d.discoverEngines, vulnerabilityDb: null } });
    expect(r.code).toBe(3);
    expect(r.stderr).toContain('required analyzers failed: gitleaks');
    expect(d.asked).toHaveLength(1);
  });

  it("never takes the download's CA from qualor.yml, only from --ca-file or QUALOR_CA_FILE", async () => {
    const files = { 'certs/ca.pem': TEST_CA_PEM };
    const yml = 'version: 1\nserver:\n  caFile: certs/ca.pem\n';
    const { analyzer } = recordingGitleaks();
    const d = discovery(TOOL);
    const deps: ScanDeps = { analyzers: [analyzer], discoverEngines: d.discoverEngines };
    await scan({ yml, files, deps });
    await scan({ yml, files, deps, argv: ['--ca-file', 'certs/ca.pem'] });
    await scan({ yml, files, deps, env: { QUALOR_CA_FILE: 'certs/ca.pem' } });
    expect(d.asked).toHaveLength(3);
    expect(d.asked[0]).not.toHaveProperty('ca');
    expect(d.asked[1]?.ca?.at(-1)).toBe(TEST_CA_PEM);
    expect(d.asked[2]?.ca?.at(-1)).toBe(TEST_CA_PEM);
  });

  it('does not look for one when a caller gives its own analyzers, or says so', async () => {
    const { analyzer, binaries } = recordingGitleaks();
    // An invalid directory would be named in the log if discovery ran.
    const env = { QUALOR_ENGINES_DIR: 'relative' };
    const own = await scan({ deps: { analyzers: [analyzer] }, env });
    expect(own.stderr).not.toContain('QUALOR_ENGINES_DIR');
    const off = await scan({ deps: { discoverEngines: null, vulnerabilityDb: null }, env });
    expect(off.stderr).not.toContain('QUALOR_ENGINES_DIR');
    const real = await scan({ deps: { vulnerabilityDb: null }, env });
    expect(real.stderr).toContain('QUALOR_ENGINES_DIR must be an absolute path');
    expect(binaries).toEqual([null]);
  });

  it('keeps the test environment closed: a directory that holds no engine', () => {
    expect(readdirSync(SCAN_TEST_ENV['QUALOR_ENGINES_DIR'] ?? '')).toEqual(['README.md']);
  });
});
