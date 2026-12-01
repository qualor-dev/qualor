import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterAll, beforeEach, describe, expect, it } from 'vitest';
import { REPO_ROOT } from '../deploy/stack';
import { parseVersion } from '../release/version';
import {
  enginesManifest,
  extensionBuildProblems,
  fetchRulesPack,
  packageArguments,
  packageVsixes,
  pmdPin,
  rulesPackFiles,
  stageBase,
  vsceArgs,
  type PackageOptions,
} from './package';
import { hostKinds } from './targets';
import { fakeVsix } from './test-vsix';

const base = path.join(REPO_ROOT, '.tmp', 'vscode-package-test');
mkdirSync(base, { recursive: true });
const dir = mkdtempSync(path.join(base, 'run-'));
afterAll(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));

const sha256 = (data: Buffer | string): string => createHash('sha256').update(data).digest('hex');

/** Every file under `root` as `<relative path>` to the SHA-256 of its bytes. */
function listing(root: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (abs: string, rel: string): void => {
    for (const e of readdirSync(abs, { withFileTypes: true })) {
      const childRel = rel === '' ? e.name : `${rel}/${e.name}`;
      if (e.isDirectory()) walk(path.join(abs, e.name), childRel);
      else out[childRel] = sha256(readFileSync(path.join(abs, e.name)));
    }
  };
  walk(root, '');
  return out;
}

function put(root: string, rel: string, data: string | Buffer): void {
  const file = path.join(root, ...rel.split('/'));
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, data);
}

let n = 0;
const fresh = (name: string): string => {
  n += 1;
  const d = path.join(dir, `${name}-${n}`);
  mkdirSync(d, { recursive: true });
  return d;
};

// Not the release's versions: version.test.ts finds the current one in every tracked file.
const v = parseVersion('7.4.0');

describe('stageBase', () => {
  it('copies dist-ext into an emptied stage and never writes into dist-ext', () => {
    const root = fresh('stage');
    const distExt = path.join(root, 'dist-ext');
    put(distExt, 'package.json', '{"name":"qualor-vscode"}');
    put(distExt, 'dist/extension.js', 'module.exports = {};');
    put(distExt, 'cli/qualor.mjs', 'export {};');
    const stage = path.join(root, 'stage', 'win32-x64');
    put(stage, 'bin/qualor', 'a stray CLI binary');
    const before = listing(distExt);

    stageBase(distExt, stage);

    expect(listing(stage)).toEqual(before);
    expect(existsSync(path.join(stage, 'bin'))).toBe(false);
    expect(listing(distExt)).toEqual(before);
  });

  it('refuses a stage inside dist-ext or around it', () => {
    const root = fresh('stage-nested');
    const distExt = path.join(root, 'dist-ext');
    put(distExt, 'package.json', '{}');
    expect(() => stageBase(distExt, path.join(distExt, 'stage'))).toThrow(/dist-ext/);
    expect(() => stageBase(distExt, distExt)).toThrow(/dist-ext/);
    expect(() => stageBase(distExt, root)).toThrow(/dist-ext/);
    expect(listing(distExt)).toEqual({ 'package.json': sha256('{}') });
  });
});

describe('vsceArgs', () => {
  it('packs a target with --target and the universal VSIX without', () => {
    expect(vsceArgs('linux-arm64', '/o/x.vsix')).toEqual([
      'package',
      '--no-dependencies',
      '--out',
      '/o/x.vsix',
      '--target',
      'linux-arm64',
    ]);
    expect(vsceArgs('universal', '/o/u.vsix')).toEqual([
      'package',
      '--no-dependencies',
      '--out',
      '/o/u.vsix',
    ]);
  });
});

/** A complete extension build of `version` (numbers only) under `root`. */
function writeBuild(root: string, o: { version?: string; name?: string } = {}): void {
  put(root, 'integrations/vscode/dist-ext/dist/extension.js', 'module.exports = {};');
  put(root, 'integrations/vscode/dist-ext/cli/qualor.mjs', 'export {};');
  put(root, 'integrations/vscode/dist/cli.metafile.json', '{"inputs":{}}');
  put(root, 'integrations/vscode/dist/extension.metafile.json', '{"inputs":{}}');
  put(
    root,
    'integrations/vscode/dist-ext/package.json',
    JSON.stringify({
      publisher: 'qualor',
      name: o.name ?? 'qualor-vscode',
      version: o.version ?? '7.4.0',
    }),
  );
}

describe('extensionBuildProblems', () => {
  let root = '';
  beforeEach(() => {
    root = fresh('build');
    writeBuild(root);
  });

  it('accepts this version’s extension build', () => {
    expect(extensionBuildProblems(v, root)).toEqual([]);
  });

  it('takes a pre-release as its numbers, as the extension’s manifest holds them', () => {
    expect(extensionBuildProblems(parseVersion('7.4.0-rc.1'), root)).toEqual([]);
  });

  it('refuses to pack without this version’s extension build', () => {
    const missing = (rel: string): string[] => {
      rmSync(path.join(root, ...rel.split('/')));
      const found = extensionBuildProblems(v, root);
      writeBuild(root);
      return found;
    };
    for (const rel of [
      'integrations/vscode/dist-ext/dist/extension.js',
      'integrations/vscode/dist-ext/cli/qualor.mjs',
      'integrations/vscode/dist/cli.metafile.json',
      'integrations/vscode/dist/extension.metafile.json',
      'integrations/vscode/dist-ext/package.json',
    ]) {
      expect(missing(rel), rel).toEqual([`${rel} is missing: run pnpm vscode:build`]);
    }

    writeBuild(root, { version: '7.3.1' });
    expect(extensionBuildProblems(v, root)).toEqual([
      'integrations/vscode/dist-ext/package.json is 7.3.1, not 7.4.0: run pnpm release:version 7.4.0, then pnpm vscode:build',
    ]);

    writeBuild(root, { name: 'qualor' });
    expect(extensionBuildProblems(v, root)).toEqual([
      'integrations/vscode/dist-ext/package.json is the extension qualor.qualor, not qualor.qualor-vscode: run pnpm vscode:build',
    ]);
  });

  it('names every problem of a build at once', () => {
    rmSync(path.join(root, 'integrations/vscode/dist-ext/cli/qualor.mjs'));
    writeBuild(root, { version: '7.3.1' });
    rmSync(path.join(root, 'integrations/vscode/dist/cli.metafile.json'));
    expect(extensionBuildProblems(v, root)).toEqual([
      'integrations/vscode/dist/cli.metafile.json is missing: run pnpm vscode:build',
      'integrations/vscode/dist-ext/package.json is 7.3.1, not 7.4.0: run pnpm release:version 7.4.0, then pnpm vscode:build',
    ]);
  });
});

describe('packageVsixes', () => {
  const options = (over: Partial<PackageOptions>): PackageOptions => {
    const root = over.root ?? fresh('pack-root');
    return {
      version: v,
      kinds: ['universal'],
      signer: 'throwaway',
      outDir: path.join(root, '.tmp', 'out'),
      workDir: path.join(root, '.tmp', 'work'),
      cacheDir: path.join(root, '.tmp', 'cache'),
      root,
      ...over,
    };
  };

  it('fails on the extension build before it fetches or builds anything', async () => {
    const o = options({});
    await expect(packageVsixes(o)).rejects.toThrow(
      'integrations/vscode/dist-ext/dist/extension.js is missing: run pnpm vscode:build',
    );
    expect(existsSync(o.workDir)).toBe(false);
    expect(existsSync(o.cacheDir ?? '')).toBe(false);
  });

  it('keeps its work folder under the repository’s .tmp/', async () => {
    const root = fresh('pack-root');
    writeBuild(root);
    await expect(
      packageVsixes(options({ root, workDir: path.join(root, 'work') })),
    ).rejects.toThrow(`${path.join(root, 'work')} is not under ${path.join(root, '.tmp')}`);
  });

  it.runIf(process.platform === 'win32')(
    'refuses Artifact Signing and the darwin and linux kinds on Windows first',
    async () => {
      const root = fresh('pack-root');
      writeBuild(root);
      await expect(packageVsixes(options({ root, signer: 'artifact-signing' }))).rejects.toThrow(
        '--sign artifact-signing runs where release.yml runs it',
      );
      await expect(
        packageVsixes(options({ root, kinds: ['linux-x64', 'darwin-arm64'] })),
      ).rejects.toThrow(
        /^linux-x64: build the darwin and linux VSIX files on Linux or macOS.*\ndarwin-arm64: build the darwin/s,
      );
    },
  );
});

/** A tar.gz of regular files, enough for tarGzFiles. */
function tarGz(files: Record<string, string>): Buffer {
  const blocks: Buffer[] = [];
  for (const [name, text] of Object.entries(files)) {
    const data = Buffer.from(text);
    const head = Buffer.alloc(512);
    head.write(name, 0, 'utf8');
    head.write('0000644\0', 100, 'latin1');
    head.write(`${data.length.toString(8).padStart(11, '0')}\0`, 124, 'latin1');
    head.write('0', 156, 'latin1');
    head.write('ustar\0', 257, 'latin1');
    blocks.push(head, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

/** An install.sh with the pack's three pins. */
const installSh = (o: { version: string; sha256: string; url: string }): string =>
  [
    `QUALOR_RULES_VERSION=${o.version}`,
    `QUALOR_RULES_SHA256=${o.sha256}`,
    `QUALOR_RULES_URL=${o.url}`,
    '',
  ].join('\n');

describe('the rules pack', () => {
  const pack = tarGz({
    'manifest.json': '{}',
    LICENSE: 'PolyForm Shield',
    NOTICE: 'notice',
    'rules/js/x/a.yml': 'id: js.a\n',
    'quality/js/b.yml': 'id: b\n',
    'dotnet/engine/Qualor.Taint.dll': 'MZ',
    'README.md': '# pack',
  });
  const url =
    'https://github.com/qualor-dev/qualor-rules/releases/download/v$QUALOR_RULES_VERSION/qualor-rules-$QUALOR_RULES_VERSION.tar.gz';

  it('downloads the pinned pack from its URL with the version filled in', async () => {
    const root = fresh('rules');
    const asked: string[] = [];
    const got = await fetchRulesPack({
      root,
      installSh: installSh({ version: '7.1.2', sha256: sha256(pack), url }),
      cacheDir: path.join(root, 'cache'),
      get: (u) => {
        asked.push(u);
        return Promise.resolve(pack);
      },
    });
    expect(asked).toEqual([
      'https://github.com/qualor-dev/qualor-rules/releases/download/v7.1.2/qualor-rules-7.1.2.tar.gz',
    ]);
    expect(sha256(got)).toBe(sha256(pack));
  });

  it('takes the drop file when it is there, checked against the pin', async () => {
    const root = fresh('rules');
    put(root, 'tools/analyzers/qualor-rules/qualor-rules-7.1.2.tar.gz', pack);
    const get = (): Promise<Buffer> => Promise.reject(new Error('no download'));
    const got = await fetchRulesPack({
      root,
      installSh: installSh({ version: '7.1.2', sha256: sha256(pack), url: '' }),
      cacheDir: path.join(root, 'cache'),
      get,
    });
    expect(sha256(got)).toBe(sha256(pack));

    const other = path.join(root, 'other-cache');
    await expect(
      fetchRulesPack({
        root,
        installSh: installSh({ version: '7.1.2', sha256: 'a'.repeat(64), url: '' }),
        cacheDir: other,
        get,
      }),
    ).rejects.toThrow(
      /qualor-rules-7\.1\.2\.tar\.gz: SHA-256 \w+ is not QUALOR_RULES_SHA256 \(aaaaaaaa…\)/,
    );
  });

  it('never builds a VSIX without a published pack', async () => {
    const root = fresh('rules');
    await expect(
      fetchRulesPack({
        root,
        installSh: installSh({ version: '7.1.2', sha256: sha256(pack), url: '' }),
        cacheDir: path.join(root, 'cache'),
      }),
    ).rejects.toThrow(
      'the qualor-rules pack 7.1.2 is not published: a VSIX is never built without it',
    );
  });

  it('keeps the manifest, LICENSE, NOTICE, rules/ and quality/ only', () => {
    expect(rulesPackFiles(pack).map((f) => f.name)).toEqual([
      'manifest.json',
      'LICENSE',
      'NOTICE',
      'rules/js/x/a.yml',
      'quality/js/b.yml',
    ]);
  });
});

describe('enginesManifest', () => {
  it.each(['win32-x64', 'linux-arm64'] as const)(
    'writes the %s manifest the verifier expects of the staged engines',
    (target) => {
      let expected: unknown;
      let made: unknown;
      fakeVsix(target, (f) => {
        const engines = fresh(`engines-${target}`);
        for (const [name, data] of f.files) {
          const rel = name.slice('extension/engines/'.length);
          if (!name.startsWith('extension/engines/') || rel === 'manifest.json') continue;
          put(engines, rel, data);
        }
        expected = JSON.parse(f.files.get('extension/engines/manifest.json')?.toString() ?? '');
        made = enginesManifest({
          pins: f.pins,
          target,
          version: f.version,
          engines,
          signing: target === 'win32-x64' ? 'throwaway' : null,
        });
      });
      expect(made).toEqual(expected);
    },
  );
});

describe('pmdPin', () => {
  it('reads the PMD zip’s URL and SHA-256 from install.sh', () => {
    const sh = [
      'PMD_VERSION=7.9.1',
      `PMD_SHA256=${'b'.repeat(64)}`,
      'GH=https://github.com',
      'fetch "$GH/pmd/pmd/releases/download/pmd_releases/$PMD_VERSION/pmd-dist-$PMD_VERSION-bin.zip" "$PMD_SHA256" pmd.zip',
    ].join('\n');
    expect(pmdPin(sh)).toEqual({
      version: '7.9.1',
      sha256: 'b'.repeat(64),
      url: 'https://github.com/pmd/pmd/releases/download/pmd_releases/7.9.1/pmd-dist-7.9.1-bin.zip',
    });
  });
});

describe('packageArguments', () => {
  it('builds this host’s kinds with the throwaway signer by default', () => {
    expect(packageArguments([])).toEqual({ kinds: hostKinds(), signer: 'throwaway' });
    expect(packageArguments(['--'])).toEqual({ kinds: hostKinds(), signer: 'throwaway' });
  });

  it('takes --targets and --sign', () => {
    expect(
      packageArguments(['--targets', 'win32-x64,universal', '--sign', 'artifact-signing']),
    ).toEqual({ kinds: ['win32-x64', 'universal'], signer: 'artifact-signing' });
    expect(packageArguments(['--targets', 'all']).kinds).toHaveLength(6);
    expect(packageArguments(['--targets', 'universal,universal']).kinds).toEqual(['universal']);
  });

  it('refuses an unknown argument or a flag without its value', () => {
    expect(() => packageArguments(['--target', 'universal'])).toThrow(
      'usage: pnpm vscode:package [--targets <kinds>|all] [--sign artifact-signing|throwaway]',
    );
    expect(() => packageArguments(['--targets'])).toThrow('usage: pnpm vscode:package');
    expect(() => packageArguments(['--sign', 'azure'])).toThrow(
      '--sign takes artifact-signing or throwaway, not azure',
    );
  });
});
