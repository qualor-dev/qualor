import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { IMAGES, loadDebianManifest } from './debian-sources';
import {
  ALLOWED_HOSTS,
  axeCoreVersionOf,
  bunVersionOf,
  curlArgs,
  indexPath,
  installedVersion,
  loadManifest,
  MANIFEST_PATH,
  parseManifest,
  pinnedVersions,
  sha256sums,
  sideFiles,
  SOURCES_DOCKERFILE,
  sourcesIndex,
  sourceUrls,
  temurinVersionOf,
  versionProblems,
  type SourceEntry,
} from './sources';

const manifest = loadManifest();
const installSh = readFileSync('tools/analyzers/install.sh', 'utf8');
const installDotnetSh = readFileSync('tools/analyzers/install-dotnet.sh', 'utf8');
const installCppcheckSh = readFileSync('tools/analyzers/install-cppcheck.sh', 'utf8');
const byName = (name: string): SourceEntry | undefined => manifest.find((e) => e.name === name);
const scannerDebian = loadDebianManifest('scanner');

describe('the pinned source manifest of the scanner image (rulings L1 and L2)', () => {
  it('names every copyleft component of the image, and Bun, each with a SHA-256 and a reason', () => {
    for (const name of [
      'OpenGrep',
      'SpotBugs',
      'WebKit (JavaScriptCore), oven-sh fork',
      'TinyCC, oven-sh fork',
      'Bun',
      'GMP (linked into opengrep-core)',
      'Alpine build recipe of GMP 6.3.0-r3',
      'GNU Readline (bundled by the opengrep launcher)',
      'certifi (Python package in the opengrep launcher)',
      'Eclipse Temurin 17 (the JRE)',
      // Pinned once, under component `spotbugs`: a PMD bump fails through Rhino and jsr250-api,
      // not through Saxon, so a PMD whose lib/ holds another Saxon-HE must be re-derived by hand
      // (deploy/README.md, "Updating the sources").
      'Saxon-HE (bundled by SpotBugs and PMD)',
      'Rhino (bundled by PMD)',
      'JSR-250 annotations API (bundled by PMD)',
      'SonarAnalyzer.CSharp (SonarSource/sonar-dotnet)',
      'SonarJS (eslint-plugin-sonarjs)',
      'axe-core (bundled by eslint-plugin-jsx-a11y in the sonarjs pass)',
    ]) {
      const entry = byName(name);
      expect(entry, name).toBeDefined();
      expect(entry?.sha256, name).toMatch(/^[0-9a-f]{64}$/);
      expect(entry?.why.length, name).toBeGreaterThan(20);
    }
    expect(byName('OpenGrep')?.licence).toBe('LGPL-2.1');
    expect(byName('SpotBugs')?.licence).toBe('LGPL-2.1');
    expect(byName('TinyCC, oven-sh fork')?.licence).toBe('LGPL-2.1');
    expect(byName('WebKit (JavaScriptCore), oven-sh fork')?.licence).toMatch(/^LGPL-2\.0/);
    expect(byName('GMP (linked into opengrep-core)')?.licence).toContain('LGPL-3.0-or-later');
    expect(byName('GNU Readline (bundled by the opengrep launcher)')?.licence).toBe(
      'GPL-3.0-or-later',
    );
    expect(byName('certifi (Python package in the opengrep launcher)')?.licence).toBe('MPL-2.0');
    expect(byName('Eclipse Temurin 17 (the JRE)')?.licence).toContain('Classpath-exception');
    // Phase 8A/8B: the last LGPL-3.0 releases, pinned exactly (global-constraints.md).
    expect(byName('SonarAnalyzer.CSharp (SonarSource/sonar-dotnet)')?.licence).toBe('LGPL-3.0');
    expect(byName('SonarJS (eslint-plugin-sonarjs)')?.licence).toBe('LGPL-3.0');
    expect(
      byName('axe-core (bundled by eslint-plugin-jsx-a11y in the sonarjs pass)')?.licence,
    ).toBe('MPL-2.0');
  });

  it('pins SonarAnalyzer.CSharp and SonarJS by the exact commit their tag/release records, without ruling data a top-level exclude cannot reach', () => {
    const dotnet = byName('SonarAnalyzer.CSharp (SonarSource/sonar-dotnet)');
    expect(dotnet?.ref).toMatch(/^[0-9a-f]{40}$/);
    expect(dotnet?.fetch).toEqual({
      type: 'git-archive',
      repository: 'https://github.com/SonarSource/sonar-dotnet.git',
      commit: dotnet?.ref,
      exclude: ['its'],
    });
    expect(dotnet?.pinnedAt).toContain('SONARANALYZER_VERSION');
    const js = byName('SonarJS (eslint-plugin-sonarjs)');
    expect(js?.ref).toBe('273825f98b35b29b409fbf4f89efce075c651d96');
    expect(js?.fetch).toEqual({
      type: 'git-archive',
      repository: 'https://github.com/SonarSource/SonarJS.git',
      commit: js?.ref,
      exclude: ['its'],
    });
    expect(js?.pinnedAt).toContain('SONARJS_COMMIT');
    const axeCore = byName('axe-core (bundled by eslint-plugin-jsx-a11y in the sonarjs pass)');
    expect(axeCore?.ref).toBe('v4.13.0');
    expect(axeCore?.fetch).toEqual({
      type: 'https',
      url: 'https://github.com/dequelabs/axe-core/archive/refs/tags/v4.13.0.tar.gz',
    });
    // Both share the sonarjs component's version, like the GMP/Saxon/Rhino pattern above.
    expect(dotnet?.componentVersion).toBe('9.32.0.97167');
    expect(js?.componentVersion).toBe('2.0.4');
    expect(axeCore?.componentVersion).toBe('2.0.4');
  });

  it('carries the MPL-2.0 Go modules compiled into Trivy, from the Go module proxy (plan 2B)', () => {
    const modules = manifest.filter((e) => e.component === 'trivy');
    expect(modules.map((e) => e.name.replace(/^Go module (\S+) .*$/, '$1')).sort()).toEqual([
      'github.com/cyphar/filepath-securejoin',
      'github.com/hashicorp/aws-sdk-go-base/v2',
      'github.com/hashicorp/errwrap',
      'github.com/hashicorp/go-cleanhttp',
      'github.com/hashicorp/go-getter',
      'github.com/hashicorp/go-multierror',
      'github.com/hashicorp/go-retryablehttp',
      'github.com/hashicorp/go-uuid',
      'github.com/hashicorp/go-version',
      'github.com/hashicorp/golang-lru/v2',
      'github.com/hashicorp/hcl/v2',
    ]);
    for (const e of modules) {
      expect(e.licence, e.file).toContain('MPL-2.0');
      expect(e.fetch, e.file).toEqual({
        type: 'https',
        url: expect.stringMatching(
          /^https:\/\/proxy\.golang\.org\/github\.com\/[^@]+\/@v\/v[\w.-]+\.zip$/,
        ),
      });
      expect(e.componentVersion, e.file).toBe('0.74.0');
    }
  });

  it('carries the MPL-2.0 Go modules compiled into Gitleaks, which the image builds from source', () => {
    const modules = manifest.filter((e) => e.component === 'gitleaks');
    const modulePath = (e: SourceEntry): string => e.name.replace(/^Go module (\S+) .*$/, '$1');
    expect(modules.map((e) => `${modulePath(e)}@${e.ref}`).sort()).toEqual([
      'github.com/hashicorp/errwrap@v1.1.0',
      'github.com/hashicorp/go-multierror@v1.1.1',
      'github.com/hashicorp/go-version@v1.7.0',
      'github.com/hashicorp/golang-lru/v2@v2.0.7',
      'github.com/hashicorp/hcl@v1.0.0',
    ]);
    for (const e of modules) {
      expect(e.licence, e.file).toBe('MPL-2.0');
      expect(e.fetch, e.file).toEqual({
        type: 'https',
        url: `https://proxy.golang.org/${modulePath(e)}/@v/${e.ref}.zip`,
      });
      expect(e.componentVersion, e.file).toBe(installedVersion(installSh, 'GITLEAKS'));
    }
  });

  it('carries the MPL-2.0 crates compiled into Ruff, from crates.io, checked against Cargo.lock (plan 8C)', () => {
    const crates = manifest.filter((e) => e.component === 'ruff');
    const crateName = (e: SourceEntry): string => e.name.replace(/^(\S+) .*$/, '$1');
    expect(crates.map((e) => `${crateName(e)}@${e.ref}`).sort()).toEqual([
      'colored@3.1.1',
      'option-ext@0.2.0',
      'version-ranges@0.1.1',
    ]);
    for (const e of crates) {
      expect(e.licence, e.file).toBe('MPL-2.0');
      expect(e.fetch, e.file).toEqual({
        type: 'https',
        url: `https://static.crates.io/crates/${crateName(e)}/${crateName(e)}-${e.ref}.crate`,
      });
      expect(e.file, e.file).toBe(`ruff-0.16.9-crate-${crateName(e)}-${e.ref}.crate`);
      expect(e.componentVersion, e.file).toBe(installedVersion(installSh, 'RUFF'));
    }
  });

  it('carries the MPL-2.0 option-ext crate compiled into ast-grep, from crates.io, checked against Cargo.lock (plan 0.18-7)', () => {
    const crates = manifest.filter((e) => e.component === 'ast-grep');
    expect(crates.map((e) => e.file)).toEqual(['ast-grep-0.51.3-crate-option-ext-0.2.0.crate']);
    for (const e of crates) {
      expect(e.licence, e.file).toBe('MPL-2.0');
      expect(e.fetch, e.file).toEqual({
        type: 'https',
        url: 'https://static.crates.io/crates/option-ext/option-ext-0.2.0.crate',
      });
      expect(e.componentVersion, e.file).toBe(installedVersion(installSh, 'AST_GREP'));
    }
  });

  it('pins WebKit and TinyCC to the full commits Bun pins, and SpotBugs to its release asset', () => {
    const webkit = byName('WebKit (JavaScriptCore), oven-sh fork');
    expect(webkit?.ref).toMatch(/^[0-9a-f]{40}$/);
    expect(webkit?.fetch).toMatchObject({
      type: 'git-archive',
      repository: 'https://github.com/oven-sh/WebKit.git',
      commit: webkit?.ref,
    });
    expect(webkit?.pinnedAt).toContain('WEBKIT_VERSION');
    const tinycc = byName('TinyCC, oven-sh fork');
    expect(tinycc?.ref).toMatch(/^[0-9a-f]{40}$/);
    expect(tinycc?.pinnedAt).toContain('TINYCC_COMMIT');
    expect(byName('SpotBugs')?.fetch).toEqual({
      type: 'https',
      url: 'https://github.com/spotbugs/spotbugs/releases/download/4.10.4/spotbugs-4.10.4-source.zip',
    });
  });

  it("carries OpenGrep's submodules, which GitHub's tag archive leaves out", () => {
    const submodules = manifest.filter((e) => e.name.startsWith('OpenGrep submodule '));
    expect(submodules.length).toBeGreaterThan(30);
    for (const s of submodules) {
      expect(s.ref, s.name).toMatch(/^[0-9a-f]{40}$/);
      expect(s.component, s.name).toBe('opengrep');
    }
    expect(submodules.map((s) => s.name)).toContain(
      'OpenGrep submodule libs/ocaml-tree-sitter-core',
    );
  });

  it('uses Adoptium’s published source archive of the exact Temurin build', () => {
    const jdk = byName('Eclipse Temurin 17 (the JRE)');
    expect(jdk?.ref).toBe('jdk-17.0.20+8');
    expect(jdk?.fetch).toEqual({
      type: 'https',
      url: 'https://github.com/adoptium/temurin17-binaries/releases/download/jdk-17.0.20%2B8/OpenJDK17U-jdk-sources_17.0.20_8.tar.gz',
    });
  });
});

describe('consistency with the shipped versions', () => {
  it('reads the versions the image ships: install.sh, the CLI build and the JRE base', () => {
    expect(installedVersion(installSh, 'OPENGREP')).toBe('1.30.0');
    expect(installedVersion(installSh, 'SPOTBUGS')).toBe('4.10.4');
    expect(installedVersion(installSh, 'TRIVY')).toBe('0.74.0');
    expect(installedVersion(installSh, 'SONARJS')).toBe('2.0.4');
    expect(installedVersion(installDotnetSh, 'SONARANALYZER')).toBe('9.32.0.97167');
    expect(bunVersionOf(readFileSync('cli/scripts/targets.ts', 'utf8'))).toBe('1.3.13');
    expect(temurinVersionOf(readFileSync('deploy/scanner/Dockerfile', 'utf8'))).toBe('17.0.20+8');
    const detektVersion = /^DETEKT_VERSION=(\S+)$/m.exec(installSh)?.[1];
    expect(detektVersion).toMatch(/^\d+\.\d+\.\d+$/);
    expect(installedVersion(installSh, 'DETEKT')).toBe(detektVersion);
    expect(pinnedVersions().detekt).toBe(detektVersion);
    // cppcheck is pinned in its own build script (plan 9D).
    const cppcheckVersion = /^CPPCHECK_VERSION=(\S+)$/m.exec(installCppcheckSh)?.[1];
    expect(cppcheckVersion).toBe('2.22.0');
    expect(installedVersion(installCppcheckSh, 'CPPCHECK')).toBe(cppcheckVersion);
    expect(pinnedVersions().cppcheck).toBe(cppcheckVersion);
    const fsbVersion = /^FINDSECBUGS_VERSION=(\S+)$/m.exec(installSh)?.[1];
    expect(fsbVersion).toMatch(/^\d+\.\d+\.\d+$/);
    expect(installedVersion(installSh, 'FINDSECBUGS')).toBe(fsbVersion);
    expect(pinnedVersions().findsecbugs).toBe(fsbVersion);
    expect(pinnedVersions()).toEqual({
      opengrep: '1.30.0',
      spotbugs: '4.10.4',
      pmd: '7.27.0',
      bun: '1.3.13',
      temurin: '17.0.20+8',
      trivy: '0.74.0',
      gitleaks: '8.30.1',
      'sonar-dotnet': '9.32.0.97167',
      sonarjs: '2.0.4',
      ruff: '0.16.9',
      'ast-grep': '0.51.3',
      detekt: detektVersion,
      cppcheck: cppcheckVersion,
      findsecbugs: fsbVersion,
    });
  });

  it("reads axe-core's version from the sonarjs pass's own lockfile, matching the sources entry", () => {
    const packageLock = readFileSync('tools/analyzers/sonarjs/package-lock.json', 'utf8');
    expect(axeCoreVersionOf(packageLock)).toBe('4.13.0');
    expect(byName('axe-core (bundled by eslint-plugin-jsx-a11y in the sonarjs pass)')?.ref).toBe(
      `v${axeCoreVersionOf(packageLock)}`,
    );
  });

  it('offers the source of the LGPL Trove4J inside the detekt jar (plan 8E)', () => {
    const trove = manifest.find((s) => s.component === 'detekt');
    expect(trove).toMatchObject({ licence: 'LGPL-2.1', fetch: { type: 'https' } });
    expect(trove?.pinnedAt).toContain('DETEKT_VERSION');
  });

  it('offers the source of the LGPL-3.0 FindSecBugs plugin (plan 6A)', () => {
    const fsb = manifest.find((s) => s.component === 'findsecbugs');
    expect(fsb).toMatchObject({ licence: 'LGPL-3.0', fetch: { type: 'https' } });
    expect(fsb?.pinnedAt).toContain('FINDSECBUGS_VERSION');
  });

  it('matches every entry to those versions', () => {
    expect(versionProblems(manifest, pinnedVersions())).toEqual([]);
  });

  // A bump fails here until sources.json has the new sources. Updating the tag archives is not
  // enough: re-derive the WebKit and TinyCC commits from the new Bun tag
  // (scripts/build/deps/webkit.ts WEBKIT_VERSION, scripts/build/deps/tinycc.ts TINYCC_COMMIT),
  // the OpenGrep submodule commits from the gitlinks of the new OpenGrep tag, and what the new
  // OpenGrep release binary links or bundles (GMP, Readline, certifi): see deploy/README.md.
  it('fails when a version is bumped without its sources', () => {
    const bumped = installSh.replace('OPENGREP_VERSION=1.30.0', 'OPENGREP_VERSION=1.31.0');
    const pins = { ...pinnedVersions(), opengrep: installedVersion(bumped, 'OPENGREP') };
    expect(versionProblems(manifest, pins).join('\n')).toContain('opengrep 1.31.0');
    const bumps = [
      { spotbugs: '4.10.5' },
      { pmd: '7.28.0' },
      { bun: '1.3.14' },
      { temurin: '17.0.21+9' },
      { trivy: '0.75.0' },
      { gitleaks: '8.30.2' },
      { 'sonar-dotnet': '9.33.0.0' },
      { sonarjs: '2.0.5' },
      { ruff: '0.17.0' },
      { 'ast-grep': '0.52.0' },
      { cppcheck: '2.23.0' },
      { findsecbugs: '1.15.0' },
    ];
    for (const bump of bumps) {
      expect(versionProblems(manifest, { ...pinnedVersions(), ...bump })).not.toEqual([]);
    }
  });

  it('fails when an entry claims the new version but still fetches the old tag', () => {
    const renamed = manifest.map((e) =>
      e.component === 'spotbugs' ? { ...e, componentVersion: '4.10.5', ref: '4.10.5' } : e,
    );
    expect(() => parseManifest(JSON.stringify({ sources: renamed }))).toThrow(/4\.10\.5/);
  });

  it('builds the image and runs CI with the same Bun as the CLI build', () => {
    const bun = pinnedVersions().bun;
    expect(readFileSync('deploy/scanner/Dockerfile', 'utf8')).toContain(
      `npm install -g bun@${bun}`,
    );
    for (const file of ['.github/workflows/ci.yml', '.github/workflows/nightly.yml']) {
      const versions = [...readFileSync(file, 'utf8').matchAll(/bun-version: ([\d.]+)/g)];
      expect(versions.length, file).toBeGreaterThan(0);
      for (const m of versions) expect(m[1], file).toBe(bun);
    }
    const gitlab = [...readFileSync('.gitlab-ci.yml', 'utf8').matchAll(/bun@([\d.]+)/g)];
    expect(gitlab.length).toBeGreaterThan(0);
    for (const m of gitlab) expect(m[1]).toBe(bun);
  });
});

describe('manifest validation', () => {
  const good = manifest[0];
  const reject = (patch: Partial<SourceEntry>) => () =>
    parseManifest(JSON.stringify({ sources: [{ ...good, ...patch }] }));

  it('accepts the committed manifest', () => {
    expect(good).toBeDefined();
    expect(() => parseManifest(readFileSync(MANIFEST_PATH, 'utf8'))).not.toThrow();
  });

  it('rejects anything but https downloads from GitHub and the named upstream hosts', () => {
    expect(
      reject({ fetch: { type: 'https', url: 'http://github.com/a/b/archive/x.tar.gz' } }),
    ).toThrow(/https/);
    expect(reject({ fetch: { type: 'https', url: 'https://example.com/v1.30.0.tar.gz' } })).toThrow(
      /allowed upstream host/,
    );
    expect(ALLOWED_HOSTS).toEqual([
      'github.com',
      'mirrors.kernel.org',
      'vault.almalinux.org',
      'files.pythonhosted.org',
      'repo1.maven.org',
      'proxy.golang.org',
      'static.crates.io',
    ]);
    for (const e of manifest) {
      if (e.fetch.type === 'https')
        expect(ALLOWED_HOSTS, e.file).toContain(new URL(e.fetch.url).hostname);
    }
  });

  it('rejects a file name that could leave the output directory, and a malformed hash', () => {
    expect(reject({ file: '../escape.tar.gz' })).toThrow(/file/);
    expect(reject({ file: 'sub/dir.tar.gz' })).toThrow(/file/);
    expect(reject({ file: 'SOURCES.md' })).toThrow(/file/);
    expect(reject({ file: 'debian' })).toThrow(/file/);
    expect(reject({ sha256: 'abc' })).toThrow(/sha256/);
  });

  it('accepts the build recipes of the editor OpenGrep binaries: a Homebrew formula and a Cygwin source package (plan 0.18-6)', () => {
    expect(reject({ file: 'gmp-6.3.0-homebrew.rb' })).not.toThrow();
    expect(reject({ file: 'mingw64-x86_64-gmp-6.3.0-1-src.tar.zst' })).not.toThrow();
    expect(reject({ file: 'gmp.rb.sh' })).toThrow(/file/);
    expect(reject({ file: 'gmp.zst' })).toThrow(/file/);
  });

  it('rejects duplicate files and a git archive of anything but a full commit', () => {
    expect(() => parseManifest(JSON.stringify({ sources: [good, good] }))).toThrow(/duplicate/);
    const webkit = byName('WebKit (JavaScriptCore), oven-sh fork');
    expect(() =>
      parseManifest(
        JSON.stringify({
          sources: [{ ...webkit, ref: 'main', fetch: { ...webkit?.fetch, commit: 'main' } }],
        }),
      ),
    ).toThrow(/commit/);
  });
});

describe('downloads, the index and the companion images', () => {
  it('downloads over https only, with bounded retries', () => {
    const args = curlArgs('https://github.com/a/b/archive/v1.tar.gz', 'out.part');
    expect(args.join(' ')).toContain('--proto =https --proto-redir =https --tlsv1.2');
    expect(args).toContain('--fail');
    expect(args[args.indexOf('--retry') + 1]).toBe('3');
    expect(args.at(-1)).toBe('https://github.com/a/b/archive/v1.tar.gz');
  });

  it('tries the other hosts of Maven Central for a Maven Central URL, and only the URL otherwise', () => {
    const path = 'net/sf/saxon/Saxon-HE/12.10/Saxon-HE-12.10-sources.jar';
    expect(sourceUrls(`https://repo1.maven.org/maven2/${path}`)).toEqual([
      `https://repo1.maven.org/maven2/${path}`,
      `https://repo.maven.apache.org/maven2/${path}`,
      `https://maven-central.storage-download.googleapis.com/maven2/${path}`,
    ]);
    const other = 'https://github.com/a/b/archive/v1.tar.gz';
    expect(sourceUrls(other)).toEqual([other]);
  });

  it('keeps deploy/<image>/SOURCES.md generated from the manifests (pnpm deploy:sources --index)', () => {
    for (const image of IMAGES) {
      const entries = image === 'scanner' ? manifest : [];
      const debian = loadDebianManifest(image);
      const index = sourcesIndex(image, entries, debian);
      expect(readFileSync(indexPath(image), 'utf8'), image).toBe(index);
      for (const e of entries) expect(index).toContain(e.sha256);
      for (const f of debian.packages.flatMap((p) => p.files)) expect(index).toContain(f.sha256);
    }
  });

  it('writes a SHA256SUMS file that sha256sum -c reads, Debian files under debian/', () => {
    const sums = sha256sums(manifest, scannerDebian).split('\n');
    expect(sums.at(-1)).toBe('');
    const debianFiles = scannerDebian.packages.flatMap((p) => p.files);
    expect(sums.slice(0, -1)).toEqual([
      ...manifest.map((e) => `${e.sha256}  ${e.file}`),
      ...debianFiles.map((f) => `${f.sha256}  debian/${f.name}`),
    ]);
    expect(sideFiles('scanner')).toEqual([
      'README.md',
      'SHA256SUMS',
      'SOURCES.md',
      'debian-sources.json',
      'sources.json',
    ]);
    expect(sideFiles('server')).not.toContain('sources.json');
  });

  it('defines the scripts and one companion image definition for both images', () => {
    const root = JSON.parse(readFileSync('package.json', 'utf8')) as {
      scripts: Record<string, string>;
    };
    expect(root.scripts['deploy:sources']).toBe('tsx tools/deploy/sources-fetch.ts');
    expect(root.scripts['deploy:debian-sources']).toBe('tsx tools/deploy/debian-sources-gen.ts');
    expect(root.scripts['deploy:release-images']).toBe('tsx tools/deploy/release-images.ts');
    expect(root.scripts['deploy:scanner-images']).toBeUndefined();
    const dockerfile = readFileSync(SOURCES_DOCKERFILE, 'utf8');
    expect([...dockerfile.matchAll(/^FROM (\S+)/gm)].map((m) => m[1])).toEqual(['scratch']);
    expect(dockerfile).toMatch(/^COPY \. \/sources\/$/m);
    expect(readFileSync('deploy/scanner/Dockerfile', 'utf8')).toContain(
      'COPY deploy/scanner/SOURCES.md /opt/qualor/SOURCES.md',
    );
    const server = readFileSync('deploy/server/Dockerfile', 'utf8');
    expect(server).toContain('COPY --chmod=0644 deploy/server/NOTICE.md ./NOTICE.md');
    expect(server).toContain('COPY --chmod=0644 deploy/server/SOURCES.md ./SOURCES.md');
    expect(server).toContain(
      'COPY --chmod=0644 deploy/scanner/licenses/NODE-LICENSE.txt ./NODE-LICENSE.txt',
    );
    expect(readFileSync('.gitignore', 'utf8')).toMatch(/^\.tmp\/$/m);
  });
});

describe('the notices (rulings L1 and L2)', () => {
  it('points the scanner NOTICE at the companion image for every copyleft part', () => {
    const notice = readFileSync('deploy/scanner/NOTICE.md', 'utf8');
    expect(notice).toContain('qualor/scanner-sources:<same tag>');
    expect(notice).toContain('SOURCES.md');
    for (const part of ['GMP', 'Readline', 'certifi', 'Temurin', 'Debian', 'Trivy', 'go-getter']) {
      expect(notice, part).toContain(part);
    }
    // Plan 2B: Trivy's licence and NOTICE ship, and the database's sources are attributed.
    expect(notice).toContain('`TRIVY-LICENSE.txt`, `TRIVY-NOTICE.txt`');
    for (const file of ['TRIVY-LICENSE.txt', 'TRIVY-NOTICE.txt']) {
      expect(readFileSync(`deploy/scanner/licenses/${file}`, 'utf8'), file).toMatch(
        /Apache License|Aqua Security/,
      );
    }
    expect(notice).toMatch(/GitHub Advisory\s+Database \(CC-BY-4\.0/);
    expect(notice).toMatch(/the NVD/);
    // Fix round 1: nothing claims a licence list Aqua Security does not publish.
    expect(notice).not.toMatch(/sources and their licences are listed/);
    expect(notice).toContain('/opt/qualor/share/trivy/db/metadata.json');
    // The written offer stays, as a courtesy only.
    expect(notice).toMatch(/any third party/);
    expect(notice).toMatch(/courtesy/);
  });

  it('names the pinned trivy-checks bundle, its MIT text and the CIS line (0.16 IaC, Q-L180)', () => {
    const notice = readFileSync('deploy/scanner/NOTICE.md', 'utf8');
    const flat = notice.replace(/\s+/g, ' ');
    expect(flat).toContain('trivy-checks 2.3.0');
    for (const pin of ['TRIVY_CHECKS_VERSION', 'TRIVY_CHECKS_DIGEST']) {
      const value = new RegExp(`^${pin}=(\\S+)$`, 'm').exec(installSh)?.[1] ?? pin;
      expect(flat, `${pin} of install.sh`).toContain(value);
    }
    expect(flat).toContain('MIT License Copyright (c) 2024 Aqua Security');
    expect(flat).toContain(
      'Qualor is an independent product and has not been authorized, sponsored or otherwise approved by CIS. Some check descriptions refer to or quote CIS Benchmark recommendations; Qualor does not assess or certify CIS compliance.',
    );
    // No feature is labelled after the benchmark: only the disclaimer above may say 'CIS compliance'.
    expect(flat.replace('does not assess or certify CIS compliance', '')).not.toMatch(
      /CIS (compliance|scanning)/i,
    );
  });

  it('lists the sources of the filtered Trivy database snapshot (D31)', () => {
    const notice = readFileSync('deploy/scanner/NOTICE.md', 'utf8');
    const from = notice.indexOf("Trivy's vulnerability database (`/opt/qualor/share/trivy/db/`)");
    const section = notice.slice(from, notice.indexOf('The OpenGrep release binary', from));
    expect(from).toBeGreaterThan(0);
    const flat = section.replace(/\s+/g, ' ');
    // The pinned upstream layer (pnpm trivy-db:pin moves it: update the NOTICE, and review the
    // sources of the new snapshot), and that Qualor filtered it.
    for (const pin of ['TRIVY_DB_DIGEST', 'TRIVY_DB_CREATED']) {
      const value = new RegExp(`^${pin}=(\\S+)$`, 'm').exec(installSh)?.[1] ?? pin;
      expect(flat, `${pin} of install.sh`).toContain(value);
    }
    expect(flat).toMatch(/filtered snapshot of `ghcr\.io\/aquasecurity\/trivy-db:2`/);
    expect(flat).toContain('removed every operating-system and vendor source');
    expect(flat).toContain(
      'This product uses the NVD API but is not endorsed or certified by the NVD.',
    );
    expect(flat).toContain(
      "Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.",
    );
    expect(flat).toMatch(/Qualor's licence \(MIT\) does not cover this data/);
    // The data-source names of the kept sources (tools/analyzers/trivy-db-filter.test.ts keeps
    // their IDs), with the licence texts they ask for.
    for (const source of [
      'GitHub Advisory Database',
      'Go Vulnerability Database',
      'Official Kubernetes CVE Feed',
      'Julia Ecosystem Security Advisories',
      'GitLab Advisory Database Community',
      'Node.js Ecosystem Security Working Group',
      'Bitnami Vulnerability Database',
      'The Aqua Security Vulnerability Database',
      'PHP Security Advisories Database',
      'Ruby Advisory Database',
    ])
      expect(flat, source).toContain(source);
    for (const [file, holder] of [
      ['TRIVY-DB-NOTICE.txt', 'Trivy-db\nCopyright 2019-2020 Aqua Security Software Ltd.'],
      ['GITLAB-ADVISORIES-COMMUNITY-LICENSE.txt', 'Copyright (c) 2020 GitLab B.V.'],
      ['NODEJS-SECURITY-WG-LICENSE.txt', 'Copyright (c) Node.js Foundation'],
    ] as const) {
      expect(section, file).toContain(`\`${file}\``);
      expect(readFileSync(`deploy/scanner/licenses/${file}`, 'utf8'), file).toContain(holder);
    }
    // No dropped source is named, and the snapshot is no longer "unmodified" (ruling B2-h).
    for (const word of ['Chainguard', 'Wolfi', 'MinimOS']) expect(notice, word).not.toContain(word);
    for (const word of ['Microsoft', 'unmodified']) expect(section, word).not.toContain(word);
  });

  it('gives the server image a NOTICE with its Debian and Node.js parts', () => {
    const notice = readFileSync('deploy/server/NOTICE.md', 'utf8');
    expect(notice).toContain('qualor/server-sources:<same tag>');
    for (const part of ['glibc', 'gcc-12', 'openssl', 'Node.js', 'ICU', 'NODE-LICENSE.txt']) {
      expect(notice, part).toContain(part);
    }
    // D31-6: the database the server downloads is third-party data, outside Qualor's licences.
    expect(notice.replace(/\s+/g, ' ')).toMatch(/stays under its sources' terms/);
  });

  it('names every bundled Java library in the README of the scanner sources image', () => {
    const readme = readFileSync('deploy/scanner/sources-README.md', 'utf8');
    const jars = manifest.filter((e) => e.file.endsWith('-sources.jar'));
    expect(jars.map((e) => e.ref)).toEqual(['12.10', '1.7.15.1', '1.0', '1.0.20200330', '1.14.0']);
    for (const entry of jars) {
      const library = entry.file.replace(/-[\d.]+-sources\.jar$/, '');
      expect(readme.toLowerCase(), entry.file).toContain(library.toLowerCase());
      expect(readme, entry.file).toContain(entry.ref);
    }
  });

  it('says the Debian Sources index is trusted over TLS, without a PGP check', () => {
    const readme = readFileSync('deploy/README.md', 'utf8');
    expect(readme).toMatch(
      /`Sources` index[\s\S]{0,200}over TLS[\s\S]{0,200}`InRelease`[\s\S]{0,40}no PGP check/,
    );
  });

  it('flags the WebKit exclusions as a judgement call, with the full tree as the fallback', () => {
    for (const file of ['deploy/README.md']) {
      const text = readFileSync(file, 'utf8');
      expect(text, file).toMatch(/not needed to build/);
      expect(text, file).toMatch(/judgement call/);
      expect(text, file).toMatch(/full tree/);
    }
  });

  it('attaches the manifests to the release page as well (deploy/README.md step 4)', () => {
    const readme = readFileSync('deploy/README.md', 'utf8');
    const step = /^4\. Attach [^\n]*(?:\n {3}[^\n]*)*/m.exec(readme)?.[0] ?? '';
    for (const file of [
      'SOURCES.md',
      'SHA256SUMS',
      'sources.json',
      'debian-sources.json',
      'debian/',
    ]) {
      expect(step, file).toContain(file);
    }
  });
});
