import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { installShText } from '../../cli/test/install-pins';
import { REPO_ROOT } from '../deploy/stack';
import {
  GO_PLATFORM,
  checkProgramFormat,
  goBuildScript,
  gitleaksRecipe,
  staticcheckRecipe,
  type GitleaksRecipe,
  type StaticcheckRecipe,
} from './go-builds';
import { VSIX_TARGETS } from './targets';

const read = (rel: string): string => readFileSync(path.join(REPO_ROOT, rel), 'utf8');
const dockerfile = read('deploy/scanner/Dockerfile');
const installSh = installShText();
const installGoSh = read('tools/analyzers/install-go.sh');
const goSum = read('tools/analyzers/go-tools/staticcheck/go.sum');
const pin = (text: string, name: string): string =>
  new RegExp(`^${name}=([^\\s#]+)`, 'm').exec(text)?.[1] ?? '';
const gitleaksVersion = pin(installSh, 'GITLEAKS_VERSION');
const staticcheckVersion = pin(installGoSh, 'STATICCHECK_VERSION');
const GO_IMAGE = /^golang:[\d.]+-bookworm@sha256:[0-9a-f]{64}$/;

describe('the recipes of the scanner image', () => {
  it("reads the recipe of the scanner's gitleaks stage", () => {
    const g = gitleaksRecipe(dockerfile, installSh);
    expect(g.version).toBe(gitleaksVersion);
    expect(g.goImage).toMatch(GO_IMAGE);
    expect(g.sourceSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(g.sourceUrl).toBe(
      `https://github.com/gitleaks/gitleaks/archive/refs/tags/v${gitleaksVersion}.tar.gz`,
    );
    expect(g.goUpgrades.length).toBeGreaterThan(0);
    expect(g.env).toEqual({ CGO_ENABLED: '0', GOTOOLCHAIN: 'local', GOFLAGS: '-trimpath' });
    expect(g.tags).toBe('gore2regex');
    expect(g.ldflags).toContain(`version.Version=${gitleaksVersion}`);
  });

  it("reads the recipe of the scanner's gotools stage for staticcheck", () => {
    const s = staticcheckRecipe(dockerfile, installGoSh, goSum);
    expect(s.version).toBe(staticcheckVersion);
    expect(s.goImage).toMatch(GO_IMAGE);
    expect(s.env).toEqual({
      CGO_ENABLED: '0',
      GOTOOLCHAIN: 'local',
      GOFLAGS: '-trimpath -mod=readonly',
    });
    expect(s.ldflags).toBe('-s -w');
    expect(s.goSumSha256).toBe(createHash('sha256').update(goSum).digest('hex'));
  });

  it('refuses a Dockerfile it cannot read the recipe from', () => {
    expect(() =>
      gitleaksRecipe(dockerfile.replace(/go build -tags gore2regex/, 'go vet'), installSh),
    ).toThrow('deploy/scanner/Dockerfile: the gitleaks stage has no go build');
    expect(() =>
      gitleaksRecipe(
        dockerfile.replace(/^ARG GITLEAKS_VERSION=.*$/m, 'ARG GITLEAKS_VERSION=8.0.0'),
        installSh,
      ),
    ).toThrow(
      `deploy/scanner/Dockerfile builds Gitleaks 8.0.0, not install.sh's ${gitleaksVersion}`,
    );
    expect(() =>
      staticcheckRecipe(
        dockerfile.replace(/^ARG STATICCHECK_VERSION=.*$/m, 'ARG STATICCHECK_VERSION=2026.1.0'),
        installGoSh,
        goSum,
      ),
    ).toThrow(
      `deploy/scanner/Dockerfile builds staticcheck 2026.1.0, not install-go.sh's ${staticcheckVersion}`,
    );
  });
});

describe('goBuildScript', () => {
  const g: GitleaksRecipe = gitleaksRecipe(dockerfile, installSh);
  const s: StaticcheckRecipe = staticcheckRecipe(dockerfile, installGoSh, goSum);
  const script = goBuildScript(g, s, VSIX_TARGETS);

  it('builds every target in one container run per Go image', () => {
    const gets = script.split('\n').filter((l) => l.includes('go get'));
    expect(gets).toHaveLength(1);
    expect(gets[0]).toContain(g.goUpgrades.join(' '));
    expect(gets[0]).toContain('/tmp/gitleaks');
    const builds = script.split('\n').filter((l) => l.includes('go build'));
    expect(builds).toHaveLength(VSIX_TARGETS.length * 2);
    expect(script).toContain(
      `GOOS=windows GOARCH=amd64 go build -tags gore2regex -ldflags "${g.ldflags}" -o /out/win32-x64/gitleaks.exe .`,
    );
    expect(script).toContain(
      'GOOS=windows GOARCH=amd64 go build -ldflags "-s -w" -o /out/win32-x64/staticcheck.exe honnef.co/go/tools/cmd/staticcheck',
    );
    const order = VSIX_TARGETS.map((t) => script.indexOf(`/out/${t}/gitleaks`));
    expect(order).toEqual([...order].sort((a, b) => a - b));
    const gitleaksLine = builds.find((l) => l.includes('/out/linux-arm64/gitleaks'));
    expect(gitleaksLine).toContain("GOFLAGS='-trimpath'");
    const staticLine = builds.find((l) => l.includes('/out/linux-arm64/staticcheck'));
    expect(staticLine).toContain("GOFLAGS='-trimpath -mod=readonly'");
    expect(script).toContain('cd /src/staticcheck');
  });

  it('maps every target to a Go platform', () => {
    expect(GO_PLATFORM['linux-arm64']).toEqual({ goos: 'linux', goarch: 'arm64' });
    expect(GO_PLATFORM['darwin-x64']).toEqual({ goos: 'darwin', goarch: 'amd64' });
  });
});

describe('checkProgramFormat', () => {
  it('names the file, what it is and what it should be', () => {
    const elf = Buffer.alloc(64);
    expect(() => checkProgramFormat('x/gitleaks', elf, { format: 'pe', arch: 'x64' })).toThrow(
      'x/gitleaks is not a known program format, not pe x64',
    );
  });
});
