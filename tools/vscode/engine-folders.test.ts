import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { PMD_EDITOR_JARS, pmdEngineProblem } from '../../cli/src/lsp/pmd-launcher';
import { installShText } from '../../cli/test/install-pins';
import { zipStore } from '../../server/src/support/zip';
import { REPO_ROOT } from '../deploy/stack';
import {
  linkProblems,
  nodeImage,
  pmdJarLicences,
  stageGoRunner,
  stagePmd,
  treeSha256,
} from './engine-folders';

const dirs: string[] = [];
const tmp = (): string => {
  const d = mkdtempSync(path.join(tmpdir(), 'engine-folders-'));
  dirs.push(d);
  return d;
};
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const version = /^PMD_VERSION=(\S+)/m.exec(installShText())?.[1] ?? '';
const root = `pmd-bin-${version}`;
const jarWith = (prefix: string): string => PMD_EDITOR_JARS.find((j) => j.startsWith(prefix)) ?? '';

const pmdZip = (o: { without?: string; sbom?: unknown } = {}): Buffer =>
  zipStore([
    ...PMD_EDITOR_JARS.filter((j) => j !== o.without).map((j) => ({
      name: `${root}/lib/${j}`,
      data: Buffer.from(j),
    })),
    { name: `${root}/lib/extra-1.0.jar`, data: Buffer.from('extra') },
    { name: `${root}/conf/simplelogger.properties`, data: Buffer.from('level=warn') },
    ...(o.sbom === undefined
      ? []
      : [
          {
            name: `${root}/sbom/pmd-${version}-cyclonedx.json`,
            data: Buffer.from(JSON.stringify(o.sbom)),
          },
        ]),
  ]);

/** The CycloneDX component of a jar named `<name>-<version>[-<classifier>].jar`. */
const component = (jar: string, licence: string): unknown => {
  const m = /^(.*?)-(\d[\d.]*)(?:-[a-z]+)?\.jar$/.exec(jar);
  return { name: m?.[1], version: m?.[2], licenses: [{ license: { id: licence } }] };
};

/** The test SBOM names one licence per component; a jar and its -data jar share it. */
const licenceOf = (jar: string): string => `L-${jar.replace(/(-data)?.jar$/, '')}`;

describe('the PMD folder', () => {
  it('takes exactly PMD_EDITOR_JARS and simplelogger.properties from the PMD zip', () => {
    const into = tmp();
    const dest = stagePmd({ zip: pmdZip(), version, into });
    expect(dest).toBe(path.join(into, 'pmd'));
    expect(readdirSync(path.join(dest, 'lib')).sort()).toEqual([...PMD_EDITOR_JARS].sort());
    expect(pmdEngineProblem(into)).toBeNull();
    const missing = jarWith('Saxon-HE');
    expect(() => stagePmd({ zip: pmdZip({ without: missing }), version, into: tmp() })).toThrow(
      `pmd-dist-${version}-bin.zip has no ${root}/lib/${missing}`,
    );
  });

  it("reads each bundled jar's licence from PMD's SBOM", () => {
    const components = PMD_EDITOR_JARS.map((j) => component(j, licenceOf(j)));
    const got = pmdJarLicences(pmdZip({ sbom: { components } }), version);
    expect(got.map((g) => g.jar)).toEqual([...PMD_EDITOR_JARS]);
    expect(got.every((g) => g.licences.length === 1 && g.licences[0] === licenceOf(g.jar))).toBe(
      true,
    );
    const lacking = jarWith('jline');
    const fewer = PMD_EDITOR_JARS.filter((j) => j !== lacking).map((j) => component(j, 'MIT'));
    expect(() => pmdJarLicences(pmdZip({ sbom: { components: fewer } }), version)).toThrow(
      `sbom/pmd-${version}-cyclonedx.json does not list ${lacking}`,
    );
  });
});

describe('folder checks', () => {
  it('finds every link under a folder', () => {
    const dir = tmp();
    mkdirSync(path.join(dir, 'a'));
    mkdirSync(path.join(dir, 'target'));
    writeFileSync(path.join(dir, 'a', 'file.txt'), 'x');
    expect(linkProblems(dir)).toEqual([]);
    // A directory junction on Windows needs no privilege; a symbolic link elsewhere.
    symlinkSync(path.join(dir, 'target'), path.join(dir, 'a', 'link'), 'junction');
    expect(linkProblems(dir)).toEqual(['a/link is a link']);
  });

  it("hashes a folder by its files' paths and bytes", () => {
    const a = { path: 'x/a.txt', data: Buffer.from('one') };
    const b = { path: 'b.txt', data: Buffer.from('two') };
    expect(treeSha256([a, b])).toBe(treeSha256([b, a]));
    expect(treeSha256([a, b])).toMatch(/^[0-9a-f]{64}$/);
    expect(treeSha256([{ ...a, path: 'x/c.txt' }, b])).not.toBe(treeSha256([a, b]));
    expect(treeSha256([{ ...a, data: Buffer.from('onf') }, b])).not.toBe(treeSha256([a, b]));
  });
});

describe('the Go runner and the node image', () => {
  it("copies Qualor's Go runner", () => {
    const into = tmp();
    const got = stageGoRunner(into);
    expect(got).toBe(path.join(into, 'golang', 'run.mjs'));
    expect(readFileSync(got)).toEqual(
      readFileSync(path.join(REPO_ROOT, 'tools/analyzers/golang/run.mjs')),
    );
  });

  it("builds sonarjs in the scanner's own node image", () => {
    const dockerfile = readFileSync(path.join(REPO_ROOT, 'deploy/scanner/Dockerfile'), 'utf8');
    expect(nodeImage(dockerfile)).toMatch(/^node:22\.[\d.]+-bookworm@sha256:[0-9a-f]{64}$/);
  });
});
