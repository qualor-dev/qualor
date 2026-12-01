import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { PMD_EDITOR_JARS, pmdEngineProblem } from '../../cli/src/lsp/pmd-launcher';
import { installShText } from '../../cli/test/install-pins';
import { REPO_ROOT } from '../deploy/stack';
import {
  buildSonarjs,
  linkProblems,
  pmdJarLicences,
  SONARJS_FILES,
  stagePmd,
} from './engine-folders';
import { fetchPinned } from './fetch';

const work = path.join(REPO_ROOT, '.tmp', 'engine-folders-test');
mkdirSync(work, { recursive: true });
const dir = mkdtempSync(path.join(work, 'run-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const installSh = installShText();
const pin = (name: string): string => new RegExp(`^${name}=(\\S+)`, 'm').exec(installSh)?.[1] ?? '';

const binDirs = (folder: string): string[] => {
  const found: string[] = [];
  const walk = (d: string): void => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      if (e.name === '.bin') found.push(path.join(d, e.name));
      else if (e.isDirectory()) walk(path.join(d, e.name));
    }
  };
  walk(folder);
  return found;
};

describe('the platform VSIX folders, built for real', () => {
  it('builds engines/sonarjs as install-sonarjs.sh does, without links', () => {
    // QUALOR_TEST_USER (for example 1000:1000) proves a non-root container user can build it.
    const user = process.env.QUALOR_TEST_USER;
    const out = buildSonarjs({ into: path.join(dir, 'sonarjs-out'), ...(user ? { user } : {}) });
    for (const f of SONARJS_FILES) expect(existsSync(path.join(out, f)), f).toBe(true);
    const plugin = JSON.parse(
      readFileSync(path.join(out, 'node_modules', 'eslint-plugin-sonarjs', 'package.json'), 'utf8'),
    ) as { version: string };
    expect(plugin.version).toBe(pin('SONARJS_VERSION'));
    expect(binDirs(out)).toEqual([]);
    expect(linkProblems(out)).toEqual([]);
  });

  it('every PMD_EDITOR_JARS name is in the pinned PMD zip', async () => {
    const v = pin('PMD_VERSION');
    const zip = await fetchPinned({
      url: `https://github.com/pmd/pmd/releases/download/pmd_releases/${v}/pmd-dist-${v}-bin.zip`,
      sha256: pin('PMD_SHA256'),
      pinName: 'PMD_SHA256',
      cacheDir: path.join(work, 'cache'),
    });
    const into = path.join(dir, 'pmd-out');
    stagePmd({ zip, version: v, into });
    expect(pmdEngineProblem(into)).toBeNull();
    const licences = pmdJarLicences(zip, v);
    expect(licences.map((l) => l.jar)).toEqual([...PMD_EDITOR_JARS]);
    for (const l of licences) expect(l.licences.length, l.jar).toBeGreaterThan(0);
  });
});
