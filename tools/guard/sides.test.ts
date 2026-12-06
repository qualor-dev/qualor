import type { Report, ReportFinding } from '@qualor/shared';
import { parseConfig } from '@qualor/shared';
import { describe, expect, it } from 'vitest';
import { commitAll, gitSync, GIT_TEST_ENV, initRepo } from '../../cli/test/git';
import { testParsers } from '../../cli/test/parsers';
import { useTempDirs, writeTree } from '../../cli/test/tmp';
import { discoverFiles } from '../../cli/src/discovery/discover';
import { createGit } from '../../cli/src/git/git';
import { guardFindings, runGuardPass } from '../../cli/src/guard/pass';
import { silentLogger } from '../../cli/src/log';
import { Warnings } from '../../cli/src/warnings';
import { settingsFor } from '../../cli/test/git';
import { ranEnginesAt, sidesAtCommits } from './sides';

const tmp = useTempDirs();

const SPEC_BEFORE = `describe('a', () => {
  it('first', () => { expect(1).toBe(1); });
  it('second', () => { expect(2).toBe(2); });
});
`;
const SPEC_SKIP = `describe('a', () => {
  it('first', () => { expect(1).toBe(1); });
  it.skip('second', () => { expect(2).toBe(2); });
});
`;

/** A function whose ESLint comment names `rules`. */
const disabled = (rules: string) =>
  `export function run(): void {\n  // eslint-disable-next-line ${rules}\n  console.log('x');\n}\n`;

const byRuleAndPath = (a: ReportFinding, b: ReportFinding) =>
  `${a.ruleId}|${a.location?.path ?? ''}|${a.message}`.localeCompare(
    `${b.ruleId}|${b.location?.path ?? ''}|${b.message}`,
  );

describe('sidesAtCommits', () => {
  it('two-commit sides give the same findings as a scan of the head checkout', async () => {
    const root = tmp();
    initRepo(root);
    const baseConfig = { version: 1, analyzers: { eslint: { enabled: 'auto' } } };
    const headConfig = {
      version: 1,
      analyzers: { eslint: { enabled: false } },
      sources: { exclude: ['legacy/**'] },
    };
    writeTree(root, {
      'qualor.yml': JSON.stringify(baseConfig),
      'src/a.spec.ts': SPEC_BEFORE,
      'src/b.spec.ts': SPEC_BEFORE,
      'src/c.ts': 'export const c = 1;\n',
      'src/d.ts': disabled('no-console, no-alert'),
      'legacy/x.ts': 'export const x = 1;\n',
      'legacy/y.ts': 'export const y = 1;\n',
      'legacy/blob.bin': new Uint8Array([1, 0, 2, 0, 3]),
    });
    const base = commitAll(root, 'base');
    writeTree(root, {
      'qualor.yml': JSON.stringify(headConfig),
      'src/a.spec.ts': SPEC_SKIP,
      'src/c.ts': '// eslint-disable-next-line no-unused-vars\nexport const c = 1;\n',
      // Narrowed in place: covered only where the hunks of the change are read (M6).
      'src/d.ts': disabled('no-console'),
    });
    gitSync(root, 'rm', '-q', 'src/b.spec.ts');
    const head = commitAll(root, 'head');

    const git = createGit(root, GIT_TEST_ENV);
    const parsers = await testParsers();
    const replayed = await guardFindings(
      await sidesAtCommits(git, { base, head }, { env: {} }),
      parsers,
    );

    const config = parseConfig(headConfig);
    const files = discoverFiles({ root, config, warnings: new Warnings(), log: silentLogger });
    const scan = await runGuardPass({
      git,
      root,
      scm: {
        provider: 'none',
        revision: head,
        branch: 'feature',
        mainBranch: 'main',
        mergeRequest: { id: '1', targetBranch: 'main', sourceBranch: 'feature' },
        baseline: { revision: base, kind: 'merge_base', status: 'ok' },
        renames: [],
      } as Report['scm'],
      settings: settingsFor(root),
      env: {},
      files,
      ranEngines: ranEnginesAt(
        config,
        files.map((f) => f.path),
      ),
      serverVersion: null,
      parsers,
    });

    expect(scan?.engine.status).toBe('ok');
    const rules = new Set(replayed.findings.map((f) => f.ruleId));
    expect(rules.has('test-skipped')).toBe(true);
    expect(rules.has('suppression-added')).toBe(true);
    expect(rules.has('analysis-config-changed')).toBe(true);
    expect([...replayed.findings].sort(byRuleAndPath)).toEqual(
      [...(scan?.findings ?? [])].sort(byRuleAndPath),
    );
    // The commits' hunks and the working tree's agree: neither reports the narrowed marker.
    const paths = (findings: readonly ReportFinding[]) => findings.map((f) => f.location?.path);
    expect(paths(replayed.findings)).not.toContain('src/d.ts');
    expect(paths(scan?.findings ?? [])).not.toContain('src/d.ts');
  });

  it('reads nothing from a checkout: the working tree may differ from both commits', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, { 'src/a.spec.ts': SPEC_BEFORE });
    const base = commitAll(root, 'base');
    writeTree(root, { 'src/a.spec.ts': SPEC_SKIP });
    const head = commitAll(root, 'head');
    writeTree(root, { 'src/a.spec.ts': '// scribbled over\n' });
    const sides = await sidesAtCommits(createGit(root, GIT_TEST_ENV), { base, head }, { env: {} });
    const { findings } = await guardFindings(sides, await testParsers());
    expect(findings.map((f) => f.ruleId)).toEqual(['test-skipped']);
  });
});

describe('the gitleaks files of a replay', () => {
  // The files are added in the head commit: a root file that already exists at the base is the
  // configuration pass's own business.
  async function gitleaksEntry(config: object, env: NodeJS.ProcessEnv): Promise<string[]> {
    const root = tmp();
    initRepo(root);
    writeTree(root, { 'qualor.yml': JSON.stringify(config), 'src/a.ts': 'export {};' });
    const base = commitAll(root, 'base');
    writeTree(root, {
      '.gitleaks.toml': 'title = x',
      '.gitleaksignore': 'abc',
      'conf/gl.toml': 'title = y',
    });
    const head = commitAll(root, 'head');
    const sides = await sidesAtCommits(createGit(root, GIT_TEST_ENV), { base, head }, { env });
    return [...(sides.analyzerFiles.get('gitleaks') ?? [])].sort();
  }

  it('follows the scan: configFile, else none under a CI config, else the root file', async () => {
    const set = { version: 1, analyzers: { gitleaks: { configFile: 'conf/gl.toml' } } };
    expect(await gitleaksEntry(set, {})).toEqual(['.gitleaksignore', 'conf/gl.toml']);
    expect(await gitleaksEntry({ version: 1 }, { GITLEAKS_CONFIG: 'ci.toml' })).toEqual([
      '.gitleaksignore',
    ]);
    expect(await gitleaksEntry({ version: 1 }, {})).toEqual(['.gitleaks.toml', '.gitleaksignore']);
  });
});

describe('ranEnginesAt', () => {
  it('counts an auto analyzer only when the head has its languages', () => {
    const config = parseConfig({ version: 1 });
    const none = ranEnginesAt(config, ['README.md']);
    expect(none.has('eslint')).toBe(false);
    expect(none.has('ruff')).toBe(false);
    const ts = ranEnginesAt(config, ['src/a.ts']);
    expect(ts.has('eslint')).toBe(true);
    expect(ts.has('ruff')).toBe(false);
    const off = ranEnginesAt(
      parseConfig({ version: 1, analyzers: { eslint: { enabled: false } } }),
      ['src/a.ts'],
    );
    expect(off.has('eslint')).toBe(false);
  });
});
