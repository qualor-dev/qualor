import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { commitAll, GIT_TEST_ENV, gitSync, initRepo, settingsFor } from '../../test/git';
import { testParsers } from '../../test/parsers';
import { useTempDirs, writeTree } from '../../test/tmp';
import { loadSettings } from '../config/settings';
import * as discoverMod from '../discovery/discover';
import { silentLogger } from '../log';
import { discoverCheckDiff } from './diff';
import { runCheckGuard } from './guard';

vi.mock('../discovery/discover', async (importOriginal) => {
  const actual = await importOriginal<typeof discoverMod>();
  return {
    ...actual,
    discoverFiles: vi.fn(actual.discoverFiles),
  };
});

const tmp = useTempDirs();

describe('runCheckGuard', () => {
  it('flags test-skipped when switching off a tracked base test or moving a base test into an untracked file', async () => {
    const parsers = await testParsers();

    // 1. Modifying an existing test to it.skip(...)
    const modRepo = tmp();
    initRepo(modRepo);
    writeTree(modRepo, {
      'src/math.spec.ts': "it('adds numbers', () => {\n  expect(1 + 1).toBe(2);\n});\n",
    });
    commitAll(modRepo, 'base');
    writeTree(modRepo, {
      'src/math.spec.ts': "it.skip('adds numbers', () => {\n  expect(1 + 1).toBe(2);\n});\n",
    });

    const modDiff = await discoverCheckDiff({ cwd: modRepo, env: GIT_TEST_ENV });
    const modResult = await runCheckGuard({
      diff: modDiff,
      settings: settingsFor(modRepo),
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });

    expect(modResult.skippedReason).toBeNull();
    expect(modResult.warnings).toEqual([]);
    expect(modResult.findings).toHaveLength(1);
    expect(modResult.findings[0]).toMatchObject({
      engineId: 'guard',
      ruleId: 'test-skipped',
      location: { path: 'src/math.spec.ts', startLine: 1 },
    });

    // 2. Moving a base test into a newly created untracked test file as it.skip(...)
    const moveRepo = tmp();
    initRepo(moveRepo);
    writeTree(moveRepo, {
      'src/a.spec.ts': [
        "it('stays active', () => { expect(1).toBe(1); });",
        "it('moves and skips', () => { expect(2).toBe(2); });",
        '',
      ].join('\n'),
    });
    commitAll(moveRepo, 'base');
    writeTree(moveRepo, {
      'src/a.spec.ts': "it('stays active', () => { expect(1).toBe(1); });\n",
      'src/untracked.spec.ts': "it.skip('moves and skips', () => { expect(2).toBe(2); });\n",
    });

    const moveDiff = await discoverCheckDiff({ cwd: moveRepo, env: GIT_TEST_ENV });
    const moveResult = await runCheckGuard({
      diff: moveDiff,
      settings: settingsFor(moveRepo),
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });

    expect(moveResult.skippedReason).toBeNull();
    expect(moveResult.findings).toHaveLength(1);
    expect(moveResult.findings[0]).toMatchObject({
      engineId: 'guard',
      ruleId: 'test-skipped',
      location: { path: 'src/untracked.spec.ts', startLine: 1 },
    });

    // 3. Brand-new standalone skipped test (never at base) stays allowed per qualor scan parity
    const newRepo = tmp();
    initRepo(newRepo);
    writeTree(newRepo, { 'src/keep.ts': 'export const x = 1;\n' });
    commitAll(newRepo, 'base');
    writeTree(newRepo, {
      'src/brand-new.spec.ts': "it.skip('brand new', () => {\n  expect(1).toBe(1);\n});\n",
    });
    const newDiff = await discoverCheckDiff({ cwd: newRepo, env: GIT_TEST_ENV });
    const newResult = await runCheckGuard({
      diff: newDiff,
      settings: settingsFor(newRepo),
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });
    expect(newResult.findings).toEqual([]);
  });

  it('flags suppression-added on an untracked new source file with // eslint-disable-next-line', async () => {
    const parsers = await testParsers();
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, { 'src/base.ts': 'export const ok = 1;\n' });
    commitAll(repo, 'base');
    writeTree(repo, {
      'src/added.ts': '// eslint-disable-next-line no-console\nconsole.log(1);\n',
    });

    const diff = await discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV });
    const result = await runCheckGuard({
      diff,
      settings: settingsFor(repo),
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });

    expect(result.skippedReason).toBeNull();
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({
      engineId: 'guard',
      ruleId: 'suppression-added',
      location: { path: 'src/added.ts', startLine: 1 },
    });
    expect(result.findings[0]?.message).toContain('eslint-disable-next-line');
  });

  it('triggers analysis-config-changed when editing only .gitleaks.toml (Review Focus #5)', async () => {
    const parsers = await testParsers();
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, {
      '.gitleaks.toml': '[allowlist]\ndescription = "base"\n',
      'src/app.ts': 'export const app = 1;\n',
    });
    commitAll(repo, 'base');

    writeTree(repo, {
      '.gitleaks.toml': '[allowlist]\ndescription = "weakened"\nregexes = [".*"]\n',
    });

    const diff = await discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV });
    const result = await runCheckGuard({
      diff,
      settings: settingsFor(repo),
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });

    expect(result.skippedReason).toBeNull();
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({
      engineId: 'guard',
      ruleId: 'analysis-config-changed',
      location: null,
    });
    expect(result.findings[0]?.message).toContain('.gitleaks.toml');
    expect(result.findings[0]?.message).toContain('Gitleaks');

    // Also when .gitleaks.toml is newly created as an untracked file
    const untrackedRepo = tmp();
    initRepo(untrackedRepo);
    writeTree(untrackedRepo, { 'src/app.ts': 'export const app = 1;\n' });
    commitAll(untrackedRepo, 'base');
    writeTree(untrackedRepo, {
      '.gitleaks.toml': '[allowlist]\npaths = [".*"]\n',
    });
    const untrackedDiff = await discoverCheckDiff({ cwd: untrackedRepo, env: GIT_TEST_ENV });
    const untrackedResult = await runCheckGuard({
      diff: untrackedDiff,
      settings: settingsFor(untrackedRepo),
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });
    expect(untrackedResult.findings).toHaveLength(1);
    expect(untrackedResult.findings[0]?.ruleId).toBe('analysis-config-changed');
    expect(untrackedResult.findings[0]?.message).toContain('.gitleaks.toml');
  });

  it('triggers analysis-config-changed on .eslintrc.cjs and .trivyignore edits, ignores untouched configs, and skips disabled analyzers', async () => {
    const parsers = await testParsers();

    // 1. Editing .eslintrc.cjs or .trivyignore triggers guard even though ESLint/Trivy do not run in check
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, {
      '.eslintrc.cjs': 'module.exports = { rules: { "no-eval": "error" } };\n',
      '.trivyignore': '# existing\nCVE-2025-0001\n',
      'src/app.ts': 'export const a = 1;\n',
    });
    commitAll(repo, 'base');

    // Untouched analyzer configs + clean code edit -> zero findings
    writeTree(repo, { 'src/app.ts': 'export const a = 2;\n' });
    const cleanDiff = await discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV });
    const cleanResult = await runCheckGuard({
      diff: cleanDiff,
      settings: settingsFor(repo),
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });
    expect(cleanResult.findings).toEqual([]);

    // Edit .eslintrc.cjs and add entry to .trivyignore
    writeTree(repo, {
      '.eslintrc.cjs': 'module.exports = { rules: {} };\n',
      '.trivyignore': '# existing\nCVE-2025-0001\nCVE-2026-9999\n',
    });
    const editDiff = await discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV });
    const editResult = await runCheckGuard({
      diff: editDiff,
      settings: settingsFor(repo),
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });
    expect(editResult.findings.map((f) => f.ruleId)).toEqual([
      'analysis-config-changed',
      'analysis-config-changed',
    ]);
    const messages = editResult.findings.map((f) => f.message).join('\n');
    expect(messages).toContain('.eslintrc.cjs');
    expect(messages).toContain('.trivyignore');
    expect(messages).toContain('CVE-2026-9999');

    // Disabled analyzers in qualor.yml do not trigger edit findings
    const disabledSettings = settingsFor(repo, {
      analyzers: {
        eslint: { enabled: false },
        trivy: { enabled: false },
        'trivy-iac': { enabled: false },
      },
    });
    const disabledResult = await runCheckGuard({
      diff: editDiff,
      settings: disabledSettings,
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });
    expect(disabledResult.findings).toEqual([]);

    // 2. Deleting eslint.config.js triggers skippedForConfiguration switch-off finding
    const delRepo = tmp();
    initRepo(delRepo);
    writeTree(delRepo, {
      'eslint.config.js': 'export default [];\n',
      'package.json': '{"devDependencies":{"eslint":"^9.12.0"}}\n',
      'src/app.ts': 'export const a = 1;\n',
    });
    mkdirSync(path.join(delRepo, 'node_modules'), { recursive: true });
    commitAll(delRepo, 'base');
    gitSync(delRepo, 'rm', '-q', 'eslint.config.js');

    const delDiff = await discoverCheckDiff({ cwd: delRepo, env: GIT_TEST_ENV });
    const delResult = await runCheckGuard({
      diff: delDiff,
      settings: settingsFor(delRepo),
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });
    expect(delResult.findings).toHaveLength(1);
    expect(delResult.findings[0]?.ruleId).toBe('analysis-config-changed');
    expect(delResult.findings[0]?.message).toContain('switches ESLint off');
  });

  it('triggers lazy full discoverFiles only when qualor.yml/.gitignore/config changes and flags only newly excluded files', async () => {
    const parsers = await testParsers();
    const mockedDiscover = vi.mocked(discoverMod.discoverFiles);

    // 1. Plain code change does NOT run full discoverFiles
    const plainRepo = tmp();
    initRepo(plainRepo);
    writeTree(plainRepo, { 'src/a.ts': 'export const a = 1;\n' });
    commitAll(plainRepo, 'base');
    writeTree(plainRepo, { 'src/a.ts': '// @ts-ignore\nexport const a = 2;\n' });

    mockedDiscover.mockClear();
    const plainDiff = await discoverCheckDiff({ cwd: plainRepo, env: GIT_TEST_ENV });
    const plainRes = await runCheckGuard({
      diff: plainDiff,
      settings: settingsFor(plainRepo),
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });
    expect(mockedDiscover).not.toHaveBeenCalled();
    expect(plainRes.findings.map((f) => f.ruleId)).toEqual(['suppression-added']);

    // 2. Adding a broad exclude to qualor.yml runs full discoverFiles and flags only newly excluded files
    const ymlRepo = tmp();
    initRepo(ymlRepo);
    writeTree(ymlRepo, {
      'qualor.yml': 'version: 1\n',
      'src/keep.ts': 'export const keep = 1;\n',
      'src/hide/a.ts': 'export const a = 1;\n',
      'src/hide/b.ts': 'export const b = 2;\n',
    });
    commitAll(ymlRepo, 'base');
    writeTree(ymlRepo, {
      'qualor.yml': 'version: 1\nsources:\n  exclude:\n    - src/hide/**\n',
    });

    mockedDiscover.mockClear();
    const ymlDiff = await discoverCheckDiff({ cwd: ymlRepo, env: GIT_TEST_ENV });
    const ymlSettings = loadSettings({ cwd: ymlRepo, env: {}, flags: {}, log: silentLogger });
    const ymlRes = await runCheckGuard({
      diff: ymlDiff,
      settings: ymlSettings,
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });
    expect(mockedDiscover).toHaveBeenCalledTimes(1);
    expect(ymlRes.findings).toHaveLength(1);
    expect(ymlRes.findings[0]?.ruleId).toBe('analysis-config-changed');
    expect(ymlRes.findings[0]?.message).toContain('src/hide/**');
    expect(ymlRes.findings[0]?.message).not.toContain('src/keep.ts');

    // 3. Adding an exclude to .gitignore runs full discoverFiles and flags only newly ignored tracked files
    const giRepo = tmp();
    initRepo(giRepo);
    writeTree(giRepo, {
      '.gitignore': '*.log\n',
      'src/keep.ts': 'export const keep = 1;\n',
      'src/gen/out.ts': 'export const gen = 1;\n',
    });
    commitAll(giRepo, 'base');
    writeTree(giRepo, { '.gitignore': '*.log\nsrc/gen/\n' });

    mockedDiscover.mockClear();
    const giDiff = await discoverCheckDiff({ cwd: giRepo, env: GIT_TEST_ENV });
    const giRes = await runCheckGuard({
      diff: giDiff,
      settings: settingsFor(giRepo),
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });
    expect(mockedDiscover).toHaveBeenCalledTimes(1);
    expect(giRes.findings).toHaveLength(1);
    expect(giRes.findings[0]?.ruleId).toBe('analysis-config-changed');
    expect(giRes.findings[0]?.message).toContain('src/gen/out.ts');
    expect(giRes.findings[0]?.message).not.toContain('src/keep.ts');
  });

  it('fails closed by dropping free text when secrets.unknown is true (Review Focus #2) and redacts known secrets', async () => {
    const parsers = await testParsers();
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, { 'src/secret.ts': 'export const token = "";\n' });
    commitAll(repo, 'base');

    const secretValue = 'ghp_1234567890abcdef1234567890abcdef1234';
    writeTree(repo, {
      'src/secret.ts': `export const token = "${secretValue}"; // eslint-disable-next-line\n`,
    });

    const diff = await discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV });

    // Unknown secrets (e.g. Gitleaks failed/missing) -> drops all free text via maskGuardFindings
    const unknownRes = await runCheckGuard({
      diff,
      settings: settingsFor(repo),
      env: {},
      secrets: { texts: [], unknown: true },
      parsers,
    });
    expect(unknownRes.findings).toHaveLength(1);
    expect(unknownRes.findings[0]?.ruleId).toBe('suppression-added');
    expect(unknownRes.findings[0]?.message).not.toContain(secretValue);
    expect(unknownRes.findings[0]?.message).not.toContain('eslint-disable-next-line');

    // Known secret -> masked via prepareSecrets/maskSecrets
    const maskedRes = await runCheckGuard({
      diff,
      settings: settingsFor(repo),
      env: {},
      secrets: { texts: [secretValue], unknown: false },
      parsers,
    });
    expect(maskedRes.findings).toHaveLength(1);
    expect(maskedRes.findings[0]?.message).not.toContain(secretValue);
  });

  it('skips cleanly when diff.baseRevision is null and returns empty on clean diff', async () => {
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, { 'src/a.ts': '// eslint-disable-next-line\nconst x = 1;\n' });

    const unbornDiff = await discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV });
    expect(unbornDiff.baseRevision).toBeNull();

    const unbornRes = await runCheckGuard({
      diff: unbornDiff,
      settings: settingsFor(repo),
      env: {},
      secrets: { texts: [], unknown: false },
    });
    expect(unbornRes.findings).toEqual([]);
    expect(unbornRes.warnings).toEqual([]);
    expect(unbornRes.skippedReason).not.toBeNull();

    commitAll(repo, 'init');
    const cleanDiff = await discoverCheckDiff({ cwd: repo, env: GIT_TEST_ENV });
    expect(cleanDiff.empty).toBe(true);
    const cleanRes = await runCheckGuard({
      diff: cleanDiff,
      settings: settingsFor(repo),
      env: {},
      secrets: { texts: [], unknown: false },
    });
    expect(cleanRes.findings).toEqual([]);
    expect(cleanRes.warnings).toEqual([]);
    expect(cleanRes.skippedReason).toBeNull();
  });

  it('flags suppression-added on an untracked explicit file passed with --base', async () => {
    const parsers = await testParsers();
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, { 'src/base.ts': 'export const base = 1;\n' });
    commitAll(repo, 'base');

    writeTree(repo, {
      'src/untracked-with-suppression.ts':
        '// eslint-disable-next-line no-console\nconsole.log(1);\n',
    });
    const diff = await discoverCheckDiff({
      cwd: repo,
      env: GIT_TEST_ENV,
      base: 'HEAD',
      files: ['src/untracked-with-suppression.ts'],
    });

    const result = await runCheckGuard({
      diff,
      settings: settingsFor(repo),
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });
    expect(result.skippedReason).toBeNull();
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({
      engineId: 'guard',
      ruleId: 'suppression-added',
      location: { path: 'src/untracked-with-suppression.ts', startLine: 1 },
    });
  });

  it('produces zero findings for an unchanged explicit analyzer config passed with --base, while still flagging modified explicit configs', async () => {
    const parsers = await testParsers();
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, {
      '.gitleaks.toml': '[allowlist]\ndescription = "base"\n',
      'src/app.ts': 'export const app = 1;\n',
    });
    commitAll(repo, 'base');

    const unchangedDiff = await discoverCheckDiff({
      cwd: repo,
      env: GIT_TEST_ENV,
      base: 'HEAD',
      files: ['.gitleaks.toml'],
    });
    const unchangedRes = await runCheckGuard({
      diff: unchangedDiff,
      settings: settingsFor(repo),
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });
    expect(unchangedRes.skippedReason).toBeNull();
    expect(unchangedRes.findings).toEqual([]);

    writeTree(repo, {
      '.gitleaks.toml': '[allowlist]\nregexes = [".*"]\n',
    });
    const modifiedDiff = await discoverCheckDiff({
      cwd: repo,
      env: GIT_TEST_ENV,
      base: 'HEAD',
      files: ['.gitleaks.toml'],
    });
    const modifiedRes = await runCheckGuard({
      diff: modifiedDiff,
      settings: settingsFor(repo),
      env: {},
      secrets: { texts: [], unknown: false },
      parsers,
    });
    expect(modifiedRes.findings).toHaveLength(1);
    expect(modifiedRes.findings[0]).toMatchObject({
      engineId: 'guard',
      ruleId: 'analysis-config-changed',
      location: null,
    });
  });
});
