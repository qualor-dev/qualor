import { mkdirSync } from 'node:fs';
import path from 'node:path';
import type { Report, ReportFinding } from '@qualor/shared';
import { parseConfig } from '@qualor/shared';
import { describe, expect, it } from 'vitest';
import { commitAll, gitSync, GIT_TEST_ENV, initRepo } from '../../cli/test/git';
import { testParsers } from '../../cli/test/parsers';
import { useTempDirs, writeTree } from '../../cli/test/tmp';
import { discoverFiles } from '../../cli/src/discovery/discover';
import { createGit } from '../../cli/src/git/git';
import { readWorkingText } from '../../cli/src/guard/git';
import { NO_TEXT, type FileText } from '../../cli/src/guard/types';
import { guardFindings, runGuardPass } from '../../cli/src/guard/pass';
import { silentLogger } from '../../cli/src/log';
import { Warnings } from '../../cli/src/warnings';
import { settingsFor } from '../../cli/test/git';
import { enginesAt, sidesAtCommits } from './sides';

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

/** A file with this text as the readers return it, or a missing one. */
const fileText = (text: string | undefined): FileText =>
  text === undefined ? NO_TEXT.missing : { text };

/** The head texts of a scan: the working tree, read as the pass reads it. */
const workingTexts = (root: string) => (paths: readonly string[]) =>
  Promise.resolve(new Map(paths.map((p) => [p, readWorkingText(root, p)] as const)));

/**
 * The findings of a replay from `base` to `head`, and of the scan of the head's checkout. The
 * scan's analyzers are R3's reading of the working tree.
 */
async function replayAndScan(root: string, pair: { base: string; head: string }, raw: object) {
  const git = createGit(root, GIT_TEST_ENV);
  const parsers = await testParsers();
  const replayed = await guardFindings(await sidesAtCommits(git, pair, { env: {} }), parsers);
  const config = parseConfig(raw);
  const files = discoverFiles({ root, config, warnings: new Warnings(), log: silentLogger });
  const engines = await enginesAt(
    config,
    files.map((f) => f.path),
    workingTexts(root),
    {},
  );
  const scan = await runGuardPass({
    git,
    root,
    scm: {
      provider: 'none',
      revision: pair.head,
      branch: 'feature',
      mainBranch: 'main',
      mergeRequest: { id: '1', targetBranch: 'main', sourceBranch: 'feature' },
      baseline: { revision: pair.base, kind: 'merge_base', status: 'ok' },
      renames: [],
    } as Report['scm'],
    settings: settingsFor(root),
    env: {},
    files,
    ranEngines: engines.ran,
    skippedForConfiguration: engines.skippedForConfiguration,
    serverVersion: null,
    parsers,
  });
  expect(scan?.engine.status).toBe('ok');
  return { replayed: replayed.findings, scan: scan?.findings ?? [] };
}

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

    const { replayed, scan } = await replayAndScan(root, { base, head }, headConfig);
    const rules = new Set(replayed.map((f) => f.ruleId));
    expect(rules.has('test-skipped')).toBe(true);
    expect(rules.has('suppression-added')).toBe(true);
    expect(rules.has('analysis-config-changed')).toBe(true);
    expect([...replayed].sort(byRuleAndPath)).toEqual([...scan].sort(byRuleAndPath));
    // The commits' hunks and the working tree's agree: neither reports the narrowed marker.
    const paths = (findings: readonly ReportFinding[]) => findings.map((f) => f.location?.path);
    expect(paths(replayed)).not.toContain('src/d.ts');
    expect(paths(scan)).not.toContain('src/d.ts');
  });

  // Rulings PF43, V36: the narrowed R3 and the scan's analyzers agree on the head's configuration.
  const ASKS = '{"devDependencies": {"eslint": "^9.12.0"}}\n';
  it.each<{
    name: string;
    base: Record<string, string>;
    /** null: the head commit deletes the file. */
    head: Record<string, string | null>;
    messages: string[];
  }>([
    {
      name: 'deletes the only ESLint configuration',
      base: {
        'src/a.ts': 'export const a = 1;\n',
        'eslint.config.js': 'export default [];\n',
        'package.json': ASKS,
      },
      head: { 'eslint.config.js': null },
      messages: [
        'This change switches ESLint off in the scan: it deletes `eslint.config.js`, the only configuration ESLint reads.',
      ],
    },
    {
      name: 'leaves only a legacy configuration that ESLint 9 does not read',
      base: {
        'src/a.ts': 'export const a = 1;\n',
        'eslint.config.js': 'export default [];\n',
        '.eslintrc.json': '{}\n',
        'package.json': ASKS,
      },
      head: { 'eslint.config.js': null },
      messages: [
        'This change switches ESLint off in the scan: it deletes `eslint.config.js` and leaves only `.eslintrc.json`, which ESLint does not read.',
      ],
    },
    {
      name: 'leaves a SwiftLint configuration that SwiftLint refuses',
      base: { 'Sources/a.swift': 'let a = 1\n', '.swiftlint.yml': 'disabled_rules: [todo]\n' },
      head: { '.swiftlint.yml': 'parent_config: shared.yml\n' },
      messages: [
        'This change switches SwiftLint off in the scan: SwiftLint refuses `.swiftlint.yml` as the change leaves it.',
      ],
    },
    {
      name: 'deletes the only ESLint configuration with every JavaScript and TypeScript file',
      base: {
        'README.md': '# demo\n',
        'src/a.ts': 'export const a = 1;\n',
        'eslint.config.js': 'export default [];\n',
        'package.json': ASKS,
      },
      head: { 'eslint.config.js': null, 'src/a.ts': null },
      messages: [],
    },
    {
      name: 'deletes the only ESLint configuration of a package.json that does not ask for ESLint',
      base: {
        'src/a.ts': 'export const a = 1;\n',
        'eslint.config.js': 'export default [];\n',
        'package.json': '{"devDependencies": {"vitest": "^4.0.0"}}\n',
      },
      head: { 'eslint.config.js': null },
      messages: [],
    },
  ])('a change that $name gives the same statements in a replay and a scan', async (c) => {
    const root = tmp();
    initRepo(root);
    writeTree(root, c.base);
    const base = commitAll(root, 'base');
    for (const [file, text] of Object.entries(c.head)) {
      if (text === null) gitSync(root, 'rm', '-q', file);
      else writeTree(root, { [file]: text });
    }
    const head = commitAll(root, 'head');
    // The scan's checkout has the dependencies installed; a replay takes package.json alone.
    mkdirSync(path.join(root, 'node_modules'));

    const { replayed, scan } = await replayAndScan(root, { base, head }, { version: 1 });
    expect(replayed.map((f) => f.message)).toEqual(c.messages);
    expect([...replayed].sort(byRuleAndPath)).toEqual([...scan].sort(byRuleAndPath));
  });

  it('keeps a qualor.yml whose whole text is `unreadable` as written', async () => {
    const root = tmp();
    initRepo(root);
    writeTree(root, { 'qualor.yml': 'unreadable', 'src/a.ts': 'export const a = 1;\n' });
    const base = commitAll(root, 'base');
    writeTree(root, { 'src/a.ts': 'export const a = 2;\n' });
    const head = commitAll(root, 'head');
    const sides = await sidesAtCommits(createGit(root, GIT_TEST_ENV), { base, head }, { env: {} });
    // The word once marked a file the readers could not read, and the replay dropped its text.
    expect(sides.configs.head.text).toBe('unreadable');
    expect(sides.configs.base).toBeNull();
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

  it('a marker that hides one line, kept on an edited line, moved or shifted, gives the same statements in a replay and a scan (Ruling PF47)', async () => {
    const root = tmp();
    initRepo(root);
    const config = (token: string) => `import os\n\nTOKEN = "${token}"  # gitleaks:allow\n`;
    const names = (first: string, last: string) =>
      `import os\n\nPATH = os.sep${first}\nSEP = "/"\nNAME = "demo"${last}\n`;
    const run = (top: string, indent: string) =>
      `${top}export function run(): void {\n${indent}// eslint-disable-next-line no-console\n${indent}console.log('x');\n}\n`;
    writeTree(root, {
      'src/config.py': config('placeholder'),
      'src/names.py': names('  # noqa: E501', ''),
      'src/run.ts': run('', '  '),
      'src/shift.ts': run('', '  '),
    });
    const base = commitAll(root, 'base');
    writeTree(root, {
      'src/config.py': config('changed'),
      'src/names.py': names('', '  # noqa: E501'),
      // One line down and indented further: a re-indented line is edited (Ruling V48).
      'src/run.ts': run('const level = 1;\n', '    '),
      // One line down: the same marker over the same code.
      'src/shift.ts': run('const level = 1;\n', '  '),
    });
    const head = commitAll(root, 'head');

    const { replayed, scan } = await replayAndScan(root, { base, head }, { version: 1 });
    expect(
      [...replayed]
        .sort(byRuleAndPath)
        .map((f) => `${f.location?.path}:${f.location?.startLine} ${f.message}`),
    ).toEqual([
      'src/config.py:3 This change edits a line where a marker hides findings: `gitleaks:allow`.',
      'src/names.py:5 This change moves a comment that hides findings onto another line: `noqa: E501`.',
      'src/run.ts:3 This change edits a line where a comment hides findings: `eslint-disable-next-line no-console`.',
    ]);
    expect([...replayed].sort(byRuleAndPath)).toEqual([...scan].sort(byRuleAndPath));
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

describe('enginesAt', () => {
  /** A head whose files are `files`: every other path is missing. */
  const at =
    (files: Record<string, string> = {}) =>
    (paths: readonly string[]) =>
      Promise.resolve(new Map(paths.map((p) => [p, fileText(files[p])] as const)));
  const ASKS = JSON.stringify({ devDependencies: { eslint: '^9.12.0' } });
  const FLAT = { 'eslint.config.js': 'export default [];', 'package.json': ASKS };
  /** Whether `id` ran, was skipped for its configuration, or neither. */
  const outcome = (engines: Awaited<ReturnType<typeof enginesAt>>, id: string) =>
    engines.ran.has(id) ? 'ran' : engines.skippedForConfiguration.has(id) ? 'skipped' : 'neither';

  it('counts an auto analyzer only when the head has its languages', async () => {
    const config = parseConfig({ version: 1 });
    const none = await enginesAt(config, ['README.md'], at(FLAT), {});
    expect(outcome(none, 'eslint')).toBe('neither');
    expect(outcome(none, 'ruff')).toBe('neither');
    const ts = await enginesAt(config, ['src/a.ts'], at(FLAT), {});
    expect(outcome(ts, 'eslint')).toBe('ran');
    expect(outcome(ts, 'ruff')).toBe('neither');
    const off = await enginesAt(
      parseConfig({ version: 1, analyzers: { eslint: { enabled: false } } }),
      ['src/a.ts'],
      at(FLAT),
      {},
    );
    expect(outcome(off, 'eslint')).toBe('neither');
  });

  it('skips an auto analyzer in its preparation when it reads no configuration at the head (Rulings PF43, V36)', async () => {
    const config = parseConfig({ version: 1 });
    const run = async (id: string, files: Record<string, string>, env: NodeJS.ProcessEnv = {}) =>
      outcome(await enginesAt(config, ['src/a.ts', 'Sources/a.swift'], at(files), env), id);
    // ESLint looks for its configuration first, so it skips without one whether or not it is there.
    expect(await run('eslint', {})).toBe('skipped');
    expect(await run('eslint', { 'package.json': '{"eslintConfig": {}}' })).toBe('neither');
    // A legacy configuration counts while package.json asks for an ESLint that reads it.
    const legacy = (eslint: string) => ({
      '.eslintrc.json': '{}',
      'package.json': JSON.stringify({ devDependencies: { eslint } }),
    });
    expect(await run('eslint', legacy('^8.57.0'))).toBe('ran');
    expect(await run('eslint', legacy('^9.12.0'))).toBe('skipped');
    expect(await run('eslint', legacy('^9.12.0'), { ESLINT_USE_FLAT_CONFIG: 'false' })).toBe('ran');
    expect(await run('eslint', legacy('^10.0.0'))).toBe('skipped');
    expect(await run('eslint', legacy('latest'))).toBe('ran');
    expect(await run('swiftlint', { '.swiftlint.yml': 'disabled_rules: [todo]\n' })).toBe('ran');
    expect(await run('swiftlint', { '.swiftlint.yml': 'parent_config: a.yml\n' })).toBe('skipped');
    expect(await run('swiftlint', {})).toBe('ran');
  });

  it("runs ESLint only when the head's package.json asks for it (Ruling V36)", async () => {
    const config = parseConfig({ version: 1 });
    const run = async (files: Record<string, string>) =>
      outcome(await enginesAt(config, ['src/a.ts'], at(files), {}), 'eslint');
    const flat = { 'eslint.config.js': 'export default [];' };
    expect(await run(flat)).toBe('neither');
    expect(
      await run({ ...flat, 'package.json': '{"devDependencies": {"vitest": "^4.0.0"}}' }),
    ).toBe('neither');
    expect(await run({ ...flat, 'package.json': '{"dependencies": {"eslint": "~8.57.0"}}' })).toBe(
      'ran',
    );
  });

  it('skips an auto analyzer whose configFile is missing in its preparation, and runs one that must run', async () => {
    const files = ['src/a.css', 'src/a.ts'];
    const named = { configFile: 'conf/stylelint.json' };
    const auto = parseConfig({ version: 1, analyzers: { stylelint: named } });
    expect(outcome(await enginesAt(auto, files, at(FLAT), {}), 'stylelint')).toBe('skipped');
    const present = at({ ...FLAT, 'conf/stylelint.json': '{}' });
    expect(outcome(await enginesAt(auto, files, present, {}), 'stylelint')).toBe('ran');
    // `enabled: true` makes a skip a failure, which counts as having run.
    const must = parseConfig({ version: 1, analyzers: { stylelint: { ...named, enabled: true } } });
    expect(outcome(await enginesAt(must, files, at(FLAT), {}), 'stylelint')).toBe('ran');
  });
});
