import { parseConfig } from '@qualor/shared';
import { stringify } from 'yaml';
import { describe, expect, it } from 'vitest';
import {
  analysisConfigFindings,
  analyzerConfigFiles,
  filesLeavingScan,
  GUARD_REPORTS_CONFIG_EDITS,
  qualorYmlStatements,
  type Leaving,
} from './analysis-config';
import { guardIdentity } from './findings';
import type { GuardConfigs } from './config';
import { NO_TEXT, type FileText, type GuardChange, type NoText } from './types';

type Raw = Record<string, unknown>;

/** Files as the readers return them: a string is the file's text. */
const reads = (files: Record<string, string | NoText>): Map<string, FileText> =>
  new Map(Object.entries(files).map(([p, f]) => [p, typeof f === 'string' ? { text: f } : f]));

function side(raw: Raw) {
  const full = { version: 1, ...raw };
  return { config: parseConfig(full), text: stringify(full) };
}

function configs(base: Raw | null, head: Raw): GuardConfigs {
  return { base: base === null ? null : side(base), head: side(head) };
}

const NO_LEAVING: Leaving = { byQualorYml: [], byGitignore: new Map() };
const none = new Map<string, FileText>();
const modified = (path: string): GuardChange => ({ status: 'M', path, from: null });

function run(
  cfgs: GuardConfigs,
  extra: Partial<Parameters<typeof analysisConfigFindings>[0]> = {},
) {
  return analysisConfigFindings({
    configs: cfgs,
    changed: [modified('qualor.yml')],
    ranEngines: new Set(['eslint']),
    skippedForConfiguration: new Set<string>(),
    dependenciesInstalled: true,
    env: {},
    texts: { base: none, head: none },
    leaving: NO_LEAVING,
    analyzerFiles: new Map(),
    configPath: 'qualor.yml',
    knownPaths: new Set(['qualor.yml']),
    reportEdits: true,
    ...extra,
  });
}

describe('analysis configuration', () => {
  it("switching ESLint off and excluding src/legacy/** give one qualor.yml finding at the first key's line", () => {
    const base = { analyzers: { eslint: { enabled: true } }, sources: { exclude: [] } };
    const head = {
      analyzers: { eslint: { enabled: false } },
      sources: { exclude: ['src/legacy/**'] },
    };
    const found = run(configs(base, head), {
      leaving: { byQualorYml: ['src/legacy/a.ts'], byGitignore: new Map() },
    });
    expect(found).toHaveLength(1);
    expect(found[0]?.message).toBe(
      'This change narrows the analysis: `qualor.yml` now switches off ESLint and excludes `src/legacy/**`.',
    );
    const headText = side(head).text;
    const line = headText.split('\n').findIndex((l) => l.includes('enabled: false')) + 1;
    expect(found[0]?.location).toEqual({ path: 'qualor.yml', startLine: line });
    expect(found[0]?.lineHash).toBe(
      guardIdentity('analysis-config-changed', 'qualor.yml', [
        'analyzers.eslint.enabled=false',
        'sources.exclude+=src/legacy/**',
      ]),
    );
  });

  it('widening is never reported', () => {
    const base = {
      analyzers: { eslint: { enabled: false }, phpstan: { level: 3 } },
      sources: { exclude: ['src/legacy/**'] },
      coverage: { reports: [] },
      gate: { wait: false },
    };
    const head = {
      analyzers: { eslint: { enabled: true }, phpstan: { level: 8 } },
      sources: { exclude: [] },
      coverage: { reports: [{ path: 'coverage/lcov.info' }] },
      gate: { wait: true },
    };
    expect(qualorYmlStatements(configs(base, head), side(head).text)).toEqual([]);
    expect(run(configs(base, head))).toEqual([]);
  });

  it('an exclude entry that matches no file is not reported', () => {
    const found = run(configs({}, { sources: { exclude: ['nothing/**', 'src/legacy/**'] } }), {
      leaving: { byQualorYml: ['src/legacy/a.ts'], byGitignore: new Map() },
    });
    expect(found).toHaveLength(1);
    expect(found[0]?.message).toBe(
      'This change narrows the analysis: `qualor.yml` now excludes `src/legacy/**`.',
    );
    expect(found[0]?.message).not.toContain('nothing');
    expect(found[0]?.lineHash).toBe(
      guardIdentity('analysis-config-changed', 'qualor.yml', ['sources.exclude+=src/legacy/**']),
    );
    const none = run(configs({}, { sources: { exclude: ['nothing/**'] } }), {
      leaving: { byQualorYml: [], byGitignore: new Map() },
    });
    expect(none).toEqual([]);
  });

  it('a new .gitignore entry that hides tracked source files gives a .gitignore finding without a location', () => {
    const found = run(configs({}, {}), {
      changed: [modified('src/.gitignore')],
      texts: {
        base: reads({ 'src/.gitignore': '# c\nold/\ndup\ndup\n' }),
        head: reads({ 'src/.gitignore': 'old/\n\n  gen/  \ndup\nnew.log\n' }),
      },
      leaving: {
        byQualorYml: [],
        byGitignore: new Map([
          ['src/.gitignore', ['src/gen/a.ts', 'src/gen/b.ts', 'src/gen/c.ts']],
        ]),
      },
    });
    expect(found).toHaveLength(1);
    expect(found[0]?.message).toBe(
      'This change narrows the analysis: `src/.gitignore` now takes 3 files out of the scan, such as `src/gen/a.ts`.',
    );
    expect(found[0]?.location).toBeNull();
    expect(found[0]?.lineHash).toBe(
      guardIdentity('analysis-config-changed', 'src/.gitignore', ['+gen/', '+new.log', '-dup']),
    );
  });

  it('a new .trivyignore entry is reported while Trivy ran and not when it was skipped', () => {
    const texts = {
      base: reads({ '.trivyignore': '# old\nCVE-2026-0001\n' }),
      head: reads({ '.trivyignore': '# old\nCVE-2026-0001\n  CVE-2026-1234  \n' }),
    };
    const input = { changed: [modified('.trivyignore')], texts };
    const ran = run(configs({}, {}), { ...input, ranEngines: new Set(['trivy']) });
    expect(ran).toHaveLength(1);
    expect(ran[0]?.message).toBe(
      'This change narrows the analysis: `.trivyignore` now ignores `CVE-2026-1234`.',
    );
    expect(ran[0]?.lineHash).toBe(
      guardIdentity('analysis-config-changed', '.trivyignore', ['CVE-2026-1234']),
    );
    expect(run(configs({}, {}), { ...input, ranEngines: new Set() })).toEqual([]);
  });

  it('a .trivyignore whose whole text is a reason word is read as its entry; an unreadable one is not compared', () => {
    const messages = (head: string | NoText) =>
      run(configs({}, {}), {
        changed: [modified('.trivyignore')],
        ranEngines: new Set(['trivy']),
        texts: {
          base: reads({ '.trivyignore': '# none yet\n' }),
          head: reads({ '.trivyignore': head }),
        },
      }).map((f) => f.message);
    for (const word of ['skipped', 'binary', 'missing']) {
      expect(messages(word), word).toEqual([
        `This change narrows the analysis: \`.trivyignore\` now ignores \`${word}\`.`,
      ]);
    }
    expect(messages(NO_TEXT.binary)).toEqual([]);
  });

  it('an edited eslint.config.js gives the edits finding while ESLint ran, and nothing with reportEdits false', () => {
    const files = new Map([['eslint', ['eslint.config.js']]]);
    const input = {
      changed: [modified('eslint.config.js')],
      analyzerFiles: files,
      knownPaths: new Set(['eslint.config.js']),
    };
    const found = run(configs({}, {}), input);
    expect(found).toHaveLength(1);
    expect(found[0]?.message).toBe(
      'This change edits `eslint.config.js`, which configures ESLint in this scan.',
    );
    expect(found[0]?.location).toEqual({ path: 'eslint.config.js', startLine: 1 });
    expect(run(configs({}, {}), { ...input, reportEdits: false })).toEqual([]);
    expect(run(configs({}, {}), { ...input, ranEngines: new Set() })).toEqual([]);
    expect(GUARD_REPORTS_CONFIG_EDITS).toBe(true);
  });

  it('a package.json edit outside eslintConfig gives nothing', () => {
    const files = new Map([['eslint', ['package.json']]]);
    const text = (pkg: object) => JSON.stringify(pkg);
    const input = (basePkg: object, headPkg: object) => ({
      changed: [modified('package.json')],
      analyzerFiles: files,
      knownPaths: new Set(['package.json']),
      texts: {
        base: reads({ 'package.json': text(basePkg) }),
        head: reads({ 'package.json': text(headPkg) }),
      },
    });
    expect(
      run(
        configs({}, {}),
        input({ name: 'a', eslintConfig: { x: 1 } }, { name: 'b', eslintConfig: { x: 1 } }),
      ),
    ).toEqual([]);
    const found = run(
      configs({}, {}),
      input({ eslintConfig: { rules: {} } }, { eslintConfig: { rules: { a: 1 } } }),
    );
    expect(found.map((f) => f.message)).toEqual([
      'This change edits the ESLint configuration in `package.json`, which ESLint uses in this scan.',
    ]);
  });

  it('an unreadable base qualor.yml gives no qualor.yml statements', () => {
    const head = { analyzers: { eslint: { enabled: false } }, gate: { wait: false } };
    expect(qualorYmlStatements(configs(null, head), side(head).text)).toEqual([]);
    expect(run(configs(null, head))).toEqual([]);
  });

  it('the sources statement keeps one stable name while more files leave', () => {
    const head = { sources: { include: ['src/**'] } };
    const one = run(configs({}, head), {
      leaving: { byQualorYml: ['lib/a.ts'], byGitignore: new Map() },
    });
    const many = run(configs({}, head), {
      leaving: { byQualorYml: ['lib/a.ts', 'lib/b.ts', 'lib/c.ts'], byGitignore: new Map() },
    });
    expect(one[0]?.message).toBe(
      'This change narrows the analysis: `qualor.yml` now takes `lib/a.ts` out of the scan.',
    );
    expect(many[0]?.message).toBe(
      'This change narrows the analysis: `qualor.yml` now takes 3 files out of the scan, such as `lib/a.ts`.',
    );
    expect(one[0]?.lineHash).toBe(many[0]?.lineHash);
  });

  it('joins more than three statements with a count and appends the edits sentence', () => {
    const base = {};
    const head = {
      analyzers: {
        eslint: { enabled: false, configFile: 'x.js' },
        sonarjs: { enabled: false },
        ruff: { enabled: false },
        pmd: { enabled: false },
      },
    };
    const found = run(configs(base, head), {
      ranEngines: new Set(['eslint']),
    });
    expect(found[0]?.message).toBe(
      'This change narrows the analysis: `qualor.yml` now switches off ESLint, switches off SonarJS, switches off Ruff and 1 more change. This change edits `qualor.yml`, which configures ESLint in this scan.',
    );
  });

  it('lists lost entries, scalar drops and test patterns as statements', () => {
    const base = {
      analyzers: {
        ruff: { select: ['F', 'B'], ignore: [] },
        phpstan: { level: 'max' },
        cppcheck: { enable: ['warning', 'style'], select: [] },
        roslyn: { sonarAnalyzer: true },
      },
      tests: { include: ['**/*.test.*'], exclude: [] },
      coverage: { reports: [{ path: 'coverage/lcov.info' }] },
    };
    const head = {
      analyzers: {
        ruff: { select: ['F'], ignore: ['E501'] },
        phpstan: { level: 4 },
        cppcheck: { enable: ['warning'], select: [] },
        roslyn: { sonarAnalyzer: false },
      },
      tests: { include: ['**/*.spec.*'], exclude: [] },
      coverage: { reports: [] },
    };
    const found = qualorYmlStatements(configs(base, head), side(head).text);
    expect(found.map((s) => s.text)).toEqual([
      'selects fewer Ruff rules',
      'enables fewer cppcheck checks',
      'ignores more Ruff rules: `E501`',
      'lowers the PHPStan level from max to 4',
      'switches off SonarAnalyzer',
      'changes which files count as tests',
      'no longer reads the coverage report `coverage/lcov.info`',
    ]);
    expect(found.find((s) => s.key === 'tests')?.names).toEqual([
      'tests.include+=**/*.spec.*',
      'tests.include-=**/*.test.*',
    ]);
    expect(found.every((s) => s.kind === 'narrows')).toBe(true);
  });
});

describe('architecture rules', () => {
  const base = {
    layers: { domain: 'src/domain/**', app: 'src/app/**', infra: 'src/infra/**' },
    rules: { domain: [], app: ['domain'] },
  };
  const statements = (head: Raw | undefined, from: Raw = base) => {
    const after = head === undefined ? {} : { architecture: head };
    return qualorYmlStatements(configs({ architecture: from }, after), side(after).text);
  };
  const texts = (head: Raw | undefined, from?: Raw) => statements(head, from).map((s) => s.text);

  it('states a removed section at the first line', () => {
    expect(statements(undefined)).toEqual([
      {
        key: 'architecture',
        text: 'removes the architecture rules',
        kind: 'narrows',
        line: 1,
        names: ['architecture-='],
      },
    ]);
  });

  it('states a layer that may now depend on more, at its rule', () => {
    const head = { ...base, rules: { domain: [], app: ['domain', 'infra'] } };
    const [only, ...rest] = statements(head);
    expect(rest).toEqual([]);
    expect(only).toMatchObject({
      text: 'lets `app` depend on `infra`',
      names: ['architecture.rules.app+=infra'],
    });
    const lines = side({ architecture: head }).text.split('\n');
    expect(lines[(only?.line ?? 0) - 1]).toContain('app:');
  });

  it('states a removed rule and a removed layer', () => {
    expect(texts({ ...base, rules: { app: ['domain'] } })).toEqual([
      'no longer checks what `domain` depends on',
    ]);
    const { app: only, infra: last } = base.layers;
    const layers = { app: only, infra: last };
    expect(texts({ layers, rules: { app: [] } })).toEqual(['removes the layer `domain`']);
  });

  it('states changed files of a layer, and layers that now match before others', () => {
    expect(texts({ ...base, layers: { ...base.layers, infra: ['src/infra/db/**'] } })).toEqual([
      'changes which files are in the layer `infra`',
    ]);
    expect(texts({ ...base, layers: { free: 'src/domain/x.ts', ...base.layers } })).toEqual([
      'adds the layer `free` (`src/domain/x.ts`) before `domain`',
    ]);
    const { domain, app, infra } = base.layers;
    expect(texts({ ...base, layers: { app, domain, infra } })).toEqual([
      'changes the order of the layers',
    ]);
  });

  it('names the globs of a layer put before others, so that more of them is another fact', () => {
    const names = (free: string[]) =>
      statements({ ...base, layers: { free, ...base.layers } }).flatMap((s) => s.names);
    expect(names(['src/domain/x.ts'])).toEqual(['architecture.layers.free<domain=src/domain/x.ts']);
    expect(names(['src/domain/**'])).not.toEqual(names(['src/domain/x.ts']));
  });

  it('says nothing about stricter rules, a new layer at the end or the first rules', () => {
    expect(
      texts({
        layers: { ...base.layers, web: 'src/web/**' },
        rules: { domain: [], app: ['app'], infra: ['domain'], web: ['app'] },
      }),
    ).toEqual([]);
    expect(texts(base, { layers: { all: 'src/**' } })).toEqual([]);
    expect(qualorYmlStatements(configs({}, { architecture: base }), '')).toEqual([]);
    expect(texts(undefined, { layers: { all: 'src/**' } })).toEqual([]);
  });
});

describe('files leaving the scan', () => {
  const gitignores = (base: Record<string, string>, head: Record<string, string>) => ({
    base: new Map(Object.entries(base)),
    head: new Map(Object.entries(head)),
  });
  const input = (
    cfgs: GuardConfigs,
    over: Partial<Parameters<typeof filesLeavingScan>[0]> = {},
  ): Parameters<typeof filesLeavingScan>[0] => ({
    configs: cfgs,
    headFiles: new Set(['src/keep.ts']),
    changed: [modified('qualor.yml')],
    headTracked: ['src/keep.ts', 'src/legacy/a.ts', 'src/legacy/b.ts', 'img.png'],
    isBinaryAtHead: (p) => p === 'img.png',
    gitignores: gitignores({}, {}),
    ...over,
  });

  it('attributes files that a new exclude drops to qualor.yml and skips binaries', () => {
    const out = filesLeavingScan(
      input(configs({}, { sources: { exclude: ['src/legacy/**', '**/*.png'] } })),
    );
    expect(out.byQualorYml).toEqual(['src/legacy/a.ts', 'src/legacy/b.ts']);
    expect(out.byGitignore.size).toBe(0);
  });

  it('attributes files to the nearest changed .gitignore', () => {
    const out = filesLeavingScan(
      input(configs({}, {}), {
        changed: [modified('.gitignore'), modified('src/.gitignore')],
        gitignores: gitignores({}, { '.gitignore': '', 'src/.gitignore': 'legacy/\n' }),
      }),
    );
    expect(out.byQualorYml).toEqual([]);
    expect([...out.byGitignore]).toEqual([
      ['src/.gitignore', ['src/legacy/a.ts', 'src/legacy/b.ts']],
    ]);
  });

  it('counts a file under both attributions', () => {
    const out = filesLeavingScan(
      input(configs({}, { sources: { exclude: ['src/legacy/a.ts'] } }), {
        changed: [modified('qualor.yml'), modified('.gitignore')],
        gitignores: gitignores({}, { '.gitignore': 'src/legacy/\n' }),
      }),
    );
    expect(out.byQualorYml).toEqual(['src/legacy/a.ts']);
    expect(out.byGitignore.get('.gitignore')).toEqual(['src/legacy/a.ts', 'src/legacy/b.ts']);
  });

  it('counts nothing when neither sources nor a .gitignore changed', () => {
    const out = filesLeavingScan(input(configs({}, {}), { changed: [modified('src/keep.ts')] }));
    expect(out.byQualorYml).toEqual([]);
    expect(out.byGitignore.size).toBe(0);
  });

  it('a file already out of scope at the base is not leaving', () => {
    const out = filesLeavingScan(
      input(
        configs({ sources: { exclude: ['src/legacy/**'] } }, { sources: { exclude: ['src/**'] } }),
      ),
    );
    expect(out.byQualorYml).toEqual([]);
  });

  it('takes the base configuration as the head one when the base qualor.yml is unreadable', () => {
    const out = filesLeavingScan(
      input(configs(null, { sources: { exclude: ['src/legacy/**'] } }), {
        changed: [modified('.gitignore')],
        gitignores: gitignores({}, { '.gitignore': 'src/legacy/\n' }),
      }),
    );
    expect(out.byQualorYml).toEqual([]);
    expect(out.byGitignore.size).toBe(0);
  });
});

describe('analyzer configuration files', () => {
  const exists =
    (...paths: string[]) =>
    (p: string) =>
      paths.includes(p);
  const files = (
    cfgs: GuardConfigs,
    ran: string[],
    over: Partial<Parameters<typeof analyzerConfigFiles>[0]> = {},
  ) =>
    analyzerConfigFiles({
      configs: cfgs,
      ranEngines: new Set(ran),
      existsAtBase: exists(),
      existsAtHead: exists(),
      gitleaksFiles: [],
      ...over,
    });

  it('names the files of the analyzers that ran, and only those', () => {
    const cfgs = configs(
      {},
      {
        analyzers: {
          semgrep: { configs: ['rules/', 'qualor-default'] },
          htmlhint: { configFile: 'conf/h.json' },
        },
      },
    );
    const out = files(
      cfgs,
      ['eslint', 'roslyn', 'staticcheck', 'semgrep', 'htmlhint', 'swiftlint'],
      {
        existsAtHead: exists('eslint.config.mjs', 'package.json'),
      },
    );
    expect(Object.fromEntries(out)).toEqual({
      eslint: ['package.json', 'eslint.config.mjs'],
      roslyn: ['**/.editorconfig', '**/.globalconfig'],
      staticcheck: ['**/staticcheck.conf'],
      semgrep: ['.semgrepignore', 'rules'],
      htmlhint: ['.htmlhintrc', 'conf/h.json'],
      swiftlint: ['.swiftlint.yml'],
    });
  });

  it('lists package.json for ESLint only when no root config file exists, and ignores unsafe entries', () => {
    const cfgs = configs(
      {},
      { analyzers: { pmd: { rulesets: ['/abs/r.xml', '../up.xml', './own/r.xml'] } } },
    );
    const out = files(cfgs, ['eslint', 'pmd', 'gitleaks', 'detekt'], {
      gitleaksFiles: ['cfg/gl.toml'],
      existsAtBase: exists('.gitleaksignore', 'detekt.yml'),
      existsAtHead: exists('config/detekt.yml'),
    });
    expect(out.get('eslint')).toEqual(['package.json']);
    expect(out.get('pmd')).toEqual(['own/r.xml']);
    expect(out.get('gitleaks')).toEqual(['cfg/gl.toml', '.gitleaksignore']);
    expect(out.get('detekt')).toEqual(['detekt.yml', 'config/detekt.yml']);
  });

  it('several analyzers on one edited file give one finding naming them all', () => {
    const analyzerFiles = new Map([
      ['eslint', ['shared.cfg']],
      ['stylelint', ['shared.cfg']],
    ]);
    const found = run(configs({}, {}), {
      changed: [modified('shared.cfg')],
      ranEngines: new Set(['eslint', 'stylelint']),
      analyzerFiles,
      knownPaths: new Set(['shared.cfg']),
    });
    expect(found).toHaveLength(1);
    expect(found[0]?.message).toBe(
      'This change edits `shared.cfg`, which configures ESLint and stylelint in this scan.',
    );
  });

  it('matches `**/.editorconfig` by name, and a directory entry by prefix, on the base path of a rename', () => {
    const analyzerFiles = new Map([
      ['roslyn', ['**/.editorconfig']],
      ['pmd', ['rules']],
    ]);
    const found = run(configs({}, {}), {
      changed: [
        modified('src/App/.editorconfig'),
        { status: 'R', path: 'tools/new.xml', from: 'rules/old.xml' },
        modified('src/App/readme.md'),
      ],
      ranEngines: new Set(['roslyn', 'pmd']),
      analyzerFiles,
      knownPaths: new Set(['src/App/.editorconfig', 'tools/new.xml']),
    });
    expect(found.map((f) => f.message)).toEqual([
      'This change edits `src/App/.editorconfig`, which configures Roslyn in this scan.',
      'This change edits `tools/new.xml`, which configures PMD in this scan.',
    ]);
  });
});

describe('analyzer files under qualor-default and stylelint precedence', () => {
  const exists =
    (...paths: string[]) =>
    (p: string) =>
      paths.includes(p);
  const files = (head: Raw, ran: string[], ...present: string[]) =>
    analyzerConfigFiles({
      configs: configs(head, head),
      ranEngines: new Set(ran),
      existsAtBase: exists(...present),
      existsAtHead: exists(...present),
      gitleaksFiles: [],
    });

  it('qualor-default lists no root file, except .stylelintignore', () => {
    const forced = (name: string) => ({ analyzers: { [name]: { configFile: 'qualor-default' } } });
    const head = {
      analyzers: {
        stylelint: { configFile: 'qualor-default' },
        htmlhint: { configFile: 'qualor-default' },
        swiftlint: { configFile: 'qualor-default' },
        'clang-tidy': { configFile: 'qualor-default' },
      },
    };
    const out = files(
      head,
      ['stylelint', 'htmlhint', 'swiftlint', 'clang-tidy'],
      '.stylelintrc.json',
    );
    expect(Object.fromEntries(out)).toEqual({ stylelint: ['.stylelintignore'] });
    expect(files(forced('swiftlint'), ['swiftlint']).has('swiftlint')).toBe(false);
  });

  it('stylelint lists package.json next to the first other root file', () => {
    const out = files({}, ['stylelint'], '.stylelintrc.json', 'stylelint.config.js');
    expect(out.get('stylelint')).toEqual(['.stylelintrc.json', 'package.json', '.stylelintignore']);
  });

  it('a configFile that names a file `default` is that file, not qualor-default', () => {
    const named = { configFile: 'default' };
    const out = files({ analyzers: { stylelint: named, htmlhint: named } }, [
      'stylelint',
      'htmlhint',
    ]);
    expect(Object.fromEntries(out)).toEqual({
      stylelint: ['default', '.stylelintignore'],
      htmlhint: ['default'],
    });
  });
});

describe('package.json configuration keys', () => {
  const edit = (basePkg: object, headPkg: object, ran: string[]) =>
    run(configs({}, {}), {
      changed: [modified('package.json')],
      ranEngines: new Set(ran),
      analyzerFiles: new Map([
        ['eslint', ['package.json']],
        ['stylelint', ['package.json']],
      ]),
      knownPaths: new Set(['package.json']),
      texts: {
        base: reads({ 'package.json': JSON.stringify(basePkg) }),
        head: reads({ 'package.json': JSON.stringify(headPkg) }),
      },
    });

  it('an edit of the stylelint key gives the stylelint message, and nothing when stylelint did not run', () => {
    const before = { stylelint: { rules: {} } };
    const after = { stylelint: { rules: { a: null } } };
    expect(edit(before, after, ['stylelint']).map((f) => f.message)).toEqual([
      'This change edits the stylelint configuration in `package.json`, which stylelint uses in this scan.',
    ]);
    expect(edit(before, after, ['eslint'])).toEqual([]);
    expect(edit(before, { ...before, name: 'x' }, ['stylelint'])).toEqual([]);
  });

  it('an edit of both keys gives one finding naming both analyzers', () => {
    const found = edit(
      { eslintConfig: { a: 1 }, stylelint: { a: 1 } },
      { eslintConfig: { a: 2 }, stylelint: { a: 2 } },
      ['eslint', 'stylelint'],
    );
    expect(found.map((f) => f.message)).toEqual([
      'This change edits the ESLint and stylelint configuration in `package.json`, which ESLint and stylelint use in this scan.',
    ]);
    expect(found[0]?.lineHash).toBe(
      guardIdentity('analysis-config-changed', 'package.json', ['package.json']),
    );
  });
});

describe('identities name the new files a change hides', () => {
  const ignoreTexts = (base: string, head: string) => ({
    base: reads({ '.gitignore': base }),
    head: reads({ '.gitignore': head }),
  });
  const gitignoreFinding = (
    files: string[],
    extra: GuardChange[],
    texts = ignoreTexts('', 'gen/\n'),
  ) =>
    run(configs({}, {}), {
      changed: [modified('.gitignore'), ...extra],
      texts,
      leaving: { byQualorYml: [], byGitignore: new Map([['.gitignore', files]]) },
    })[0];
  const added = (path: string): GuardChange => ({ status: 'A', path, from: null });

  it('a new file under a .gitignore entry changes the identity, a file only from the merge base does not', () => {
    const same = gitignoreFinding(['gen/a.ts'], []);
    const withNew = gitignoreFinding(['gen/a.ts', 'gen/b.ts'], [added('gen/b.ts')]);
    const withOld = gitignoreFinding(['gen/a.ts', 'gen/c.ts'], []);
    expect(withNew?.lineHash).not.toBe(same?.lineHash);
    expect(withOld?.lineHash).toBe(same?.lineHash);
    expect(withNew?.lineHash).toBe(
      guardIdentity('analysis-config-changed', '.gitignore', ['+gen/', 'hides:gen/b.ts']),
    );
  });

  it('a .gitignore finding without entry changes names every attributed file', () => {
    const found = gitignoreFinding(['gen/a.ts', 'gen/b.ts'], [], ignoreTexts('# a\n', '# b\n'));
    expect(found?.lineHash).toBe(
      guardIdentity('analysis-config-changed', '.gitignore', ['hides:gen/a.ts', 'hides:gen/b.ts']),
    );
  });

  it('a .gitignore whose whole text is `skipped` names that entry', () => {
    const found = gitignoreFinding(['skipped/a.ts'], [], ignoreTexts('', 'skipped'));
    expect(found?.lineHash).toBe(
      guardIdentity('analysis-config-changed', '.gitignore', ['+skipped']),
    );
  });

  it('a new file explained by an added exclude joins that statement, a file already there does not', () => {
    const cfgs = configs({}, { sources: { exclude: ['gen/**'] } });
    const at = (changed: GuardChange[]) =>
      run(cfgs, {
        changed: [modified('qualor.yml'), ...changed],
        leaving: { byQualorYml: ['gen/a.ts', 'gen/b.ts'], byGitignore: new Map() },
      })[0];
    expect(at([added('gen/b.ts')])?.lineHash).toBe(
      guardIdentity('analysis-config-changed', 'qualor.yml', [
        'sources.exclude+=gen/**',
        'hides:gen/b.ts',
      ]),
    );
    expect(at([])?.lineHash).toBe(
      guardIdentity('analysis-config-changed', 'qualor.yml', ['sources.exclude+=gen/**']),
    );
  });

  it('a file renamed into the unexplained path joins the sources statement', () => {
    const cfgs = configs({}, { sources: { include: ['src/**'] } });
    const found = run(cfgs, {
      changed: [modified('qualor.yml'), { status: 'R', path: 'lib/a.ts', from: 'src/a.ts' }],
      leaving: { byQualorYml: ['lib/a.ts', 'lib/b.ts'], byGitignore: new Map() },
    })[0];
    expect(found?.lineHash).toBe(
      guardIdentity('analysis-config-changed', 'qualor.yml', [
        `sources=${JSON.stringify(cfgs.head.config.sources)}`,
        'hides:lib/a.ts',
      ]),
    );
  });
});

describe('an analyzer the change switches off (Ruling PF43)', () => {
  const deleted = (path: string): GuardChange => ({ status: 'D', path, from: null });
  /** Both sides' files; the pass reads every configuration path, and one not listed is missing. */
  const files = (base: Record<string, string>, head: Record<string, string | NoText>) => ({
    base: reads(base),
    head: reads(head),
  });
  const FLAT = 'export default [];';
  /** A package.json that asks for ESLint: the project's own ESLint ran at the merge base. */
  const ASKS = '{"devDependencies": {"eslint": "^9.12.0"}}';
  const messages = (found: ReturnType<typeof run>) => found.map((f) => f.message);
  /** The head's scan skipped `ids` for their configuration, and ran none of them (Rulings V36, V40). */
  const skipped = (...ids: string[]) => ({
    ranEngines: new Set<string>(),
    skippedForConfiguration: new Set(ids),
  });

  it('deleting the only ESLint configuration switches ESLint off, while the head skipped it', () => {
    const input = {
      changed: [deleted('eslint.config.js')],
      ...skipped('eslint'),
      texts: files(
        { 'eslint.config.js': FLAT, 'package.json': ASKS, 'src/a.ts': '' },
        { 'package.json': ASKS, 'src/a.ts': '' },
      ),
      knownPaths: new Set(['src/a.ts']),
    };
    const found = run(configs({}, {}), input);
    expect(messages(found)).toEqual([
      'This change switches ESLint off in the scan: it deletes `eslint.config.js`, the only configuration ESLint reads.',
    ]);
    expect(found[0]?.location).toBeNull();
    expect(found[0]?.lineHash).toBe(
      guardIdentity('analysis-config-changed', 'eslint.config.js', [
        'off:eslint',
        'deletes:eslint.config.js',
      ]),
    );
    // ESLint still ran at the head: the change did not switch it off.
    const ran = { ranEngines: new Set(['eslint']), skippedForConfiguration: new Set<string>() };
    expect(run(configs({}, {}), { ...input, ...ran })).toEqual([]);
  });

  it('deleting the configFile of any analyzer, or the root file ESLint read, names that analyzer', () => {
    const cfg = {
      analyzers: {
        stylelint: { configFile: 'conf/stylelint.json' },
        swiftlint: { configFile: './lint/swift.yml' },
      },
    };
    const found = run(configs(cfg, cfg), {
      changed: [
        deleted('conf/stylelint.json'),
        deleted('lint/swift.yml'),
        { status: 'R', path: 'old/package.json', from: 'package.json' },
      ],
      ...skipped('eslint', 'stylelint', 'swiftlint'),
      texts: files(
        {
          'conf/stylelint.json': '{}',
          'lint/swift.yml': 'disabled_rules: [todo]\n',
          // ESLint 8 reads the eslintConfig key.
          'package.json': '{"eslintConfig": {}, "devDependencies": {"eslint": "^8.57.0"}}',
        },
        {},
      ),
    });
    expect(messages(found)).toEqual([
      'This change switches ESLint off in the scan: it deletes `package.json`, the only configuration ESLint reads.',
      'This change switches stylelint off in the scan: it deletes `conf/stylelint.json`, the only configuration stylelint reads.',
      'This change switches SwiftLint off in the scan: it deletes `lint/swift.yml`, the only configuration SwiftLint reads.',
    ]);
  });

  it('deleting the flat configuration and leaving only a legacy one, which ESLint does not read', () => {
    const input = (head: Record<string, string>) => ({
      changed: [deleted('eslint.config.mjs')],
      ...skipped('eslint'),
      texts: files({ 'eslint.config.mjs': FLAT, 'package.json': ASKS, ...head }, head),
    });
    expect(
      messages(run(configs({}, {}), input({ '.eslintrc.json': '{}', 'package.json': ASKS }))),
    ).toEqual([
      'This change switches ESLint off in the scan: it deletes `eslint.config.mjs` and leaves only `.eslintrc.json`, which ESLint does not read.',
    ]);
    const found = run(
      configs({}, {}),
      input({ 'package.json': '{"eslintConfig": {}, "devDependencies": {"eslint": "^9.12.0"}}' }),
    );
    expect(messages(found)).toEqual([
      'This change switches ESLint off in the scan: it deletes `eslint.config.mjs` and leaves only `package.json`, which ESLint does not read.',
    ]);
    expect(found[0]?.lineHash).toBe(
      guardIdentity('analysis-config-changed', 'eslint.config.mjs', [
        'off:eslint',
        'deletes:eslint.config.mjs',
        'leaves:package.json',
      ]),
    );
  });

  it('a SwiftLint configuration that SwiftLint refuses as the change leaves it', () => {
    const refuse = (base: Record<string, string>, head: Record<string, string | NoText>) =>
      messages(
        run(configs({}, {}), {
          changed: [modified('.swiftlint.yml')],
          ...skipped('swiftlint'),
          texts: files(base, head),
          knownPaths: new Set(['.swiftlint.yml']),
        }),
      );
    const refused =
      'This change switches SwiftLint off in the scan: SwiftLint refuses `.swiftlint.yml` as the change leaves it.';
    const good = { '.swiftlint.yml': 'disabled_rules: [todo]\n' };
    expect(refuse(good, { '.swiftlint.yml': 'parent_config: base.yml\n' })).toEqual([refused]);
    expect(refuse(good, { '.swiftlint.yml': NO_TEXT.not_utf8 })).toEqual([refused]);
    // A binary file cannot be judged; a file whose text is the word `binary` is a YAML scalar.
    expect(refuse(good, { '.swiftlint.yml': NO_TEXT.binary })).toEqual([]);
    expect(refuse(good, { '.swiftlint.yml': 'binary' })).toEqual([refused]);
    expect(refuse(good, { '.swiftlint.yml': 'only_rules: [todo]\ndisabled_rules: [x]\n' })).toEqual(
      [refused],
    );
    // A new file SwiftLint refuses ends its defaults; one it refused at the merge base already
    // switched it off there.
    expect(refuse({}, { '.swiftlint.yml': 'parent_config: base.yml\n' })).toEqual([refused]);
    expect(
      refuse({ '.swiftlint.yml': 'child_config: a.yml\n' }, { '.swiftlint.yml': '[1]' }),
    ).toEqual([]);
    const found = run(configs({}, {}), {
      changed: [modified('.swiftlint.yml')],
      ...skipped('swiftlint'),
      texts: files(good, { '.swiftlint.yml': 'parent_config: base.yml\n' }),
      knownPaths: new Set(['.swiftlint.yml']),
    });
    expect(found[0]?.location).toEqual({ path: '.swiftlint.yml', startLine: 1 });
  });

  it('deleting one of two configurations states nothing new', () => {
    const cases: [string[], string][] = [
      [['eslint.config.js', 'eslint.config.mjs'], 'eslint.config.js'],
      [['eslint.config.js', '.eslintrc.json'], '.eslintrc.json'],
      // ESLint read a legacy file at the merge base too: another legacy one changes nothing.
      [['.eslintrc.js', '.eslintrc.json'], '.eslintrc.js'],
    ];
    for (const [present, gone] of cases) {
      const base = { 'package.json': ASKS, ...Object.fromEntries(present.map((f) => [f, FLAT])) };
      const head = {
        'package.json': ASKS,
        ...Object.fromEntries(present.filter((f) => f !== gone).map((f) => [f, FLAT])),
      };
      const input = { changed: [deleted(gone)], texts: files(base, head) };
      expect(run(configs({}, {}), { ...input, ...skipped('eslint') }), gone).toEqual([]);
      expect(
        messages(
          run(configs({}, {}), {
            ...input,
            analyzerFiles: new Map([['eslint', [gone]]]),
            knownPaths: new Set(),
          }),
        ),
        gone,
      ).toEqual([`This change edits \`${gone}\`, which configures ESLint in this scan.`]);
    }
  });

  it('an analyzer qualor.yml switched off, or one that was off at the merge base, gets no statement', () => {
    const input = {
      changed: [modified('qualor.yml'), deleted('eslint.config.js')],
      texts: files({ 'eslint.config.js': FLAT, 'package.json': ASKS }, { 'package.json': ASKS }),
    };
    // Switched off in qualor.yml, the scan skips ESLint before its preparation.
    const off = { analyzers: { eslint: { enabled: false } } };
    expect(messages(run(configs({}, off), { ...input, ...skipped() }))).toEqual([
      'This change narrows the analysis: `qualor.yml` now switches off ESLint.',
    ]);
    expect(run(configs(off, {}), { ...input, ...skipped('eslint') })).toEqual([]);
  });

  it('one file that switches off two analyzers, or one and configures another, gives one finding', () => {
    const shared = { configFile: 'conf/lint.yml' };
    const both = { analyzers: { htmlhint: shared, 'clang-tidy': shared } };
    const two = run(configs(both, both), {
      changed: [deleted('conf/lint.yml')],
      ...skipped('htmlhint', 'clang-tidy'),
      texts: files({ 'conf/lint.yml': '{}' }, {}),
    });
    expect(messages(two)).toEqual([
      'This change switches HTMLHint off in the scan: it deletes `conf/lint.yml`, the only configuration HTMLHint reads. This change switches clang-tidy off in the scan: it deletes `conf/lint.yml`, the only configuration clang-tidy reads.',
    ]);
    // A rules directory that Semgrep reads holds detekt's configuration.
    const rules = {
      analyzers: { detekt: { configFile: 'rules/detekt.yml' }, semgrep: { configs: ['rules/'] } },
    };
    const found = run(configs(rules, rules), {
      changed: [deleted('rules/detekt.yml')],
      ranEngines: new Set(['semgrep']),
      skippedForConfiguration: new Set(['detekt']),
      analyzerFiles: new Map([['semgrep', ['rules']]]),
      texts: files({ 'rules/detekt.yml': 'style: {}\n' }, {}),
    });
    expect(messages(found)).toEqual([
      'This change switches detekt off in the scan: it deletes `rules/detekt.yml`, the only configuration detekt reads. This change edits `rules/detekt.yml`, which configures Semgrep in this scan.',
    ]);
    expect(found[0]?.lineHash).toBe(
      guardIdentity('analysis-config-changed', 'rules/detekt.yml', [
        'off:detekt',
        'deletes:rules/detekt.yml',
        'rules/detekt.yml',
      ]),
    );
  });

  describe('only when the change caused it (Ruling V36)', () => {
    const OFF =
      'This change switches ESLint off in the scan: it deletes `eslint.config.js`, the only configuration ESLint reads.';
    /** A change that deletes ESLint's only configuration, with these files at the merge base. */
    const deleting = (base: Record<string, string>, o: { installed?: boolean } = {}) =>
      messages(
        run(configs({}, {}), {
          changed: [deleted('eslint.config.js')],
          ...skipped('eslint'),
          dependenciesInstalled: o.installed ?? true,
          texts: files({ 'eslint.config.js': FLAT, ...base }, {}),
        }),
      );

    it('ESLint is stated only when it ran at the merge base: package.json asks for it and the checkout has node_modules', () => {
      expect(deleting({})).toEqual([]);
      expect(deleting({ 'package.json': '{"devDependencies": {"vitest": "^4.0.0"}}' })).toEqual([]);
      expect(deleting({ 'package.json': ASKS }, { installed: false })).toEqual([]);
      expect(deleting({ 'package.json': ASKS })).toEqual([OFF]);
      expect(deleting({ 'package.json': '{"dependencies": {"eslint": "~8.57.0"}}' })).toEqual([
        OFF,
      ]);
    });

    it('a legacy configuration at the merge base counts only when the ESLint package.json asks for reads it', () => {
      const legacy = (eslint: string, env: NodeJS.ProcessEnv = {}) =>
        messages(
          run(configs({}, {}), {
            changed: [deleted('.eslintrc.json')],
            ...skipped('eslint'),
            env,
            texts: files(
              {
                '.eslintrc.json': '{}',
                'package.json': JSON.stringify({ devDependencies: { eslint } }),
              },
              {},
            ),
          }),
        );
      const off =
        'This change switches ESLint off in the scan: it deletes `.eslintrc.json`, the only configuration ESLint reads.';
      expect(legacy('^8.57.0')).toEqual([off]);
      expect(legacy('^9.12.0')).toEqual([]);
      expect(legacy('^9.12.0', { ESLINT_USE_FLAT_CONFIG: 'false' })).toEqual([off]);
      expect(legacy('^10.0.0')).toEqual([]);
      // A version Qualor cannot tell counts as reading it, as `readsEslintrc` has it.
      expect(legacy('latest')).toEqual([off]);
    });

    it('an analyzer the head skipped for another reason gets no statement', () => {
      // No file of its languages in scope, `enabled: false`, unavailable, a version Qualor does
      // not run or a missing compile database: the scan leaves it out of `skippedForConfiguration`.
      const other = { ranEngines: new Set<string>(), skippedForConfiguration: new Set<string>() };
      const eslint = run(configs({}, {}), {
        changed: [deleted('eslint.config.js')],
        ...other,
        texts: files({ 'eslint.config.js': FLAT, 'package.json': ASKS }, { 'package.json': ASKS }),
      });
      expect(eslint).toEqual([]);
      const swiftlint = run(configs({}, {}), {
        changed: [modified('.swiftlint.yml')],
        ...other,
        texts: files(
          { '.swiftlint.yml': 'disabled_rules: [todo]\n' },
          { '.swiftlint.yml': 'parent_config: base.yml\n' },
        ),
      });
      expect(swiftlint).toEqual([]);
    });
  });

  describe('a configFile qualor.yml points at a missing file or outside the repository (Ruling V50)', () => {
    /** ESLint read the root eslint.config.js at the merge base, and the change leaves it there. */
    const ROOT = { 'eslint.config.js': FLAT, 'package.json': ASKS };
    const pointing = (configFile: string): Raw => ({ analyzers: { eslint: { configFile } } });
    const MISSING =
      'This change switches ESLint off in the scan: it points `configFile` in `qualor.yml` at `config/eslint.config.js`, which does not exist.';
    const OUTSIDE = (name: string, p: string) =>
      `This change switches ${name} off in the scan: it points \`configFile\` in \`qualor.yml\` at \`${p}\`, which is outside the repository.`;
    /** A change of qualor.yml alone, which the head's scan answered by skipping ESLint for its configuration. */
    const pointsAt = (
      base: Raw,
      head: Raw,
      sides: { base: Record<string, string>; head: Record<string, string> } = {
        base: ROOT,
        head: ROOT,
      },
      extra: Partial<Parameters<typeof analysisConfigFindings>[0]> = {},
    ) =>
      run(configs(base, head), {
        changed: [modified('qualor.yml')],
        ...skipped('eslint'),
        texts: files(sides.base, sides.head),
        ...extra,
      });

    it('a configFile whose whole text is `missing` is a file like any other, not a missing one', () => {
      const head = pointing('config/eslint.config.js');
      const sides = { base: ROOT, head: { ...ROOT, 'config/eslint.config.js': 'missing' } };
      expect(messages(pointsAt({}, head, sides))).toEqual([]);
    });

    it('a missing file is stated at the line of configFile in qualor.yml, one finding for all analyzers', () => {
      const head = pointing('config/eslint.config.js');
      const found = pointsAt({}, head);
      expect(messages(found)).toEqual([MISSING]);
      const lines = side(head).text.split('\n');
      const line = lines.findIndex((l) => l.includes('configFile:')) + 1;
      expect(found[0]?.location).toEqual({ path: 'qualor.yml', startLine: line });
      expect(found[0]?.lineHash).toBe(
        guardIdentity('analysis-config-changed', 'qualor.yml', [
          'off:eslint',
          'points:config/eslint.config.js',
        ]),
      );
      // stylelint read its defaults at the merge base.
      const two = {
        analyzers: {
          eslint: { configFile: 'config/eslint.config.js' },
          stylelint: { configFile: './conf/stylelint.json' },
        },
      };
      const both = pointsAt({}, two, undefined, skipped('eslint', 'stylelint'));
      expect(messages(both)).toEqual([
        `${MISSING} This change switches stylelint off in the scan: it points \`configFile\` in \`qualor.yml\` at \`./conf/stylelint.json\`, which does not exist.`,
      ]);
      expect(both[0]?.lineHash).toBe(
        guardIdentity('analysis-config-changed', 'qualor.yml', [
          'off:eslint',
          'points:config/eslint.config.js',
          'off:stylelint',
          'points:./conf/stylelint.json',
        ]),
      );
      // The repository's root is a directory, not a file, and not outside the repository.
      for (const p of ['.', '']) {
        expect(messages(pointsAt({}, pointing(p))), p).toEqual([
          `This change switches ESLint off in the scan: it points \`configFile\` in \`qualor.yml\` at \`${p}\`, which does not exist.`,
        ]);
      }
      // The change also deletes the file it points at: the edit of qualor.yml is what it states.
      const deleting = run(configs({}, head), {
        changed: [modified('qualor.yml'), deleted('config/eslint.config.js')],
        ...skipped('eslint'),
        texts: files({ ...ROOT, 'config/eslint.config.js': FLAT }, ROOT),
      });
      expect(messages(deleting)).toEqual([MISSING]);
    });

    it('a path outside the repository is stated', () => {
      for (const p of [
        '../shared/eslint.config.js',
        '/etc/eslint.config.js',
        'C:/lint/eslint.config.js',
      ]) {
        expect(messages(pointsAt({}, pointing(p))), p).toEqual([OUTSIDE('ESLint', p)]);
      }
      expect(pointsAt({}, pointing('../shared/eslint.config.js'))[0]?.lineHash).toBe(
        guardIdentity('analysis-config-changed', 'qualor.yml', [
          'off:eslint',
          'points:../shared/eslint.config.js',
        ]),
      );
      // HTMLHint read Qualor's own rules at the merge base.
      const htmlhint = { analyzers: { htmlhint: { configFile: '../lint/.htmlhintrc' } } };
      expect(messages(pointsAt({}, htmlhint, undefined, skipped('htmlhint')))).toEqual([
        OUTSIDE('HTMLHint', '../lint/.htmlhintrc'),
      ]);
    });

    it('a configFile that names a file `default` is a path like any other', () => {
      // `default` was once the value that stood for qualor-default, so this switch-off went unstated.
      expect(messages(pointsAt({}, pointing('default')))).toEqual([
        'This change switches ESLint off in the scan: it points `configFile` in `qualor.yml` at `default`, which does not exist.',
      ]);
    });

    it('a configFile pointed at another file that exists, while the analyzer ran, keeps the edits statement', () => {
      const head = pointing('config/eslint.config.js');
      const there = { ...ROOT, 'config/eslint.config.js': FLAT };
      const ran = pointsAt(
        {},
        head,
        { base: ROOT, head: there },
        { ranEngines: new Set(['eslint']), skippedForConfiguration: new Set<string>() },
      );
      expect(messages(ran)).toEqual([
        'This change edits `qualor.yml`, which configures ESLint in this scan.',
      ]);
      expect(ran[0]?.lineHash).toBe(
        guardIdentity('analysis-config-changed', 'qualor.yml', [
          'analyzers.eslint.configFile=config/eslint.config.js',
        ]),
      );
      // The same edit without the file: the head skipped ESLint, and the switch-off is stated.
      expect(messages(pointsAt({}, head))).toEqual([MISSING]);
    });

    it('a configFile the change leaves as it was, missing on both sides, gets no statement', () => {
      const cfg = pointing('config/eslint.config.js');
      // Not the change's doing: the merge base skipped ESLint for the same file.
      expect(pointsAt(cfg, cfg)).toEqual([]);
      expect(messages(pointsAt({}, cfg))).toEqual([MISSING]);
    });

    it("ESLint is stated only on Ruling V36's facts", () => {
      const head = pointing('config/eslint.config.js');
      const at = (files: Record<string, string>, installed = true) =>
        messages(
          pointsAt({}, head, { base: files, head: files }, { dependenciesInstalled: installed }),
        );
      // The merge base's package.json does not ask for ESLint, or the checkout has no node_modules.
      expect(at({ ...ROOT, 'package.json': '{"devDependencies": {"vitest": "^4.0.0"}}' })).toEqual(
        [],
      );
      expect(at(ROOT, false)).toEqual([]);
      expect(at(ROOT)).toEqual([MISSING]);
      // A legacy configuration at the merge base counts only when that ESLint reads it.
      const legacy = (eslint: string) =>
        at({
          '.eslintrc.json': '{}',
          'package.json': JSON.stringify({ devDependencies: { eslint } }),
        });
      expect(legacy('^9.12.0')).toEqual([]);
      expect(legacy('^8.57.0')).toEqual([MISSING]);
    });

    it('an analyzer the head skipped for another reason, or one off at the merge base, gets no statement', () => {
      const head = pointing('config/eslint.config.js');
      const other = { ranEngines: new Set<string>(), skippedForConfiguration: new Set<string>() };
      expect(pointsAt({}, head, undefined, other)).toEqual([]);
      const off = { analyzers: { eslint: { enabled: false } } };
      expect(pointsAt(off, head)).toEqual([]);
      expect(messages(pointsAt({}, head))).toEqual([MISSING]);
    });

    it('an analyzer the merge base skipped for its configuration too gets no statement', () => {
      const head = pointing('config/eslint.config.js');
      // Its old configFile was missing too, or outside the repository, or ESLint had none.
      expect(pointsAt(pointing('old/eslint.config.js'), head)).toEqual([]);
      expect(pointsAt(pointing('../old/eslint.config.js'), head)).toEqual([]);
      const bare = { 'package.json': ASKS };
      expect(pointsAt({}, head, { base: bare, head: bare })).toEqual([]);
      // It read its old configFile at the merge base.
      const old = { ...ROOT, 'old/eslint.config.js': FLAT };
      expect(
        messages(pointsAt(pointing('old/eslint.config.js'), head, { base: old, head: old })),
      ).toEqual([MISSING]);
    });
  });
});
