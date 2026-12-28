import { describe, expect, it, vi } from 'vitest';
import { PHPSTAN_DEFAULT_LEVEL } from '../rules/phpstan';
import { RUBOCOP_DEFAULT_TARGET_RUBY } from '../rules/rubocop';
import { BUILTIN_EXCLUDES, ConfigError, interpolateEnv, parseConfig } from './schema';

function errorPaths(raw: unknown): string[] {
  try {
    parseConfig(raw);
    return [];
  } catch (e) {
    if (e instanceof ConfigError) return e.issues.map((i) => i.path);
    throw e;
  }
}

describe('parseConfig', () => {
  it('fills every default for a minimal file', () => {
    const c = parseConfig({ version: 1 });
    expect(c.languages).toBe('auto');
    expect(c.sources).toEqual({ include: ['**/*'], exclude: [], useGitignore: true });
    expect(c.analyzers.eslint).toEqual({
      enabled: 'auto',
      configFile: null,
      args: [],
      timeoutSeconds: 900,
    });
    expect(c.analyzers.gitleaks.enabled).toBe(true);
    expect(c.analyzers.trivy).toEqual({
      enabled: 'auto',
      timeoutSeconds: 600,
      licenses: 'auto',
      licenseTimeoutSeconds: 300,
    });
    expect(c.analyzers.semgrep.configs).toEqual(['qualor-default']);
    expect(c.analyzers.spotbugs.classDirs).toEqual(['target/classes', 'build/classes/java/main']);
    expect(c.duplication).toEqual({ enabled: true, minTokens: 100, minLines: 10, exclude: [] });
    expect(c.coverage).toEqual({ reports: [], pathPrefixes: [] });
    expect(c.gate).toEqual({ wait: true, timeoutSeconds: 300, failOnError: true });
    expect(c.scm).toEqual({ autoFetch: true, mainBranch: null });
    expect(c.sarif).toEqual([]);
    expect(c.server.timeoutSeconds).toBe(30);
  });

  it('has analyzers.trivy-iac with enabled and timeoutSeconds only (0.16)', () => {
    expect(parseConfig({ version: 1 }).analyzers['trivy-iac']).toEqual({
      enabled: 'auto',
      timeoutSeconds: 600,
    });
    expect(errorPaths({ version: 1, analyzers: { 'trivy-iac': { severity: 'HIGH' } } })).toContain(
      'analyzers.trivy-iac',
    );
  });

  it('has analyzers.sonarjs and roslyn.sonarAnalyzer with their defaults', () => {
    const c = parseConfig({ version: 1 });
    expect(c.analyzers.sonarjs).toEqual({
      enabled: 'auto',
      timeoutSeconds: 900,
      typeChecking: 'auto',
    });
    expect(c.analyzers.roslyn.sonarAnalyzer).toBe(true);
    expect(() => parseConfig({ version: 1, analyzers: { sonarjs: { rules: {} } } })).toThrow();
  });

  // The CLI's analyzer runner reads a timeout only when the key is literally named
  // `timeoutSeconds` (cli/src/analyzers/runner.ts): `'timeoutSeconds' in settings ? … : 0`. A
  // differently-named key (the spec's earlier `timeout` typo) would silently give sonarjs no
  // timeout at all.
  it("names sonarjs's timeout key timeoutSeconds, like every other analyzer, so the runner sees it", () => {
    const sonarjs = parseConfig({ version: 1 }).analyzers.sonarjs;
    expect('timeoutSeconds' in sonarjs).toBe(true);
    expect(sonarjs.timeoutSeconds).toBe(900);
  });

  it('requires version 1', () => {
    expect(errorPaths({})).toEqual(['version']);
    expect(errorPaths({ version: 2 })).toEqual(['version']);
  });

  it('rejects unknown keys with their full path', () => {
    expect(errorPaths({ version: 1, analyzers: { eslnt: {} } })).toContain('analyzers');
    expect(errorPaths({ version: 1, gate: { wiat: true } })).toContain('gate');
    // No Trivy config file (plan 2B ruling O4): the key does not exist.
    expect(
      errorPaths({ version: 1, analyzers: { trivy: { configFile: 'trivy.yaml' } } }),
    ).toContain('analyzers.trivy');
  });

  it('refuses a token anywhere in the file', () => {
    expect(errorPaths({ version: 1, token: 'x' })).toContain('token');
    expect(errorPaths({ version: 1, server: { url: 'https://q', token: 'x' } })).toContain(
      'server.token',
    );
  });

  it('accepts valid project.organization and rejects invalid keys', () => {
    expect(
      parseConfig({ version: 1, project: { organization: 'acme-corp' } }).project.organization,
    ).toBe('acme-corp');
    for (const bad of ['Bad Org', 'a', '-acme', 'acme_corp', 'x'.repeat(65), '']) {
      expect(errorPaths({ version: 1, project: { organization: bad } }), bad).toEqual([
        'project.organization',
      ]);
    }
  });

  it('accepts only http and https server URLs', () => {
    for (const url of ['https://qualor.example.com', 'http://localhost:8080/base']) {
      expect(errorPaths({ version: 1, server: { url } })).toEqual([]);
    }
    for (const url of ['ftp://q.example.com', 'file:///etc/passwd', 'javascript:alert(1)']) {
      expect(errorPaths({ version: 1, server: { url } })).toEqual(['server.url']);
    }
  });

  it('rejects semgrep registry configs (no network)', () => {
    for (const bad of [
      'p/default',
      'auto',
      'r/python.lang',
      'https://semgrep.dev/c/x',
      'git+https://example.com/rules.git',
      'file:///etc/rules.yml',
      'ftp://example.com/r.yml',
    ]) {
      expect(errorPaths({ version: 1, analyzers: { semgrep: { configs: [bad] } } })).toEqual([
        'analyzers.semgrep.configs.0',
      ]);
    }
    expect(
      errorPaths({
        version: 1,
        analyzers: { semgrep: { configs: ['rules/local.yml', 'C:\\rules\\a.yml', './p/r.yml'] } },
      }),
    ).toEqual([]);
  });

  it('rejects an empty semgrep config list (enabled: false turns Semgrep off)', () => {
    expect(errorPaths({ version: 1, analyzers: { semgrep: { configs: [] } } })).toEqual([
      'analyzers.semgrep.configs',
    ]);
  });

  it('rejects PMD rulesets that are URLs or contain a comma (no network)', () => {
    for (const bad of ['https://example.com/r.xml', 'jar:file:/x.jar!/r.xml', 'a.xml,b.xml']) {
      expect(errorPaths({ version: 1, analyzers: { pmd: { rulesets: [bad] } } }), bad).toEqual([
        'analyzers.pmd.rulesets.0',
      ]);
    }
    const message = (bad: string) => {
      try {
        parseConfig({ version: 1, analyzers: { pmd: { rulesets: [bad] } } });
      } catch (e) {
        if (e instanceof ConfigError) return e.issues.map((i) => i.message).join('; ');
      }
      return '';
    };
    expect(message('https://example.com/r.xml')).toBe(
      'use a local ruleset file or a PMD classpath ruleset, not a URL (PMD would download it)',
    );
    expect(message('a.xml,b.xml')).toBe(
      'a ruleset cannot contain a comma (PMD splits --rulesets on commas); list each ruleset as its own entry',
    );
    for (const good of ['config/pmd.xml', 'C:\\rules\\pmd.xml', 'category/java/errorprone.xml']) {
      expect(errorPaths({ version: 1, analyzers: { pmd: { rulesets: [good] } } }), good).toEqual(
        [],
      );
    }
  });

  it('validates the sarif engine override and coverage format', () => {
    expect(errorPaths({ version: 1, sarif: [{ path: 'a.sarif', engine: 'eslint' }] })).toEqual([
      'sarif.0.engine',
    ]);
    expect(
      errorPaths({ version: 1, coverage: { reports: [{ path: 'x', format: 'clover' }] } }),
    ).toEqual(['coverage.reports.0.format']);
    const c = parseConfig({ version: 1, coverage: { reports: [{ path: 'coverage/lcov.info' }] } });
    expect(c.coverage.reports[0]).toEqual({ path: 'coverage/lcov.info', format: 'auto' });
  });

  it('accepts an explicit language list', () => {
    expect(parseConfig({ version: 1, languages: ['typescript', 'java'] }).languages).toEqual([
      'typescript',
      'java',
    ]);
    expect(errorPaths({ version: 1, languages: ['cobol'] })).toEqual(['languages.0']);
  });

  it('reports every invalid element in a language list, not just the first', () => {
    expect(errorPaths({ version: 1, languages: ['cobol', 'rust'] })).toEqual([
      'languages.0',
      'languages.1',
    ]);
  });

  it('parses the config.md §9 Java example', () => {
    expect(
      errorPaths({
        version: 1,
        analyzers: {
          pmd: { rulesets: ['config/pmd.xml'] },
          spotbugs: { classDirs: ['target/classes'] },
        },
        sarif: [{ path: 'osv-scanner.sarif', engine: 'osv-scanner' }],
        coverage: { reports: [{ path: '**/jacoco.xml', format: 'jacoco' }] },
      }),
    ).toEqual([]);
  });

  it('knows C#: the language, the roslyn analyzer and the .NET excludes (config.md §3, §6.1)', () => {
    const config = parseConfig({ version: 1 });
    expect(config.analyzers.roslyn).toEqual({
      enabled: 'auto',
      bundledAnalyzers: true,
      sonarAnalyzer: true,
    });
    expect(parseConfig({ version: 1, languages: ['csharp'] }).languages).toEqual(['csharp']);
    expect(config.tests.include).toContain('**/*Tests/**');
    for (const glob of [
      '.qualor/**',
      '**/obj/**',
      '**/bin/Debug/**',
      '**/bin/Release/**',
      '**/*.g.cs',
      '**/*.g.i.cs',
      '**/*.Designer.cs',
    ]) {
      expect(BUILTIN_EXCLUDES).toContain(glob);
    }
    expect(BUILTIN_EXCLUDES).not.toContain('**/bin/**');
    expect(() =>
      parseConfig({ version: 1, analyzers: { roslyn: { timeoutSeconds: 5 } } }),
    ).toThrow();
  });

  it('reserves the roslyn engine id for the built-in analyzer', () => {
    expect(() =>
      parseConfig({ version: 1, sarif: [{ path: 'x.sarif', engine: 'roslyn' }] }),
    ).toThrow(/reserved/);
  });

  it('a sarif entry may not use the engine id guard', () => {
    expect(() =>
      parseConfig({ version: 1, sarif: [{ path: 'x.sarif', engine: 'guard' }] }),
    ).toThrow(/engine id is reserved for built-in analyzers/);
  });

  it('has analyzers.ruff with its defaults and knows Python (config.md §3, §3.1, §6)', () => {
    const c = parseConfig({ version: 1 });
    expect(c.analyzers.ruff).toEqual({
      enabled: 'auto',
      select: ['qualor-default'],
      ignore: [],
      timeoutSeconds: 600,
    });
    expect(parseConfig({ version: 1, languages: ['python'] }).languages).toEqual(['python']);
    for (const glob of [
      '**/test_*.py',
      '**/*_test.py',
      '**/conftest.py',
      '**/tests.py',
      '**/tests/**/*.py',
      '**/test/**/*.cs',
      '**/tests/**/*.cs',
    ]) {
      expect(c.tests.include).toContain(glob);
    }
    for (const glob of [
      '**/.venv/**',
      '**/venv/**',
      '**/.tox/**',
      '**/.nox/**',
      '**/__pycache__/**',
      '**/__pypackages__/**',
      '**/.eggs/**',
      '**/site-packages/**',
    ]) {
      expect(BUILTIN_EXCLUDES).toContain(glob);
    }
  });

  it('validates Ruff selectors and reserves the ruff engine id', () => {
    const ruff = (r: object) => parseConfig({ version: 1, analyzers: { ruff: r } }).analyzers.ruff;
    expect(ruff({ select: ['qualor-default', 'UP', 'S608'], ignore: ['E731'] }).select).toEqual([
      'qualor-default',
      'UP',
      'S608',
    ]);
    expect(() => ruff({ select: [] })).toThrow(/at least one/);
    expect(() => ruff({ select: ['E4,E7'] })).toThrow(/Ruff rule/);
    expect(() => ruff({ ignore: ['qualor-default'] })).toThrow(/Ruff rule/);
    expect(() => ruff({ config: 'ruff.toml' })).toThrow();
    // Ruff 0.16.9 has no code starting with these: a config error naming the value, not a Ruff exit 2.
    expect(() => ruff({ select: ['ZZZ9'] })).toThrow(/unknown Ruff rule selector "ZZZ9"/);
    expect(() => ruff({ ignore: ['S9999'] })).toThrow(/unknown Ruff rule selector "S9999"/);
    expect(ruff({ select: ['ALL', 'C90', 'PL', 'RUF100', 'E'], ignore: ['ALL', 'D1'] })).toEqual(
      expect.objectContaining({
        select: ['ALL', 'C90', 'PL', 'RUF100', 'E'],
        ignore: ['ALL', 'D1'],
      }),
    );
    expect(() => parseConfig({ version: 1, sarif: [{ path: 'r.sarif', engine: 'ruff' }] })).toThrow(
      /reserved/,
    );
  });
});

describe('HTML and CSS settings (plan 8D)', () => {
  it('has analyzers.stylelint and analyzers.htmlhint with their defaults', () => {
    const c = parseConfig({ version: 1 });
    expect(c.analyzers.stylelint).toEqual({
      enabled: 'auto',
      configFile: null,
      timeoutSeconds: 600,
    });
    expect(c.analyzers.htmlhint).toEqual({
      enabled: 'auto',
      configFile: null,
      timeoutSeconds: 300,
    });
    expect(() => parseConfig({ version: 1, analyzers: { stylelint: { rules: {} } } })).toThrow();
    expect(() =>
      parseConfig({ version: 1, analyzers: { htmlhint: { configFile: '' } } }),
    ).toThrow();
  });

  it('accepts html and css in an explicit language list', () => {
    expect(parseConfig({ version: 1, languages: ['html', 'css'] }).languages).toEqual([
      'html',
      'css',
    ]);
  });

  it('excludes minified ES and CommonJS modules like minified JS', () => {
    expect(BUILTIN_EXCLUDES).toEqual(expect.arrayContaining(['**/*.min.mjs', '**/*.min.cjs']));
  });

  it('excludes minified CSS like minified JS (config.md §3.1)', () => {
    expect(BUILTIN_EXCLUDES).toContain('**/*.min.css');
    expect(BUILTIN_EXCLUDES.indexOf('**/*.min.css')).toBe(
      BUILTIN_EXCLUDES.indexOf('**/*.min.js') + 1,
    );
  });
});

describe('architecture rules (0.22)', () => {
  const issuesOf = (architecture: unknown): { path: string; message: string }[] => {
    try {
      parseConfig({ version: 1, architecture });
      return [];
    } catch (error) {
      return (error as ConfigError).issues;
    }
  };

  it('has no architecture section by default', () => {
    expect(parseConfig({ version: 1 }).architecture).toBeUndefined();
  });

  it('reads layers in their order, one glob or several, and the rules', () => {
    const { architecture } = parseConfig({
      version: 1,
      architecture: {
        layers: {
          web: 'src/web/**',
          domain: ['src/domain/**', 'src/model/**'],
          infra: 'src/db/**',
        },
        rules: { domain: [], web: ['domain'] },
      },
    });
    expect(architecture).toEqual({
      layers: {
        web: ['src/web/**'],
        domain: ['src/domain/**', 'src/model/**'],
        infra: ['src/db/**'],
      },
      rules: { domain: [], web: ['domain'] },
    });
    expect(Object.keys(architecture?.layers ?? {})).toEqual(['web', 'domain', 'infra']);
  });

  it('takes a section without rules', () => {
    expect(
      parseConfig({ version: 1, architecture: { layers: { a: 'a/**' } } }).architecture,
    ).toEqual({
      layers: { a: ['a/**'] },
      rules: {},
    });
  });

  it('refuses a rule for a layer that is not listed', () => {
    expect(issuesOf({ layers: { app: 'app/**' }, rules: { domian: [] } })).toEqual([
      { path: 'architecture.rules.domian', message: 'no layer "domian" in architecture.layers' },
    ]);
  });

  it('refuses a rule that allows a layer that is not listed', () => {
    expect(issuesOf({ layers: { app: 'app/**' }, rules: { app: ['app', 'infra'] } })).toEqual([
      { path: 'architecture.rules.app.1', message: 'no layer "infra" in architecture.layers' },
    ]);
  });

  it('does not take a name every object has for a layer', () => {
    expect(issuesOf({ layers: { app: 'app/**' }, rules: { constructor: [] } })).toHaveLength(1);
    expect(issuesOf({ layers: { app: 'app/**' }, rules: { app: ['toString'] } })).toHaveLength(1);
  });

  it.each([['1'], ['-a'], ['a b'], ['a/b'], ['x'.repeat(65)]])(
    'refuses the layer name %j',
    (name) => {
      expect(issuesOf({ layers: { [name]: 'src/**' } })).toEqual([
        { path: `architecture.layers.${name}`, message: expect.stringContaining('a layer name') },
      ]);
    },
  );

  it('refuses no layers, an empty glob, an empty list and more than 100 layers', () => {
    const pathsOf = (layers: unknown) => issuesOf({ layers }).map((i) => i.path);
    expect(pathsOf({})).toEqual(['architecture.layers']);
    expect(pathsOf({ a: '' })).toEqual(['architecture.layers.a.0']);
    expect(pathsOf({ a: [] })).toEqual(['architecture.layers.a']);
    const many = Object.fromEntries(Array.from({ length: 101 }, (_, i) => [`l${i}`, 'a/**']));
    expect(pathsOf(many)).toEqual(['architecture.layers']);
  });

  it('refuses a negated glob, which would match every other file', () => {
    expect(issuesOf({ layers: { app: ['src/**', '!src/gen/**'] } })).toEqual([
      {
        path: 'architecture.layers.app.1',
        message: 'a layer cannot leave files out with "!": list them in a layer before this one',
      },
    ]);
    expect(issuesOf({ layers: { app: '!(test)/**' } })).toEqual([]);
  });

  it('keeps the engine id for the scanner', () => {
    expect(() =>
      parseConfig({ version: 1, sarif: [{ path: 'a.sarif', engine: 'architecture' }] }),
    ).toThrow('reserved');
  });
});

describe('interpolateEnv', () => {
  it('replaces ${VAR} and ${VAR:-default} recursively', () => {
    const warn = vi.fn();
    const out = interpolateEnv(
      { a: '${A}', b: ['x-${B:-fallback}'], c: 3, d: '${MISSING}' },
      { A: 'one' },
      warn,
    );
    expect(out).toEqual({ a: 'one', b: ['x-fallback'], c: 3, d: '' });
    expect(warn).toHaveBeenCalledWith('MISSING');
  });

  it('resolves denied names to an empty string in the same single pass, with a distinct callback', () => {
    const warn = vi.fn();
    const denied = vi.fn();
    const env = { SECRET: 's3cr3t-value', A: 'one', INDIRECT: '${SECRET}' };
    const out = interpolateEnv(
      {
        bypass: '$${SECRET}{SECRET}',
        nested: '${A:-${SECRET}}',
        adjacent: '${SECRET}${SECRET}${A}',
        fallback: '${SECRET:-x}',
        indirect: '${INDIRECT}',
        unset: '${NOPE}',
      },
      env,
      warn,
      { deny: (name) => name === 'SECRET', onDenied: denied },
    );
    expect(out).toEqual({
      bypass: '${SECRET}',
      nested: 'one}',
      adjacent: 'one',
      fallback: '',
      indirect: '${SECRET}',
      unset: '',
    });
    expect(JSON.stringify(out)).not.toContain('s3cr3t-value');
    expect(denied).toHaveBeenCalledWith('SECRET');
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenCalledWith('NOPE');
  });

  it('never re-scans a substituted value', () => {
    const out = interpolateEnv('${A}', { A: '${B}', B: 'b' }, vi.fn());
    expect(out).toBe('${B}');
  });
});

describe('BUILTIN_EXCLUDES', () => {
  it('contains the documented excludes', () => {
    expect(BUILTIN_EXCLUDES).toEqual(
      expect.arrayContaining(['**/node_modules/**', '**/.git/**', '**/*.min.js']),
    );
  });

  it('does not exclude coverage directories, which may hold source (ruling Q3)', () => {
    expect(BUILTIN_EXCLUDES.some((glob) => glob.includes('coverage'))).toBe(false);
  });

  it('has analyzers.detekt with its defaults and accepts kotlin as a language (phase 8E)', () => {
    const c = parseConfig({ version: 1 });
    expect(c.analyzers.detekt).toEqual({ enabled: 'auto', configFile: null, timeoutSeconds: 900 });
    expect(parseConfig({ version: 1, languages: ['kotlin'] }).languages).toEqual(['kotlin']);
    expect(errorPaths({ version: 1, analyzers: { detekt: { rules: {} } } })).not.toEqual([]);
    expect(errorPaths({ version: 1, analyzers: { detekt: { configFile: '' } } })).not.toEqual([]);
    // A built-in engine id is reserved for external SARIF (report-format.md 7.2).
    expect(errorPaths({ version: 1, sarif: [{ path: 'r.sarif', engine: 'detekt' }] })).not.toEqual(
      [],
    );
    // 6M: so are the server's licence engine and the CLI's licence pass. 6I: and the AI review's.
    for (const engine of ['license', 'trivy-licenses', 'ai']) {
      expect(() => parseConfig({ version: 1, sarif: [{ path: 'r.sarif', engine }] })).toThrow(
        /reserved/,
      );
    }
    // Android and Kotlin Multiplatform test source sets (ruling E17).
    expect(c.tests.include).toContain('**/src/androidTest/**');
    expect(c.tests.include).toContain('**/src/*Test/**');
  });

  it('has analyzers.swiftlint with its defaults, knows Swift and excludes Swift dependencies (config.md §3, §3.1, §6)', () => {
    const c = parseConfig({ version: 1 });
    expect(c.analyzers.swiftlint).toEqual({
      enabled: 'auto',
      configFile: null,
      timeoutSeconds: 600,
    });
    expect(parseConfig({ version: 1, languages: ['swift'] }).languages).toEqual(['swift']);
    for (const glob of ['**/Pods/**', '**/Carthage/**', '**/.build/**']) {
      expect(BUILTIN_EXCLUDES).toContain(glob);
    }
    expect(
      parseConfig({ version: 1, analyzers: { swiftlint: { configFile: 'qualor-default' } } })
        .analyzers.swiftlint.configFile,
    ).toBe('qualor-default');
    expect(() =>
      parseConfig({ version: 1, analyzers: { swiftlint: { configFile: '' } } }),
    ).toThrow();
    expect(() => parseConfig({ version: 1, analyzers: { swiftlint: { args: [] } } })).toThrow();
    expect(() =>
      parseConfig({ version: 1, sarif: [{ path: 'r.sarif', engine: 'swiftlint' }] }),
    ).toThrow(/reserved/);
  });

  it('has analyzers.phpstan with its defaults, knows PHP and PHPUnit test files (config.md §3, §6, plan 9A)', () => {
    const c = parseConfig({ version: 1 });
    expect(c.analyzers.phpstan).toEqual({
      enabled: 'auto',
      level: PHPSTAN_DEFAULT_LEVEL,
      memoryLimit: '2G',
      timeoutSeconds: 900,
    });
    expect(parseConfig({ version: 1, languages: ['php'] }).languages).toEqual(['php']);
    expect(c.tests.include).toContain('**/*Test.php');
    const phpstan = (p: object) =>
      parseConfig({ version: 1, analyzers: { phpstan: p } }).analyzers.phpstan;
    expect(phpstan({ level: 'max' }).level).toBe('max');
    expect(phpstan({ level: 0 }).level).toBe(0);
    expect(phpstan({ level: 10, memoryLimit: '512M' })).toMatchObject({
      level: 10,
      memoryLimit: '512M',
    });
    expect(phpstan({ memoryLimit: '-1' }).memoryLimit).toBe('-1');
    for (const bad of [
      { level: 11 },
      { level: -1 },
      { level: 2.5 },
      { level: '5' },
      { memoryLimit: '2GB' },
      { memoryLimit: '0G' },
      { memoryLimit: '' },
      { configFile: 'phpstan.neon' },
    ]) {
      expect(() => phpstan(bad), JSON.stringify(bad)).toThrow();
    }
    expect(() =>
      parseConfig({ version: 1, sarif: [{ path: 'r.sarif', engine: 'phpstan' }] }),
    ).toThrow(/reserved/);
  });

  it('has analyzers.rubocop with its defaults, knows Ruby, its test files and its excludes (plan 9B)', () => {
    const c = parseConfig({ version: 1 });
    expect(c.analyzers.rubocop).toEqual({
      enabled: 'auto',
      select: ['qualor-default'],
      ignore: [],
      targetRubyVersion: RUBOCOP_DEFAULT_TARGET_RUBY,
      timeoutSeconds: 600,
    });
    expect(parseConfig({ version: 1, languages: ['ruby'] }).languages).toEqual(['ruby']);
    for (const glob of ['**/*_spec.rb', '**/*_test.rb', '**/spec/**/*.rb', '**/test/**/*.rb'])
      expect(c.tests.include).toContain(glob);
    for (const glob of ['**/.bundle/**', '**/db/schema.rb'])
      expect(BUILTIN_EXCLUDES).toContain(glob);
  });

  it('validates RuboCop selectors and target Rubies, and reserves the rubocop engine id', () => {
    const rubocop = (r: object) =>
      parseConfig({ version: 1, analyzers: { rubocop: r } }).analyzers.rubocop;
    expect(
      rubocop({ select: ['qualor-default', 'Style', 'Style/StringLiterals'], ignore: ['Security'] })
        .select,
    ).toEqual(['qualor-default', 'Style', 'Style/StringLiterals']);
    expect(rubocop({ targetRubyVersion: 3.3 }).targetRubyVersion).toBe(3.3);
    expect(rubocop({ targetRubyVersion: '2.7' }).targetRubyVersion).toBe('2.7');
    expect(() => rubocop({ select: [] })).toThrow(/at least one/);
    expect(() => rubocop({ select: ['Lint/NotACop'] })).toThrow(
      /unknown RuboCop department or cop "Lint\/NotACop"/,
    );
    expect(() => rubocop({ select: ['rails'] })).toThrow(/RuboCop department/);
    expect(() => rubocop({ ignore: ['qualor-default'] })).toThrow(/RuboCop department/);
    expect(() => rubocop({ targetRubyVersion: '9.9' })).toThrow(/Ruby version RuboCop/);
    expect(() => rubocop({ configFile: '.rubocop.yml' })).toThrow();
    expect(() =>
      parseConfig({ version: 1, sarif: [{ path: 'r.sarif', engine: 'rubocop' }] }),
    ).toThrow(/reserved/);
  });

  it("has Qualor's security rules with enabled and a timeout only, and reserves the id (plan 6B-1)", () => {
    expect(parseConfig({ version: 1 }).analyzers.qualor).toEqual({
      enabled: 'auto',
      timeoutSeconds: 900,
    });
    expect(
      parseConfig({ version: 1, analyzers: { qualor: { enabled: false } } }).analyzers.qualor
        .enabled,
    ).toBe(false);
    // No key may point the engine at rules: the pack never comes from the checkout.
    for (const key of ['configs', 'rules', 'path', 'rulesDir']) {
      expect(
        () => parseConfig({ version: 1, analyzers: { qualor: { [key]: 'x' } } }),
        key,
      ).toThrow();
    }
    expect(() =>
      parseConfig({ version: 1, sarif: [{ path: 'r.sarif', engine: 'qualor' }] }),
    ).toThrow(/reserved/);
  });

  it('has the Go analyzers with their defaults, knows Go, its tests and its excludes (config.md §3, §3.1, §6; plan 9C)', () => {
    const c = parseConfig({ version: 1 });
    expect(c.analyzers.staticcheck).toEqual({ enabled: 'auto', timeoutSeconds: 900 });
    expect(c.analyzers.govet).toEqual({ enabled: 'auto', timeoutSeconds: 900 });
    expect(c.analyzers.gosec).toEqual({
      enabled: 'auto',
      exclude: ['G104', 'G115', 'G304'],
      timeoutSeconds: 900,
    });
    expect(parseConfig({ version: 1, languages: ['go'] }).languages).toEqual(['go']);
    expect(c.tests.include).toContain('**/*_test.go');
    for (const glob of ['**/testdata/**', '**/*.pb.go']) expect(BUILTIN_EXCLUDES).toContain(glob);
    expect(
      parseConfig({ version: 1, analyzers: { gosec: { exclude: [] } } }).analyzers.gosec.exclude,
    ).toEqual([]);
    expect(() =>
      parseConfig({ version: 1, analyzers: { gosec: { exclude: ['g104'] } } }),
    ).toThrow();
    expect(() => parseConfig({ version: 1, analyzers: { gosec: { exclude: ['G999'] } } })).toThrow(
      /not a rule of gosec/,
    );
    expect(() =>
      parseConfig({ version: 1, analyzers: { staticcheck: { checks: ['all'] } } }),
    ).toThrow();
    for (const engine of ['staticcheck', 'govet', 'gosec']) {
      expect(
        () => parseConfig({ version: 1, sarif: [{ path: 'r.sarif', engine }] }),
        engine,
      ).toThrow(/reserved/);
    }
    expect(
      parseConfig({
        version: 1,
        coverage: { reports: [{ path: 'coverage.out', format: 'gocover' }] },
      }).coverage.reports[0]?.format,
    ).toBe('gocover');
  });

  it('has analyzers.cppcheck and analyzers.clang-tidy, knows C and C++, excludes CMake output (plan 9D)', () => {
    const c = parseConfig({ version: 1 });
    expect(c.analyzers.cppcheck).toEqual({
      enabled: 'auto',
      enable: ['warning', 'performance', 'portability'],
      select: [],
      includePaths: [],
      defines: [],
      compileCommands: null,
      addons: [],
      misraRuleTexts: null,
      timeoutSeconds: 1800,
    });
    expect(c.analyzers['clang-tidy']).toEqual({
      enabled: 'auto',
      configFile: null,
      compileCommands: null,
      timeoutSeconds: 3600,
    });
    expect(parseConfig({ version: 1, languages: ['c', 'cpp'] }).languages).toEqual(['c', 'cpp']);
    for (const glob of ['**/CMakeFiles/**', '**/cmake-build-*/**', '**/_deps/**']) {
      expect(BUILTIN_EXCLUDES).toContain(glob);
    }
    const ok = parseConfig({
      version: 1,
      analyzers: {
        cppcheck: {
          enable: ['style'],
          includePaths: ['include', 'lib/inc'],
          defines: ['DEBUG', 'LEVEL=2'],
          compileCommands: false,
        },
        'clang-tidy': {
          configFile: 'qualor-default',
          compileCommands: 'out/compile_commands.json',
        },
      },
    });
    expect(ok.analyzers.cppcheck.compileCommands).toBe(false);
    expect(ok.analyzers['clang-tidy'].compileCommands).toBe('out/compile_commands.json');
    const bad = (cppcheck: unknown) => () =>
      parseConfig({ version: 1, analyzers: { cppcheck } } as never);
    expect(bad({ enable: ['all'] })).toThrow();
    expect(bad({ enable: ['information'] })).toThrow();
    // Issue #33: addons by name only; a JSON file or script would be code from the checkout.
    expect(
      parseConfig({
        version: 1,
        analyzers: { cppcheck: { addons: ['misra', 'y2038'], misraRuleTexts: 'misra/rules.txt' } },
      }).analyzers.cppcheck,
    ).toMatchObject({ addons: ['misra', 'y2038'], misraRuleTexts: 'misra/rules.txt' });
    expect(bad({ addons: ['misra.json'] })).toThrow();
    expect(bad({ addons: ['./evil.py'] })).toThrow();
    expect(bad({ addons: ['naming'] })).toThrow();
    expect(bad({ misraRuleTexts: '' })).toThrow();
    expect(bad({ includePaths: ['/usr/include'] })).toThrow();
    expect(bad({ includePaths: ['../outside'] })).toThrow();
    expect(bad({ includePaths: ['a\\b'] })).toThrow();
    expect(bad({ defines: ['-fplugin=x.so'] })).toThrow();
    expect(bad({ defines: ['A B'] })).toThrow();
    expect(bad({ compileCommands: '' })).toThrow();
    expect(bad({ compileCommands: true })).toThrow();
    expect(bad({ args: ['--addon=misra'] })).toThrow();
    // select names only the default-off ids (D9-14): any other id would have no effect.
    expect(bad({ select: ['nullPointer'] })).toThrow();
    expect(bad({ select: ['uninitmembervar'] })).toThrow();
    expect(
      parseConfig({ version: 1, analyzers: { cppcheck: { select: ['uninitMemberVarNoCtor'] } } })
        .analyzers.cppcheck.select,
    ).toEqual(['uninitMemberVarNoCtor']);
    expect(() =>
      parseConfig({ version: 1, analyzers: { 'clang-tidy': { load: 'x.so' } } } as never),
    ).toThrow();
    for (const engine of ['cppcheck', 'clang-tidy']) {
      expect(
        () => parseConfig({ version: 1, sarif: [{ path: 'r.sarif', engine }] }),
        engine,
      ).toThrow(/reserved/);
    }
  });
});
