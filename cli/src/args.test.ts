import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseCommandLine, USAGE } from './args';
import { CliError, EXIT } from './errors';

function usageError(argv: string[]): CliError {
  try {
    parseCommandLine(argv);
  } catch (err) {
    if (err instanceof CliError) return err;
    throw err;
  }
  throw new Error(`expected a usage error for ${argv.join(' ')}`);
}

describe('parseCommandLine', () => {
  it('shows help for no arguments, help, --help and -h', () => {
    for (const argv of [[], ['help'], ['--help'], ['-h']]) {
      expect(parseCommandLine(argv)).toEqual({ name: 'help' });
    }
  });

  it('shows help for --help or -h after any command or subcommand, whatever else is given', () => {
    for (const argv of [
      ['scan', '--help'],
      ['scan', '--branch', 'main', '-h'],
      ['import', 'sonarqube', '--help'],
      ['import', 'sonarqube', '--url', 'https://sonar.test', '-h'],
      ['import', '--help'],
      ['dotnet', 'begin', '--help'],
      ['dotnet', 'end', '-h'],
      ['dotnet', 'abort', '--help'],
      ['dotnet', '--help'],
      ['validate', '--help'],
      ['version', '-h'],
    ]) {
      expect(parseCommandLine(argv)).toEqual({ name: 'help' });
    }
  });

  it('parses version and validate', () => {
    expect(parseCommandLine(['version'])).toEqual({ name: 'version' });
    expect(parseCommandLine(['--version'])).toEqual({ name: 'version' });
    expect(parseCommandLine(['validate'])).toEqual({ name: 'validate' });
    expect(parseCommandLine(['validate', '--config', 'ci/qualor.yml'])).toEqual({
      name: 'validate',
      config: 'ci/qualor.yml',
    });
  });

  it('parses every scan flag, with repeatable --sarif and --coverage', () => {
    expect(
      parseCommandLine([
        'scan',
        '--config',
        'q.yml',
        '--project-key',
        'acme/app',
        '--organization',
        'acme',
        '--sarif',
        'a.sarif',
        '--sarif=b.sarif',
        '--coverage',
        'coverage/lcov.info',
        '--branch',
        'feature/x',
        '--mr',
        '42',
        '--mr-target',
        'main',
        '--no-wait',
        '--token-file',
        '/run/secrets/qualor',
        '--server-url',
        'https://qualor.acme.test',
        '--ca-file',
        '/etc/ssl/acme-ca.pem',
        '--dry-run',
        '--output',
        'out/report.json.gz',
        '--gitlab-code-quality',
        'gl-code-quality-report.json',
        '--gitlab-sast',
        'gl-sast-report.json',
        '--gitlab-dependency-scanning',
        'gl-dependency-scanning-report.json',
      ]),
    ).toEqual({
      name: 'scan',
      flags: {
        config: 'q.yml',
        projectKey: 'acme/app',
        sarif: ['a.sarif', 'b.sarif'],
        coverage: ['coverage/lcov.info'],
        branch: 'feature/x',
        mr: '42',
        mrTarget: 'main',
        wait: false,
        dryRun: true,
        output: 'out/report.json.gz',
        tokenFile: '/run/secrets/qualor',
        serverUrl: 'https://qualor.acme.test',
        caFile: '/etc/ssl/acme-ca.pem',
        organization: 'acme',
        gitlabCodeQuality: 'gl-code-quality-report.json',
        gitlabSast: 'gl-sast-report.json',
        gitlabDependencyScanning: 'gl-dependency-scanning-report.json',
      },
    });
  });

  it('parses --offline of a scan and of dotnet end', () => {
    const scan = parseCommandLine(['scan', '--offline']);
    expect(scan.name === 'scan' && scan.flags.offline).toBe(true);
    const end = parseCommandLine(['dotnet', 'end', '--offline']);
    expect(end.name === 'dotnet-end' && end.flags.offline).toBe(true);
  });

  it('defaults a bare scan', () => {
    expect(parseCommandLine(['scan'])).toEqual({
      name: 'scan',
      flags: { sarif: [], coverage: [], wait: true, dryRun: false },
    });
  });

  it('rejects unknown commands and flags with exit code 2 and the usage text', () => {
    const unknown = usageError(['scna']);
    expect(unknown.exitCode).toBe(2);
    expect(unknown.message).toContain('unknown command "scna"');
    expect(unknown.message).toContain('Usage:');
    expect(usageError(['scan', '--sarf', 'x']).exitCode).toBe(2);
    expect(usageError(['scan', 'extra']).exitCode).toBe(2);
    expect(usageError(['version', '--config', 'x']).exitCode).toBe(2);
  });

  it('enforces flag combinations', () => {
    expect(usageError(['scan', '--mr', '1']).message).toContain('--mr and --mr-target');
    expect(usageError(['scan', '--mr-target', 'main']).message).toContain('--mr and --mr-target');
    expect(usageError(['scan', '--dry-run']).message).toContain('--dry-run needs --output');
    expect(usageError(['scan', '--output', 'x.gz']).message).toContain('only valid with --dry-run');
    expect(usageError(['scan', '--branch', ' ']).message).toContain(
      '--branch needs a non-empty value',
    );
    expect(usageError(['scan', '--sarif', '']).message).toContain(
      '--sarif needs a non-empty value',
    );
    expect(usageError(['scan', '--organization', '']).exitCode).toBe(2);
    expect(usageError(['scan', '--organization', '  ']).message).toContain(
      '--organization needs a non-empty value',
    );
  });

  it('validates --branch, --mr and --mr-target early (length and git ref format)', () => {
    const bad: [string, string][] = [
      ['--branch', 'x'.repeat(256)],
      ['--branch', '-upload-pack=evil'],
      ['--branch', 'a..b'],
      ['--branch', 'a b'],
      ['--branch', 'a~1'],
      ['--branch', 'feat/'],
      ['--branch', 'x.lock'],
      ['--branch', 'a@{1}'],
      ['--branch', 'a\u0007b'],
    ];
    for (const [flag, v] of bad) {
      const err = usageError(['scan', flag, v]);
      expect(err.exitCode, v).toBe(2);
      expect(err.message, v).toContain(`${flag} `);
    }
    for (const [mr, target] of [
      ['1'.repeat(65), 'main'],
      ['12; rm', 'main'],
      ['42', '--upload-pack=x'],
      ['42', 'm'.repeat(256)],
    ] as const) {
      expect(usageError(['scan', '--mr', mr, '--mr-target', target]).exitCode).toBe(2);
    }
    const ok = parseCommandLine([
      'scan',
      '--branch',
      'feature/JIRA-1_x.y',
      '--mr',
      '42',
      '--mr-target',
      'release/2.0',
    ]);
    expect(ok).toMatchObject({
      flags: { branch: 'feature/JIRA-1_x.y', mr: '42', mrTarget: 'release/2.0' },
    });
  });

  it('parses qualor dotnet begin and end (config.md §5)', () => {
    expect(parseCommandLine(['dotnet', 'begin'])).toEqual({ name: 'dotnet-begin' });
    expect(parseCommandLine(['dotnet', 'begin', '--config', 'q.yml'])).toEqual({
      name: 'dotnet-begin',
      config: 'q.yml',
    });
    const end = parseCommandLine([
      'dotnet',
      'end',
      '--organization',
      'acme',
      '--dry-run',
      '--output',
      'r.json.gz',
    ]);
    expect(end).toMatchObject({
      name: 'dotnet-end',
      flags: { organization: 'acme', dryRun: true, output: 'r.json.gz' },
    });
    expect(() => parseCommandLine(['dotnet'])).toThrow(/begin, end or abort/);
    expect(() => parseCommandLine(['dotnet', 'build'])).toThrow(/begin, end or abort/);
    expect(() => parseCommandLine(['dotnet', 'begin', '--dry-run'])).toThrow();
  });

  it('parses qualor dotnet abort, whose --config is accepted and ignored (config.md §5, §6.1)', () => {
    expect(parseCommandLine(['dotnet', 'abort'])).toEqual({ name: 'dotnet-abort' });
    expect(parseCommandLine(['dotnet', 'abort', '--config', 'q.yml'])).toEqual({
      name: 'dotnet-abort',
    });
    expect(() => parseCommandLine(['dotnet', 'abort', '--config', ' '])).toThrow(/non-empty/);
    expect(() => parseCommandLine(['dotnet', 'abort', '--dry-run'])).toThrow();
    expect(() => parseCommandLine(['dotnet', 'abort', 'now'])).toThrow();
    expect(() => parseCommandLine(['dotnet'])).toThrow(/begin, end or abort/);
  });
});

describe('qualor import sonarqube (import-sonarqube.md §3)', () => {
  const parse = (...a: string[]) => parseCommandLine(['import', 'sonarqube', ...a]);

  it('parses the brief form with defaults', () => {
    expect(parse('--url', 'https://sonar.test', '--token', 'squ_x')).toEqual({
      name: 'import-sonarqube',
      flags: {
        url: 'https://sonar.test',
        token: 'squ_x',
        sonarKind: 'auto',
        projects: [],
        only: ['profiles', 'gates', 'projects', 'issues'],
        createProjects: false,
        setDefaults: false,
        overwrite: false,
        dryRun: false,
        sonarAuth: 'auto',
        timeoutSeconds: 30,
        maxIssues: 100_000,
        allowInsecureHttp: false,
      },
    });
  });

  it('parses every option', () => {
    const c = parse(
      '--url',
      'https://sonarcloud.io',
      '--token-file',
      't',
      '--organization',
      'acme',
      '--sonar-kind',
      'cloud',
      '--qualor-organization',
      'default',
      '--project',
      'a',
      '--project',
      'b',
      '--only',
      'issues,gates',
      '--path-prefix',
      'services/api',
      '--create-projects',
      '--set-defaults',
      '--overwrite',
      '--dry-run',
      '--output',
      'r.json',
      '--server-url',
      'https://q.test',
      '--qualor-token-file',
      'q',
      '--ca-file',
      'ca.pem',
      '--sonar-ca-file',
      's.pem',
      '--sonar-auth',
      'basic',
      '--timeout',
      '60',
      '--max-issues',
      '5',
      '--allow-insecure-http',
    );
    expect(c).toMatchObject({
      name: 'import-sonarqube',
      flags: {
        organization: 'acme',
        sonarKind: 'cloud',
        projects: ['a', 'b'],
        only: ['gates', 'issues'],
        pathPrefix: 'services/api',
        qualorOrganization: 'default',
        timeoutSeconds: 60,
        maxIssues: 5,
        allowInsecureHttp: true,
      },
    });
  });

  it('drops a trailing slash of --path-prefix', () => {
    expect(parse('--url', 'https://s', '--path-prefix', 'services/api/')).toMatchObject({
      flags: { pathPrefix: 'services/api' },
    });
  });

  it.each([
    [[]],
    [['--url', 'https://s', '--token', 'a', '--token-file', 'b']],
    [['--url', 'https://s', '--only', 'profiles,nope']],
    [['--url', 'https://s', '--only', '']],
    [['--url', 'https://s', '--timeout', '0']],
    [['--url', 'https://s', '--timeout', '601']],
    [['--url', 'https://s', '--max-issues', '1.5']],
    [['--url', 'https://s', '--sonar-kind', 'moon']],
    [['--url', 'https://s', '--sonar-auth', 'digest']],
    [['--url', 'https://s', '--path-prefix', '../x']],
    [['--url', 'https://s', '--path-prefix', '/abs']],
    [['--url', 'https://s', '--path-prefix', 'a\\b']],
    [['--url', 'https://s', '--path-prefix', 'C:/x']],
    [['--url', 'https://s', '--organization', 'bad org']],
    [['--url', 'https://s', '--project', 'a\u0007b']],
    [['--url', 'https://s', '--token', '']],
    [['--url', 'https://s', 'positional']],
    [['--url', 'https://s', '--qualor-organization', 'Default']],
    [['--url', 'https://s', '--qualor-organization', 'a/b']],
    [['--url', 'https://s', '--qualor-organization', 'a%2e']],
    [['--url', 'https://s', '--qualor-organization', 'ab\u0000']],
    [['--url', 'https://s', '--path-prefix', 'a\u0007b']],
    [['--url', 'https://s', '--path-prefix', 'a\nb']],
    [['--url', 'https://s', '--path-prefix', 'a\u009bb']],
  ])('refuses %j with exit 2', (a) => {
    expect(() => parse(...a)).toThrow(expect.objectContaining({ exitCode: EXIT.USAGE }));
  });

  it('never echoes a stray argument, which may be a token', () => {
    for (const a of [
      ['--url', 'https://s', 'squ_stray0123456789'],
      ['--url', 'https://s', '--dry-run', 'squ_stray0123456789'],
    ]) {
      const err = usageError(['import', 'sonarqube', ...a]);
      expect(err.exitCode).toBe(EXIT.USAGE);
      expect(err.message).not.toContain('squ_stray0123456789');
    }
  });

  it('refuses an unknown import source', () => {
    expect(() => parseCommandLine(['import', 'jenkins'])).toThrow(/sonarqube/);
  });
});

describe('scan --tag', () => {
  it('parses a tag', () => {
    expect(parseCommandLine(['scan', '--tag', 'v1'])).toMatchObject({ flags: { tag: 'v1' } });
  });

  it('refuses --tag with --branch or --mr', () => {
    for (const rest of [
      ['--branch', 'main'],
      ['--mr', '1', '--mr-target', 'main'],
    ]) {
      const err = usageError(['scan', '--tag', 'v1', ...rest]);
      expect(err.exitCode).toBe(2);
      expect(err.message).toContain('--tag cannot be combined with --branch or --mr');
    }
  });

  it('refuses an empty or too long tag', () => {
    expect(usageError(['scan', '--tag', '']).exitCode).toBe(2);
    expect(usageError(['scan', '--tag', 'x'.repeat(256)]).exitCode).toBe(2);
  });
});

describe('parseCommandLine upload-sbom', () => {
  it('parses the file and its flags', () => {
    expect(
      parseCommandLine([
        'upload-sbom',
        'bom.json',
        '--version',
        '1.4.0',
        '--project-key',
        'acme/shop',
        '--organization',
        'acme',
      ]),
    ).toEqual({
      name: 'upload-sbom',
      flags: { file: 'bom.json', version: '1.4.0', projectKey: 'acme/shop', organization: 'acme' },
    });
    expect(
      parseCommandLine([
        'upload-sbom',
        '--config',
        'q.yml',
        '--token-file',
        't',
        '--server-url',
        'https://q.example',
        '--ca-file',
        'ca.pem',
        'bom.json',
      ]),
    ).toEqual({
      name: 'upload-sbom',
      flags: {
        file: 'bom.json',
        config: 'q.yml',
        tokenFile: 't',
        serverUrl: 'https://q.example',
        caFile: 'ca.pem',
      },
    });
  });

  it('is a usage error without a file, with two files, an empty --version or an unknown flag', () => {
    for (const argv of [
      ['upload-sbom'],
      ['upload-sbom', 'a.json', 'b.json'],
      ['upload-sbom', 'a.json', '--version', ''],
      ['upload-sbom', 'a.json', '--organization', ''],
      ['upload-sbom', 'a.json', '--bogus'],
    ]) {
      expect(usageError(argv).exitCode).toBe(EXIT.USAGE);
    }
  });

  it('shows help for --help', () => {
    expect(parseCommandLine(['upload-sbom', '--help'])).toEqual({ name: 'help' });
  });
});

describe('parseCommandLine fix (0.16 fix MRs §6.5, R4)', () => {
  it('defaults to 10 fixes and 30 minutes', () => {
    expect(parseCommandLine(['fix'])).toEqual({
      name: 'fix',
      flags: { max: 10, timeoutSeconds: 1800 },
    });
  });

  it('parses --timeout in seconds, minutes or hours, --max and the server flags', () => {
    const flags = (...args: string[]) => {
      const command = parseCommandLine(['fix', ...args]);
      if (command.name !== 'fix') throw new Error('expected fix');
      return command.flags;
    };
    expect(flags('--timeout', '120s').timeoutSeconds).toBe(120);
    expect(flags('--timeout', '2m').timeoutSeconds).toBe(120);
    expect(flags('--timeout', '30m').timeoutSeconds).toBe(1800);
    expect(flags('--timeout', '2h').timeoutSeconds).toBe(7200);
    expect(flags('--timeout', '6h').timeoutSeconds).toBe(21_600);
    expect(flags('--timeout=150s').timeoutSeconds).toBe(150);
    expect(flags('--max', '1').max).toBe(1);
    expect(
      flags(
        '--project-key',
        'acme/app',
        '--config',
        'q.yml',
        '--token-file',
        't',
        '--server-url',
        'https://q.example',
        '--ca-file',
        'ca.pem',
        '--max',
        '3',
      ),
    ).toEqual({
      projectKey: 'acme/app',
      config: 'q.yml',
      tokenFile: 't',
      serverUrl: 'https://q.example',
      caFile: 'ca.pem',
      max: 3,
      timeoutSeconds: 1800,
    });
  });

  it('is a usage error for a bad duration, one outside 2 min to 6 h (ruling T12k), or --max outside 1 to 10', () => {
    for (const argv of [
      ['fix', '--timeout', '1x'],
      ['fix', '--timeout', '30s'],
      ['fix', '--timeout', '90s'],
      ['fix', '--timeout', '60s'],
      ['fix', '--timeout', '1m'],
      ['fix', '--timeout', '7h'],
      ['fix', '--timeout', '90'],
      ['fix', '--timeout', ''],
      ['fix', '--timeout', '-5m'],
      ['fix', '--max', '0'],
      ['fix', '--max', '11'],
      ['fix', '--max', 'many'],
      ['fix', 'extra'],
      ['fix', '--branch', 'main'],
      ['fix', '--project-key', ''],
    ]) {
      expect(usageError(argv).exitCode, argv.join(' ')).toBe(EXIT.USAGE);
    }
  });

  it('shows help for --help', () => {
    expect(parseCommandLine(['fix', '--help'])).toEqual({ name: 'help' });
  });
});

describe('qualor lsp', () => {
  const engines = path.resolve('/opt/qualor/bin');
  const rules = path.resolve('/opt/qualor/rules');
  const logFile = path.resolve('/var/log/qualor-lsp.log');

  it('parses --stdio, --engines-dir, --rules-dir and --log-file', () => {
    expect(
      parseCommandLine([
        'lsp',
        '--stdio',
        '--engines-dir',
        engines,
        '--rules-dir',
        rules,
        '--log-file',
        logFile,
      ]),
    ).toEqual({ name: 'lsp', flags: { enginesDir: engines, rulesDir: rules, logFile } });
    expect(parseCommandLine(['lsp', `--engines-dir=${engines}`, '--stdio'])).toEqual({
      name: 'lsp',
      flags: { enginesDir: engines, rulesDir: null },
    });
  });

  it('parses --node as an absolute path, null without it', () => {
    const node = path.resolve('/opt/editor/node');
    expect(parseCommandLine(['lsp', '--stdio', '--node', node])).toEqual({
      name: 'lsp',
      flags: { enginesDir: null, rulesDir: null, node },
    });
    expect(parseCommandLine(['lsp', '--stdio'])).toEqual({
      name: 'lsp',
      flags: { enginesDir: null, rulesDir: null },
    });
  });

  it('accepts lsp without --engines-dir and --rules-dir', () => {
    expect(parseCommandLine(['lsp', '--stdio'])).toEqual({
      name: 'lsp',
      flags: { enginesDir: null, rulesDir: null },
    });
  });

  it('accepts --stdio twice', () => {
    expect(parseCommandLine(['lsp', '--stdio', '--rules-dir', rules, '--stdio'])).toEqual({
      name: 'lsp',
      flags: { enginesDir: null, rulesDir: rules },
    });
  });

  it('refuses lsp without --stdio, with a relative or empty path, or with an unknown flag, with exit code 2 and the usage', () => {
    for (const argv of [
      ['lsp'],
      ['lsp', '--engines-dir', engines],
      ['lsp', '--stdio', '--engines-dir', 'tools/bin'],
      ['lsp', '--stdio', '--rules-dir', './rules'],
      ['lsp', '--stdio', '--log-file', 'lsp.log'],
      ['lsp', '--stdio', '--node', 'node'],
      ['lsp', '--stdio', '--node', ''],
      ['lsp', '--stdio', '--engines-dir', ''],
      ['lsp', '--stdio', '--engines-dir='],
      ['lsp', '--stdio', '--rules-dir', '  '],
      ['lsp', '--stdio', '--log-file', ''],
      ['lsp', '--stdio', '--engines-dir'],
      ['lsp', '--stdio', '--server-url', 'https://q.example'],
      ['lsp', '--stdio', '--token-file', path.resolve('/t')],
      ['lsp', '--stdio', 'extra'],
      ['lsp', '--stdio=yes'],
    ]) {
      const err = usageError(argv);
      expect(err.exitCode, argv.join(' ')).toBe(EXIT.USAGE);
      expect(err.message, argv.join(' ')).toContain(
        'qualor lsp --stdio [--engines-dir DIR] [--rules-dir DIR] [--node FILE] [--log-file FILE]',
      );
    }
  });

  it('shows help for --help', () => {
    expect(parseCommandLine(['lsp', '--stdio', '--help'])).toEqual({ name: 'help' });
  });
});

describe('qualor check', () => {
  it('parses bare qualor check with defaults', () => {
    expect(parseCommandLine(['check'])).toEqual({
      name: 'check',
      flags: {
        format: 'text',
        minSeverity: 'info',
        allLines: false,
        noGuard: false,
        maxRetries: 2,
        offline: false,
        requireServer: false,
        files: [],
      },
    });
  });

  it('parses all flags and explicit positional files', () => {
    const enginesDir = path.resolve('/opt/qualor/engines');
    const rulesDir = path.resolve('/opt/qualor/rules');
    const node = path.resolve('/opt/node/bin/node');
    expect(
      parseCommandLine([
        'check',
        '--base',
        'HEAD~1',
        '--format',
        'claude-hook',
        '--min-severity',
        'high',
        '--all-lines',
        '--no-guard',
        '--max-retries',
        '5',
        '--timeout',
        '60',
        '--engines-dir',
        enginesDir,
        '--rules-dir',
        rulesDir,
        '--node',
        node,
        '--offline',
        '--config',
        'ci/qualor.yml',
        '--project-key',
        'acme/app',
        '--server-url',
        'https://qualor.test',
        '--token-file',
        '/run/secrets/token',
        '--ca-file',
        '/etc/ssl/ca.pem',
        '--require-server',
        'src/a.ts',
        'src/b.ts',
      ]),
    ).toEqual({
      name: 'check',
      flags: {
        base: 'HEAD~1',
        format: 'claude-hook',
        minSeverity: 'high',
        allLines: true,
        noGuard: true,
        maxRetries: 5,
        timeoutSeconds: 60,
        enginesDir,
        rulesDir,
        node,
        offline: true,
        config: 'ci/qualor.yml',
        projectKey: 'acme/app',
        serverUrl: 'https://qualor.test',
        tokenFile: '/run/secrets/token',
        caFile: '/etc/ssl/ca.pem',
        requireServer: true,
        files: ['src/a.ts', 'src/b.ts'],
      },
    });
  });

  it('accepts boundary values and all supported formats/severities', () => {
    expect(
      parseCommandLine([
        'check',
        '--format=openhands-hook',
        '--min-severity=blocker',
        '--max-retries',
        '0',
        '--timeout',
        '5',
      ]),
    ).toMatchObject({
      name: 'check',
      flags: {
        format: 'openhands-hook',
        minSeverity: 'blocker',
        maxRetries: 0,
        timeoutSeconds: 5,
      },
    });

    expect(
      parseCommandLine(['check', '--format=json', '--max-retries', '10', '--timeout', '300']),
    ).toMatchObject({
      name: 'check',
      flags: {
        format: 'json',
        maxRetries: 10,
        timeoutSeconds: 300,
      },
    });
  });

  it('rejects invalid formats, severities, bounds, paths, and base refs', () => {
    for (const argv of [
      ['check', '--format', 'sarif'],
      ['check', '--min-severity', 'critical'],
      ['check', '--max-retries', '-1'],
      ['check', '--max-retries', '11'],
      ['check', '--max-retries', '1.5'],
      ['check', '--timeout', '4'],
      ['check', '--timeout', '301'],
      ['check', '--timeout', 'many'],
      ['check', '--engines-dir', 'relative/dir'],
      ['check', '--rules-dir', './rules'],
      ['check', '--node', 'node'],
      ['check', '--base', ''],
      ['check', '--base', '--upload-pack=sh'],
      ['check', '--base', 'main branch'],
      ['check', '--base', 'a\u0007b'],
      ['check', '--bogus'],
      ['check', ''],
    ]) {
      const err = usageError(argv);
      expect(err.exitCode, argv.join(' ')).toBe(EXIT.USAGE);
      expect(err.message, argv.join(' ')).not.toContain('unknown command');
    }
  });

  it('shows help for --help', () => {
    expect(parseCommandLine(['check', '--format', 'claude-hook', '--help'])).toEqual({
      name: 'help',
    });
  });
});

describe('qualor engines install', () => {
  it('parses defaults and all install flags', () => {
    expect(parseCommandLine(['engines', 'install'])).toEqual({
      name: 'engines-install',
      flags: {},
    });
    expect(
      parseCommandLine([
        'engines',
        'install',
        '--version',
        '1.2.3',
        '--dir',
        '/opt/qualor-engines',
        '--from-file',
        'qualor.vsix',
        '--ca-file',
        'ca.pem',
      ]),
    ).toEqual({
      name: 'engines-install',
      flags: {
        version: '1.2.3',
        dir: '/opt/qualor-engines',
        fromFile: 'qualor.vsix',
        caFile: 'ca.pem',
      },
    });
  });

  it('rejects missing/unknown subcommands, stray positionals, and invalid flags', () => {
    for (const argv of [
      ['engines'],
      ['engines', 'remove'],
      ['engines', 'install', 'extra'],
      ['engines', 'install', '--version', ''],
      ['engines', 'install', '--dir', ' '],
      ['engines', 'install', '--bogus'],
    ]) {
      const err = usageError(argv);
      expect(err.exitCode, argv.join(' ')).toBe(EXIT.USAGE);
      expect(err.message, argv.join(' ')).not.toContain('unknown command');
    }
    expect(parseCommandLine(['engines', 'install', '--help'])).toEqual({ name: 'help' });
  });
});

describe('qualor hook init', () => {
  it('parses claude and openhands init commands', () => {
    expect(parseCommandLine(['hook', 'init', '--agent', 'claude'])).toEqual({
      name: 'hook-init',
      flags: { agent: 'claude', offline: false },
    });
    expect(
      parseCommandLine([
        'hook',
        'init',
        '--agent',
        'openhands',
        '--dir',
        './repo',
        '--base',
        'origin/main',
        '--offline',
      ]),
    ).toEqual({
      name: 'hook-init',
      flags: {
        agent: 'openhands',
        dir: './repo',
        base: 'origin/main',
        offline: true,
      },
    });
  });

  it.each(['codex', 'copilot'] as const)('parses hook init for %s', (agent) => {
    expect(parseCommandLine(['hook', 'init', '--agent', agent])).toEqual({
      name: 'hook-init',
      flags: { agent, offline: false },
    });
  });

  it('names every agent when --agent is missing, and in the usage text', () => {
    expect(usageError(['hook', 'init']).message).toContain(
      'qualor hook init needs --agent claude|codex|copilot|openhands',
    );
    expect(USAGE).toContain('qualor hook init --agent claude|codex|copilot|openhands');
  });

  it('rejects missing or unknown --agent, invalid subcommands, and positionals', () => {
    for (const argv of [
      ['hook'],
      ['hook', 'remove'],
      ['hook', 'init'],
      ['hook', 'init', '--agent', 'cursor'],
      ['hook', 'init', '--agent', 'claude', 'extra'],
      ['hook', 'init', '--agent', 'claude', '--dir', ''],
      ['hook', 'init', '--agent', 'claude', '--base', ''],
      ['hook', 'init', '--agent', 'claude', '--bogus'],
    ]) {
      const err = usageError(argv);
      expect(err.exitCode, argv.join(' ')).toBe(EXIT.USAGE);
      expect(err.message, argv.join(' ')).not.toContain('unknown command');
    }
    expect(parseCommandLine(['hook', 'init', '--help'])).toEqual({ name: 'help' });
  });
});
