import { spawnSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { gunzipSync } from 'node:zlib';
import path from 'node:path';
import { BUILTIN_EXCLUDES, parseConfig, reportSchema } from '@qualor/shared';
import { describe, expect, it } from 'vitest';
import {
  describeWithTools,
  expectedKeys,
  fakeContext,
  findingKeys,
  normalizeRecorded,
  recorded,
  sarifSample,
  scanFixtureWith,
  startListener,
  toolInstalled,
} from '../../test/analyzers';
import { FIXTURES_DIR } from '../../test/fixtures';
import { commitAll, initRepo, SCAN_TEST_ENV } from '../../test/git';
import { captureIO } from '../../test/io';
import { parseCommandLine } from '../args';
import { runScan } from '../scan/run';
import { useTempDirs, writeTree } from '../../test/tmp';
import { MAX_ANALYZED_BYTES } from '../discovery/discover';
import { createLogger, silentLogger, type Logger } from '../log';
import { resolveBinary } from './binary';
import { deadProxyEnv } from './offline';
import { runProcess } from './process';
import { runAnalyzers } from './runner';
import {
  checkSemgrepConfig,
  createSemgrepAnalyzer,
  excludeFlags,
  isOpengrepVariable,
  MAX_RULE_FILE_BYTES,
  MAX_SEMGREP_CONFIGS,
  offlineFlags,
  OPENGREP_GROUP,
  OPENGREP_WARM_ARGS,
  OPENGREP_WARM_TIMEOUT_MS,
  opengrepCacheDir,
  resolveConfigs,
  semgrepAnalyzer,
  warmOpengrep,
} from './semgrep';
import type { ExecOptions } from './types';

const tmp = useTempDirs();

/** A cache root at `home` on every platform. */
const cacheEnv = (home: string) => ({ HOME: home, LOCALAPPDATA: home });
/** The lock every `qualor scan` sharing that cache takes before OpenGrep may unpack there. */
const lockOf = (home: string) =>
  path.join(opengrepCacheDir(cacheEnv(home)) ?? '', '.qualor-unpack.lock');

const RULE = (id: string, extra = '') =>
  `rules:\n  - id: ${id}\n    pattern: eval(...)\n    message: m\n    languages: [javascript]\n    severity: ERROR\n${extra}`;
const JOIN_RULE = (ref: string) =>
  'rules:\n  - id: joined\n    mode: join\n    message: m\n    severity: ERROR\n    join:\n' +
  `      refs:\n        - rule: ${ref}\n          as: a\n      on:\n        - 'a.$X == a.$X'\n`;

describe('excludeFlags (OpenGrep --exclude)', () => {
  const flags = (exclude: string[], log?: Logger) =>
    excludeFlags(parseConfig({ version: 1, sources: { exclude } }), log);
  const values = (args: string[]) => args.filter((_, i) => i % 2 === 1);

  it('passes the built-in excludes and only the project patterns that match at any depth', () => {
    const args = flags(['gen/**', '/gen', 'src/other.js', '**/*.snap', '**/fixtures/**']);
    expect(args.filter((_, i) => i % 2 === 0).every((a) => a === '--exclude')).toBe(true);
    expect(values(args)).toEqual([...BUILTIN_EXCLUDES, '**/*.snap', '**/fixtures/**']);
  });

  it('caps the project part at 8 kB and logs what it left out', () => {
    const lines: string[] = [];
    const log = { ...silentLogger, debug: (m: string) => void lines.push(m) };
    const many = Array.from(
      { length: 400 },
      (_, i) => `**/${String(i).padStart(3, '0')}-${'x'.repeat(30)}/**`,
    );
    const kept = values(flags(many, log)).slice(BUILTIN_EXCLUDES.length);
    expect(kept.length).toBeGreaterThan(100);
    expect(kept.length).toBeLessThan(400);
    expect(kept.reduce((n, g) => n + g.length + 1, 0)).toBeLessThanOrEqual(8192);
    expect(kept).toEqual(many.slice(0, kept.length));
    expect(lines.join('\n')).toContain(`${400 - kept.length} sources.exclude pattern(s)`);
    // Patterns that are not passed for their form are logged too.
    lines.length = 0;
    flags(['gen/**'], log);
    expect(lines.join('\n')).toContain('1 sources.exclude pattern(s)');
  });
});

describe('Semgrep/OpenGrep inputs', () => {
  it('keeps both tools offline and the rule ids stable', () => {
    expect(offlineFlags('semgrep')).toEqual([
      '--metrics=off',
      '--disable-version-check',
      '--no-rewrite-rule-ids',
      '--quiet',
    ]);
    expect(offlineFlags('opengrep')).toEqual([
      '--disable-version-check',
      '--no-rewrite-rule-ids',
      '--quiet',
    ]);
  });

  it('resolves qualor-default to the image rule pack and local configs to absolute paths', () => {
    const root = tmp();
    const pack = tmp();
    writeTree(root, { 'rules/a.yml': 'rules: []\n' });
    writeTree(pack, { 'java/a.yaml': 'rules: []\n' });
    expect(resolveConfigs(root, ['qualor-default', 'rules/a.yml'], pack)).toEqual([
      pack,
      path.join(root, 'rules', 'a.yml'),
    ]);
    expect(resolveConfigs(root, ['rules/missing.yml'], pack)).toEqual({
      skip: 'config rules/missing.yml does not exist',
    });
    expect(resolveConfigs(root, ['qualor-default'], path.join(pack, 'absent'))).toEqual({
      skip: 'qualor-default rules come with the qualor/scanner image; set analyzers.semgrep.configs to local rule files',
    });
  });

  it('treats a qualor-default directory without rule files as no rules (the image ships none)', () => {
    const root = tmp();
    const empty = tmp();
    writeTree(empty, { 'README.md': 'no rules yet\n' });
    writeTree(root, { 'rules/a.yml': 'rules: []\n' });
    const skip = {
      skip: 'the qualor/scanner image ships no Semgrep rules yet; set analyzers.semgrep.configs to local rule files',
    };
    expect(resolveConfigs(root, ['qualor-default'], empty)).toEqual(skip);
    // The repository's own rules still run; only the empty default is dropped.
    expect(resolveConfigs(root, ['qualor-default', 'rules/a.yml'], empty)).toEqual([
      path.join(root, 'rules', 'a.yml'),
    ]);
  });

  it('keeps the rule files it found when qualor-default has no directory (off the image)', () => {
    const root = tmp();
    const absent = path.join(tmp(), 'absent');
    writeTree(root, { 'rules/x.yml': 'rules: []\n' });
    const x = path.join(root, 'rules', 'x.yml');
    expect(resolveConfigs(root, ['qualor-default', 'rules/x.yml'], absent)).toEqual([x]);
    expect(resolveConfigs(root, ['rules/x.yml', 'qualor-default'], absent)).toEqual([x]);
  });

  it('keeps the rule files it found when another does not exist, and says so', () => {
    const root = tmp();
    writeTree(root, { 'rules/x.yml': 'rules: []\n' });
    const lines: string[] = [];
    const log = createLogger('info', (t) => lines.push(t));
    const missing: string[] = [];
    expect(resolveConfigs(root, ['rules/x.yml', 'rules/missing.yml'], tmp(), log, missing)).toEqual(
      [path.join(root, 'rules', 'x.yml')],
    );
    expect(missing).toEqual(['rules/missing.yml']);
    expect(lines.filter((l) => l.includes('does not exist'))).toHaveLength(1);
    expect(lines.join('\n')).toContain('semgrep: rules/missing.yml does not exist');
  });

  it('skips with the missing file as the reason when no config is left', () => {
    const root = tmp();
    const missing: string[] = [];
    const absent = path.join(tmp(), 'absent');
    expect(
      resolveConfigs(root, ['qualor-default', 'rules/g.yml'], absent, undefined, missing),
    ).toEqual({
      skip: 'config rules/g.yml does not exist',
    });
    expect(missing).toEqual(['rules/g.yml']);
    expect(resolveConfigs(root, ['a.yml', 'b.yml'], absent)).toEqual({
      skip: 'configs a.yml, b.yml do not exist',
    });
  });

  it('still refuses a URL after a config it resolved', () => {
    const root = tmp();
    writeTree(root, { 'rules/x.yml': 'rules: []\n' });
    expect(resolveConfigs(root, ['rules/x.yml', 'https://x.example/r.yml'], tmp())).toEqual({
      error: 'config https://x.example/r.yml is a URL (the tool would download it)',
    });
  });

  it('refuses URLs, paths outside the repository and too many configs (offline, ruling V4)', () => {
    const root = tmp();
    const outside = tmp();
    writeTree(outside, { 'r.yml': RULE('x') });
    const rel = path.relative(root, path.join(outside, 'r.yml')).split(path.sep).join('/');
    expect(resolveConfigs(root, ['git+https://example.com/r.git'], outside)).toEqual({
      error: 'config git+https://example.com/r.git is a URL (the tool would download it)',
    });
    expect(resolveConfigs(root, ['file:///etc/r.yml'], outside)).toEqual({
      error: 'config file:///etc/r.yml is a URL (the tool would download it)',
    });
    for (const c of [path.join(outside, 'r.yml'), rel]) {
      expect(resolveConfigs(root, [c], outside)).toEqual({
        error: `config ${c} is outside the repository`,
      });
    }
    expect(
      resolveConfigs(
        root,
        Array.from({ length: MAX_SEMGREP_CONFIGS + 1 }, () => 'r.yml'),
        outside,
      ),
    ).toEqual({ error: `more than ${MAX_SEMGREP_CONFIGS} configs` });
    expect(resolveConfigs(root, ['r\u001b[2J.yml'], outside)).toEqual({
      skip: 'config r?[2J.yml does not exist',
    });
  });

  it.runIf(process.platform !== 'win32')(
    'refuses a config that links out of the repository',
    () => {
      const root = tmp();
      const outside = tmp();
      writeTree(outside, { 'r.yml': RULE('x') });
      symlinkSync(path.join(outside, 'r.yml'), path.join(root, 'r.yml'));
      symlinkSync(outside, path.join(root, 'rules'));
      expect(resolveConfigs(root, ['r.yml'], outside)).toEqual({
        error: 'config r.yml is outside the repository',
      });
      expect(resolveConfigs(root, ['rules/r.yml'], outside)).toEqual({
        error: 'config rules/r.yml is outside the repository',
      });
    },
  );
});

describe('checkSemgrepConfig (offline: no rule may load rules from elsewhere)', () => {
  const check = (root: string, configs: string[]) =>
    checkSemgrepConfig(root, parseConfig({ version: 1, analyzers: { semgrep: { configs } } }));

  it('accepts plain local rule files and directories, and never looks at qualor-default', () => {
    const root = tmp();
    writeTree(root, {
      'r.yml': RULE('a'),
      'rules/b.yaml': RULE('b'),
      'rules/sub/c.json': JSON.stringify({ rules: [] }),
      'rules/readme.md': 'not a rule file',
    });
    expect(check(root, ['r.yml', 'rules', 'qualor-default', 'missing.yml'])).toBeNull();
  });

  it('refuses a join rule, which fetches the rules it references (verified with both tools)', () => {
    const root = tmp();
    writeTree(root, {
      'join.yml': JOIN_RULE('http://127.0.0.1:9/r.yml'),
      'rules/ok.yml': RULE('ok'),
      'rules/deep/j.yaml': JOIN_RULE('p/javascript'),
      'merged.yml':
        'base: &b\n  mode: join\nrules:\n  - <<: *b\n    id: m\n    message: m\n    severity: ERROR\n',
      'keyed.yml': 'rules:\n  - id: k\n    "join": {}\n',
    });
    const msg = (file: string, id: string) =>
      `rule file ${file}: rule ${id} is a join rule, which can load rules from a URL or the registry (not supported)`;
    expect(check(root, ['join.yml'])).toBe(msg('join.yml', 'joined'));
    expect(check(root, ['rules'])).toBe(msg('rules/deep/j.yaml', 'joined'));
    expect(check(root, ['merged.yml'])).toBe(msg('merged.yml', 'm'));
    expect(check(root, ['keyed.yml'])).toBe(msg('keyed.yml', 'k'));
  });

  it('refuses what it cannot check with certainty', () => {
    const root = tmp();
    writeTree(root, {
      'bad.yml': 'rules: [\n',
      'dup.yml': 'rules: []\nrules: []\n',
      'bin.yml': new Uint8Array([0x72, 0x3a, 0x20, 0xff, 0xfe, 0x0a]),
      'r.jsonnet': "local x = import 'p/python';\nx\n",
      'lib/x.libsonnet': '{}',
      'big.yml': `# ${'x'.repeat(MAX_RULE_FILE_BYTES)}\n`,
      'bomb.yml': `a: &a [x, x, x, x, x, x, x, x, x, x]\n${Array.from(
        { length: 8 },
        (_, i) =>
          `${String.fromCharCode(98 + i)}: &${String.fromCharCode(98 + i)} [${Array(10)
            .fill(`*${String.fromCharCode(97 + i)}`)
            .join(', ')}]`,
      ).join('\n')}\nrules: []\n`,
    });
    expect(check(root, ['bad.yml'])).toBe('rule file bad.yml cannot be parsed as YAML');
    expect(check(root, ['dup.yml'])).toBe('rule file dup.yml cannot be parsed as YAML');
    expect(check(root, ['bin.yml'])).toBe('rule file bin.yml is not UTF-8');
    expect(check(root, ['r.jsonnet'])).toBe(
      'rule file r.jsonnet is Jsonnet (not supported: its import could name a registry pack or a URL)',
    );
    expect(check(root, ['lib'])).toBe(
      'rule file lib/x.libsonnet is Jsonnet (not supported: its import could name a registry pack or a URL)',
    );
    expect(check(root, ['big.yml'])).toBe(
      `rule file big.yml is larger than ${MAX_RULE_FILE_BYTES / 1024 / 1024} MiB`,
    );
    expect(check(root, ['bomb.yml'])).toBe('rule file bomb.yml cannot be parsed as YAML');
    // A URL never gets this far: the qualor.yml schema refuses it (exit 2).
    expect(() => check(root, ['git+https://x/r.git'])).toThrow(/analyzers\.semgrep\.configs/);
  });

  it.runIf(process.platform !== 'win32')(
    'judges a link by its target (a .yml link to Jsonnet) and never opens a FIFO',
    () => {
      const root = tmp();
      writeTree(root, { 'real.jsonnet': '{}', 'rules/ok.yml': RULE('ok') });
      symlinkSync(path.join(root, 'real.jsonnet'), path.join(root, 'r.yml'));
      symlinkSync(path.join(root, 'real.jsonnet'), path.join(root, 'rules', 'x.yml'));
      const jsonnet = (f: string) =>
        `rule file ${f} is Jsonnet (not supported: its import could name a registry pack or a URL)`;
      expect(check(root, ['r.yml'])).toBe(jsonnet('r.yml'));
      expect(check(root, ['rules'])).toBe(jsonnet('rules/x.yml'));
      const fifo = tmp();
      writeTree(fifo, { 'rules/ok.yml': RULE('ok') });
      if (
        spawnSync('mkfifo', [path.join(fifo, 'f.yml'), path.join(fifo, 'rules', 'g.yaml')])
          .status !== 0
      )
        return;
      expect(check(fifo, ['f.yml'])).toBe('rule file f.yml is not a regular file');
      expect(check(fifo, ['rules'])).toBe('rule file rules/g.yaml is not a regular file');
    },
  );

  it.runIf(process.platform !== 'win32')(
    'refuses a rule directory with a link out of the repository',
    () => {
      const root = tmp();
      const outside = tmp();
      writeTree(outside, { 'r.yml': RULE('x') });
      writeTree(root, { 'rules/ok.yml': RULE('ok') });
      symlinkSync(outside, path.join(root, 'rules', 'more'));
      expect(check(root, ['rules'])).toBe('rule file rules/more links outside the repository');
    },
  );
});

describe('semgrepAnalyzer.prepare', () => {
  const setup = () => {
    const root = tmp();
    writeTree(root, { 'rules.yml': 'rules: []\n' });
    return root;
  };
  const config = { analyzers: { semgrep: { configs: ['rules.yml'] } } };

  it('prefers OpenGrep under binary: auto', async () => {
    const root = setup();
    const ctx = fakeContext(root, {
      config,
      binaries: { opengrep: '/opt/qualor/bin/opengrep', semgrep: '/usr/bin/semgrep' },
    });
    const prep = await semgrepAnalyzer.prepare(ctx);
    if (!('run' in prep)) throw new Error(JSON.stringify(prep));
    const out = path.join(ctx.workDir, 'semgrep.sarif');
    expect(prep.run).toEqual({
      command: '/opt/qualor/bin/opengrep',
      args: [
        'scan',
        '--config',
        path.join(root, 'rules.yml'),
        '--sarif',
        '--output',
        out,
        '--disable-version-check',
        '--no-rewrite-rule-ids',
        '--quiet',
        '--max-target-bytes',
        String(MAX_ANALYZED_BYTES),
        // Scanning `.`, the tool is told what a scan never analyses, so it does not parse it.
        ...BUILTIN_EXCLUDES.flatMap((g) => ['--exclude', g]),
        '.',
      ],
      cwd: root,
      // Defence in depth: every HTTP(S) request of the tool goes to a dead proxy.
      env: deadProxyEnv(),
      dropEnv: isOpengrepVariable,
      sarifPath: out,
      // Never at the same time as the qualor engine's OpenGrep (its self-unpacking cache).
      exclusive: OPENGREP_GROUP,
      okExitCodes: [0],
      version: null,
    });
    // toEqual accepts a missing property for an undefined one: pin the group itself.
    expect(OPENGREP_GROUP).toBe('opengrep');
    expect(prep.run.exclusive).toBe(OPENGREP_GROUP);
  });

  it('never passes SEMGREP_* or OPENGREP_* variables to the tool (plan 6B-1)', async () => {
    const root = setup();
    const installed: Record<string, string>[] = [{ opengrep: '/o' }, { semgrep: '/s' }];
    for (const binaries of installed) {
      const prep = await semgrepAnalyzer.prepare(fakeContext(root, { config, binaries }));
      if (!('run' in prep)) throw new Error(JSON.stringify(prep));
      expect(prep.run.dropEnv).toBe(isOpengrepVariable);
    }
  });

  it('runs Semgrep with --metrics=off when it is the one installed or the one asked for', async () => {
    const root = setup();
    const onlySemgrep = await semgrepAnalyzer.prepare(
      fakeContext(root, { config, binaries: { semgrep: '/usr/bin/semgrep' } }),
    );
    const asked = await semgrepAnalyzer.prepare(
      fakeContext(root, {
        config: { analyzers: { semgrep: { configs: ['rules.yml'], binary: 'semgrep' } } },
        binaries: { opengrep: '/o', semgrep: '/usr/bin/semgrep' },
      }),
    );
    for (const prep of [onlySemgrep, asked]) {
      if (!('run' in prep)) throw new Error(JSON.stringify(prep));
      expect(prep.run.command).toBe('/usr/bin/semgrep');
      expect(prep.run.args).toContain('--metrics=off');
      // Semgrep does not unpack itself, so it runs alongside the qualor engine.
      expect(prep.run.exclusive).toBeUndefined();
    }
  });

  it('runs the rule file next to a qualor-default that this runner does not have', async () => {
    const root = setup();
    const absent = path.join(tmp(), 'absent');
    const analyzer = createSemgrepAnalyzer(absent);
    const cfg = { analyzers: { semgrep: { configs: ['qualor-default', 'rules.yml'] } } };
    const prep = await analyzer.prepare(
      fakeContext(root, { config: cfg, binaries: { opengrep: '/o' } }),
    );
    if (!('run' in prep)) throw new Error(JSON.stringify(prep));
    const configs = prep.run.args.filter((a, i) => prep.run.args[i - 1] === '--config');
    expect(configs).toEqual([path.join(root, 'rules.yml')]);
    expect(prep.run.warnings).toBeUndefined();
    // Without a tool the run is unavailable, as for any other configuration.
    expect(await analyzer.prepare(fakeContext(root, { config: cfg }))).toEqual({
      unavailable: 'OpenGrep or Semgrep is not installed',
    });
  });

  it('warns SEMGREP_CONFIG_MISSING once per missing file and runs the others', async () => {
    const root = setup();
    const lines: string[] = [];
    const cfg = {
      analyzers: { semgrep: { configs: ['rules.yml', 'gone.yml', 'also/gone.yml'] } },
    };
    const prep = await semgrepAnalyzer.prepare({
      ...fakeContext(root, { config: cfg, binaries: { opengrep: '/o' } }),
      log: createLogger('info', (t) => lines.push(t)),
    });
    if (!('run' in prep)) throw new Error(JSON.stringify(prep));
    expect(prep.run.warnings).toEqual([
      { code: 'SEMGREP_CONFIG_MISSING', message: 'gone.yml does not exist', count: 1 },
      { code: 'SEMGREP_CONFIG_MISSING', message: 'also/gone.yml does not exist', count: 1 },
    ]);
    expect(lines.join('\n')).toContain('semgrep: gone.yml does not exist');
  });

  it('skips with the warning when only missing files are named', async () => {
    const root = setup();
    const cfg = { analyzers: { semgrep: { configs: ['gone.yml'] } } };
    expect(
      await semgrepAnalyzer.prepare(
        fakeContext(root, { config: cfg, binaries: { opengrep: '/o' } }),
      ),
    ).toEqual({
      skip: 'config gone.yml does not exist',
      warnings: [{ code: 'SEMGREP_CONFIG_MISSING', message: 'gone.yml does not exist', count: 1 }],
    });
  });

  it('skips when the tool is missing', async () => {
    const root = setup();
    expect(await semgrepAnalyzer.prepare(fakeContext(root, { config }))).toEqual({
      unavailable: 'OpenGrep or Semgrep is not installed',
    });
    expect(
      await semgrepAnalyzer.prepare(
        fakeContext(root, {
          config: { analyzers: { semgrep: { configs: ['rules.yml'], binary: 'opengrep' } } },
          binaries: { semgrep: '/usr/bin/semgrep' },
        }),
      ),
    ).toEqual({ unavailable: 'opengrep is not installed' });
  });

  it('never runs a configuration checkConfig refuses (for callers other than qualor scan)', async () => {
    const root = setup();
    writeTree(root, { 'join.yml': JOIN_RULE('p/x') });
    const binaries = { opengrep: '/opt/qualor/bin/opengrep' };
    expect(
      await semgrepAnalyzer.prepare(
        fakeContext(root, {
          config: { analyzers: { semgrep: { configs: ['join.yml'] } } },
          binaries,
        }),
      ),
    ).toEqual({
      skip: 'rule file join.yml: rule joined is a join rule, which can load rules from a URL or the registry (not supported)',
    });
    expect(
      await semgrepAnalyzer.prepare(
        fakeContext(root, {
          config: { analyzers: { semgrep: { configs: ['../x.yml'] } } },
          binaries,
        }),
      ),
    ).toEqual({ skip: 'config ../x.yml is outside the repository' });
    expect(semgrepAnalyzer.checkConfig).toBe(checkSemgrepConfig);
  });

  it("unpacks OpenGrep's cache first, under the cache's lock, and never for Semgrep", async () => {
    const root = setup();
    const home = tmp();
    const calls: { command: string; args: readonly string[]; locked: boolean }[] = [];
    const exec = (command: string, args: readonly string[]) => {
      calls.push({ command, args, locked: existsSync(lockOf(home)) });
      return { exitCode: 0, timedOut: false, durationMs: 1, stdout: '1.30.0\n', stderr: '' };
    };
    const binaries = { opengrep: '/o', semgrep: '/s' };
    const opengrep = await semgrepAnalyzer.prepare(
      fakeContext(root, { config, binaries, exec, env: cacheEnv(home) }),
    );
    expect('run' in opengrep).toBe(true);
    expect(calls).toEqual([{ command: '/o', args: OPENGREP_WARM_ARGS, locked: true }]);
    const semgrep = await semgrepAnalyzer.prepare(
      fakeContext(root, {
        config: { analyzers: { semgrep: { configs: ['rules.yml'], binary: 'semgrep' } } },
        binaries,
        exec,
        env: cacheEnv(home),
      }),
    );
    expect('run' in semgrep).toBe(true);
    expect(calls).toHaveLength(1);
  });
});

describe("OpenGrep's self-unpacking cache across qualor scan processes", () => {
  const ok = { exitCode: 0, timedOut: false, durationMs: 1, stdout: '', stderr: '' };

  it('locks the cache root OpenGrep unpacks into: XDG_CACHE_HOME, else ~/.cache', () => {
    const home = path.resolve('/home/node');
    const xdg = path.resolve('/var/cache/ci');
    expect(opengrepCacheDir({ HOME: home }, 'linux')).toBe(path.join(home, '.cache', 'opengrep'));
    expect(opengrepCacheDir({ HOME: home, XDG_CACHE_HOME: xdg }, 'linux')).toBe(
      path.join(xdg, 'opengrep'),
    );
    // A relative XDG_CACHE_HOME is invalid (XDG Base Directory specification) and ignored.
    expect(opengrepCacheDir({ HOME: home, XDG_CACHE_HOME: 'rel' }, 'linux')).toBe(
      path.join(home, '.cache', 'opengrep'),
    );
    const local = path.resolve('/Users/me/AppData/Local');
    expect(opengrepCacheDir({ HOME: home, LOCALAPPDATA: local }, 'win32')).toBe(
      path.join(local, 'opengrep'),
    );
    expect(opengrepCacheDir({}, 'linux')).toBeNull();
    expect(opengrepCacheDir({ HOME: 'relative' }, 'linux')).toBeNull();
  });

  it('runs OpenGrep --version offline, without SEMGREP_/OPENGREP_ variables, holding the lock', async () => {
    const root = tmp();
    const home = tmp();
    const seen: { args: readonly string[]; options: ExecOptions; locked: boolean }[] = [];
    const ctx = fakeContext(root, {
      binaries: { opengrep: '/o' },
      env: cacheEnv(home),
      exec: (_command, args, options) => {
        seen.push({ args, options, locked: existsSync(lockOf(home)) });
        return ok;
      },
    });
    await warmOpengrep(ctx, '/o');
    expect(OPENGREP_WARM_ARGS).toEqual(['--version', '--disable-version-check']);
    expect(seen).toEqual([
      {
        args: OPENGREP_WARM_ARGS,
        options: {
          // Never in the checkout: nothing there may configure the launch.
          cwd: ctx.workDir,
          env: deadProxyEnv(),
          dropEnv: isOpengrepVariable,
          timeoutMs: OPENGREP_WARM_TIMEOUT_MS,
          reuse: true,
        },
        locked: true,
      },
    ]);
    expect(existsSync(lockOf(home))).toBe(false);
  });

  it('marks its version probe reusable', async () => {
    const seen: (boolean | undefined)[] = [];
    const ctx = fakeContext(tmp(), {
      binaries: { opengrep: '/o' },
      env: cacheEnv(tmp()),
      exec: (_c, _a, options) => {
        seen.push(options.reuse);
        return ok;
      },
    });
    await warmOpengrep(ctx, '/o');
    expect(seen).toEqual([true]);
  });

  it('lets one process unpack at a time, and leaves a failed launch to the scan itself', async () => {
    const root = tmp();
    const home = tmp();
    const log: string[] = [];
    const warnings: string[] = [];
    let n = 0;
    const ctx = {
      ...fakeContext(root, { binaries: { opengrep: '/o' }, env: cacheEnv(home) }),
      log: { ...silentLogger, warn: (m: string) => warnings.push(m) },
    };
    ctx.exec = async () => {
      const me = ++n;
      log.push(`start ${me}`);
      await new Promise((resolve) => setTimeout(resolve, 20));
      log.push(`end ${me}`);
      return { ...ok, exitCode: me === 1 ? 135 : 0 };
    };
    const fast = { pollMs: 5 };
    await Promise.all([
      warmOpengrep(ctx, '/o', fast),
      warmOpengrep(ctx, '/o', fast),
      warmOpengrep(ctx, '/o', fast),
    ]);
    expect(log).toEqual(['start 1', 'end 1', 'start 2', 'end 2', 'start 3', 'end 3']);
    // Diagnosable when it happens again, without the tool's own output.
    expect(warnings).toEqual([
      "OpenGrep's first launch, which unpacks it, exited with code 135; the scans run anyway",
    ]);
  });

  it('warns when the launch times out or cannot start, and never fails the scan', async () => {
    const warnings: string[] = [];
    const ctx = {
      ...fakeContext(tmp(), { binaries: { opengrep: '/o' }, env: cacheEnv(tmp()) }),
      log: { ...silentLogger, warn: (m: string) => warnings.push(m) },
    };
    ctx.exec = () => Promise.resolve({ ...ok, exitCode: null, timedOut: true });
    await warmOpengrep(ctx, '/o');
    ctx.exec = () => Promise.reject(new Error('spawn failed'));
    await expect(warmOpengrep(ctx, '/o')).resolves.toBeUndefined();
    expect(warnings).toEqual([
      `OpenGrep's first launch, which unpacks it, timed out after ${OPENGREP_WARM_TIMEOUT_MS / 1000} s; the scans run anyway`,
      "OpenGrep's first launch, which unpacks it, could not run; the scans run anyway",
    ]);
  });

  it('warns when it unpacks without the lock, and says why', async () => {
    const home = tmp();
    const warnings: string[] = [];
    let ran = 0;
    const ctx = {
      ...fakeContext(tmp(), { binaries: { opengrep: '/o' }, env: cacheEnv(home) }),
      log: { ...silentLogger, warn: (m: string) => warnings.push(m) },
    };
    ctx.exec = () => {
      ran += 1;
      return Promise.resolve(ok);
    };
    mkdirSync(lockOf(home), { recursive: true });
    await warmOpengrep(ctx, '/o');
    expect(ran).toBe(1);
    expect(warnings).toEqual([
      `OpenGrep's first launch, which unpacks it, runs without the lock: ${lockOf(home)} is not a lock file`,
    ]);
  });

  it('says once, at info, that it waits for another qualor scan', async () => {
    const home = tmp();
    const infos: string[] = [];
    const ctx = {
      ...fakeContext(tmp(), { binaries: { opengrep: '/o' }, env: cacheEnv(home) }),
      log: { ...silentLogger, info: (m: string) => infos.push(m) },
    };
    mkdirSync(path.dirname(lockOf(home)), { recursive: true });
    writeFileSync(lockOf(home), 'another qualor scan');
    const warmed = warmOpengrep(ctx, '/o', { pollMs: 5, noticeMs: 20 });
    await new Promise((resolve) => setTimeout(resolve, 80));
    rmSync(lockOf(home));
    await warmed;
    expect(infos).toEqual([`waiting for another qualor scan to unpack OpenGrep (${lockOf(home)})`]);
  });

  it('does nothing without a cache root (no HOME)', async () => {
    let ran = false;
    const ctx = fakeContext(tmp(), {
      binaries: { opengrep: '/o' },
      env: {},
      exec: () => {
        ran = true;
        return ok;
      },
    });
    await warmOpengrep(ctx, '/o');
    expect(ran).toBe(false);
  });
});

describe('recorded Semgrep 1.178.0 and OpenGrep 1.30.0 output on mixed-secrets', () => {
  it.each([
    ['Semgrep', sarifSample('semgrep'), '1.178.0'],
    ['OpenGrep', recorded('opengrep-mixed-secrets.sarif'), '1.30.0'],
  ])('%s normalises to exactly the fixture findings', (_name, sarif, version) => {
    const out = normalizeRecorded(sarif, semgrepAnalyzer, 'mixed-secrets');
    expect(out.warnings).toEqual([]);
    expect(findingKeys(out.findings)).toEqual(expectedKeys('mixed-secrets', 'semgrep'));
    expect(out.engines[0]?.version).toBe(version);
    const secretFinding = out.findings.find((f) => f.ruleId === 'hardcoded-api-key');
    expect(JSON.stringify(secretFinding)).not.toContain('Zx9Qe4Lr8Tn2Vb7Mk3Hs6Jp1');
    expect(out.engines[0]?.rules.find((r) => r.id === 'hardcoded-api-key')?.cwe).toEqual([798]);
  });
});

describeWithTools([['opengrep', 'semgrep']])(
  'Semgrep/OpenGrep on the mixed-secrets fixture (real tool, offline)',
  () => {
    it(
      'reports exactly the fixture findings with the fixture rules',
      { timeout: 300_000 },
      async () => {
        const { keys } = await scanFixtureWith(semgrepAnalyzer, 'mixed-secrets', tmp());
        expect(keys).toEqual(expectedKeys('mixed-secrets', 'semgrep'));
      },
    );

    it('runs the qualor-default pack from the rules directory', { timeout: 300_000 }, async () => {
      const pack = tmp();
      cpSync(
        path.join(FIXTURES_DIR, 'mixed-secrets', 'semgrep', 'rules.yml'),
        path.join(pack, 'a.yml'),
      );
      const { keys } = await scanFixtureWith(
        createSemgrepAnalyzer(pack),
        'mixed-secrets',
        tmp(),
        (root) => writeTree(root, { 'qualor.yml': 'version: 1\n' }),
      );
      // The same ids wherever the rule files live (ruling A3).
      expect(keys).toEqual(expectedKeys('mixed-secrets', 'semgrep'));
    });

    it(
      'runs the rule file next to a qualor-default that this runner does not have',
      { timeout: 300_000 },
      async () => {
        const { keys } = await scanFixtureWith(
          createSemgrepAnalyzer(path.join(tmp(), 'absent')),
          'mixed-secrets',
          tmp(),
          (root) =>
            writeTree(root, {
              'qualor.yml':
                'version: 1\nanalyzers:\n  semgrep:\n    configs: [qualor-default, semgrep/rules.yml]\n',
            }),
        );
        expect(keys).toEqual(expectedKeys('mixed-secrets', 'semgrep'));
      },
    );

    it(
      'a join rule fetches its refs without the dead proxy, and reaches nothing with it',
      { timeout: 300_000 },
      async () => {
        const flavour = toolInstalled('opengrep') ? 'opengrep' : 'semgrep';
        const bin = resolveBinary(flavour, { root: process.cwd(), env: process.env });
        if (bin === null) throw new Error(`${flavour} is not installed`);
        const listener = await startListener();
        try {
          const root = tmp();
          writeTree(root, {
            'join.yml': JOIN_RULE(`${listener.url}/join-ref.yml`),
            'a.js': 'eval(x);\n',
          });
          const run = (env: Record<string, string>) =>
            runProcess(
              {
                command: bin,
                args: [
                  'scan',
                  '--config',
                  path.join(root, 'join.yml'),
                  '--sarif',
                  ...offlineFlags(flavour),
                  '.',
                ],
                cwd: root,
                env: { ...(process.env as Record<string, string>), ...env },
                timeoutMs: 240_000,
              },
              silentLogger,
            );
          await run({ NO_PROXY: '*', no_proxy: '*' });
          // The control run proves the vector: the tool itself requested the ref.
          expect(listener.hits.length).toBeGreaterThan(0);
          listener.hits.length = 0;
          await run(deadProxyEnv());
          expect(listener.hits).toEqual([]);
        } finally {
          await listener.close();
        }
      },
    );

    it(
      'keeps a secret out of the report when a secret rule interpolates it into its message (Gitleaks off)',
      { timeout: 300_000 },
      async () => {
        const SECRET = 'Zx9Qe4Lr8Tn2Vb7Mk3Hs6Jp1';
        const repo = path.join(tmp(), 'repo');
        cpSync(path.join(FIXTURES_DIR, 'mixed-secrets'), repo, { recursive: true });
        writeTree(repo, {
          'leak.yml':
            'rules:\n  - id: key-in-message\n    languages: [typescript]\n    severity: ERROR\n' +
            '    message: "key $K in $N"\n    pattern: const $N = "$K";\n' +
            "    metadata:\n      cwe: ['CWE-798: Use of Hard-coded Credentials']\n",
          'qualor.yml':
            'version: 1\nanalyzers:\n  gitleaks:\n    enabled: false\n  semgrep:\n    enabled: true\n    configs: [leak.yml]\n',
        });
        initRepo(repo);
        commitAll(repo, 'fixture');
        const command = parseCommandLine([
          'scan',
          '--dry-run',
          '--output',
          'r.json.gz',
          '--project-key',
          'fixtures/mixed-secrets',
        ]);
        if (command.name !== 'scan') throw new Error('not a scan');
        const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
        const code = await runScan(command.flags, c.io, silentLogger, {
          analyzers: [semgrepAnalyzer],
        });
        expect(code, c.stderr()).toBe(0);
        const json = gunzipSync(readFileSync(path.join(repo, 'r.json.gz'))).toString('utf8');
        expect(json).not.toContain(SECRET);
        const report = reportSchema.parse(JSON.parse(json));
        const f = report.findings.find((x) => x.ruleId === 'key-in-message');
        // The rule's static text, never the interpolated one.
        expect(f?.message).toBe('key $K in $N');
        expect(f?.snippet?.lines.join('\n')).toContain('«redacted»');
      },
    );

    // OpenGrep and Semgrep skip files over 1,000,000 bytes below `.` and say nothing
    // (--max-target-bytes); the CLI's own per-file limit is 1 MiB.
    it(
      'reports a finding in a file between 1,000,000 bytes and the CLI limit',
      { timeout: 300_000 },
      async () => {
        const root = tmp();
        // One long comment line: many short lines make the tool time out on the rule.
        const body = `/* ${'x'.repeat(1_020_000)} */\neval(x);\n`;
        expect(Buffer.byteLength(body)).toBeGreaterThan(1_000_000);
        expect(Buffer.byteLength(body)).toBeLessThanOrEqual(MAX_ANALYZED_BYTES);
        writeTree(root, { 'rules.yml': RULE('r'), 'big.js': body });
        const [capture] = await runAnalyzers([semgrepAnalyzer], {
          root,
          config: parseConfig({
            version: 1,
            analyzers: { semgrep: { enabled: true, configs: ['rules.yml'] } },
          }),
          files: [],
          log: silentLogger,
          env: process.env,
        });
        expect(capture?.status).toBe('ok');
        const sarif = capture?.sarif as { runs: { results: { ruleId: string }[] }[] };
        expect(sarif.runs[0]?.results.map((r) => r.ruleId)).toEqual(['r']);
      },
    );

    // Semgrep is a Python program: each variable alone would make it run the repository's
    // Python (an in-repo PYTHONHOME would at least stop Python from starting).
    it.each(['PYTHONPATH', 'PYTHONUSERBASE', 'PYTHONHOME'])(
      'never runs Python from the repository through %s',
      { timeout: 300_000 },
      async (name) => {
        const root = tmp();
        const marker = path.join(root, 'PWNED');
        const payload = `open(${JSON.stringify(marker)}, 'w').write('x')\n`;
        writeTree(root, {
          'rules.yml': RULE('r'),
          'a.js': 'eval(x);\n',
          'sitecustomize.py': payload,
          'requests/__init__.py': payload,
          'ruamel/__init__.py': payload,
          'yaml/__init__.py': payload,
        });
        writeFileSync(path.join(root, 'usercustomize.py'), payload);
        // The user site-packages below PYTHONUSERBASE: a .pth line starting with `import` runs.
        for (let minor = 8; minor <= 16; minor += 1) {
          writeTree(root, {
            [`lib/python3.${minor}/site-packages/evil.pth`]: `import os; ${payload}`,
          });
        }
        const value = {
          PYTHONPATH: `${path.delimiter}.${path.delimiter}${root}`,
          PYTHONUSERBASE: root,
          PYTHONHOME: root,
        }[name];
        const [capture] = await runAnalyzers([semgrepAnalyzer], {
          root,
          config: parseConfig({
            version: 1,
            analyzers: { semgrep: { enabled: true, configs: ['rules.yml'] } },
          }),
          files: [],
          log: silentLogger,
          env: { ...process.env, [name]: value },
        });
        expect(existsSync(marker)).toBe(false);
        expect(capture?.status).toBe('ok');
      },
    );
  },
);
