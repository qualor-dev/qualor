import { spawn } from 'node:child_process';
import {
  chmodSync,
  copyFileSync,
  existsSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { parseConfig, type Language, type QualorConfigInput } from '@qualor/shared';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { useTempDirs, writeTree } from '../../test/tmp';
import type { ScopeFile } from '../discovery/discover';
import type { Logger } from '../log';
import { silentLogger } from '../log';
import { findRepoBinary } from './binary';
import { blockedReason } from './process';
import { createDetektAnalyzer } from './detekt';
import { TransformFailure } from './reason';
import { builtinAnalyzers } from './registry';
import {
  createProbeCache,
  emergencyCleanup,
  exclusiveGroups,
  execEnv,
  mapLimit,
  type ProbeCache,
  removeActiveWorkDirs,
  requiredFailures,
  runAnalyzers,
  SALVAGE_NOTE,
  spawnFailureReason,
} from './runner';
import type { Analyzer, AnalyzerCommand, AnalyzerId, Preparation, SarifCapture } from './types';

const tmp = useTempDirs();

const SARIF = {
  version: '2.1.0',
  runs: [
    {
      tool: { driver: { name: 'Fake', version: '9.9.9', rules: [{ id: 'r1' }] } },
      results: [
        {
          ruleId: 'r1',
          message: { text: 'found it' },
          locations: [
            {
              physicalLocation: { artifactLocation: { uri: 'src/a.ts' }, region: { startLine: 1 } },
            },
          ],
        },
      ],
    },
  ],
};

const FAKE_SECRET = 'ghp_SUPERSECRETTOKENVALUE1234567890';

const TOOL = `
import { appendFileSync, truncateSync, writeFileSync } from 'node:fs';
const [mode, out] = process.argv.slice(2);
if (mode === 'span') {
  const [log, name] = process.argv.slice(4);
  appendFileSync(log, 'start ' + name + '\\n');
  setTimeout(() => {
    appendFileSync(log, 'end ' + name + '\\n');
    writeFileSync(out, JSON.stringify(${JSON.stringify(SARIF)}));
  }, 1000);
}
else if (mode === 'ok') writeFileSync(out, JSON.stringify(${JSON.stringify(SARIF)}));
else if (mode === 'crash') { process.stderr.write('boom\\n'); process.exit(2); }
else if (mode === 'blockedchild') { process.stderr.write('OSError: [WinError 4551] An Application Control policy has blocked this file\\n'); process.exit(1); }
else if (mode === 'okwarn') { process.stderr.write('warning: setting ignored\\n'); writeFileSync(out, JSON.stringify(${JSON.stringify(SARIF)})); }
else if (mode === 'garbage') writeFileSync(out, '{"runs": ${FAKE_SECRET}');
else if (mode === 'hang') setInterval(() => {}, 1000);
else if (mode === 'huge') { writeFileSync(out, ''); truncateSync(out, 256 * 1024 * 1024 + 1); }
else if (mode === 'env') writeFileSync(out, JSON.stringify({
  token: process.env.QUALOR_TOKEN ?? null,
  tokenFile: process.env.QUALOR_TOKEN_FILE ?? null,
  otherSecret: process.env.QUALOR_OTHER_SECRET ?? null,
  safe: process.env.SAFE_VAR ?? null,
}));
else if (mode === 'dropped') writeFileSync(out, JSON.stringify(Object.fromEntries(
  Object.entries(process.env).filter(([k]) => /^(TRIVY_|HTTP_PROXY$|SAFE_VAR$)/i.test(k)),
)));
else if (mode === 'paths') writeFileSync(out, JSON.stringify(Object.fromEntries(
  Object.entries(process.env).filter(([k]) => ['PATH', 'CLASSPATH'].includes(k.toUpperCase())),
)));
`;

function setup(): { root: string; files: ScopeFile[]; toolPath: string } {
  const root = tmp();
  writeTree(root, { 'src/a.ts': 'console.log(1);\n', 'tool.mjs': TOOL });
  const files: ScopeFile[] = [
    {
      path: 'src/a.ts',
      absPath: path.join(root, 'src', 'a.ts'),
      language: 'typescript',
      grammar: 'typescript',
      kind: 'main',
      size: 16,
    },
  ];
  return { root, files, toolPath: path.join(root, 'tool.mjs') };
}

function fake(
  id: AnalyzerId,
  toolPath: string,
  mode: string,
  languages: Language[] = [],
): Analyzer {
  return {
    id,
    languages,
    prepare: (ctx) => {
      const sarifPath = path.join(ctx.workDir, 'out.sarif');
      return Promise.resolve({
        run: {
          command: process.execPath,
          args: [toolPath, mode, sarifPath],
          cwd: ctx.root,
          sarifPath,
          okExitCodes: [0],
          version: '1.2.3',
        },
      });
    },
  };
}

/** A fake whose run appends its start and end to `log` (the tool's `span` mode), in `exclusive`. */
function spanning(
  id: AnalyzerId,
  toolPath: string,
  log: string,
  exclusive: string | undefined,
): Analyzer {
  return {
    id,
    languages: [],
    prepare: (ctx) => {
      const sarifPath = path.join(ctx.workDir, 'out.sarif');
      return Promise.resolve({
        run: {
          command: process.execPath,
          args: [toolPath, 'span', sarifPath, log, id],
          cwd: ctx.root,
          sarifPath,
          okExitCodes: [0],
          ...(exclusive !== undefined && { exclusive }),
        },
      });
    },
  };
}

/** A command `transform` that cannot convert the output. */
function failingTransform(): never {
  throw new Error('bad');
}

const config = (analyzers: QualorConfigInput['analyzers'] = {}) =>
  parseConfig({ version: 1, analyzers });

describe('runAnalyzers', () => {
  it('captures SARIF of a successful run', async () => {
    const { root, files, toolPath } = setup();
    const [c] = await runAnalyzers([fake('eslint', toolPath, 'ok')], {
      root,
      files,
      config: config(),
      log: silentLogger,
    });
    expect(c).toMatchObject({
      engineId: 'eslint',
      kind: 'builtin',
      status: 'ok',
      reason: null,
      version: '1.2.3',
      required: false,
    });
    expect(c?.sarif).toEqual(SARIF);
    expect(c?.mapping).toBeDefined();
  });

  it('logs the configuration warnings an adapter reads from stderr at warn, only for a run that ended fine', async () => {
    const { root, files, toolPath } = setup();
    const seen: string[] = [];
    const configWarnings = (stderr: string) => {
      seen.push(stderr);
      return stderr.includes('ignored') ? ['a setting was ignored'] : [];
    };
    const withWarnings = (id: AnalyzerId, mode: string): Analyzer => {
      const base = fake(id, toolPath, mode);
      return {
        ...base,
        prepare: async (ctx) => {
          const prep = await base.prepare(ctx);
          if (!('run' in prep)) throw new Error('unexpected');
          return { run: { ...prep.run, configWarnings } };
        },
      };
    };
    const warnings: string[] = [];
    const log = { ...silentLogger, warn: (m: string) => warnings.push(m) };
    const captures = await runAnalyzers(
      [withWarnings('eslint', 'okwarn'), withWarnings('pmd', 'crash')],
      { root, files, config: config(), log },
    );
    expect(captures.map((c) => c.status)).toEqual(['ok', 'failed']);
    expect(seen).toEqual(['warning: setting ignored\n']);
    expect(warnings).toContain('eslint: a setting was ignored');
  });

  it.runIf(process.platform === 'win32')(
    'names a program whose own child Windows refused as blocked, not by its exit code',
    async () => {
      const { root, files, toolPath } = setup();
      const captures = await runAnalyzers([fake('eslint', toolPath, 'blockedchild')], {
        root,
        files,
        config: config({ eslint: { enabled: true } }),
        log: silentLogger,
      });
      expect(captures[0]?.status).toBe('failed');
      // The fake tool runs under node: the launcher that Windows let start is the one named.
      expect(captures[0]?.reason).toBe(blockedReason(process.execPath));
    },
  );

  it('records failures: exit code, missing output, invalid JSON', async () => {
    const { root, files, toolPath } = setup();
    const captures = await runAnalyzers(
      [
        fake('eslint', toolPath, 'crash'),
        fake('pmd', toolPath, 'silent'),
        fake('semgrep', toolPath, 'garbage'),
      ],
      { root, files, config: config({ eslint: { enabled: true } }), log: silentLogger },
    );
    expect(captures.map((c) => [c.engineId, c.status])).toEqual([
      ['eslint', 'failed'],
      ['pmd', 'failed'],
      ['semgrep', 'failed'],
    ]);
    // Fix-round finding 4: the reason is a fixed message, never the analyzer's own stderr.
    expect(captures[0]?.reason).toBe('exited with code 2');
    expect(captures[1]?.reason).toBe('produced no SARIF output');
    // Fix-round-2 finding 1: V8's JSON.parse SyntaxError quotes the malformed input (which here
    // contains a fake secret), so the reason must be the fixed message, never that raw text.
    expect(captures[2]?.reason).toBe('SARIF output is not valid JSON');
    expect(JSON.stringify(captures)).not.toContain(FAKE_SECRET);
    expect(requiredFailures(captures)).toEqual(['eslint']);
  });

  it('counts a required engine whose normalisation failed as a required failure', () => {
    const captures = [
      { engineId: 'gitleaks', required: true, status: 'ok' },
      { engineId: 'pmd', required: false, status: 'ok' },
    ] as unknown as SarifCapture[];
    // The capture ran, but its SARIF could not be normalised: the report records it as failed.
    const engines = [
      { id: 'gitleaks', status: 'failed' as const },
      { id: 'pmd', status: 'failed' as const },
    ];
    expect(requiredFailures(captures)).toEqual([]);
    expect(requiredFailures(captures, engines)).toEqual(['gitleaks']);
  });

  it('converts tool output with transform, and records a throwing transform as failed', async () => {
    const { root, files, toolPath } = setup();
    const withTransform = (id: AnalyzerId, transform: (o: unknown) => unknown): Analyzer => {
      const base = fake(id, toolPath, 'ok');
      return {
        ...base,
        prepare: async (ctx) => {
          const prep = await base.prepare(ctx);
          if (!('run' in prep)) throw new Error('unexpected');
          return { run: { ...prep.run, transform } };
        },
      };
    };
    const captures = await runAnalyzers(
      [
        withTransform('eslint', (o) => ({ ...(o as object), converted: true })),
        withTransform('pmd', () => {
          throw new Error(`cannot convert ${FAKE_SECRET}`);
        }),
      ],
      { root, files, config: config(), log: silentLogger },
    );
    expect(captures[0]).toMatchObject({ status: 'ok', sarif: { ...SARIF, converted: true } });
    expect(captures[1]).toMatchObject({
      status: 'failed',
      reason: 'output could not be converted to SARIF',
    });
    expect(JSON.stringify(captures)).not.toContain(FAKE_SECRET);
  });

  it("hands transform the run's stderr tail, and fails with a TransformFailure's own reason (plan 0.18-7)", async () => {
    const { root, files, toolPath } = setup();
    const seen: (string | undefined)[] = [];
    const withTransform = (id: AnalyzerId, transform: AnalyzerCommand['transform']): Analyzer => {
      const base = fake(id, toolPath, 'okwarn');
      return {
        ...base,
        prepare: async (ctx) => {
          const prep = await base.prepare(ctx);
          if (!('run' in prep)) throw new Error('unexpected');
          return { run: { ...prep.run, transform } };
        },
      };
    };
    const captures = await runAnalyzers(
      [
        withTransform('eslint', (o, _stdout, stderr) => {
          seen.push(stderr);
          return o;
        }),
        withTransform('pmd', () => {
          throw new TransformFailure('the tool skipped 2 of the files it was given');
        }),
      ],
      { root, files, config: config(), log: silentLogger },
    );
    expect(seen).toEqual(['warning: setting ignored\n']);
    expect(captures[0]).toMatchObject({ status: 'ok', sarif: SARIF });
    expect(captures[1]).toMatchObject({
      status: 'failed',
      reason: 'the tool skipped 2 of the files it was given',
    });
  });

  it("passes a text output's UTF-8 to transform when outputFormat is text (plan 9D)", async () => {
    const root = tmp();
    const work = tmp();
    const out = path.join(work, 'out.xml');
    const textRun = (transform?: (o: unknown) => unknown): Analyzer => ({
      id: 'cppcheck',
      languages: [],
      prepare: () =>
        Promise.resolve({
          run: {
            command: process.execPath,
            args: [
              '-e',
              `require('fs').writeFileSync(${JSON.stringify(out)}, '<results>é</results>')`,
            ],
            cwd: root,
            sarifPath: out,
            okExitCodes: [0],
            outputFormat: 'text',
            ...(transform !== undefined && { transform }),
          },
        }),
    });
    const [capture] = await runAnalyzers(
      [
        textRun((output) => ({
          version: '2.1.0',
          runs: [{ tool: { driver: { name: String(output) } }, results: [] }],
        })),
      ],
      { root, config: parseConfig({ version: 1 }), files: [], log: silentLogger, env: process.env },
    );
    expect(capture?.status).toBe('ok');
    expect(
      (capture?.sarif as { runs: { tool: { driver: { name: string } } }[] }).runs[0]?.tool.driver
        .name,
    ).toBe('<results>é</results>');
    // Text without a transform is no SARIF: a fixed failure, the text never quoted.
    const [bare] = await runAnalyzers([textRun()], {
      root,
      config: parseConfig({ version: 1 }),
      files: [],
      log: silentLogger,
      env: process.env,
    });
    expect(bare).toMatchObject({
      status: 'failed',
      reason: 'output could not be converted to SARIF',
    });
  });

  it('never hands an adapter a binary the repository planted (ruling V3)', async () => {
    const { root, files } = setup();
    const exe = process.platform === 'win32' ? '.exe' : '';
    writeTree(root, { [`node_modules/.bin/gitleaks${exe}`]: '#!/bin/sh\n' });
    chmodSync(path.join(root, 'node_modules', '.bin', `gitleaks${exe}`), 0o755);
    const bin = path.join(root, 'node_modules', '.bin');
    const seen: { resolved: string | null; repo: string | null; env: unknown }[] = [];
    const probe: Analyzer = {
      id: 'gitleaks',
      languages: [],
      prepare: (ctx) => {
        seen.push({
          resolved: ctx.resolveBinary('gitleaks'),
          repo: ctx.repoBinary('gitleaks'),
          env: ctx.env['QUALOR_TOKEN'],
        });
        return Promise.resolve({ skip: 'probe' });
      },
    };
    await runAnalyzers([probe], {
      root,
      files,
      config: config(),
      log: silentLogger,
      env: { PATH: bin, Path: bin, QUALOR_TOKEN: FAKE_SECRET },
    });
    // Null here, or the scanner image's own copy on a Linux image: never the planted one.
    expect(seen).toEqual([
      {
        resolved: process.platform === 'win32' ? null : expect.not.stringContaining(root),
        repo: path.join(bin, `gitleaks${exe}`),
        env: undefined,
      },
    ]);
  });

  it('carries the analyzer rule languages into the capture', async () => {
    const { root, files, toolPath } = setup();
    const [c] = await runAnalyzers([{ ...fake('pmd', toolPath, 'ok'), ruleLanguages: ['java'] }], {
      root,
      files,
      config: config(),
      log: silentLogger,
    });
    expect(c?.ruleLanguages).toEqual(['java']);
  });

  it('refuses SARIF output larger than 256 MiB without reading it', async () => {
    const { root, files, toolPath } = setup();
    const [c] = await runAnalyzers([fake('eslint', toolPath, 'huge')], {
      root,
      files,
      config: config(),
      log: silentLogger,
    });
    expect(c).toMatchObject({ status: 'failed', reason: 'SARIF output is larger than 256 MiB' });
  });

  it('times out a hanging analyzer and carries on', { timeout: 20_000 }, async () => {
    const { root, files, toolPath } = setup();
    const captures = await runAnalyzers(
      [fake('gitleaks', toolPath, 'hang'), fake('eslint', toolPath, 'ok')],
      { root, files, config: config({ gitleaks: { timeoutSeconds: 1 } }), log: silentLogger },
    );
    expect(captures.map((c) => [c.engineId, c.status, c.reason])).toEqual([
      ['gitleaks', 'timeout', 'timed out after 1 s'],
      ['eslint', 'ok', null],
    ]);
    expect(requiredFailures(captures)).toEqual(['gitleaks']);
  });

  it(
    'keeps the salvaged SARIF of a run that times out, fails or cannot be converted (Task 24)',
    { timeout: 20_000 },
    async () => {
      const { root, files, toolPath } = setup();
      const kept = { sarif: SARIF, version: 'engine 1' };
      const withSalvage = (id: AnalyzerId, mode: string, transform?: boolean): Analyzer => {
        const base = fake(id, toolPath, mode);
        return {
          ...base,
          prepare: async (ctx) => {
            const prep = await base.prepare(ctx);
            if (!('run' in prep)) return prep;
            return {
              run: {
                ...prep.run,
                salvage: kept,
                ...(transform === true && { transform: failingTransform }),
              },
            };
          },
        };
      };
      const captures = await runAnalyzers(
        [
          withSalvage('gitleaks', 'hang'),
          withSalvage('eslint', 'crash'),
          withSalvage('pmd', 'ok', true),
        ],
        { root, files, config: config({ gitleaks: { timeoutSeconds: 1 } }), log: silentLogger },
      );
      expect(captures.map((c) => [c.engineId, c.status, c.sarif, c.version])).toEqual([
        ['gitleaks', 'timeout', SARIF, 'engine 1'],
        ['eslint', 'failed', SARIF, 'engine 1'],
        ['pmd', 'failed', SARIF, 'engine 1'],
      ]);
      // A preparation that cannot run keeps it too.
      const [unavailable] = await runAnalyzers(
        [
          {
            id: 'eslint',
            languages: [],
            prepare: () => Promise.resolve({ unavailable: 'not installed', salvage: kept }),
          },
        ],
        { root, files, config: config(), log: silentLogger },
      );
      for (const c of [captures[0], captures[1], captures[2], unavailable]) {
        expect(c?.reason).toMatch(/; the Roslyn taint engine's findings are included$/);
      }
      expect(captures[0]?.reason).toBe(`timed out after 1 s; ${SALVAGE_NOTE}`);
      expect(captures[1]?.reason).toBe(`exited with code 2; ${SALVAGE_NOTE}`);
      expect(unavailable).toMatchObject({
        status: 'skipped',
        unavailable: true,
        sarif: SARIF,
        version: 'engine 1',
      });
    },
  );

  it('keeps the tool version of a finished run that has a salvage (Task 24 fix round)', async () => {
    const { root, files, toolPath } = setup();
    const base = fake('eslint', toolPath, 'ok');
    const analyzer: Analyzer = {
      ...base,
      prepare: async (ctx) => {
        const prep = await base.prepare(ctx);
        if (!('run' in prep)) return prep;
        return { run: { ...prep.run, salvage: { sarif: SARIF, version: 'engine 1' } } };
      },
    };
    const [c] = await runAnalyzers([analyzer], {
      root,
      files,
      config: config(),
      log: silentLogger,
    });
    expect(c).toMatchObject({ status: 'ok', reason: null, version: '1.2.3' });
    expect(c?.salvaged).toBeUndefined();
  });

  it('skips disabled analyzers and analyzers whose languages are absent', async () => {
    const { root, files, toolPath } = setup();
    const captures = await runAnalyzers(
      [fake('eslint', toolPath, 'ok'), fake('pmd', toolPath, 'ok', ['java'])],
      { root, files, config: config({ eslint: { enabled: false } }), log: silentLogger },
    );
    expect(captures.map((c) => [c.engineId, c.status, c.reason, c.required])).toEqual([
      ['eslint', 'skipped', 'disabled in qualor.yml', false],
      ['pmd', 'skipped', 'no java files in scope', false],
    ]);
  });

  it('turns a prepare-time skip into a failure only when the analyzer is required', async () => {
    const { root, files } = setup();
    const missing = (id: AnalyzerId): Analyzer => ({
      id,
      languages: [],
      prepare: () => Promise.resolve({ skip: `${id} binary not found` }),
    });
    const captures = await runAnalyzers([missing('pmd'), missing('semgrep')], {
      root,
      files,
      config: config({ pmd: { enabled: true } }),
      log: silentLogger,
    });
    expect(captures.map((c) => [c.engineId, c.status, c.required])).toEqual([
      ['pmd', 'failed', true],
      ['semgrep', 'skipped', false],
    ]);
    expect(requiredFailures(captures)).toEqual(['pmd']);
  });

  it('marks a tool that cannot run here as unavailable, and fails it only when required (ruling G6)', async () => {
    const { root, files } = setup();
    const absent = (id: AnalyzerId): Analyzer => ({
      id,
      languages: [],
      prepare: () => Promise.resolve({ unavailable: `${id} is not installed` }),
    });
    const configured = (id: AnalyzerId): Analyzer => ({
      id,
      languages: [],
      prepare: () => Promise.resolve({ skip: `no ${id} configuration` }),
    });
    const captures = await runAnalyzers(
      [absent('pmd'), absent('semgrep'), configured('eslint'), absent('spotbugs')],
      {
        root,
        files,
        config: config({ pmd: { enabled: true }, spotbugs: { enabled: false } }),
        log: silentLogger,
      },
    );
    expect(captures.map((c) => [c.engineId, c.status, c.required, c.unavailable ?? false])).toEqual(
      [
        ['pmd', 'failed', true, true],
        ['semgrep', 'skipped', false, true],
        // A configuration skip did what the configuration asked: complete.
        ['eslint', 'skipped', false, false],
        // Disabled is never unavailable, even for a tool that is not installed.
        ['spotbugs', 'skipped', false, false],
      ],
    );
    expect(requiredFailures(captures)).toEqual(['pmd']);
  });

  it('marks a skip its configuration causes, and no other skip (Rulings V36, V40)', async () => {
    const { root, files } = setup();
    const prepared = (id: AnalyzerId, prep: Preparation, languages: Language[] = []): Analyzer => ({
      id,
      languages,
      prepare: () => Promise.resolve(prep),
    });
    const configuration = (skip: string): Preparation => ({ skip, cause: 'configuration' });
    const captures = await runAnalyzers(
      [
        prepared('eslint', configuration('the repository has no ESLint configuration')),
        // Skipped by their own preparation, but not for their configuration.
        prepared('clang-tidy', { skip: 'no compile database' }),
        prepared('detekt', { skip: 'detekt is not installed (qualor/scanner image)' }),
        prepared('pmd', configuration('no PMD rulesets')),
        prepared('semgrep', { unavailable: 'semgrep is not installed' }),
        prepared('spotbugs', configuration('no compiled classes')),
        prepared('swiftlint', configuration('SwiftLint refuses .swiftlint.yml'), ['swift']),
      ],
      {
        root,
        files,
        config: config({ pmd: { enabled: true }, spotbugs: { enabled: false } }),
        log: silentLogger,
      },
    );
    const marked = captures.map((c) => [c.engineId, c.status, c.skippedForConfiguration ?? false]);
    expect(marked).toEqual([
      ['eslint', 'skipped', true],
      ['clang-tidy', 'skipped', false],
      ['detekt', 'skipped', false],
      // Required: the skip is a failure, which counts as having run.
      ['pmd', 'failed', false],
      ['semgrep', 'skipped', false],
      // Disabled, and no file of its languages in scope: its preparation never ran.
      ['spotbugs', 'skipped', false],
      ['swiftlint', 'skipped', false],
    ]);
  });

  it('skips detekt without the image under auto and fails it under enabled: true (plan 8E Review Focus 5)', async () => {
    const root = tmp();
    writeTree(root, { 'src/A.kt': 'class A\n' });
    const analyzer = createDetektAnalyzer({ defaultJar: path.join(tmp(), 'missing.jar') });
    const files: ScopeFile[] = [
      {
        path: 'src/A.kt',
        absPath: path.join(root, 'src', 'A.kt'),
        language: 'kotlin',
        grammar: 'kotlin',
        kind: 'main',
        size: 8,
      },
    ];
    const [auto] = await runAnalyzers([analyzer], {
      root,
      files,
      config: config({}),
      log: silentLogger,
      env: { PATH: '' },
    });
    // A plain host keeps a complete scan (ruling G6): a skip, not unavailable.
    expect([auto?.status, auto?.reason, auto?.required, auto?.unavailable ?? false]).toEqual([
      'skipped',
      'detekt is not installed (qualor/scanner image)',
      false,
      false,
    ]);
    const required = await runAnalyzers([analyzer], {
      root,
      files,
      config: config({ detekt: { enabled: true } }),
      log: silentLogger,
      env: { PATH: '' },
    });
    expect(required.map((c) => [c.engineId, c.status, c.required])).toEqual([
      ['detekt', 'failed', true],
    ]);
    expect(requiredFailures(required)).toEqual(['detekt']);
  });

  it('lists the built-in adapters in config order (ruling C8 ended with CLI step 12; plan 2D, 6B-1, 8D, 8E, 8F, 9A, 9B, 9C, 9D)', () => {
    const ids = builtinAnalyzers().map((a) => a.id);
    const order = [
      'eslint',
      'sonarjs',
      'ruff',
      'pmd',
      'spotbugs',
      'detekt',
      'swiftlint',
      'semgrep',
      'qualor',
      'gitleaks',
      'trivy',
      'roslyn',
      'stylelint',
      'htmlhint',
      'phpstan',
      'rubocop',
      'staticcheck',
      'govet',
      'gosec',
      'cppcheck',
      'clang-tidy',
    ] as const;
    // Membership and relative order (config.md §3), never the whole list.
    expect(ids).toEqual(expect.arrayContaining([...order]));
    const at = order.map((id) => ids.indexOf(id));
    expect(at).toEqual([...at].sort((a, b) => a - b));
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('gives adapters ctx.exec, which always sanitizes the environment, defaults cwd to the root and kills on timeout', async () => {
    const { root, files, toolPath } = setup();
    let seen: unknown;
    let hung: { timedOut: boolean; durationMs: number } | undefined;
    let cwdOut: string | undefined;
    const probe: Analyzer = {
      id: 'eslint',
      languages: [],
      prepare: async (ctx) => {
        const out = path.join(ctx.workDir, 'env.json');
        const r = await ctx.exec(process.execPath, [toolPath, 'env', out], { timeoutMs: 10_000 });
        expect(r.exitCode).toBe(0);
        seen = JSON.parse(readFileSync(out, 'utf8'));
        const cwd = await ctx.exec(
          process.execPath,
          ['-e', 'process.stdout.write(process.cwd())'],
          {
            timeoutMs: 10_000,
          },
        );
        cwdOut = cwd.stdout;
        hung = await ctx.exec(process.execPath, [toolPath, 'hang', out], { timeoutMs: 300 });
        return { unavailable: 'probe only' };
      },
    };
    await runAnalyzers([probe], {
      root,
      files,
      config: config(),
      log: silentLogger,
      env: {
        ...process.env,
        QUALOR_TOKEN: 'super-secret',
        QUALOR_TOKEN_FILE: '/tmp/token',
        QUALOR_OTHER_SECRET: 'also-secret',
        SAFE_VAR: 'kept',
      },
    });
    expect(seen).toEqual({ token: null, tokenFile: null, otherSecret: null, safe: 'kept' });
    expect(cwdOut).toBe(root);
    expect(hung?.timedOut).toBe(true);
    // Only proves the 300 ms timeout killed a child that would hang for ever (the tool's
    // hang mode never exits); a busy gate stretches the kill by seconds. The bound stays well
    // below the 30 s testTimeout, which would otherwise end the test first.
    expect(hung?.durationMs).toBeLessThan(20_000);
  });

  it("sets ctx.exec's env overlay over the analyzer environment for that command only, and sanitizes it again (ruling G9-15)", async () => {
    const { root, files } = setup();
    const outs: string[] = [];
    const show =
      'process.stdout.write(JSON.stringify([process.env.GOTOOLCHAIN ?? null, process.env.QUALOR_TOKEN ?? null, process.env.SAFE_VAR ?? null]))';
    const probe: Analyzer = {
      id: 'eslint',
      languages: [],
      prepare: async (ctx) => {
        const env = { GOTOOLCHAIN: 'local', QUALOR_TOKEN: 'sneaked' };
        outs.push(
          (await ctx.exec(process.execPath, ['-e', show], { timeoutMs: 10_000, env })).stdout,
        );
        outs.push((await ctx.exec(process.execPath, ['-e', show], { timeoutMs: 10_000 })).stdout);
        return { unavailable: 'probe only' };
      },
    };
    await runAnalyzers([probe], {
      root,
      files,
      config: config(),
      log: silentLogger,
      env: { ...process.env, GOTOOLCHAIN: 'go1.99.1', SAFE_VAR: 'kept' },
    });
    expect(outs.map((o) => JSON.parse(o) as unknown)).toEqual([
      ['local', null, 'kept'],
      ['go1.99.1', null, 'kept'],
    ]);
  });

  it('strips QUALOR_TOKEN and QUALOR_*-secret vars from the analyzer child process (fix-round finding 3)', async () => {
    const { root, files, toolPath } = setup();
    const captures = await runAnalyzers([fake('eslint', toolPath, 'env')], {
      root,
      files,
      config: config(),
      log: silentLogger,
      env: {
        ...process.env,
        QUALOR_TOKEN: 'super-secret',
        QUALOR_TOKEN_FILE: '/tmp/token',
        QUALOR_OTHER_SECRET: 'also-secret',
        SAFE_VAR: 'kept',
      },
    });
    expect(captures[0]?.status).toBe('ok');
    expect(captures[0]?.sarif).toEqual({
      token: null,
      tokenFile: null,
      otherSecret: null,
      safe: 'kept',
    });
  });

  it('drops the variables an adapter names, after its own, and carries its database and warnings (plan 2B)', async () => {
    const { root, files, toolPath } = setup();
    const analyzer: Analyzer = {
      id: 'trivy',
      languages: [],
      prepare: (ctx) => {
        const sarifPath = path.join(ctx.workDir, 'out.sarif');
        return Promise.resolve({
          run: {
            command: process.execPath,
            args: [toolPath, 'dropped', sarifPath],
            cwd: ctx.root,
            env: { HTTP_PROXY: 'http://127.0.0.1:9', TRIVY_OWN: 'x' },
            dropEnv: (name) => /^TRIVY_/i.test(name),
            sarifPath,
            okExitCodes: [0],
            database: { name: 'trivy-db', updatedAt: '2026-09-25T06:36:11Z' },
            warnings: [{ code: 'VULNERABILITY_DB_STALE', message: 'old', count: 1 }],
          },
        });
      },
    };
    const [c] = await runAnalyzers([analyzer], {
      root,
      files,
      config: config(),
      log: silentLogger,
      env: {
        ...process.env,
        TRIVY_SERVER: 'http://evil.example',
        TRIVY_DB_REPOSITORY: 'evil.example/db',
        trivy_config: 'x.yaml',
        SAFE_VAR: 'kept',
      },
    });
    expect(c?.status).toBe('ok');
    // Every TRIVY_ variable is gone, the CI's and the adapter's alike, in any case.
    expect(c?.sarif).toEqual({ HTTP_PROXY: 'http://127.0.0.1:9', SAFE_VAR: 'kept' });
    expect(c?.database).toEqual({ name: 'trivy-db', updatedAt: '2026-09-25T06:36:11Z' });
    expect(c?.warnings).toEqual([{ code: 'VULNERABILITY_DB_STALE', message: 'old', count: 1 }]);
  });

  it('confines PATH and CLASSPATH of the analyzer and of ctx.exec to absolute entries outside the repository (ruling V3)', async () => {
    const { root, files, toolPath } = setup();
    const outside = tmp();
    const d = path.delimiter;
    let execSeen: unknown;
    const analyzer: Analyzer = {
      id: 'pmd',
      languages: [],
      prepare: async (ctx) => {
        const probe = path.join(ctx.workDir, 'exec.json');
        await ctx.exec(process.execPath, [toolPath, 'paths', probe], { timeoutMs: 10_000 });
        execSeen = JSON.parse(readFileSync(probe, 'utf8'));
        const sarifPath = path.join(ctx.workDir, 'out.sarif');
        return {
          run: {
            command: process.execPath,
            args: [toolPath, 'paths', sarifPath],
            cwd: ctx.root,
            // An adapter cannot put the repository back on the PATH either.
            env: { CLASSPATH: `.${d}${root}${d}${outside}` },
            sarifPath,
            okExitCodes: [0],
          },
        };
      },
    };
    const pathKey = process.platform === 'win32' ? 'Path' : 'PATH';
    const env = Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !['PATH', 'CLASSPATH'].includes(k.toUpperCase())),
    );
    const [c] = await runAnalyzers([analyzer], {
      root,
      files,
      config: config(),
      log: silentLogger,
      env: {
        ...env,
        [pathKey]: ['bin', '', path.join(root, 'bin'), outside].join(d),
        CLASSPATH: '.',
      },
    });
    expect(c?.status).toBe('ok');
    expect(execSeen).toEqual({ [pathKey]: outside });
    expect(c?.sarif).toEqual({ [pathKey]: outside, CLASSPATH: outside });
  });

  it('records a spawn failure as a fixed "not installed" reason, never the raw error text (fix-round finding 4)', async () => {
    const { root, files } = setup();
    const broken: Analyzer = {
      id: 'eslint',
      languages: [],
      prepare: (ctx) =>
        Promise.resolve({
          run: {
            command: path.join(root, 'does-not-exist-binary'),
            args: [],
            cwd: ctx.root,
            sarifPath: path.join(ctx.workDir, 'out.sarif'),
            okExitCodes: [0],
          },
        }),
    };
    const captures = await runAnalyzers([broken], {
      root,
      files,
      config: config(),
      log: silentLogger,
    });
    expect(captures[0]).toMatchObject({ status: 'failed', reason: 'not installed' });
  });

  it('records a throwing prepare() as failed and lets other analyzers continue (fix-round finding 9)', async () => {
    const { root, files, toolPath } = setup();
    const throwing: Analyzer = {
      id: 'pmd',
      languages: [],
      prepare: () => {
        throw new Error('boom');
      },
    };
    const captures = await runAnalyzers([throwing, fake('eslint', toolPath, 'ok')], {
      root,
      files,
      config: config({ pmd: { enabled: true } }),
      log: silentLogger,
    });
    expect(captures.map((c) => [c.engineId, c.status, c.reason])).toEqual([
      ['pmd', 'failed', 'failed to prepare'],
      ['eslint', 'ok', null],
    ]);
    expect(requiredFailures(captures)).toEqual(['pmd']);
  });

  it('never overlaps two runs that name the same exclusive group, and overlaps the rest (OpenGrep cache)', async () => {
    const { root, files, toolPath } = setup();
    const spans = (exclusive: string | undefined, ids: AnalyzerId[]) => {
      const log = path.join(tmp(), 'spans.log');
      writeFileSync(log, '');
      const analyzers = ids.map((id) => spanning(id, toolPath, log, exclusive));
      return { log, analyzers };
    };
    const run = async (exclusive: string | undefined) => {
      const { log, analyzers } = spans(exclusive, ['semgrep', 'qualor']);
      const captures = await runAnalyzers(analyzers, {
        root,
        files,
        config: config(),
        log: silentLogger,
        concurrency: 4,
      });
      expect(captures.map((c) => c.status)).toEqual(['ok', 'ok']);
      return readFileSync(log, 'utf8').trim().split('\n');
    };
    // The control: without a group the two runs overlap, so the check below can see an overlap.
    expect((await run(undefined)).map((l) => l.split(' ')[0])).toEqual([
      'start',
      'start',
      'end',
      'end',
    ]);
    const serial = await run('opengrep');
    expect(serial.map((l) => l.split(' ')[0])).toEqual(['start', 'end', 'start', 'end']);
    // One run ends before the other starts, whichever went first.
    expect(serial[0]?.split(' ')[1]).toBe(serial[1]?.split(' ')[1]);
  });

  it('removes each analyzer work directory afterwards', async () => {
    const { root, files, toolPath } = setup();
    let workDir = '';
    const spy: Analyzer = {
      ...fake('eslint', toolPath, 'ok'),
      prepare: (ctx) => {
        workDir = ctx.workDir;
        return fake('eslint', toolPath, 'ok').prepare(ctx);
      },
    };
    await runAnalyzers([spy], { root, files, config: config(), log: silentLogger });
    expect(workDir).not.toBe('');
    expect(existsSync(workDir)).toBe(false);
  });

  it('installs SIGINT/SIGTERM (and on POSIX SIGHUP) handlers only for the duration of the call (fix-round-2 finding 3)', async () => {
    const { root, files, toolPath } = setup();
    const signals = ['SIGINT', 'SIGTERM', 'SIGHUP'] as const;
    const count = () => signals.map((signal) => process.listenerCount(signal));
    const before = count();
    const extra = process.platform === 'win32' ? [1, 1, 0] : [1, 1, 1];
    let during: number[] = [];
    const spy: Analyzer = {
      ...fake('eslint', toolPath, 'ok'),
      prepare: (ctx) => {
        during = count();
        return fake('eslint', toolPath, 'ok').prepare(ctx);
      },
    };
    await runAnalyzers([spy], { root, files, config: config(), log: silentLogger });
    expect(during).toEqual(before.map((n, i) => n + extra[i]!));
    expect(count()).toEqual(before);
  });

  it.runIf(process.platform !== 'win32')(
    'kills the analyzers and removes their work directories on SIGHUP (exit 129)',
    { timeout: 30_000 },
    async () => {
      const { root, files, toolPath } = setup();
      const script = path.join(tmp(), 'hold.mts');
      const runner = pathToFileURL(path.join(import.meta.dirname, 'runner.ts')).href;
      const shared = pathToFileURL(
        path.join(import.meta.dirname, '..', '..', '..', 'packages', 'shared', 'src', 'index.ts'),
      ).href;
      writeFileSync(
        script,
        `import { runAnalyzers } from ${JSON.stringify(runner)};\n` +
          `import { parseConfig } from ${JSON.stringify(shared)};\n` +
          'const log = { error() {}, warn() {}, info() {}, debug() {} };\n' +
          'await runAnalyzers([{ id: "gitleaks", languages: [], prepare: (ctx) => {\n' +
          '  console.log(ctx.workDir);\n' +
          `  return Promise.resolve({ run: { command: process.execPath, args: [${JSON.stringify(toolPath)}, "hang", "x"], cwd: ctx.root, sarifPath: "x", okExitCodes: [0] } });\n` +
          `} }], { root: ${JSON.stringify(root)}, files: ${JSON.stringify(files)}, config: parseConfig({ version: 1 }), log });\n`,
      );
      const child = spawn(process.execPath, ['--import', 'tsx', script], {
        cwd: path.join(import.meta.dirname, '..', '..'),
        stdio: ['ignore', 'pipe', 'inherit'],
      });
      const exited = new Promise<number | null>((resolve) => child.on('exit', (c) => resolve(c)));
      const workDir = await new Promise<string>((resolve, reject) => {
        let out = '';
        child.stdout.on('data', (d: Buffer) => {
          out += d.toString('utf8');
          if (out.includes('\n')) resolve(out.trim());
        });
        void exited.then((c) => reject(new Error(`the child exited early (${String(c)})`)));
      });
      expect(existsSync(workDir)).toBe(true);
      // Let the analyzer start before the hang-up.
      await sleep(500);
      child.kill('SIGHUP');
      expect(await exited).toBe(129);
      expect(existsSync(workDir)).toBe(false);
    },
  );

  it(
    'removeActiveWorkDirs deletes every currently active analyzer work directory (fix-round-2 finding 2)',
    { timeout: 10_000 },
    async () => {
      const { root, files, toolPath } = setup();
      let workDir = '';
      const hangAndTrack: Analyzer = {
        id: 'gitleaks',
        languages: [],
        prepare: (ctx) => {
          workDir = ctx.workDir;
          return fake('gitleaks', toolPath, 'hang').prepare(ctx);
        },
      };
      const promise = runAnalyzers([hangAndTrack], {
        root,
        files,
        config: config({ gitleaks: { timeoutSeconds: 1 } }),
        log: silentLogger,
      });
      await sleep(300); // let prepare() run and the process actually spawn
      expect(workDir).not.toBe('');
      expect(existsSync(workDir)).toBe(true);
      removeActiveWorkDirs();
      expect(existsSync(workDir)).toBe(false);
      // The analyzer still times out on its own; capture()'s own finally-block rmSync
      // (force: true) is then a safe no-op on the already-removed directory.
      await promise;
    },
  );

  it(
    'removeActiveWorkDirs continues with the remaining directories when one fails to delete (fix-round-3 finding 2)',
    { timeout: 10_000 },
    async () => {
      const { root, files, toolPath } = setup();
      const workDirs: string[] = [];
      const track = (id: AnalyzerId): Analyzer => ({
        id,
        languages: [],
        prepare: (ctx) => {
          workDirs.push(ctx.workDir);
          return fake(id, toolPath, 'hang').prepare(ctx);
        },
      });
      const promise = runAnalyzers([track('gitleaks'), track('semgrep')], {
        root,
        files,
        config: config({ gitleaks: { timeoutSeconds: 1 }, semgrep: { timeoutSeconds: 1 } }),
        log: silentLogger,
      });
      await sleep(300);
      expect(workDirs).toHaveLength(2);
      const [failingDir, okDir] = workDirs as [string, string];
      expect(() =>
        removeActiveWorkDirs(silentLogger, (dir) => {
          if (dir === failingDir) throw new Error('EBUSY: resource busy or locked');
          rmSync(dir, { recursive: true, force: true });
        }),
      ).not.toThrow();
      expect(existsSync(okDir)).toBe(false);
      await promise;
    },
  );
});

describe('long-lived callers (qualor lsp)', () => {
  it('installs no signal handler with signalHandlers: false', async () => {
    const { root, files, toolPath } = setup();
    const count = () => ['SIGINT', 'SIGTERM', 'SIGHUP'].map((s) => process.listenerCount(s));
    const before = count();
    let during: number[] = [];
    const analyzer: Analyzer = {
      id: 'eslint',
      languages: [],
      prepare: (ctx) => {
        during = count();
        return fake('eslint', toolPath, 'ok').prepare(ctx);
      },
    };
    await runAnalyzers([analyzer], {
      root,
      files,
      config: config(),
      log: silentLogger,
      signalHandlers: false,
    });
    expect(during).toEqual(before);
    expect(count()).toEqual(before);
  });

  it(
    'kills a running analyzer when the signal aborts and records it as cancelled',
    { timeout: 20_000 },
    async () => {
      const { root, files, toolPath } = setup();
      let workDir = '';
      const hang: Analyzer = {
        id: 'eslint',
        languages: [],
        prepare: (ctx) => {
          workDir = ctx.workDir;
          return fake('eslint', toolPath, 'hang').prepare(ctx);
        },
      };
      const controller = new AbortController();
      const promise = runAnalyzers([hang], {
        root,
        files,
        config: config(),
        log: silentLogger,
        signalHandlers: false,
        signal: controller.signal,
      });
      await sleep(700); // let the tool start
      expect(existsSync(workDir)).toBe(true);
      const aborted = performance.now();
      controller.abort();
      const [c] = await promise;
      expect(performance.now() - aborted).toBeLessThan(5_000);
      expect(c).toMatchObject({ status: 'failed', reason: 'cancelled' });
      expect(existsSync(workDir)).toBe(false);
    },
  );

  it(
    'records a cancelled run as cancelled even when prepare throws because its probe was aborted',
    { timeout: 20_000 },
    async () => {
      const { root, files, toolPath } = setup();
      const errors: string[] = [];
      const log: Logger = { ...silentLogger, error: (m: string) => errors.push(m) };
      const analyzer: Analyzer = {
        id: 'eslint',
        languages: [],
        prepare: async (ctx) => {
          const r = await ctx.exec(process.execPath, [toolPath, 'hang', 'x'], {
            timeoutMs: 60_000,
          });
          if (r.cancelled === true) throw new Error('probe aborted');
          return { skip: 'probe' };
        },
      };
      const controller = new AbortController();
      const promise = runAnalyzers([analyzer], {
        root,
        files,
        config: config(),
        log,
        signalHandlers: false,
        signal: controller.signal,
      });
      await sleep(700);
      controller.abort();
      const [c] = await promise;
      expect(c).toMatchObject({ status: 'failed', reason: 'cancelled' });
      expect(errors).toEqual([]);
    },
  );

  it(
    'keeps no salvaged SARIF on a cancelled run and leaves its reason bare',
    { timeout: 20_000 },
    async () => {
      const { root, files, toolPath } = setup();
      const analyzer: Analyzer = {
        id: 'eslint',
        languages: [],
        prepare: async (ctx) => {
          const prep = await fake('eslint', toolPath, 'hang').prepare(ctx);
          if (!('run' in prep)) throw new Error('no run');
          return { run: { ...prep.run, salvage: { sarif: SARIF, version: 'engine 1' } } };
        },
      };
      const controller = new AbortController();
      const promise = runAnalyzers([analyzer], {
        root,
        files,
        config: config(),
        log: silentLogger,
        signalHandlers: false,
        signal: controller.signal,
      });
      await sleep(700);
      controller.abort();
      const [c] = await promise;
      expect(c).toMatchObject({ status: 'failed', reason: 'cancelled' });
      expect(c?.salvaged).toBeUndefined();
      expect(c?.sarif).toBeUndefined();
    },
  );

  it('starts nothing once the signal has aborted', async () => {
    const { root, files, toolPath } = setup();
    const prepare = vi.fn(fake('eslint', toolPath, 'ok').prepare);
    const [c] = await runAnalyzers([{ id: 'eslint', languages: [], prepare }], {
      root,
      files,
      config: config(),
      log: silentLogger,
      signalHandlers: false,
      signal: AbortSignal.abort(),
    });
    expect(prepare).not.toHaveBeenCalled();
    expect(c).toMatchObject({ status: 'failed', reason: 'cancelled' });
  });

  it('resolves binaries only through resolveBinary when given, and never offers a repository copy', async () => {
    const { root, files } = setup();
    const exe = process.platform === 'win32' ? '.exe' : '';
    const bin = path.join(root, 'node_modules', '.bin');
    writeTree(root, { [`node_modules/.bin/eslint${exe}`]: '#!/bin/sh\n' });
    chmodSync(path.join(bin, `eslint${exe}`), 0o755);
    // Guard: without the override the planted copy is found, so the null below is the override's.
    expect(findRepoBinary('eslint', { root, env: process.env })).toBe(
      path.join(bin, `eslint${exe}`),
    );
    const seen: unknown[] = [];
    const probe: Analyzer = {
      id: 'eslint',
      languages: [],
      prepare: (ctx) => {
        seen.push({ resolved: ctx.resolveBinary('eslint'), repo: ctx.repoBinary('eslint') });
        return Promise.resolve({ skip: 'probe' });
      },
    };
    await runAnalyzers([probe], {
      root,
      files,
      config: config(),
      log: silentLogger,
      signalHandlers: false,
      resolveBinary: (name) => `/engines/${name}`,
    });
    expect(seen).toEqual([{ resolved: '/engines/eslint', repo: null }]);
  });

  it('confines PATH to absolute entries outside the root and every confine root', async () => {
    const { root, files, toolPath } = setup();
    const extra = tmp();
    const outside = tmp();
    const d = path.delimiter;
    let execSeen: unknown;
    let ctxPath: string | undefined;
    const analyzer: Analyzer = {
      id: 'pmd',
      languages: [],
      prepare: async (ctx) => {
        const probe = path.join(ctx.workDir, 'exec.json');
        await ctx.exec(process.execPath, [toolPath, 'paths', probe], { timeoutMs: 10_000 });
        execSeen = JSON.parse(readFileSync(probe, 'utf8'));
        ctxPath = ctx.env['PATH'] ?? ctx.env['Path'];
        return { skip: 'probe' };
      },
    };
    const pathKey = process.platform === 'win32' ? 'Path' : 'PATH';
    const env = Object.fromEntries(
      Object.entries(process.env).filter(([k]) => k.toUpperCase() !== 'PATH'),
    );
    await runAnalyzers([analyzer], {
      root,
      files,
      config: config(),
      log: silentLogger,
      signalHandlers: false,
      confineRoots: [extra],
      env: { ...env, [pathKey]: [path.join(extra, 'bin'), outside].join(d) },
    });
    expect(ctxPath).toBe(outside);
    expect(execSeen).toEqual({ [pathKey]: outside });
  });

  it('caps an analyzer timeout at maxTimeoutSeconds', { timeout: 20_000 }, async () => {
    const { root, files, toolPath } = setup();
    const [c] = await runAnalyzers([fake('gitleaks', toolPath, 'hang')], {
      root,
      files,
      config: config({ gitleaks: { timeoutSeconds: 900 } }),
      log: silentLogger,
      signalHandlers: false,
      maxTimeoutSeconds: 1,
    });
    expect(c).toMatchObject({ status: 'timeout', reason: 'timed out after 1 s' });
  });

  describe('probe reuse', () => {
    /** A prober that runs `command script log` with `reuse`; the script logs one line per start. */
    function probing(command: string, script: string, log: string): Analyzer {
      return {
        id: 'eslint',
        languages: [],
        prepare: async (ctx) => {
          await ctx.exec(command, [script, log], { timeoutMs: 10_000, reuse: true });
          return { skip: 'probe' };
        },
      };
    }
    const starts = (log: string) =>
      existsSync(log) ? readFileSync(log, 'utf8').split('\n').filter(Boolean).length : 0;
    const run = (a: Analyzer, root: string, files: ScopeFile[], probes: ProbeCache) =>
      runAnalyzers([a], {
        root,
        files,
        config: config(),
        log: silentLogger,
        signalHandlers: false,
        probes,
      });
    const SCRIPT = (exit: number) =>
      `require('fs').appendFileSync(process.argv[2], 'x\\n'); process.exit(${exit});\n`;
    /** The probed "binary": a copy of node, so its mtime can change without touching node. */
    function binary(root: string): string {
      const copy = path.join(root, process.platform === 'win32' ? 'probe-bin.exe' : 'probe-bin');
      copyFileSync(process.execPath, copy);
      return copy;
    }

    it('reuses a reuse: true probe within one cache, and runs it again after the binary changes', async () => {
      const { root, files } = setup();
      const script = path.join(root, 'probe.cjs');
      writeFileSync(script, SCRIPT(0));
      const log = path.join(root, 'starts.log');
      const command = binary(root);
      const probes = createProbeCache();
      const analyzer = probing(command, script, log);
      await run(analyzer, root, files, probes);
      await run(analyzer, root, files, probes);
      expect(starts(log)).toBe(1);
      const later = new Date(Date.now() + 60_000);
      utimesSync(command, later, later);
      await run(analyzer, root, files, probes);
      expect(starts(log)).toBe(2);
    });

    it('never caches a probe whose command cannot be stat-ed', async () => {
      const { root, files } = setup();
      const script = path.join(root, 'probe.cjs');
      writeFileSync(script, SCRIPT(0));
      const log = path.join(root, 'starts.log');
      // A bare name is resolved through PATH when spawned, but stat-ed in the working directory.
      const analyzer = probing('node', script, log);
      const probes = createProbeCache();
      await run(analyzer, root, files, probes);
      await run(analyzer, root, files, probes);
      expect(starts(log)).toBe(2);
      expect(probes.size).toBe(0);
    });

    it('never reuses a probe that exited non-zero', async () => {
      const { root, files } = setup();
      const script = path.join(root, 'probe.cjs');
      writeFileSync(script, SCRIPT(3));
      const log = path.join(root, 'starts.log');
      const analyzer = probing(binary(root), script, log);
      const probes = createProbeCache();
      await run(analyzer, root, files, probes);
      await run(analyzer, root, files, probes);
      expect(starts(log)).toBe(2);
    });
  });
});

describe('emergencyCleanup', () => {
  it('always returns an exit code and never throws, even if a cleanup step (here, logging) does (fix-round-3 finding 2)', () => {
    const throwingLog: Logger = {
      ...silentLogger,
      debug: () => {
        throw new Error('logger exploded');
      },
    };
    expect(() => emergencyCleanup('SIGINT', throwingLog)).not.toThrow();
    expect(emergencyCleanup('SIGINT', silentLogger)).toBe(130);
    expect(emergencyCleanup('SIGTERM', silentLogger)).toBe(143);
    expect(emergencyCleanup('SIGHUP', silentLogger)).toBe(129);
  });
});

describe('spawnFailureReason', () => {
  it('is "not installed" only for ENOENT, "could not start" for anything else (fix-round-2 finding 5)', () => {
    expect(spawnFailureReason('ENOENT')).toBe('not installed');
    expect(spawnFailureReason('EACCES')).toBe('could not start');
    expect(spawnFailureReason(undefined)).toBe('could not start');
  });

  it('names a program Windows blocks, when the file exists', () => {
    const exe = path.join(tmp('qualor-blocked-'), 'ruff.exe');
    writeFileSync(exe, '');
    expect(spawnFailureReason('EUNKNOWN', exe, 'win32')).toBe(blockedReason(exe));
    expect(spawnFailureReason('EUNKNOWN', exe, 'linux')).toBe('could not start');
    expect(spawnFailureReason('EUNKNOWN', exe + '.missing', 'win32')).toBe('could not start');
    expect(spawnFailureReason('ENOENT')).toBe('not installed');
  });
});

describe('the collected preparation (plan 2D)', () => {
  it('records a collected preparation as ok without starting a process (plan 2D)', async () => {
    const sarif = { version: '2.1.0', runs: [] };
    const analyzer: Analyzer = {
      id: 'roslyn',
      languages: ['csharp'],
      prepare: () => Promise.resolve({ collected: { sarif, version: '5.9.0' } }),
    };
    const [capture] = await runAnalyzers([analyzer], {
      root: tmp(),
      config: parseConfig({ version: 1, analyzers: { roslyn: { enabled: true } } }),
      files: [],
      log: silentLogger,
    });
    expect(capture).toMatchObject({
      engineId: 'roslyn',
      status: 'ok',
      version: '5.9.0',
      sarif,
      required: true,
    });
  });

  it('passes the dotnet run to the context', async () => {
    let seen: unknown = 'unset';
    const analyzer: Analyzer = {
      id: 'roslyn',
      languages: [],
      prepare: (ctx) => {
        seen = ctx.dotnet;
        return Promise.resolve({ skip: 'x' });
      },
    };
    await runAnalyzers([analyzer], {
      root: tmp(),
      config: parseConfig({ version: 1 }),
      files: [],
      log: silentLogger,
      dotnet: { kind: 'no-build' },
    });
    expect(seen).toEqual({ kind: 'no-build' });
  });

  it("passes the scan's vulnerability database directory to the context, null by default", async () => {
    const seen: unknown[] = [];
    const analyzer: Analyzer = {
      id: 'trivy',
      languages: [],
      prepare: (ctx) => {
        seen.push([ctx.trivyDatabaseDir, ctx.trivyCacheSkipDir]);
        return Promise.resolve({ skip: 'x' });
      },
    };
    const base = { root: tmp(), config: parseConfig({ version: 1 }), files: [], log: silentLogger };
    const chosen = tmp();
    await runAnalyzers([analyzer], {
      ...base,
      trivyDatabaseDir: chosen,
      trivyCacheSkipDir: 'ci/t',
    });
    await runAnalyzers([analyzer], base);
    expect(seen).toEqual([
      [chosen, 'ci/t'],
      [null, null],
    ]);
  });
});

describe('mapLimit', () => {
  it('never runs more than the limit at once and keeps the order', async () => {
    let active = 0;
    let peak = 0;
    const out = await mapLimit([1, 2, 3, 4, 5, 6], 2, async (n) => {
      active++;
      peak = Math.max(peak, active);
      await new Promise((r) => setTimeout(r, 10));
      active--;
      return n * 10;
    });
    expect(out).toEqual([10, 20, 30, 40, 50, 60]);
    expect(peak).toBe(2);
  });
});

describe('exclusiveGroups', () => {
  it('runs one group in call order, carries on after a rejection, and leaves other groups free', async () => {
    const serialise = exclusiveGroups();
    const order: string[] = [];
    const step =
      (name: string, ms: number, fail = false) =>
      async () => {
        order.push(`start ${name}`);
        await sleep(ms);
        order.push(`end ${name}`);
        if (fail) throw new Error(name);
        return name;
      };
    const results = await Promise.allSettled([
      serialise('opengrep', step('a', 30, true)),
      serialise('opengrep', step('b', 10)),
      serialise('other', step('c', 5)),
      serialise(undefined, step('d', 5)),
    ]);
    expect(results.map((r) => r.status)).toEqual([
      'rejected',
      'fulfilled',
      'fulfilled',
      'fulfilled',
    ]);
    // c and d do not wait for a; b starts only after a ended.
    expect(order.indexOf('start c')).toBeLessThan(order.indexOf('end a'));
    expect(order.indexOf('start d')).toBeLessThan(order.indexOf('end a'));
    expect(order.indexOf('start b')).toBeGreaterThan(order.indexOf('end a'));
  });
});

describe('execEnv (ruling A9-18)', () => {
  const root = path.resolve('/repo');
  const base = { PATH: '/usr/bin', PHPRC: '/repo', KEEP: 'k' };
  it('leaves an analyzer environment as it is without env or dropEnv', () => {
    const analyzerEnv = execEnv({ ...base, QUALOR_SERVER_TOKEN: 'secret' }, {}, root);
    expect(analyzerEnv).toEqual(base);
    expect(execEnv(analyzerEnv, {}, root)).toEqual(analyzerEnv);
  });
  it('drops names, adds env, and sanitizes again', () => {
    const env = execEnv(
      base,
      { env: { LC_ALL: 'C.UTF-8', QUALOR_SERVER_TOKEN: 'secret' }, dropEnv: (n) => n === 'PHPRC' },
      root,
    );
    expect(env).toMatchObject({ PATH: '/usr/bin', KEEP: 'k', LC_ALL: 'C.UTF-8' });
    expect(env).not.toHaveProperty('PHPRC');
    expect(env).not.toHaveProperty('QUALOR_SERVER_TOKEN');
  });
});

describe('analyzer duration lines', () => {
  afterEach(() => vi.restoreAllMocks());

  const collecting = (id: AnalyzerId, results: number): Analyzer => ({
    id,
    languages: [],
    prepare: () =>
      Promise.resolve({
        collected: {
          version: null,
          sarif: {
            version: '2.1.0',
            runs: [
              {
                tool: { driver: { name: id } },
                results: Array.from({ length: results }, () => ({})),
              },
            ],
          },
        },
      }),
  });

  it('logs one line per analyzer that ran, with its duration', async () => {
    const { root, files, toolPath } = setup();
    // Each analyzer reads the clock at its start and at its end: 1.2 s, then 0.4 s.
    const ticks = [0, 1200, 5000, 5400];
    vi.spyOn(performance, 'now').mockImplementation(() => ticks.shift() ?? 9999);
    const lines: string[] = [];
    const log = { ...silentLogger, info: (m: string) => lines.push(m) };
    await runAnalyzers(
      [collecting('sonarjs', 12), collecting('eslint', 0), fake('pmd', toolPath, 'crash')],
      {
        root,
        files,
        config: config({ pmd: { enabled: false } }),
        log,
        concurrency: 1,
      },
    );
    expect(lines).toEqual([
      'sonarjs: 1.2 s, 12 findings',
      'eslint: 0.4 s, 0 findings',
      'pmd: skipped (disabled in qualor.yml)',
    ]);
  });

  it('keeps the failure line of a failed analyzer and adds no duration line', async () => {
    const { root, files, toolPath } = setup();
    const infos: string[] = [];
    const warns: string[] = [];
    const log = {
      ...silentLogger,
      info: (m: string) => infos.push(m),
      warn: (m: string) => warns.push(m),
    };
    await runAnalyzers([fake('eslint', toolPath, 'crash')], {
      root,
      files,
      config: config(),
      log,
    });
    expect(infos).toEqual([]);
    expect(warns).toEqual(['eslint: failed (exited with code 2)']);
  });
});

const PART_TOOL = `
import { writeFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import path from 'node:path';
const [mode, out, name] = process.argv.slice(2);
const log = JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name } }, results: [] }] });
if (mode === 'ok') writeFileSync(out, log);
else if (mode === 'stdout' || mode === 'stdout-missing') process.stdout.write('line-1\\nline-2\\n');
else if (mode === 'stdout-big') process.stdout.write('x'.repeat(200 * 1024) + 'END\\n');
else if (mode === 'stdout-huge') {
  const b = Buffer.alloc(1024 * 1024, 97);
  let n = 257;
  (function go() { while (n > 0) { n--; if (!process.stdout.write(b)) return process.stdout.once('drain', go); } })();
}
else if (mode === 'crash') process.exit(2);
else if (mode === 'grandchild') {
  spawn(process.execPath, ['-e', 'setTimeout(() => {}, 1800)'], { stdio: 'inherit', detached: true }).unref();
  process.stdout.write('x');
}
else if (mode === 'hang') { writeFileSync(path.join(process.cwd(), name + '.up'), ''); setInterval(() => {}, 1000); }
`;

describe('stdoutToFile and analyzer parts', () => {
  const NOTE_MAIN = 'the quality findings are included';
  const NOTE_PART = 'the part findings are included';
  const names = (c: SarifCapture | undefined): string[] =>
    ((c?.sarif as { runs: { tool: { driver: { name: string } } }[] }).runs ?? []).map(
      (r) => r.tool.driver.name,
    );

  function partSetup() {
    const { root, files } = setup();
    writeTree(root, { 'tool2.mjs': PART_TOOL });
    return { root, files, tool: path.join(root, 'tool2.mjs') };
  }

  /** A command running `tool2.mjs` in `mode`; stdout commands write to `sarifPath`. */
  function cmd(
    tool: string,
    ctx: { root: string; workDir: string },
    mode: string,
    name: string,
    file: string,
  ): AnalyzerCommand {
    const sarifPath = path.join(ctx.workDir, file);
    const toStdout = mode.startsWith('stdout') || mode === 'grandchild';
    return {
      command: process.execPath,
      args: [tool, mode, sarifPath, name],
      cwd: ctx.root,
      sarifPath,
      okExitCodes: [0],
      ...(toStdout && {
        stdoutToFile: true,
        outputFormat: 'text' as const,
        transform: (text: unknown) => ({
          version: '2.1.0',
          runs: [{ tool: { driver: { name: `${name}:${String(text).length}` } }, results: [] }],
        }),
      }),
    };
  }

  function composed(
    tool: string,
    mainMode: string,
    partMode: string | { unavailable: string },
    extra: { salvage?: boolean; variant?: string } = {},
  ): Analyzer {
    return {
      id: 'qualor',
      languages: [],
      ...(extra.variant !== undefined && { variant: extra.variant }),
      prepare: (ctx) =>
        Promise.resolve({
          run: {
            ...cmd(tool, ctx, mainMode, 'Main', 'main.sarif'),
            ...(extra.salvage === true && {
              salvage: {
                sarif: { version: '2.1.0', runs: [{ tool: { driver: { name: 'Salvage' } } }] },
                version: 'engine 1',
              },
            }),
          },
          part: {
            name: 'ast-grep',
            run:
              typeof partMode === 'string'
                ? cmd(tool, ctx, partMode, 'Part', 'part.out')
                : partMode,
            mainKeptNote: NOTE_MAIN,
            partKeptNote: NOTE_PART,
          },
        }),
    };
  }

  const opts = (root: string, files: ScopeFile[], enabled?: true) => ({
    root,
    files,
    config: config({ qualor: { enabled: enabled ?? 'auto', timeoutSeconds: 2 } }),
    log: silentLogger,
    signalHandlers: false,
  });

  it('writes stdout to sarifPath when stdoutToFile is set', async () => {
    const { root, files, tool } = partSetup();
    const a: Analyzer = {
      id: 'eslint',
      languages: [],
      prepare: (ctx) => Promise.resolve({ run: cmd(tool, ctx, 'stdout-big', 'One', 'o.out') }),
    };
    const [c] = await runAnalyzers([a], opts(root, files));
    // 200 KiB + "END\n" read whole, more than the 64 KiB tail.
    expect(c).toMatchObject({ status: 'ok' });
    expect(names(c)).toEqual([`One:${200 * 1024 + 4}`]);
  });

  it(
    'fails a stdoutToFile run whose output passes the SARIF bound',
    { timeout: 60_000 },
    async () => {
      const { root, files, tool } = partSetup();
      const a: Analyzer = {
        id: 'eslint',
        languages: [],
        prepare: (ctx) => Promise.resolve({ run: cmd(tool, ctx, 'stdout-huge', 'One', 'o.out') }),
      };
      const [c] = await runAnalyzers([a], opts(root, files));
      expect(c).toMatchObject({ status: 'failed', reason: 'SARIF output is larger than 256 MiB' });
    },
  );

  it('joins the main log and the part log when both are ok', async () => {
    const { root, files, tool } = partSetup();
    const [c] = await runAnalyzers([composed(tool, 'ok', 'stdout')], opts(root, files));
    expect(c).toMatchObject({ status: 'ok', reason: null });
    expect(c?.salvaged).toBeUndefined();
    expect(names(c)).toEqual(['Main', 'Part:14']);
  });

  it.each([
    ['crash', 'failed', 'ast-grep: exited with code 2'],
    ['hang', 'timeout', 'ast-grep: timed out after 2 s'],
  ])('keeps the main log when the part %s', { timeout: 20_000 }, async (mode, status, reason) => {
    const { root, files, tool } = partSetup();
    const [c] = await runAnalyzers([composed(tool, 'ok', mode)], opts(root, files));
    expect(c).toMatchObject({ status, reason: `${reason}; ${NOTE_MAIN}`, salvaged: true });
    expect(names(c)).toEqual(['Main']);
  });

  it('keeps the main log when the part is unavailable: skipped, or failed when required', async () => {
    const { root, files, tool } = partSetup();
    const part = { unavailable: 'ast-grep is not installed' };
    const [skipped] = await runAnalyzers([composed(tool, 'ok', part)], opts(root, files));
    expect(skipped).toMatchObject({
      status: 'skipped',
      unavailable: true,
      reason: `ast-grep is not installed; ${NOTE_MAIN}`,
      salvaged: true,
    });
    expect(names(skipped)).toEqual(['Main']);
  });

  it('a required engine whose part is unavailable fails', async () => {
    const { root, files, tool } = partSetup();
    const part = { unavailable: 'ast-grep is not installed' };
    const [failed] = await runAnalyzers([composed(tool, 'ok', part)], opts(root, files, true));
    expect(failed).toMatchObject({
      status: 'failed',
      unavailable: true,
      reason: `ast-grep is not installed; ${NOTE_MAIN}`,
      salvaged: true,
    });
    expect(requiredFailures([failed as SarifCapture])).toEqual(['qualor']);
  });

  it('keeps the part log when the main run fails, after the main salvage', async () => {
    const { root, files, tool } = partSetup();
    const [plain] = await runAnalyzers([composed(tool, 'crash', 'stdout')], opts(root, files));
    expect(plain).toMatchObject({
      status: 'failed',
      reason: `exited with code 2; ${NOTE_PART}`,
      salvaged: true,
    });
    expect(names(plain)).toEqual(['Part:14']);
    const [kept] = await runAnalyzers(
      [composed(tool, 'crash', 'stdout', { salvage: true })],
      opts(root, files),
    );
    expect(kept).toMatchObject({
      status: 'failed',
      reason: `exited with code 2; ${SALVAGE_NOTE}; ${NOTE_PART}`,
      salvaged: true,
      version: 'engine 1',
    });
    expect(names(kept)).toEqual(['Salvage', 'Part:14']);
  });

  it('keeps the main timeout status with the part log', { timeout: 20_000 }, async () => {
    const { root, files, tool } = partSetup();
    const [c] = await runAnalyzers([composed(tool, 'hang', 'stdout')], opts(root, files));
    expect(c).toMatchObject({
      status: 'timeout',
      reason: `timed out after 2 s; ${NOTE_PART}`,
      salvaged: true,
    });
    expect(names(c)).toEqual(['Part:14']);
  });

  it('is as without a part when both halves fail', async () => {
    const { root, files, tool } = partSetup();
    const [c] = await runAnalyzers([composed(tool, 'crash', 'crash')], opts(root, files));
    expect(c).toMatchObject({ status: 'failed', reason: 'exited with code 2' });
    expect(c?.salvaged).toBeUndefined();
    expect(c?.sarif).toBeUndefined();
    const [s] = await runAnalyzers(
      [composed(tool, 'crash', 'crash', { salvage: true })],
      opts(root, files),
    );
    expect(s).toMatchObject({ reason: `exited with code 2; ${SALVAGE_NOTE}`, salvaged: true });
    expect(names(s)).toEqual(['Salvage']);
  });

  it('runs both halves and joins the main log before the part log', async () => {
    const { root, files, tool } = partSetup();
    const [c] = await runAnalyzers([composed(tool, 'ok', 'ok')], opts(root, files));
    expect(names(c)).toEqual(['Main', 'Part']);
  });

  /** Waits until the tool's `hang` mode has started (it writes `<name>.up` in the root). */
  async function started(root: string, name: string): Promise<void> {
    const marker = path.join(root, `${name}.up`);
    for (let i = 0; i < 200 && !existsSync(marker); i++) await sleep(50);
    expect(existsSync(marker)).toBe(true);
  }

  it.each(['main', 'part'])(
    'an aborted composed capture is cancelled while the %s runs',
    { timeout: 20_000 },
    async (half) => {
      const { root, files, tool } = partSetup();
      const analyzer = composed(
        tool,
        half === 'main' ? 'hang' : 'ok',
        half === 'part' ? 'hang' : 'ok',
      );
      const controller = new AbortController();
      const promise = runAnalyzers([analyzer], {
        ...opts(root, files),
        config: config({ qualor: { timeoutSeconds: 30 } }),
        signal: controller.signal,
      });
      await started(root, half === 'main' ? 'Main' : 'Part');
      controller.abort();
      const [c] = await promise;
      expect(c).toMatchObject({ status: 'failed', reason: 'cancelled' });
      expect(c?.sarif).toBeUndefined();
      expect(c?.salvaged).toBeUndefined();
    },
  );

  it('an abort between the halves is cancelled and the main run never starts', async () => {
    const { root, files, tool } = partSetup();
    const controller = new AbortController();
    const base = composed(tool, 'hang', 'stdout');
    const analyzer: Analyzer = {
      ...base,
      prepare: async (ctx) => {
        const prep = await base.prepare(ctx);
        if (!('part' in prep) || prep.part === undefined || 'unavailable' in prep.part.run)
          throw new Error('no part');
        // The part's conversion runs after its process, before the main command would start.
        const transform = () => {
          controller.abort();
          return { runs: [] };
        };
        return { ...prep, part: { ...prep.part, run: { ...prep.part.run, transform } } };
      },
    };
    const [c] = await runAnalyzers([analyzer], { ...opts(root, files), signal: controller.signal });
    expect(c).toMatchObject({ status: 'failed', reason: 'cancelled' });
    expect(c?.sarif).toBeUndefined();
    expect(existsSync(path.join(root, 'Main.up'))).toBe(false);
  });

  it('is as without a part when the main run fails and the part is unavailable', async () => {
    const { root, files, tool } = partSetup();
    const part = { unavailable: 'ast-grep is not installed' };
    const [c] = await runAnalyzers([composed(tool, 'crash', part)], opts(root, files));
    expect(c).toMatchObject({ status: 'failed', reason: 'exited with code 2' });
    expect(c?.salvaged).toBeUndefined();
    expect(c?.unavailable).toBeUndefined();
  });

  it.each([
    ['a stdout file that cannot be written', 'stdout-missing'],
    ['stdout still open after the grace period', 'grandchild'],
  ])(
    'a part with %s fails with a fixed reason, never ok or a timeout',
    { timeout: 20_000 },
    async (_what, mode) => {
      const { root, files, tool } = partSetup();
      const base = composed(tool, 'ok', mode);
      const analyzer: Analyzer = {
        ...base,
        prepare: async (ctx) => {
          const prep = await base.prepare(ctx);
          if (!('part' in prep) || prep.part === undefined || 'unavailable' in prep.part.run)
            throw new Error('no part');
          const sarifPath =
            mode === 'stdout-missing'
              ? path.join(ctx.workDir, 'missing', 'part.out')
              : prep.part.run.sarifPath;
          return { ...prep, part: { ...prep.part, run: { ...prep.part.run, sarifPath } } };
        },
      };
      const [c] = await runAnalyzers([analyzer], opts(root, files));
      expect(c).toMatchObject({
        status: 'failed',
        reason: `ast-grep: could not save its output; ${NOTE_MAIN}`,
        salvaged: true,
      });
      expect(names(c)).toEqual(['Main']);
      // The grandchild (1.8 s, past the 1 s close grace) holds the stdout file: let it exit, so
      // Windows can remove the temporary directory after the test.
      if (mode === 'grandchild') await new Promise((resolve) => setTimeout(resolve, 2_000));
    },
  );

  it('fails a main stdout file that cannot be written', async () => {
    const { root, files, tool } = partSetup();
    const a: Analyzer = {
      id: 'eslint',
      languages: [],
      prepare: (ctx) =>
        Promise.resolve({
          run: cmd(tool, ctx, 'stdout-big', 'One', path.join('missing', 'o.out')),
        }),
    };
    const [c] = await runAnalyzers([a], opts(root, files));
    expect(c).toMatchObject({ status: 'failed', reason: 'could not save its output' });
  });

  it("copies the analyzer's variant to the capture", async () => {
    const { root, files, tool } = partSetup();
    const [a, b] = await runAnalyzers(
      [composed(tool, 'ok', 'ok', { variant: 'quality' }), fake('eslint', tool, 'ok')],
      opts(root, files),
    );
    expect(a?.variant).toBe('quality');
    expect(b).not.toHaveProperty('variant');
  });

  it('appends a named salvage note instead of SALVAGE_NOTE', async () => {
    const { root, files, tool } = partSetup();
    const salvage = { sarif: { runs: [] }, version: null, note: 'custom note' };
    const a: Analyzer = {
      id: 'eslint',
      languages: [],
      prepare: (ctx) =>
        Promise.resolve({ run: { ...cmd(tool, ctx, 'crash', 'One', 'o.out'), salvage } }),
    };
    const u: Analyzer = {
      id: 'pmd',
      languages: [],
      prepare: () => Promise.resolve({ unavailable: 'not installed', salvage }),
    };
    const [c, d] = await runAnalyzers([a, u], opts(root, files));
    expect(c?.reason).toBe('exited with code 2; custom note');
    expect(d?.reason).toBe('not installed; custom note');
  });

  it("names the run before its reason when the salvage gives the run's name (plan 0.18-7)", async () => {
    const { root, files, tool } = partSetup();
    const salvage = {
      sarif: { runs: [] },
      version: null,
      note: 'custom note',
      runName: 'ast-grep',
    };
    const run = (id: AnalyzerId, mode: string): Analyzer => ({
      id,
      languages: [],
      prepare: (ctx) =>
        Promise.resolve({ run: { ...cmd(tool, ctx, mode, 'One', 'o.out'), salvage } }),
    });
    const u: Analyzer = {
      id: 'pmd',
      languages: [],
      prepare: () => Promise.resolve({ unavailable: 'not installed', salvage }),
    };
    // `qualor` has the 2 s timeout.
    const [c, t, d] = await runAnalyzers(
      [run('eslint', 'crash'), run('qualor', 'hang'), u],
      opts(root, files),
    );
    expect(c).toMatchObject({
      reason: 'ast-grep: exited with code 2; custom note',
      salvaged: true,
    });
    expect(t).toMatchObject({
      status: 'timeout',
      reason: 'ast-grep: timed out after 2 s; custom note',
    });
    // A run that cannot start has no reason of its own to name: as an unavailable part's.
    expect(d?.reason).toBe('not installed; custom note');
  });
});
