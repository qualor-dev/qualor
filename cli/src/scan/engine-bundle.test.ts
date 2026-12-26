import { chmodSync } from 'node:fs';
import path from 'node:path';
import { parseConfig, type Language, type QualorConfigInput } from '@qualor/shared';
import { describe, expect, it, vi } from 'vitest';
import { fakeContext, type FakeContextOptions } from '../../test/analyzers';
import { useTempDirs, writeTree } from '../../test/tmp';
import { builtinAnalyzers } from '../analyzers/registry';
import type { ProcessResult } from '../analyzers/process';
import type { Analyzer, AnalyzerContext, AnalyzerId, Preparation } from '../analyzers/types';
import type { DiscoverEnginesInput } from '../check/engines';
import type { ResolvedEngines } from '../check/types';
import type { ScopeFile } from '../discovery/discover';
import { createLogger } from '../log';
import { PMD_EDITOR_JARS } from '../lsp/pmd-launcher';
import { analyzersWithoutTools, withEngineBundle, type EngineBundleInput } from './engine-bundle';

vi.mock('node:fs', async (original) =>
  (await import('../../test/no-image')).withoutImage(await original()),
);

const tempDir = useTempDirs();
const EXE = process.platform === 'win32' ? '.exe' : '';

function exe(dir: string, name: string): string {
  const file = path.join(dir, `${name}${EXE}`);
  writeTree(dir, { [`${name}${EXE}`]: '#!/bin/sh\n' });
  chmodSync(file, 0o755);
  return file;
}

const EXTENSIONS: Partial<Record<Language, string>> = {
  python: 'py',
  typescript: 'ts',
  javascript: 'js',
  java: 'java',
  go: 'go',
  csharp: 'cs',
  ruby: 'rb',
};

interface Setup {
  work: string;
  root: string;
  /** A `PATH` directory outside the repository. */
  bin: string;
  bundle: ResolvedEngines;
  input: (o?: Partial<Omit<EngineBundleInput, 'config'>> & { config?: Settings }) => {
    o: EngineBundleInput;
    calls: DiscoverEnginesInput[];
    lines: string[];
  };
  ctx: (o: EngineBundleInput, exec?: FakeContextOptions['exec']) => AnalyzerContext;
}
type Settings = Omit<QualorConfigInput, 'version'>;

function files(root: string, languages: readonly Language[], kind: 'main' | 'test' = 'main') {
  return languages.map((language): ScopeFile => {
    const rel = `src/a.${EXTENSIONS[language] ?? 'txt'}`;
    writeTree(root, { [rel]: 'x\n' });
    return {
      path: rel,
      absPath: path.join(root, ...rel.split('/')),
      language,
      grammar: null,
      kind,
      size: 2,
    };
  });
}

/** A repository, a `PATH` directory with `tools`, and a complete bundle below `at` (default: outside). */
function setup(languages: readonly Language[], tools: readonly string[] = [], at?: string): Setup {
  const work = tempDir();
  const root = path.join(work, 'repo');
  const bin = path.join(work, 'bin');
  writeTree(root, { 'README.md': '# x\n' });
  writeTree(bin, { 'README.md': '' });
  for (const t of tools) exe(bin, t);
  const base = path.join(work, at ?? 'bundle');
  const engines = path.join(base, 'engines');
  writeTree(base, {
    'engines/sonarjs/run.mjs': '',
    'engines/sonarjs/worker.mjs': '',
    'engines/golang/run.mjs': '',
    'engines/pmd/conf/simplelogger.properties': '',
    ...Object.fromEntries(PMD_EDITOR_JARS.map((j) => [`engines/pmd/lib/${j}`, ''])),
    'rules/manifest.json': '{}',
  });
  const bundle: ResolvedEngines = {
    layout: 'vsix',
    source: base,
    opengrep: exe(engines, 'opengrep'),
    astGrep: exe(engines, 'ast-grep'),
    gitleaks: exe(engines, 'gitleaks'),
    ruff: exe(engines, 'ruff'),
    sonarjsWorker: path.join(engines, 'sonarjs', 'worker.mjs'),
    pmdDir: path.join(engines, 'pmd'),
    pmdBin: null,
    goRunner: path.join(engines, 'golang', 'run.mjs'),
    staticcheck: exe(engines, 'staticcheck'),
    rulesDir: path.join(base, 'rules'),
    node: null,
    warnings: [],
  };
  const scope = files(root, languages);
  return {
    work,
    root,
    bin,
    bundle,
    input: ({ config, ...over } = {}) => {
      const calls: DiscoverEnginesInput[] = [];
      const lines: string[] = [];
      return {
        calls,
        lines,
        o: {
          root,
          config: parseConfig({ version: 1, ...config }),
          files: scope,
          env: { PATH: bin },
          offline: false,
          ca: () => undefined,
          log: createLogger('info', (l) => lines.push(l)),
          discover: async (i) => {
            calls.push(i);
            return bundle;
          },
          ...over,
        },
      };
    },
    ctx: (o, exec) => ({
      ...fakeContext(root, { env: o.env, workDir: tempDir(), ...(exec && { exec }) }),
      config: o.config,
      files: o.files,
      log: o.log,
    }),
  };
}

const all = builtinAnalyzers();
function only(...ids: AnalyzerId[]): Analyzer[] {
  return ids.map((id) => {
    const a = all.find((x) => x.id === id);
    if (a === undefined) throw new Error(`no analyzer ${id}`);
    return a;
  });
}

function command(p: Preparation): string {
  if (!('run' in p)) throw new Error(`did not run: ${JSON.stringify(p)}`);
  return p.run.command;
}

const answers =
  (outputs: Readonly<Record<string, string>>) =>
  (cmd: string): ProcessResult => ({
    exitCode: 0,
    timedOut: false,
    durationMs: 1,
    stdout: outputs[cmd] ?? '',
    stderr: '',
  });

/** An analyzer that only records the context its `prepare` got. */
function recorder(id: AnalyzerId): { analyzer: Analyzer; seen: AnalyzerContext[] } {
  const seen: AnalyzerContext[] = [];
  const analyzer: Analyzer = {
    id,
    languages: [],
    prepare: async (ctx) => {
      seen.push(ctx);
      return { skip: 'recorded' };
    },
  };
  return { analyzer, seen };
}

describe('analyzersWithoutTools', () => {
  const missing = (
    languages: readonly Language[],
    tools: readonly string[],
    config: Settings = {},
    env: Record<string, string> = {},
  ): AnalyzerId[] => {
    const s = setup(languages, tools);
    const { o } = s.input({ config, env: { PATH: s.bin, ...env } });
    return analyzersWithoutTools(all, o);
  };

  it('names Gitleaks in every scan that has none', () => {
    expect(missing([], [])).toEqual(['gitleaks']);
    expect(missing([], ['gitleaks'])).toEqual([]);
  });

  it('names Ruff for Python, and the rules, OpenGrep and ast-grep', () => {
    expect(missing(['python'], ['gitleaks'])).toEqual(['ruff', 'qualor']);
    expect(missing(['python'], ['gitleaks', 'ruff', 'opengrep', 'ast-grep'])).toEqual(['qualor']);
    const rules = { QUALOR_RULES_DIR: tempDir() };
    expect(missing(['python'], ['gitleaks', 'ruff', 'opengrep'], {}, rules)).toEqual(['qualor']);
    expect(missing(['python'], ['gitleaks', 'ruff', 'opengrep', 'ast-grep'], {}, rules)).toEqual(
      [],
    );
  });

  it('names sonarjs for JavaScript and TypeScript where Node is installed', () => {
    const off: Settings = { analyzers: { qualor: { enabled: false } } };
    expect(missing(['typescript'], ['gitleaks', 'node'], off)).toEqual(['sonarjs']);
    expect(missing(['javascript'], ['gitleaks', 'node'], off)).toEqual(['sonarjs']);
    expect(missing(['typescript'], ['gitleaks'], off)).toEqual([]);
    expect(
      missing(['typescript'], ['gitleaks', 'node'], off, { QUALOR_SONARJS_DIR: tempDir() }),
    ).toEqual([]);
  });

  it('names PMD for Java where Java is installed', () => {
    const off: Settings = { analyzers: { qualor: { enabled: false } } };
    expect(missing(['java'], ['gitleaks', 'java'], off)).toEqual(['pmd']);
    expect(missing(['java'], ['gitleaks', 'java', 'pmd'], off)).toEqual([]);
    expect(missing(['java'], ['gitleaks'], off)).toEqual([]);
  });

  it('names staticcheck and go vet for Go where Go and Node are installed', () => {
    const off: Settings = { analyzers: { qualor: { enabled: false } } };
    expect(missing(['go'], ['gitleaks', 'go', 'node'], off)).toEqual(['staticcheck', 'govet']);
    expect(missing(['go'], ['gitleaks', 'node'], off)).toEqual([]);
    expect(missing(['go'], ['gitleaks', 'go'], off)).toEqual([]);
    const runner = { QUALOR_GO_DIR: tempDir() };
    expect(missing(['go'], ['gitleaks', 'go', 'node'], off, runner)).toEqual(['staticcheck']);
  });

  it('names semgrep for rule files of the repository, unless Semgrep itself is asked for', () => {
    const semgrep = (o: object): Settings => ({ analyzers: { semgrep: o } });
    expect(missing([], ['gitleaks'], semgrep({ configs: ['rules/'] }))).toEqual(['semgrep']);
    expect(missing([], ['gitleaks'], semgrep({ configs: ['qualor-default'] }))).toEqual([]);
    expect(missing([], ['gitleaks', 'semgrep'], semgrep({ configs: ['rules/'] }))).toEqual([]);
    expect(missing([], ['gitleaks', 'opengrep'], semgrep({ configs: ['rules/'] }))).toEqual([]);
    expect(missing([], ['gitleaks'], semgrep({ configs: ['rules/'], binary: 'semgrep' }))).toEqual(
      [],
    );
    expect(
      missing([], ['gitleaks', 'semgrep'], semgrep({ configs: ['rules/'], binary: 'opengrep' })),
    ).toEqual(['semgrep']);
  });

  it('leaves out engines that are off, languages out of scope and test files for the rules', () => {
    expect(missing(['ruby'], ['gitleaks'])).toEqual([]);
    expect(missing([], [], { analyzers: { gitleaks: { enabled: false } } })).toEqual([]);
    const s = setup([], ['gitleaks', 'ruff']);
    const { o } = s.input({ files: files(s.root, ['python'], 'test') });
    expect(analyzersWithoutTools(all, o)).toEqual([]);
  });

  it('never counts a tool inside the checkout as installed', () => {
    const s = setup([], []);
    exe(path.join(s.root, 'bin'), 'gitleaks');
    const { o } = s.input({ env: { PATH: path.join(s.root, 'bin') } });
    expect(analyzersWithoutTools(all, o)).toEqual(['gitleaks']);
  });
});

describe('withEngineBundle', () => {
  it('does not look for the bundle when every tool is there', async () => {
    const s = setup(
      ['python', 'typescript', 'go'],
      ['gitleaks', 'ruff', 'opengrep', 'ast-grep', 'node', 'go', 'staticcheck'],
    );
    const { o, calls } = s.input({
      env: {
        PATH: s.bin,
        QUALOR_RULES_DIR: tempDir(),
        QUALOR_SONARJS_DIR: tempDir(),
        QUALOR_GO_DIR: tempDir(),
      },
    });
    expect(await withEngineBundle(all, o)).toBe(all);
    expect(calls).toEqual([]);
  });

  it('does not look for it for a language that is not in scope or an engine that is off', async () => {
    const s = setup(['python'], ['gitleaks']);
    const { o, calls } = s.input({
      config: { analyzers: { ruff: { enabled: false }, qualor: { enabled: false } } },
    });
    expect(await withEngineBundle(all, o)).toBe(all);
    expect(calls).toEqual([]);
  });

  it("asks discovery with the scan's root, environment and CA, and offline only when told", async () => {
    const s = setup([]);
    const online = s.input({ ca: () => ['PEM'] });
    await withEngineBundle(all, online.o);
    expect(online.calls).toHaveLength(1);
    expect(online.calls[0]).toMatchObject({ root: s.root, offline: false, ca: ['PEM'] });
    // The scan has looked in /opt/qualor itself, tool by tool. A server may live there too.
    expect(online.calls[0]).toMatchObject({ scannerRoot: null });
    expect(online.calls[0]?.env).toBe(online.o.env);
    const ca = vi.fn(() => ['PEM']);
    const offline = s.input({ offline: true, ca });
    await withEngineBundle(all, offline.o);
    expect(offline.calls[0]).toMatchObject({ offline: true });
    expect(ca).not.toHaveBeenCalled();
  });

  it('goes on without the CA file that cannot be read', async () => {
    const s = setup([]);
    const { o, calls, lines } = s.input({
      ca: () => {
        throw new Error('cannot use ca.pem');
      },
    });
    await withEngineBundle(all, o);
    expect(calls).toHaveLength(1);
    expect(calls[0]).not.toHaveProperty('ca');
    expect(lines.join('\n')).toContain('cannot use ca.pem');
  });

  it('keeps the tool on PATH and takes only the missing ones from the bundle', async () => {
    const s = setup(['python'], ['gitleaks']);
    const { o } = s.input({ config: { analyzers: { qualor: { enabled: false } } } });
    const [gitleaks, ruff] = await withEngineBundle(only('gitleaks', 'ruff'), o);
    const ctx = s.ctx(o, answers({ [s.bundle.ruff ?? '']: 'ruff 0.16.9' }));
    expect(command(await gitleaks!.prepare(ctx))).toBe(path.join(s.bin, `gitleaks${EXE}`));
    expect(command(await ruff!.prepare(ctx))).toBe(s.bundle.ruff);
  });

  it("runs sonarjs, the Go runner and the rules from the bundle's directories", async () => {
    const s = setup(['typescript', 'go'], ['gitleaks', 'node', 'go']);
    const { o } = s.input();
    for (const [id, name, dir] of [
      ['sonarjs', 'QUALOR_SONARJS_DIR', path.dirname(s.bundle.sonarjsWorker ?? '')],
      ['govet', 'QUALOR_GO_DIR', path.dirname(s.bundle.goRunner ?? '')],
      ['qualor', 'QUALOR_RULES_DIR', s.bundle.rulesDir],
    ] as const) {
      const r = recorder(id);
      const [a] = await withEngineBundle([r.analyzer], o);
      await a!.prepare(s.ctx(o));
      expect(r.seen[0]?.env[name], id).toBe(dir);
    }
    const [sonarjs] = await withEngineBundle(only('sonarjs'), o);
    const prep = await sonarjs!.prepare(s.ctx(o));
    expect(command(prep)).toBe(path.join(s.bin, `node${EXE}`));
    expect('run' in prep && prep.run.args.join(' ')).toContain(path.join('sonarjs', 'run.mjs'));
  });

  it('lets an explicit QUALOR_RULES_DIR win and still gives the missing binaries', async () => {
    const s = setup(['python'], ['gitleaks']);
    const mine = tempDir();
    const { o } = s.input({ env: { PATH: s.bin, QUALOR_RULES_DIR: mine } });
    const r = recorder('qualor');
    const [a] = await withEngineBundle([r.analyzer], o);
    await a!.prepare(s.ctx(o));
    expect(r.seen[0]?.env['QUALOR_RULES_DIR']).toBe(mine);
    expect(r.seen[0]?.resolveBinary('opengrep')).toBe(s.bundle.opengrep);
    expect(r.seen[0]?.resolveBinary('ast-grep')).toBe(s.bundle.astGrep);
  });

  it("keeps the user's Semgrep when the bundle is used for something else", async () => {
    const s = setup([], ['semgrep']);
    writeTree(s.root, { 'rules/a.yml': 'rules: []\n' });
    const { o, calls } = s.input({ config: { analyzers: { semgrep: { configs: ['rules/'] } } } });
    const [semgrep] = await withEngineBundle(only('semgrep', 'gitleaks'), o);
    expect(calls).toHaveLength(1);
    expect(command(await semgrep!.prepare(s.ctx(o)))).toBe(path.join(s.bin, `semgrep${EXE}`));
  });

  it("runs the repository's own rule files with the bundle's OpenGrep", async () => {
    const s = setup([], ['gitleaks']);
    writeTree(s.root, { 'rules/a.yml': 'rules: []\n' });
    const { o } = s.input({ config: { analyzers: { semgrep: { configs: ['rules/'] } } } });
    const [semgrep] = await withEngineBundle(only('semgrep'), o);
    expect(command(await semgrep!.prepare(s.ctx(o)))).toBe(s.bundle.opengrep);
  });

  it("runs the bundle's Ruff when the one on PATH is not supported, and says so", async () => {
    const s = setup(['python'], ['ruff']);
    const { o, lines } = s.input();
    const [ruff] = await withEngineBundle(only('ruff', 'gitleaks'), o);
    const mine = path.join(s.bin, `ruff${EXE}`);
    const exec = answers({ [mine]: 'ruff 0.17.2', [s.bundle.ruff ?? '']: 'ruff 0.16.9' });
    expect(command(await ruff!.prepare(s.ctx(o, exec)))).toBe(s.bundle.ruff);
    expect(lines.join('\n')).toMatch(/ruff: Ruff 0\.17\.2 is not supported .*engine bundle's/);
  });

  it("keeps the reason of the Ruff on PATH when the bundle's cannot run either", async () => {
    const s = setup(['python'], ['ruff']);
    const { o } = s.input();
    const [ruff] = await withEngineBundle(only('ruff', 'gitleaks'), o);
    const mine = path.join(s.bin, `ruff${EXE}`);
    const exec = answers({ [mine]: 'ruff 0.17.2', [s.bundle.ruff ?? '']: 'ruff 0.18.0' });
    const prep = await ruff!.prepare(s.ctx(o, exec));
    expect('skip' in prep && prep.skip).toContain('Ruff 0.17.2 is not supported');
  });

  it("starts PMD from the bundle's jars with PMD_JAVA_OPTS", async () => {
    const s = setup(['java'], ['gitleaks', 'java']);
    const { o } = s.input({ env: { PATH: s.bin, PMD_JAVA_OPTS: ' -Xmx2g  -Dx=1 ' } });
    const [pmd] = await withEngineBundle(only('pmd'), o);
    const java = path.join(s.bin, `java${EXE}`);
    const exec = (): ProcessResult => ({
      exitCode: 0,
      timedOut: false,
      durationMs: 1,
      stdout: '',
      stderr: 'openjdk version "21.0.2" 2026-01-16',
    });
    const prep = await pmd!.prepare(s.ctx(o, exec));
    expect(command(prep)).toBe(java);
    const args = 'run' in prep ? prep.run.args : [];
    expect(args.slice(0, 2)).toEqual(['-Xmx2g', '-Dx=1']);
    expect(args.join(' ')).toContain(path.join(s.bundle.pmdDir ?? '', 'lib'));
  });

  it('says that PMD needs Java, as a runtime that is missing', async () => {
    const s = setup(['java'], []);
    const { o } = s.input();
    const [pmd] = await withEngineBundle(only('pmd', 'gitleaks'), o);
    const prep = await pmd!.prepare(s.ctx(o));
    expect('unavailable' in prep && prep.unavailable).toContain('PMD needs Java 17 or newer');
  });

  it('never uses a bundle inside the checkout', async () => {
    const s = setup(['python', 'typescript'], ['node'], 'repo/bundle');
    const { o } = s.input();
    const analyzers = only('gitleaks', 'ruff', 'sonarjs', 'qualor');
    expect(await withEngineBundle(analyzers, o)).toBe(analyzers);
  });

  it('changes nothing when no bundle is found', async () => {
    const s = setup(['python']);
    for (const layout of ['path', 'scanner'] as const) {
      const { o } = s.input({ discover: async () => ({ ...s.bundle, layout }) });
      expect(await withEngineBundle(all, o)).toBe(all);
    }
  });

  it('says what it uses the bundle for', async () => {
    const s = setup(['typescript'], ['node']);
    const { o, lines } = s.input();
    await withEngineBundle(all, o);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain(
      `using Qualor's engine bundle in ${s.bundle.source} for sonarjs, qualor, gitleaks`,
    );
  });

  it('says how to install the bundle when the download is off', async () => {
    const s = setup([]);
    const none = async (): Promise<ResolvedEngines> => ({ ...s.bundle, layout: 'path' });
    const hint =
      "Qualor's engine bundle is not installed and the download is off: run `qualor engines install`";
    const flag = s.input({ offline: true, discover: none });
    await withEngineBundle(all, flag.o);
    expect(flag.lines.join('\n')).toContain(hint);
    const variable = s.input({ env: { PATH: s.bin, QUALOR_OFFLINE: '1' }, discover: none });
    await withEngineBundle(all, variable.o);
    expect(variable.lines.join('\n')).toContain(hint);
    const failed = s.input({ discover: none });
    await withEngineBundle(all, failed.o);
    expect(failed.lines).toEqual([]);
  });
});
