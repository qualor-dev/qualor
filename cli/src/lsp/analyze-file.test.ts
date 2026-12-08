import { createHash } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  GO_VERSION,
  parseConfig,
  QUALOR_KIND_PROPERTY,
  QUALOR_SEVERITY_PROPERTY,
  REDACTED,
  reportFingerprints,
  type QualorConfig,
  type ReportEngine,
  type ReportFinding,
} from '@qualor/shared';
import { describe, expect, it, vi } from 'vitest';
import { real } from '../analyzers/binary';
import { createGoAnalyzer } from '../analyzers/golang';
import { QUALOR_RULES_NOT_INSTALLED } from '../analyzers/qualor';
import type { Analyzer, AnalyzerContext, Preparation } from '../analyzers/types';
import type { ScopeFile } from '../discovery/discover';
import { createLogger, type Logger } from '../log';
import { fakeContext } from '../../test/analyzers';
import { commitAll, initRepo } from '../../test/git';
import {
  dryRunReport,
  fakeEngines,
  fakeGovetEngine,
  fakeQualityEngine,
  localRows,
  reportRows,
} from '../../test/lsp-parity';
import { writeQualityPack } from '../../test/quality-pack';
import { useTempDirs, writeTree } from '../../test/tmp';
import {
  analyzeFile,
  applicableEngines,
  GO_UNSAVED,
  HELD_LOG_BYTES,
  HELD_LOG_LINES,
  LOCAL_ENGINES,
  localAnalyzers,
  SONARJS_UNTRUSTED,
  toLocalFindings,
  untrusted,
  type AnalyzeFileDeps,
  type AnalyzeFileInput,
  type LocalEngine,
} from './analyze-file';
import { directoryProblem } from './engines';
import { createLspWorkDir, encodeBuffer } from './mirror';
import { PMD_EDITOR_JARS } from './pmd-launcher';
import type { SonarjsWorker, WorkerOutcome, WorkerRequest } from './sonarjs-worker';
import { findGo, findJava } from './toolchains';

const tmp = useTempDirs();

const ALL: readonly ('qualor' | 'gitleaks' | 'ruff')[] = ['qualor', 'gitleaks', 'ruff'];
const TOO_LARGE = 'the file is larger than 1 MiB, which the editor does not analyse';
// Built at run time so the repository's own Gitleaks check does not flag the source.
const SECRET = `qk7-${'abcdefgh1234'}`;
/** The qualor.yml every repository below holds, and the configuration it loads to. */
const QUALOR_YML = 'version: 1\nsources:\n  exclude:\n    - "gen/**"\n';
const CONFIG: QualorConfig = parseConfig({ version: 1, sources: { exclude: ['gen/**'] } });

/** A repository (git, committed) with `files` and the qualor.yml above. */
function repoWith(files: Record<string, string | Uint8Array>): string {
  const repo = tmp('qualor-lsp-repo-');
  writeTree(repo, { 'qualor.yml': QUALOR_YML, ...files });
  initRepo(repo);
  commitAll(repo, 'files');
  return repo;
}

/** An engines or rules directory outside the folder, holding one file so it is not "empty". */
function filledDir(): string {
  const dir = tmp('qualor-lsp-dir-');
  writeFileSync(path.join(dir, 'README.txt'), 'placeholder\n');
  return dir;
}

interface InputOptions {
  text?: string;
  enabled?: readonly LocalEngine[];
  enginesDir?: string;
  rulesDir?: string;
  workDir?: string;
  signal?: AbortSignal;
  config?: QualorConfig;
}

/** The input for `relPath` of `root`: the text on disk unless given, every engine enabled. */
function input(root: string, relPath: string, o: InputOptions = {}): AnalyzeFileInput {
  return {
    root,
    relPath,
    text: o.text ?? readFileSync(path.join(root, ...relPath.split('/')), 'utf8'),
    config: o.config ?? CONFIG,
    engines: {
      enginesDir: o.enginesDir ?? filledDir(),
      rulesDir: o.rulesDir ?? filledDir(),
      enabled: new Set(o.enabled ?? ALL),
    },
    workDir: o.workDir ?? tmp('qualor-lsp-work-'),
    signal: o.signal ?? new AbortController().signal,
  };
}

/** The fake engines with every `prepare` a spy. */
function spiedFakes() {
  const fakes = fakeEngines();
  const spied = (a: Analyzer) => ({ ...a, prepare: vi.fn(a.prepare) });
  const analyzers = {
    qualor: spied(fakes.qualor),
    gitleaks: spied(fakes.gitleaks),
    ruff: spied(fakes.ruff),
  };
  return { analyzers, spies: ALL.map((id) => analyzers[id].prepare) };
}

/** An analyzer named `id` whose preparation is `prepare`. */
function analyzer(
  id: LocalEngine,
  prepare: Analyzer['prepare'],
  languages: Analyzer['languages'] = [],
): Analyzer {
  return {
    id: id === 'quality' ? 'qualor' : id,
    ...(id === 'quality' && { variant: 'quality' }),
    languages,
    prepare,
  };
}

/** A preparation that runs `node -e code ...args` in the analyzer's root. */
function nodeRun(
  ctx: Parameters<Analyzer['prepare']>[0],
  code: string,
  args: readonly string[] = [],
): Preparation {
  return {
    run: {
      command: process.execPath,
      args: ['-e', code, ...args],
      cwd: ctx.root,
      sarifPath: path.join(ctx.workDir, 'out.sarif'),
      okExitCodes: [0, 1],
    },
  };
}

function collected(sarif: unknown): Promise<Preparation> {
  return Promise.resolve({ collected: { sarif, version: '1.0.0' } });
}

/** One SARIF run of `rules` with one result per entry of `results` (rule id, line), on `uri`. */
function sarifOf(
  rules: readonly Record<string, unknown>[],
  uri: string,
  results: readonly { ruleId: string; line: number | null }[],
): unknown {
  return {
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'test', version: '1.0.0', rules } },
        results: results.map((r) => ({
          ruleId: r.ruleId,
          message: { text: `found by ${r.ruleId}` },
          ...(r.line !== null && {
            locations: [
              {
                physicalLocation: { artifactLocation: { uri }, region: { startLine: r.line } },
              },
            ],
          }),
        })),
      },
    ],
  };
}

/** Every entry below `dir`, links not followed, with its kind, size and modification time. */
function treeState(dir: string): string[] {
  return (readdirSync(dir, { recursive: true }) as string[])
    .map((rel) => {
      const s = lstatSync(path.join(dir, rel));
      return `${rel} ${s.isDirectory() ? 'd' : 'f'} ${s.size} ${s.mtimeMs}`;
    })
    .sort();
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

describe('applicableEngines', () => {
  it("runs qualor on the pack's languages, ruff on Python and gitleaks on any file, among the enabled", () => {
    const all = new Set(ALL);
    expect(applicableEngines('python', all)).toEqual(['qualor', 'gitleaks', 'ruff']);
    expect(applicableEngines('typescript', all)).toEqual(['qualor', 'gitleaks']);
    expect(applicableEngines('other', all)).toEqual(['gitleaks']);
    expect(applicableEngines('python', new Set<LocalEngine>(['ruff']))).toEqual(['ruff']);
  });

  it('runs PMD on Java and staticcheck and go vet on Go', () => {
    const every = new Set(LOCAL_ENGINES);
    expect(applicableEngines('java', every)).toEqual(['qualor', 'quality', 'gitleaks', 'pmd']);
    expect(applicableEngines('go', every)).toEqual([
      'qualor',
      'quality',
      'gitleaks',
      'staticcheck',
      'govet',
    ]);
    expect(applicableEngines('python', every)).not.toContain('pmd');
  });
});

describe('analyzeFile with PMD, staticcheck and go vet', () => {
  const EXE = process.platform === 'win32' ? '.exe' : '';
  const JAVA = 'src/main/java/com/acme/A.java';
  const JAVA_TEXT = 'package com.acme;\n\nclass A {\n  int f() { return 1; }\n}\n';
  const GO = 'm.go';
  const GO_TEXT = 'package m\n\nfunc F() int {\n\treturn 1\n}\n';
  const GO_REPO = { 'go.mod': 'module example.com/m\n\ngo 1.24\n', [GO]: GO_TEXT };
  /** Our own small PMD ruleset, as a repository would hold it. */
  const RULESET = [
    '<?xml version="1.0"?>',
    '<ruleset name="test" xmlns="http://pmd.sourceforge.net/ruleset/2.0.0">',
    '  <description>A repository ruleset.</description>',
    '  <rule ref="category/java/bestpractices.xml/UnusedPrivateField"/>',
    '</ruleset>',
    '',
  ].join('\n');

  /** An engines directory laid out as the VSIX holds it (contracts §C10), parts left out on request. */
  function editorEngines(o: { pmd?: boolean; staticcheck?: boolean; runner?: boolean } = {}) {
    const dir = tmp('qualor-lsp-engines-');
    writeTree(dir, { 'README.txt': 'placeholder\n' });
    if (o.pmd !== false) {
      writeTree(dir, {
        'pmd/conf/simplelogger.properties': '',
        ...Object.fromEntries(PMD_EDITOR_JARS.map((jar) => [`pmd/lib/${jar}`, ''])),
      });
    }
    if (o.staticcheck !== false) {
      writeTree(dir, { [`staticcheck${EXE}`]: '' });
      chmodSync(path.join(dir, `staticcheck${EXE}`), 0o755);
    }
    if (o.runner !== false) writeTree(dir, { 'golang/run.mjs': '// the runner\n' });
    return dir;
  }

  /** A PATH directory outside every folder holding a `java` and a `go`, never run here. */
  function toolchains(o: { java?: boolean; go?: boolean } = {}) {
    const bin = tmp('qualor-lsp-toolchains-');
    const java = path.join(bin, `java${EXE}`);
    const go = path.join(bin, `go${EXE}`);
    for (const [file, wanted] of [
      [java, o.java],
      [go, o.go],
    ] as const) {
      if (wanted === false) continue;
      writeFileSync(file, '');
      chmodSync(file, 0o755);
    }
    return { env: { PATH: bin }, java, go };
  }

  const trustedFor = (repo: string): NonNullable<AnalyzeFileDeps['trusted']> => ({
    node: process.execPath,
    folders: [{ root: repo, uri: pathToFileURL(repo).href }],
  });

  /**
   * An adapter of engine `id` that records the context it was handed and the text of its file
   * (a copy is gone once the run is over), and finds `rule` on line 1.
   */
  function recording(id: LocalEngine, language: 'java' | 'go', rule = 'R1') {
    const seen: { ctx: AnalyzerContext; text: string }[] = [];
    const prepare = vi.fn((ctx: AnalyzerContext) => {
      const [file] = ctx.files as [ScopeFile];
      seen.push({ ctx, text: readFileSync(file.absPath, 'utf8') });
      return collected(sarifOf([{ id: rule }], file.path, [{ ruleId: rule, line: 1 }]));
    });
    return { analyzer: analyzer(id, prepare, [language]), seen, prepare };
  }

  it("runs PMD on the buffer's copy", async () => {
    const repo = repoWith({ [JAVA]: JAVA_TEXT });
    const workDir = tmp('qualor-lsp-work-');
    const text = `${JAVA_TEXT}// edited\n`;
    const pmd = recording('pmd', 'java');
    const result = await analyzeFile(
      input(repo, JAVA, { enabled: ['pmd'], enginesDir: editorEngines(), text, workDir }),
      { analyzers: { pmd: pmd.analyzer }, env: toolchains().env, trusted: trustedFor(repo) },
    );
    expect(result.skipped).toEqual([]);
    expect(pmd.seen).toHaveLength(1);
    const [{ ctx, text: analysed }] = pmd.seen as [{ ctx: AnalyzerContext; text: string }];
    expect(ctx.root).not.toBe(repo);
    expect(ctx.root.startsWith(`${real(workDir)}${path.sep}`)).toBe(true);
    expect(ctx.files.map((f) => f.absPath)).toEqual([path.join(ctx.root, ...JAVA.split('/'))]);
    expect(analysed).toBe(text);
    expect(result.findings.map((f) => [f.ruleKey, f.source])).toEqual([['pmd:R1', 'pmd']]);
    expect(readdirSync(workDir)).toEqual([]);
  });

  it("localAnalyzers builds PMD with the folder's rulesets", async () => {
    const folder = tmp('qualor-lsp-folder-');
    writeTree(folder, { 'config/pmd.xml': RULESET });
    const enginesDir = editorEngines();
    const { env, java } = toolchains();
    const local = localAnalyzers(
      { enginesDir, rulesDir: filledDir(), enabled: new Set(LOCAL_ENGINES) },
      { root: folder, workDir: tmp('qualor-lsp-work-'), env, trusted: trustedFor(folder) },
    );
    // The buffer's copy holds the Java file only: the ruleset is read from the folder.
    const copy = tmp('qualor-lsp-copy-');
    writeTree(copy, { 'src/A.java': JAVA_TEXT });
    const file: ScopeFile = {
      path: 'src/A.java',
      absPath: path.join(copy, 'src', 'A.java'),
      language: 'java',
      grammar: null,
      kind: 'main',
      size: JAVA_TEXT.length,
    };
    const asked: string[] = [];
    const ctx: AnalyzerContext = {
      ...fakeContext(copy, {
        config: { analyzers: { pmd: { rulesets: ['config/pmd.xml'] } } },
        workDir: tmp('qualor-lsp-run-'),
        exec: (command, args) => {
          asked.push([command, ...args].join(' '));
          return {
            exitCode: 0,
            timedOut: false,
            durationMs: 1,
            stdout: '',
            stderr: 'openjdk version "17.0.20" 2026-07-21\n',
          };
        },
      }),
      files: [file],
    };
    const prep = await local.pmd.prepare(ctx);
    if (!('run' in prep)) throw new Error(`PMD did not prepare a run: ${JSON.stringify(prep)}`);
    expect(asked).toEqual([`${java} -version`]);
    expect(prep.run.command).toBe(java);
    const { args } = prep.run;
    expect(args[args.indexOf('--rulesets') + 1]).toBe(path.join(folder, 'config', 'pmd.xml'));
    const pmdDir = path.join(enginesDir, 'pmd');
    expect(args[args.indexOf('-cp') + 1]).toBe(
      [path.join(pmdDir, 'conf'), path.join(pmdDir, 'lib', '*')].join(path.delimiter),
    );
  });

  it('runs the Go engines on the saved package on disk', async () => {
    const repo = repoWith(GO_REPO);
    const enginesDir = editorEngines();
    const { env, go } = toolchains();
    const trusted = trustedFor(repo);
    const staticcheck = recording('staticcheck', 'go', 'SA1');
    const govet = recording('govet', 'go', 'printf');
    const result = await analyzeFile(
      input(repo, GO, { enabled: ['gitleaks', 'staticcheck', 'govet'], enginesDir }),
      {
        analyzers: {
          gitleaks: fakeEngines().gitleaks,
          staticcheck: staticcheck.analyzer,
          govet: govet.analyzer,
        },
        // The CLI's own QUALOR_GO_DIR never reaches the editor's Go engines.
        env: { ...env, QUALOR_GO_DIR: filledDir() },
        trusted,
      },
    );
    expect(result.skipped).toEqual([]);
    for (const seen of [staticcheck.seen, govet.seen]) {
      expect(seen).toHaveLength(1);
      const [{ ctx, text }] = seen as [{ ctx: AnalyzerContext; text: string }];
      expect(text).toBe(GO_TEXT);
      expect(ctx.root).toBe(repo);
      expect(ctx.files.map((f) => [f.path, f.absPath, f.size])).toEqual([
        [GO, path.join(repo, GO), Buffer.byteLength(GO_TEXT)],
      ]);
      expect(ctx.env['QUALOR_GO_DIR']).toBe(path.join(enginesDir, 'golang'));
      expect(ctx.resolveBinary('staticcheck')).toBe(path.join(enginesDir, `staticcheck${EXE}`));
      expect(ctx.resolveBinary('node')).toBe(trusted.node);
      expect(ctx.resolveBinary('go')).toBe(go);
      expect(ctx.resolveBinary('java')).toBeNull();
      expect(ctx.resolveBinary('gosec')).toBeNull();
    }
    expect(
      result.findings.map((f) => [f.ruleKey, f.source, f.finding.location?.startLine]),
    ).toEqual([
      ['staticcheck:SA1', 'staticcheck', 1],
      ['govet:printf', 'govet', 1],
    ]);
    expect(Object.keys(result.timingsMs).sort()).toEqual(['gitleaks', 'govet', 'staticcheck']);
  });

  it('skips the Go engines while the buffer differs from the saved file', async () => {
    const repo = repoWith(GO_REPO);
    const staticcheck = recording('staticcheck', 'go');
    const govet = recording('govet', 'go');
    const text = GO_TEXT.replace('return 1', 'return 2');
    const result = await analyzeFile(
      input(repo, GO, { enabled: ['staticcheck', 'govet'], enginesDir: editorEngines(), text }),
      {
        analyzers: { staticcheck: staticcheck.analyzer, govet: govet.analyzer },
        env: toolchains().env,
        trusted: trustedFor(repo),
      },
    );
    expect(result.skipped).toEqual([
      { engine: 'staticcheck', reason: GO_UNSAVED },
      { engine: 'govet', reason: GO_UNSAVED },
    ]);
    expect(result.findings).toEqual([]);
    expect(staticcheck.prepare).not.toHaveBeenCalled();
    expect(govet.prepare).not.toHaveBeenCalled();
  });

  it('skips the three engines without trust', async () => {
    const repo = repoWith({ ...GO_REPO, [JAVA]: JAVA_TEXT, 'web/a.ts': 'export const a = 1;\n' });
    const enginesDir = editorEngines();
    const deps = (analyzers: AnalyzeFileDeps['analyzers']): AnalyzeFileDeps => ({
      analyzers,
      env: toolchains().env,
    });
    const pmd = recording('pmd', 'java');
    const java = await analyzeFile(
      input(repo, JAVA, { enabled: ['pmd'], enginesDir }),
      deps({ pmd: pmd.analyzer }),
    );
    expect(java.skipped).toEqual([
      { engine: 'pmd', reason: 'pmd runs in trusted workspaces only' },
    ]);
    expect(untrusted('pmd')).toBe('pmd runs in trusted workspaces only');
    const staticcheck = recording('staticcheck', 'go');
    const govet = recording('govet', 'go');
    const go = await analyzeFile(
      input(repo, GO, { enabled: ['staticcheck', 'govet'], enginesDir }),
      deps({ staticcheck: staticcheck.analyzer, govet: govet.analyzer }),
    );
    expect(go.skipped).toEqual([
      { engine: 'staticcheck', reason: untrusted('staticcheck') },
      { engine: 'govet', reason: untrusted('govet') },
    ]);
    for (const spy of [pmd.prepare, staticcheck.prepare, govet.prepare]) {
      expect(spy).not.toHaveBeenCalled();
    }
    const ts = await analyzeFile(
      input(repo, 'web/a.ts', { enabled: ['sonarjs'], enginesDir }),
      deps({}),
    );
    expect(ts.skipped).toEqual([
      { engine: 'sonarjs', reason: 'sonarjs runs in trusted workspaces only' },
    ]);
    expect(SONARJS_UNTRUSTED).toBe(untrusted('sonarjs'));
  });

  it('checks trust before it reads a repository ruleset', async () => {
    const bad = RULESET.replace(
      'category/java/bestpractices.xml/UnusedPrivateField',
      'https://example.com/r.xml',
    );
    const repo = repoWith({ [JAVA]: JAVA_TEXT, 'config/bad.xml': bad });
    const config = parseConfig({
      version: 1,
      analyzers: { pmd: { rulesets: ['config/bad.xml'] } },
    });
    const enginesDir = editorEngines();
    const analyse = (deps: AnalyzeFileDeps) =>
      analyzeFile(input(repo, JAVA, { enabled: ['pmd'], enginesDir, config }), deps);
    const without = await analyse({ env: toolchains().env });
    expect(without.skipped).toEqual([{ engine: 'pmd', reason: untrusted('pmd') }]);
    // Trusted, the ruleset is read: the scan's configuration error.
    const trusted = await analyse({ env: toolchains().env, trusted: trustedFor(repo) });
    expect(trusted.skipped).toEqual([
      {
        engine: 'pmd',
        reason:
          'analyzers.pmd: ruleset config/bad.xml: rule ref "https://example.com/r.xml" is a URL (PMD would download it)',
      },
    ]);
  });

  it("confines the engines' environment against every workspace folder, on both passes", async () => {
    const repo = repoWith({ ...GO_REPO, [JAVA]: JAVA_TEXT });
    const second = tmp('qualor-lsp-second-folder-');
    mkdirSync(path.join(second, 'bin'));
    const own = toolchains();
    const env = { PATH: [own.env.PATH, path.join(second, 'bin')].join(path.delimiter) };
    const trusted = {
      node: process.execPath,
      folders: [...trustedFor(repo).folders, { root: second, uri: pathToFileURL(second).href }],
    };
    const pmd = recording('pmd', 'java');
    const govet = recording('govet', 'go');
    const enginesDir = editorEngines();
    const onCopy = await analyzeFile(input(repo, JAVA, { enabled: ['pmd'], enginesDir }), {
      analyzers: { pmd: pmd.analyzer },
      env,
      trusted,
    });
    const onDisk = await analyzeFile(input(repo, GO, { enabled: ['govet'], enginesDir }), {
      analyzers: { govet: govet.analyzer },
      env,
      trusted,
    });
    expect([...onCopy.skipped, ...onDisk.skipped]).toEqual([]);
    for (const [id, seen] of [
      ['pmd', pmd.seen],
      ['govet', govet.seen],
    ] as const) {
      expect(seen, id).toHaveLength(1);
      expect(seen[0]?.ctx.env['PATH'], id).toBe(own.env.PATH);
    }
  });

  it("maps the Go runner's and the toolchains' reasons", async () => {
    const repo = repoWith({ ...GO_REPO, [JAVA]: JAVA_TEXT });
    const trusted = trustedFor(repo);
    const goEngines: LocalEngine[] = ['staticcheck', 'govet'];
    const both = (reason: string) => goEngines.map((engine) => ({ engine, reason }));

    // The real adapters; the CLI's QUALOR_GO_DIR holds a runner, the engines directory does not.
    const elsewhere = tmp('qualor-lsp-go-dir-');
    writeTree(elsewhere, { 'run.mjs': '// not this one\n' });
    const noRunner = await analyzeFile(
      input(repo, GO, { enabled: goEngines, enginesDir: editorEngines({ runner: false }) }),
      { env: { ...toolchains().env, QUALOR_GO_DIR: elsewhere }, trusted },
    );
    expect(noRunner.skipped).toEqual(both('golang/run.mjs is not in the engines directory'));

    // The real staticcheck adapter, its `go version` answered: it then looks for staticcheck.
    const scanner = createGoAnalyzer('staticcheck');
    const goVersion = (ctx: AnalyzerContext): AnalyzerContext => ({
      ...ctx,
      exec: () =>
        Promise.resolve({
          exitCode: 0,
          timedOut: false,
          durationMs: 1,
          stdout: `go version go${GO_VERSION} linux/amd64\n`,
          stderr: '',
        }),
    });
    const noStaticcheck = await analyzeFile(
      input(repo, GO, {
        enabled: ['staticcheck'],
        enginesDir: editorEngines({ staticcheck: false }),
      }),
      {
        analyzers: {
          staticcheck: { ...scanner, prepare: (ctx) => scanner.prepare(goVersion(ctx)) },
        },
        env: toolchains().env,
        trusted,
      },
    );
    expect(noStaticcheck.skipped).toEqual([
      { engine: 'staticcheck', reason: 'staticcheck is not in the engines directory' },
    ]);

    const noGo = toolchains({ go: false }).env;
    const goMissing = findGo(noGo, trusted.folders);
    if (!('reason' in goMissing)) throw new Error('a go was found');
    const withoutGo = await analyzeFile(
      input(repo, GO, { enabled: goEngines, enginesDir: editorEngines() }),
      { env: noGo, trusted },
    );
    expect(withoutGo.skipped).toEqual(both(goMissing.reason));

    const noPmd = await analyzeFile(
      input(repo, JAVA, { enabled: ['pmd'], enginesDir: editorEngines({ pmd: false }) }),
      { env: toolchains({ java: false }).env, trusted },
    );
    expect(noPmd.skipped).toEqual([
      { engine: 'pmd', reason: 'pmd/lib is not in the engines directory' },
    ]);
    const noJava = toolchains({ java: false }).env;
    const javaMissing = findJava(noJava, trusted.folders);
    if (!('reason' in javaMissing)) throw new Error('a java was found');
    const withoutJava = await analyzeFile(
      input(repo, JAVA, { enabled: ['pmd'], enginesDir: editorEngines() }),
      { env: noJava, trusted },
    );
    expect(withoutJava.skipped).toEqual([{ engine: 'pmd', reason: javaMissing.reason }]);
  });

  it("masks a secret Gitleaks found in a Go engine's message, as qualor scan does", async () => {
    // The secret is a printf argument on line 6: go vet's message quotes it. Line 7's does not.
    const go = [
      'package m',
      '',
      'import "fmt"',
      '',
      'func F() {',
      `\tfmt.Printf("%d\\n", "${SECRET}")`,
      '\tfmt.Printf("%s\\n", 1)',
      '}',
      '',
    ].join('\n');
    const repo = repoWith({ 'go.mod': GO_REPO['go.mod'], [GO]: go });
    const analyzers = { gitleaks: fakeEngines().gitleaks, govet: fakeGovetEngine() };
    // One normaliser over both engines: what the editor's two passes must add up to.
    const report = await dryRunReport(repo, Object.values(analyzers), {});
    const scan = reportRows(report, GO);
    expect(scan.map((r) => `${r.ruleKey}@${r.startLine}`)).toEqual([
      'govet:printf@6',
      'gitleaks:fake-secret@6',
      'govet:printf@7',
    ]);
    const onSecrets = vi.fn();
    const result = await analyzeFile(
      input(repo, GO, { enabled: ['gitleaks', 'govet'], enginesDir: editorEngines() }),
      { analyzers, env: toolchains().env, trusted: trustedFor(repo), onSecrets },
    );
    expect(result.skipped).toEqual([]);
    expect(localRows(result)).toEqual(scan);
    const printf = result.findings.filter((f) => f.ruleKey === 'govet:printf');
    expect(printf.map((f) => f.finding.message)).toEqual([
      `fmt.Printf call has a wrong argument: fmt.Printf("%d\\n", "${REDACTED}")`,
      'fmt.Printf call has a wrong argument: fmt.Printf("%s\\n", 1)',
    ]);
    expect(JSON.stringify(result)).not.toContain(SECRET);
    expect(onSecrets).toHaveBeenCalledOnce();
    expect(onSecrets).toHaveBeenCalledWith(expect.arrayContaining([SECRET]));
  });

  describe("the Go engines' warnings", () => {
    /** An empty SARIF log, as the Go runner writes for a package with no finding. */
    const EMPTY_SARIF = JSON.stringify({
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'go', version: '1.0.0', rules: [] } }, results: [] }],
    });

    /**
     * A Go engine that logs `planned` at warn while it prepares (as the module plan does) and
     * whose run, which exits 0 with no finding, has `configWarnings` (the runner's).
     */
    function warning(id: LocalEngine, planned: readonly string[], configured: readonly string[]) {
      return analyzer(
        id,
        (ctx) => {
          for (const line of planned) ctx.log.warn(line);
          const prep = nodeRun(
            ctx,
            "require('fs').writeFileSync(process.argv[1], process.argv[2])",
            [path.join(ctx.workDir, 'out.sarif'), EMPTY_SARIF],
          );
          if (!('run' in prep)) throw new Error('no run');
          return Promise.resolve({
            run: { ...prep.run, okExitCodes: [0], configWarnings: () => configured },
          });
        },
        ['go'],
      );
    }

    /** gitleaks (which finds SECRET) that also logs a warn line of its own. */
    function gitleaksWarning(): Analyzer {
      const gitleaks = fakeEngines().gitleaks;
      return {
        ...gitleaks,
        prepare: (ctx) => {
          ctx.log.warn('gitleaks: not a Go warning');
          return gitleaks.prepare(ctx);
        },
      };
    }

    const goWithSecret = () =>
      repoWith({ 'go.mod': GO_REPO['go.mod'], [GO]: `package m\n\nconst key = "${SECRET}"\n` });

    it('keeps the runner and module-plan lines at the default log level, masked with the secrets the run found', async () => {
      const repo = goWithSecret();
      const lines: string[] = [];
      const result = await analyzeFile(
        input(repo, GO, { enabled: ['gitleaks', 'govet'], enginesDir: editorEngines() }),
        {
          analyzers: {
            gitleaks: gitleaksWarning(),
            govet: warning(
              'govet',
              ['go: module sub is not analysed: it needs Go 1.99'],
              [`package example.com/m: could not import ${SECRET}`],
            ),
          },
          env: toolchains().env,
          trusted: trustedFor(repo),
          log: createLogger('info', (t) => lines.push(t)),
        },
      );
      expect(result.skipped).toEqual([]);
      expect(result.findings.map((f) => f.ruleKey)).toEqual(['gitleaks:fake-secret']);
      expect(result.warnings).toEqual([
        { engine: 'govet', text: 'go: module sub is not analysed: it needs Go 1.99' },
        { engine: 'govet', text: `package example.com/m: could not import ${REDACTED}` },
      ]);
      expect(JSON.stringify(result)).not.toContain(SECRET);
      expect(lines).toEqual([]);
    });

    it('keeps at most 21 per engine, and none when the secret scan cannot be read', async () => {
      const repo = repoWith(GO_REPO);
      const many = Array.from({ length: 30 }, (_, i) => `package example.com/m/p${i}: not loaded`);
      const result = await analyzeFile(
        input(repo, GO, { enabled: ['staticcheck', 'govet'], enginesDir: editorEngines() }),
        {
          analyzers: {
            staticcheck: warning('staticcheck', [], many),
            govet: warning('govet', ['go: 2 Go file(s) outside every module are not analysed'], []),
          },
          env: toolchains().env,
          trusted: trustedFor(repo),
        },
      );
      expect(result.warnings.filter((w) => w.engine === 'staticcheck')).toEqual(
        many.slice(0, 21).map((text) => ({ engine: 'staticcheck', text })),
      );
      expect(result.warnings.filter((w) => w.engine === 'govet')).toEqual([
        { engine: 'govet', text: 'go: 2 Go file(s) outside every module are not analysed' },
      ]);

      const secretRepo = goWithSecret();
      const unread = await analyzeFile(
        input(secretRepo, GO, { enabled: ['gitleaks', 'govet'], enginesDir: editorEngines() }),
        {
          analyzers: {
            gitleaks: {
              ...fakeEngines().gitleaks,
              prepare: () => collected({ version: '2.1.0', runs: 'none' }),
            },
            govet: warning('govet', [], [`package example.com/m: could not import ${SECRET}`]),
          },
          env: toolchains().env,
          trusted: trustedFor(secretRepo),
        },
      );
      expect(unread.skipped.map((s) => s.engine)).toEqual(['gitleaks']);
      expect(unread.warnings).toEqual([]);
    });

    it('is empty for every other engine and path', async () => {
      const repo = repoWith({ ...GO_REPO, 'app/a.py': 'import os\n' });
      const py = await analyzeFile(input(repo, 'app/a.py', { enabled: ['gitleaks'] }), {
        analyzers: { gitleaks: gitleaksWarning() },
      });
      expect(py.warnings).toEqual([]);
      const unsaved = await analyzeFile(
        input(repo, GO, { enabled: ['govet'], enginesDir: editorEngines(), text: `${GO_TEXT}\n` }),
        {
          analyzers: { govet: warning('govet', ['go: never'], ['never']) },
          env: toolchains().env,
          trusted: trustedFor(repo),
        },
      );
      expect(unsaved.skipped).toEqual([{ engine: 'govet', reason: GO_UNSAVED }]);
      expect(unsaved.warnings).toEqual([]);
    });
  });

  it("drops a Go engine's free text when the secret scan's output cannot be read, as qualor scan does", async () => {
    const repo = repoWith({
      'go.mod': GO_REPO['go.mod'],
      [GO]: `package m\n\nimport "fmt"\n\nfunc F() {\n\tfmt.Printf("%d\\n", "${SECRET}")\n}\n`,
    });
    const gitleaks: Analyzer = {
      ...fakeEngines().gitleaks,
      prepare: () => collected({ version: '2.1.0', runs: 'none' }),
    };
    const result = await analyzeFile(
      input(repo, GO, { enabled: ['gitleaks', 'govet'], enginesDir: editorEngines() }),
      {
        analyzers: { gitleaks, govet: fakeGovetEngine() },
        env: toolchains().env,
        trusted: trustedFor(repo),
      },
    );
    expect(result.skipped).toEqual([
      { engine: 'gitleaks', reason: 'SARIF output does not match SARIF 2.1.0' },
    ]);
    expect(result.findings.map((f) => [f.ruleKey, f.finding.message])).toEqual([
      ['govet:printf', 'printf'],
    ]);
    expect(JSON.stringify(result)).not.toContain(SECRET);
  });

  it('rejects on abort only once both passes have settled, leaving no process and no run directory', async () => {
    const repo = repoWith(GO_REPO);
    const workDir = tmp('qualor-lsp-work-');
    const outside = tmp('qualor-lsp-outside-');
    const pidFile = (id: LocalEngine) => path.join(outside, `${id}.pid`);
    const hanging = (id: LocalEngine, languages: Analyzer['languages']) =>
      analyzer(
        id,
        (ctx) =>
          Promise.resolve(
            nodeRun(
              ctx,
              "require('fs').writeFileSync(process.argv[1], String(process.pid)); setInterval(() => {}, 1000);",
              [pidFile(id)],
            ),
          ),
        languages,
      );
    const env = {
      ...Object.fromEntries(
        Object.entries(process.env).filter(([k]) => k.toUpperCase() !== 'PATH'),
      ),
      ...toolchains().env,
    };
    const controller = new AbortController();
    const run = analyzeFile(
      input(repo, GO, {
        enabled: ['gitleaks', 'govet'],
        enginesDir: editorEngines(),
        workDir,
        signal: controller.signal,
      }),
      {
        // gitleaks runs on the copy, go vet on the disk: one process in each pass.
        analyzers: { gitleaks: hanging('gitleaks', []), govet: hanging('govet', ['go']) },
        env,
        trusted: trustedFor(repo),
      },
    );
    const started = (id: LocalEngine) =>
      existsSync(pidFile(id)) && readFileSync(pidFile(id), 'utf8') !== '';
    await vi.waitFor(
      () => {
        if (!started('gitleaks') || !started('govet')) throw new Error('not yet');
      },
      { timeout: 15_000, interval: 50 },
    );
    controller.abort();
    await expect(run).rejects.toMatchObject({ name: 'AbortError' });
    expect(readdirSync(workDir)).toEqual([]);
    for (const id of ['gitleaks', 'govet'] as const) {
      expect(alive(Number(readFileSync(pidFile(id), 'utf8'))), id).toBe(false);
    }
  });

  it('lists results in LOCAL_ENGINES order', async () => {
    const repo = repoWith({ [JAVA]: JAVA_TEXT });
    // An empty engines directory: every engine that applies to the file is skipped.
    const result = await analyzeFile(
      input(repo, JAVA, { enabled: LOCAL_ENGINES, enginesDir: tmp('qualor-lsp-empty-') }),
      { env: toolchains().env, trusted: trustedFor(repo) },
    );
    expect(result.skipped.map((s) => s.engine)).toEqual(['qualor', 'quality', 'gitleaks', 'pmd']);
  });
});

describe('analyzeFile with the sonarjs worker', () => {
  const TS = 'export function f(): number {\n  const unused = 1;\n  return 2;\n}\n';
  const only = ['sonarjs'] as const;

  /** An engines directory that holds sonarjs/worker.mjs, as the VSIX does. */
  function enginesWithWorker(): string {
    const dir = tmp('qualor-lsp-engines-');
    writeTree(dir, { 'sonarjs/worker.mjs': '// the worker\n' });
    return dir;
  }

  /** A worker that answers each request with `answer`, recording the requests. */
  function fakeWorker(answer: (req: WorkerRequest) => WorkerOutcome) {
    const requests: WorkerRequest[] = [];
    const lint = vi.fn((req: WorkerRequest) => {
      requests.push(req);
      return Promise.resolve(answer(req));
    });
    return { worker: { lint } as unknown as SonarjsWorker, requests, lint };
  }

  const found = (req: WorkerRequest): WorkerOutcome => ({
    id: req.id,
    ok: true,
    typed: false,
    rules: [{ id: 'S1481', shortDescription: { text: 'Unused local variables' } }],
    results: [
      {
        ruleId: 'S1481',
        level: 'warning',
        message: { text: 'Remove the unused local variable "unused".' },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: 'src/a.ts' },
              region: { startLine: 2, startColumn: 9, endLine: 2, endColumn: 15 },
            },
          },
        ],
      },
    ],
  });

  it('applies to JavaScript and TypeScript only', () => {
    const on = new Set<LocalEngine>(['sonarjs']);
    expect(applicableEngines('typescript', on)).toEqual(['sonarjs']);
    expect(applicableEngines('javascript', on)).toEqual(['sonarjs']);
    expect(applicableEngines('python', on)).toEqual([]);
  });

  it('skips sonarjs without a worker (an untrusted workspace), spawning nothing', async () => {
    const repo = repoWith({ 'src/a.ts': TS });
    const result = await analyzeFile(
      input(repo, 'src/a.ts', { enabled: only, enginesDir: enginesWithWorker() }),
    );
    expect(result.skipped).toEqual([
      { engine: 'sonarjs', reason: 'sonarjs runs in trusted workspaces only' },
    ]);
    expect(result.findings).toEqual([]);
  });

  it('skips sonarjs when sonarjs/worker.mjs is not in the engines directory', async () => {
    const repo = repoWith({ 'src/a.ts': TS });
    const { worker, lint } = fakeWorker(found);
    const result = await analyzeFile(input(repo, 'src/a.ts', { enabled: only }), {
      sonarjs: worker,
    });
    expect(result.skipped).toEqual([
      { engine: 'sonarjs', reason: 'sonarjs/worker.mjs is not in the engines directory' },
    ]);
    expect(lint).not.toHaveBeenCalled();
  });

  it('lints the real file with the buffer text and reports its findings as the scan would', async () => {
    const repo = repoWith({ 'src/a.ts': TS });
    const buffer = `${TS}// edited
`;
    const { worker, requests } = fakeWorker(found);
    const result = await analyzeFile(
      input(repo, 'src/a.ts', { enabled: only, enginesDir: enginesWithWorker(), text: buffer }),
      { sonarjs: worker },
    );
    expect(requests).toHaveLength(1);
    expect(requests[0]).toMatchObject({
      root: repo,
      filePath: path.join(repo, 'src', 'a.ts'),
      text: buffer,
      typeChecking: true,
    });
    expect(result.skipped).toEqual([]);
    expect(
      result.findings.map((f) => [f.ruleKey, f.source, f.finding.location?.startLine]),
    ).toEqual([['sonarjs:S1481', 'sonarjs', 2]]);
    expect(result.timingsMs.sonarjs).toBeTypeOf('number');
  });

  it('follows qualor.yml: typeChecking false is sent untyped, analyzers.sonarjs.enabled false skips', async () => {
    const repo = repoWith({ 'src/a.ts': TS });
    const { worker, requests } = fakeWorker(found);
    const untyped = parseConfig({ version: 1, analyzers: { sonarjs: { typeChecking: false } } });
    await analyzeFile(
      input(repo, 'src/a.ts', { enabled: only, enginesDir: enginesWithWorker(), config: untyped }),
      { sonarjs: worker },
    );
    expect(requests[0]?.typeChecking).toBe(false);
    const off = parseConfig({ version: 1, analyzers: { sonarjs: { enabled: false } } });
    const result = await analyzeFile(
      input(repo, 'src/a.ts', { enabled: only, enginesDir: enginesWithWorker(), config: off }),
      { sonarjs: worker },
    );
    expect(result.skipped.map((s) => s.engine)).toEqual(['sonarjs']);
    expect(requests).toHaveLength(1);
  });

  it('gives the reason of a worker that keeps stopping', async () => {
    const repo = repoWith({ 'src/a.ts': TS });
    const { worker } = fakeWorker(() => ({ stopped: 'the sonarjs worker keeps stopping' }));
    const result = await analyzeFile(
      input(repo, 'src/a.ts', { enabled: only, enginesDir: enginesWithWorker() }),
      { sonarjs: worker },
    );
    expect(result.findings).toEqual([]);
    expect(result.skipped).toEqual([
      { engine: 'sonarjs', reason: 'the sonarjs worker keeps stopping' },
    ]);
  });

  it('rejects when the run is aborted, and sends the worker no request after that', async () => {
    const repo = repoWith({ 'src/a.ts': TS });
    const { worker, lint } = fakeWorker(found);
    const controller = new AbortController();
    controller.abort(new Error('superseded'));
    await expect(
      analyzeFile(
        input(repo, 'src/a.ts', {
          enabled: only,
          enginesDir: enginesWithWorker(),
          signal: controller.signal,
        }),
        { sonarjs: worker },
      ),
    ).rejects.toThrow('superseded');
    expect(lint).not.toHaveBeenCalled();
  });
});

describe('toLocalFindings', () => {
  const hash = '0'.repeat(32);
  const finding = (over: Partial<ReportFinding>): ReportFinding => ({
    engineId: 'ruff',
    ruleId: 'S608',
    message: 'm',
    location: { path: 'a.py', startLine: 1 },
    lineHash: hash,
    contextHash: hash,
    ...over,
  });

  it("falls back from the finding's severity to its rule's, then the engine's, and drops a finding without a location", () => {
    const engines: ReportEngine[] = [
      {
        id: 'ruff',
        kind: 'builtin',
        status: 'ok',
        reason: null,
        durationMs: 1,
        rules: [
          {
            id: 'S608',
            defaultSeverity: 'high',
            quality: 'security',
            kind: 'hotspot',
            cwe: [89],
            helpUri: 'https://docs.astral.sh/ruff/rules/hardcoded-sql-expression/',
          },
        ],
      },
    ];
    const findings = [
      finding({}),
      finding({ engineId: 'gitleaks', ruleId: 'generic-api-key' }),
      finding({ ruleId: 'S608', location: null }),
      finding({ severity: 'low', location: { path: 'a.py', startLine: 2 } }),
    ];
    const local = toLocalFindings(engines, findings);
    const fingerprints = reportFingerprints(findings);
    expect(local.map((l) => l.finding)).toEqual([findings[0], findings[1], findings[3]]);
    expect(local[0]).toMatchObject({
      ruleKey: 'ruff:S608',
      severity: 'high',
      quality: 'security',
      kind: 'hotspot',
      cwe: [89],
      helpUri: 'https://docs.astral.sh/ruff/rules/hardcoded-sql-expression/',
      fingerprint: fingerprints[0],
    });
    expect(local[1]).toMatchObject({
      ruleKey: 'gitleaks:generic-api-key',
      severity: 'blocker',
      quality: 'security',
      kind: 'issue',
      cwe: [],
      helpUri: null,
      fingerprint: fingerprints[1],
    });
    expect(local[2]).toMatchObject({ severity: 'low', fingerprint: fingerprints[3] });
  });
});

describe('analyzeFile', () => {
  it(
    'matches qualor scan --dry-run for every file of a repository with the same engine output',
    { timeout: 120_000 },
    async () => {
      const repo = repoWith({
        '.gitignore': 'ignored.py\n',
        // Two equal T201 findings on one line: their fingerprints differ by occurrence only.
        'app/a.py': `import os\r\nprint("${SECRET}")\r\neval(input())\r\nexec(cmd)\r\nprint(1); print(2)\r\n`,
        'web/b.ts':
          "export const run = (s: string) => eval(s);\nexport const t = 'qk7-tokentoken42';\n",
        'tests/test_a.py': 'import os\nprint("test")\neval("1")\n',
        'ignored.py': 'import os\n',
        'gen/x.py': 'import os\n',
      });
      // A nested repository, made after the commit so the outer one never records it.
      const nested = path.join(repo, 'vendor', 'lib');
      mkdirSync(nested, { recursive: true });
      initRepo(nested);
      writeTree(nested, { 'c.py': 'import os\n' });
      const report = await dryRunReport(repo, Object.values(fakeEngines()), {});
      const listed = new Set(report.files.map((f) => f.path));
      for (const p of ['app/a.py', 'web/b.ts', 'tests/test_a.py']) expect(listed).toContain(p);
      const paths = [
        'qualor.yml',
        '.gitignore',
        'app/a.py',
        'web/b.ts',
        'tests/test_a.py',
        'ignored.py',
        'gen/x.py',
        'vendor/lib/c.py',
      ];
      const enginesDir = filledDir();
      const rulesDir = filledDir();
      for (const p of paths) {
        const result = await analyzeFile(input(repo, p, { enginesDir, rulesDir }), {
          analyzers: fakeEngines(),
        });
        if (listed.has(p)) {
          expect(result.inScope, p).toBe(true);
          expect(localRows(result), p).toEqual(reportRows(report, p));
        } else {
          expect(result.inScope, p).toBe(false);
        }
      }
      const twins = reportRows(report, 'app/a.py').filter((r) => r.startLine === 5);
      expect(twins).toHaveLength(2);
      expect(new Set(twins.map((r) => `${r.ruleKey} ${r.lineHash} ${r.contextHash}`)).size).toBe(1);
      expect(new Set(twins.map((r) => r.fingerprint)).size).toBe(2);
      const keys = reportRows(report, 'app/a.py').map((r) => r.ruleKey);
      expect(keys).toEqual(
        expect.arrayContaining([
          'qualor:fake/eval-call',
          'qualor:fake/exec-call',
          'gitleaks:fake-secret',
          'ruff:F401',
          'ruff:T201',
        ]),
      );
      expect(reportRows(report, 'web/b.ts').length).toBeGreaterThan(0);
      expect(reportRows(report, 'tests/test_a.py').length).toBeGreaterThan(0);
    },
  );

  it('returns inScope false and runs nothing for an excluded, ignored, binary or nested-repository file', async () => {
    const repo = repoWith({
      '.gitignore': 'ignored.py\n',
      'ignored.py': 'import os\n',
      'gen/x.py': 'import os\n',
      'data.py': 'import os\n',
    });
    mkdirSync(path.join(repo, 'vendor', 'lib'), { recursive: true });
    initRepo(path.join(repo, 'vendor', 'lib'));
    writeTree(repo, { 'vendor/lib/c.py': 'import os\n' });
    const { analyzers, spies } = spiedFakes();
    const cases: [string, string | undefined][] = [
      ['gen/x.py', undefined],
      ['ignored.py', undefined],
      ['data.py', 'import os\u0000\n'],
      ['vendor/lib/c.py', undefined],
    ];
    for (const [p, text] of cases) {
      const result = await analyzeFile(input(repo, p, text === undefined ? {} : { text }), {
        analyzers,
      });
      expect(result, p).toEqual({
        inScope: false,
        file: null,
        findings: [],
        skipped: [],
        timingsMs: {},
        warnings: [],
      });
    }
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
  });

  it("names the file's language and kind", async () => {
    const repo = repoWith({ 'app/a.py': 'import os\n', 'tests/test_a.py': 'import os\n' });
    const deps = { analyzers: fakeEngines() };
    expect((await analyzeFile(input(repo, 'app/a.py'), deps)).file).toEqual({
      language: 'python',
      kind: 'main',
    });
    expect((await analyzeFile(input(repo, 'tests/test_a.py'), deps)).file).toEqual({
      language: 'python',
      kind: 'test',
    });
  });

  it("carries each finding's effective severity and its rule's CWE", async () => {
    const repo = repoWith({ 'app/a.py': 'query(q)\nrun(x)\n' });
    const rules = [
      {
        id: 'python/sql-injection',
        properties: {
          [QUALOR_KIND_PROPERTY]: 'issue',
          [QUALOR_SEVERITY_PROPERTY]: 'high',
          tags: ['CWE-89', 'security'],
        },
      },
      { id: 'python/plain', properties: { tags: ['security'] } },
    ];
    // Results without a level: the severity is the rule's.
    const qualor = analyzer('qualor', () =>
      collected(
        sarifOf(rules, 'app/a.py', [
          { ruleId: 'python/sql-injection', line: 1 },
          { ruleId: 'python/plain', line: 2 },
        ]),
      ),
    );
    const result = await analyzeFile(input(repo, 'app/a.py', { enabled: ['qualor'] }), {
      analyzers: { qualor },
    });
    expect(result.skipped).toEqual([]);
    expect(
      result.findings.map((f) => ({ ruleKey: f.ruleKey, severity: f.severity, cwe: f.cwe })),
    ).toEqual([
      { ruleKey: 'qualor:python/sql-injection', severity: 'high', cwe: [89] },
      { ruleKey: 'qualor:python/plain', severity: 'medium', cwe: [] },
    ]);
  });

  it('drops a finding without a location and says so in the debug log', async () => {
    const repo = repoWith({ 'app/a.py': 'run(x)\n' });
    const lines: string[] = [];
    const qualor = analyzer('qualor', () =>
      collected(
        sarifOf([{ id: 'python/a' }], 'app/a.py', [
          { ruleId: 'python/a', line: 1 },
          { ruleId: 'python/a', line: null },
        ]),
      ),
    );
    const result = await analyzeFile(input(repo, 'app/a.py', { enabled: ['qualor'] }), {
      analyzers: { qualor },
      log: createLogger('debug', (t) => lines.push(t)),
    });
    expect(result.findings.map((f) => f.finding.location?.startLine)).toEqual([1]);
    expect(lines.join('')).toContain('debug: 1 finding(s) without a location dropped');
  });

  it('skips the qualor engine on a test file and still returns gitleaks and ruff findings', async () => {
    const repo = repoWith({ 'tests/test_a.py': `import os\nprint("${SECRET}")\n` });
    const result = await analyzeFile(input(repo, 'tests/test_a.py'), {
      analyzers: fakeEngines(),
    });
    expect(result.skipped).toEqual([{ engine: 'qualor', reason: 'no main files in scope' }]);
    expect(result.findings.map((f) => f.ruleKey)).toEqual(
      expect.arrayContaining(['gitleaks:fake-secret', 'ruff:F401', 'ruff:T201']),
    );
  });

  it('analyses nothing in a buffer over 1 MiB and says why for each engine', async () => {
    const repo = repoWith({ 'app/a.py': 'import os\n' });
    const { analyzers, spies } = spiedFakes();
    const workDir = tmp('qualor-lsp-work-');
    const text = 'import os\n'.repeat(110_000); // 1.1 MB
    const lines: string[] = [];
    const result = await analyzeFile(input(repo, 'app/a.py', { text, workDir }), {
      analyzers,
      log: createLogger('debug', (t) => lines.push(t)),
    });
    expect(lines).toEqual([`debug: app/a.py: ${TOO_LARGE}\n`]);
    expect(result).toEqual({
      inScope: true,
      file: { language: 'python', kind: 'main' },
      findings: [],
      skipped: ALL.map((engine) => ({ engine, reason: TOO_LARGE })),
      timingsMs: {},
      warnings: [],
    });
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
    expect(readdirSync(workDir)).toEqual([]);
  });

  it('gives a CRLF buffer the hashes and fingerprints of the same text with LF', async () => {
    const lf = `import os\nprint("${SECRET}")\neval(input())\nexec(cmd)\n`;
    const repo = repoWith({ 'app/a.py': lf });
    const deps = { analyzers: fakeEngines() };
    const withLf = localRows(await analyzeFile(input(repo, 'app/a.py', { text: lf }), deps));
    const crlf = lf.replaceAll('\n', '\r\n');
    const withCrlf = localRows(await analyzeFile(input(repo, 'app/a.py', { text: crlf }), deps));
    expect(withLf.length).toBeGreaterThanOrEqual(5);
    expect(withCrlf).toEqual(withLf);
  });

  it("hands every engine a copy holding exactly encodeBuffer's bytes of a CRLF buffer", async () => {
    const lf = `import os\nprint("${SECRET}")\neval(input())\n`;
    const crlf = lf.replaceAll('\n', '\r\n');
    // An LF file edited into CRLF, and an unmodified CRLF file (encodeBuffer gives the disk bytes).
    for (const disk of [lf, crlf]) {
      const repo = repoWith({ 'app/a.py': disk });
      const read: Partial<Record<string, Buffer[]>> = {};
      const fakes = fakeEngines();
      const recording = (a: Analyzer): Analyzer => ({
        ...a,
        prepare: (ctx) => {
          read[a.id] = ctx.files.map((f) => readFileSync(f.absPath));
          return a.prepare(ctx);
        },
      });
      const result = await analyzeFile(input(repo, 'app/a.py', { text: crlf }), {
        analyzers: {
          qualor: recording(fakes.qualor),
          gitleaks: recording(fakes.gitleaks),
          ruff: recording(fakes.ruff),
        },
      });
      const label = disk === lf ? 'LF on disk' : 'CRLF on disk';
      expect(result.skipped, label).toEqual([]);
      const bytes = Buffer.from(encodeBuffer(crlf, readFileSync(path.join(repo, 'app', 'a.py'))));
      expect(bytes, label).toEqual(Buffer.from(crlf, 'utf8'));
      for (const id of ALL) expect(read[id], `${id}, ${label}`).toEqual([bytes]);
    }
  });

  it('analyses the buffer, not the file on disk: only the buffer’s findings are reported', async () => {
    // On disk: F401 (line 1), exec (line 2), a secret (line 3); none of them is in the buffer.
    const repo = repoWith({ 'app/a.py': `import os\nexec(cmd)\nk = "${SECRET}"\n` });
    const text = 'print(1)\neval(x)\nx = 1\nk = "qk7-bufferonly99"\n';
    const result = await analyzeFile(input(repo, 'app/a.py', { text }), {
      analyzers: fakeEngines(),
    });
    expect(localRows(result).map((r) => `${r.ruleKey}@${r.startLine}`)).toEqual([
      'ruff:T201@1',
      'qualor:fake/eval-call@2',
      'gitleaks:fake-secret@4',
    ]);
  });

  it("gives an unmodified Latin-1 file the scan's hashes, decoded by the editor as Latin-1 or as UTF-8", async () => {
    const disk = Buffer.from('# caf\xe9\nimport os\n', 'latin1');
    const repo = repoWith({ 'app/l.py': disk });
    const report = await dryRunReport(repo, Object.values(fakeEngines()), {});
    const scan = reportRows(report, 'app/l.py');
    expect(scan.map((r) => r.ruleKey)).toContain('ruff:F401');
    for (const text of ['# café\nimport os\n', '# caf�\nimport os\n']) {
      const result = await analyzeFile(input(repo, 'app/l.py', { text }), {
        analyzers: fakeEngines(),
      });
      expect(localRows(result), JSON.stringify(text)).toEqual(scan);
    }
  });

  it('caps the engines at the maxTimeoutSeconds a caller gives', { timeout: 20_000 }, async () => {
    const repo = repoWith({ 'app/a.py': 'import os\n' });
    const hanging = analyzer('gitleaks', (ctx) =>
      Promise.resolve(nodeRun(ctx, 'setInterval(() => {}, 1000);')),
    );
    const result = await analyzeFile(input(repo, 'app/a.py', { enabled: ['gitleaks'] }), {
      analyzers: { gitleaks: hanging },
      maxTimeoutSeconds: 1,
    });
    expect(result.skipped).toEqual([{ engine: 'gitleaks', reason: 'timed out after 1 s' }]);
  });

  it("reports a missing engine as skipped and still returns the others' findings", async () => {
    const repo = repoWith({ 'app/a.py': `import os\nkey = "${SECRET}"\n` });
    // The real Ruff adapter; the engines directory holds no ruff (an empty one counts as not given).
    const result = await analyzeFile(input(repo, 'app/a.py', { enabled: ['gitleaks', 'ruff'] }), {
      analyzers: { gitleaks: fakeEngines().gitleaks },
    });
    expect(result.skipped).toEqual([
      { engine: 'ruff', reason: 'ruff is not in the engines directory' },
    ]);
    expect(result.findings.map((f) => f.ruleKey)).toEqual(['gitleaks:fake-secret']);
  });

  it("says an engine missing from the engines directory and a rules directory without a pack in the editor's words, not the scan's", async () => {
    const repo = repoWith({ 'app/a.py': 'import os\n' });
    // A synthetic pack (never a real rule) with a Python rule, so the qualor engine looks for OpenGrep.
    const rulesDir = tmp('qualor-lsp-pack-');
    const rule = 'rules/python/x/synthetic.yml';
    writeTree(rulesDir, { [rule]: 'rules: []\n' });
    const manifest = {
      version: '2026.10.0',
      opengrep: '1.30.0',
      rules: [
        {
          id: 'python/synthetic',
          path: rule,
          sha256: createHash('sha256').update('rules: []\n').digest('hex'),
          languages: ['python'],
          kind: 'issue',
          severity: 'high',
          cwe: [],
          title: 'A synthetic rule',
        },
      ],
    };
    writeFileSync(path.join(rulesDir, 'manifest.json'), JSON.stringify(manifest));
    // The real adapters; the engines directory holds none of their binaries.
    const missing = await analyzeFile(input(repo, 'app/a.py', { rulesDir }));
    expect(missing.skipped).toEqual([
      { engine: 'qualor', reason: 'opengrep is not in the engines directory' },
      { engine: 'gitleaks', reason: 'gitleaks is not in the engines directory' },
      { engine: 'ruff', reason: 'ruff is not in the engines directory' },
    ]);
    // The scan's reason for a pack that is not there names QUALOR_RULES_DIR.
    const noPack = await analyzeFile(input(repo, 'app/a.py', { enabled: ['qualor'] }), {
      analyzers: {
        qualor: analyzer('qualor', () => Promise.resolve({ skip: QUALOR_RULES_NOT_INSTALLED })),
      },
    });
    expect(noPack.skipped).toEqual([
      { engine: 'qualor', reason: 'the rules directory has no Qualor rules pack' },
    ]);
  });

  it('quality findings carry key qualor:<id> and their quality, apart from the security rules', async () => {
    const repo = repoWith({ 'web/b.ts': 'export const run = (s: string) => eval(s); // TODO\n' });
    const analyzers = { ...fakeEngines(), quality: fakeQualityEngine() };
    const both = await analyzeFile(input(repo, 'web/b.ts', { enabled: ['qualor', 'quality'] }), {
      analyzers,
    });
    expect(both.skipped).toEqual([]);
    expect(Object.keys(both.timingsMs)).toEqual(['qualor', 'quality']);
    expect(both.findings.map((f) => [f.ruleKey, f.source, f.quality])).toEqual([
      ['qualor:fake/eval-call', 'qualor', 'security'],
      ['qualor:fake/todo-comment', 'quality', 'maintainability'],
    ]);
    expect(both.findings[1]).toMatchObject({ severity: 'low', kind: 'issue' });
    // The quality part alone: the security rules do not run and the quality finding is the same one.
    const alone = await analyzeFile(input(repo, 'web/b.ts', { enabled: ['quality'] }), {
      analyzers,
    });
    expect(Object.keys(alone.timingsMs)).toEqual(['quality']);
    expect(localRows(alone)).toEqual(
      localRows(both).filter((r) => r.ruleKey.endsWith('todo-comment')),
    );
  });

  it('runs quality like the other file-reading engines in a workspace the editor does not trust: nothing in the folder gates or redirects it', async () => {
    // analyzeFile has no notion of trust: the folder's own files (an sgconfig.yml, rules) are just files.
    const repo = repoWith({
      'sgconfig.yml': 'ruleDirs:\n  - rules\n',
      'rules/x.yml': 'id: x\n',
      'web/b.ts': 'let a = 1; // TODO\n',
    });
    const result = await analyzeFile(input(repo, 'web/b.ts', { enabled: ['quality'] }), {
      analyzers: { quality: fakeQualityEngine() },
    });
    expect(result.findings.map((f) => f.ruleKey)).toEqual(['qualor:fake/todo-comment']);
  });

  it('says ast-grep is missing from the engines folder for quality, whichever other engine runs', async () => {
    const repo = repoWith({ 'app/a.py': 'import os\n' });
    const rulesDir = writeQualityPack(tmp('qualor-lsp-pack-'), {
      quality: {
        'quality/python/x/synthetic.yml': {
          text: 'id: python.synthetic\nlanguage: python\nrule:\n  pattern: foo()\n',
          language: 'python',
        },
      },
    });
    const result = await analyzeFile(
      input(repo, 'app/a.py', { rulesDir, enabled: ['quality', 'gitleaks'] }),
      { analyzers: { gitleaks: fakeEngines().gitleaks } },
    );
    expect(result.skipped).toEqual([
      { engine: 'quality', reason: 'ast-grep is not in the engines directory' },
    ]);
    expect(result.findings).toEqual([]);
    expect(Object.keys(result.timingsMs)).toEqual(['quality', 'gitleaks']);
  });

  it('keeps the security findings when the quality part fails, and the other way round', async () => {
    const repo = repoWith({ 'web/b.ts': 'export const run = (s: string) => eval(s); // TODO\n' });
    const crash = (a: Analyzer): Analyzer => ({
      ...a,
      prepare: (ctx) => Promise.resolve(nodeRun(ctx, 'process.exit(2)')),
    });
    const fakes = { ...fakeEngines(), quality: fakeQualityEngine() };
    const enabled: LocalEngine[] = ['qualor', 'quality'];
    const qualityCrash = await analyzeFile(input(repo, 'web/b.ts', { enabled }), {
      analyzers: { ...fakes, quality: crash(fakes.quality) },
    });
    expect(qualityCrash.skipped).toEqual([{ engine: 'quality', reason: 'exited with code 2' }]);
    expect(qualityCrash.findings.map((f) => f.ruleKey)).toEqual(['qualor:fake/eval-call']);
    const securityCrash = await analyzeFile(input(repo, 'web/b.ts', { enabled }), {
      analyzers: { ...fakes, qualor: crash(fakes.qualor) },
    });
    expect(securityCrash.skipped).toEqual([{ engine: 'qualor', reason: 'exited with code 2' }]);
    expect(securityCrash.findings.map((f) => f.ruleKey)).toEqual(['qualor:fake/todo-comment']);
  });

  it("a program that cannot start leaves the other engines' findings", async () => {
    const repo = repoWith({
      'app/A.java': `class A { String k = "${SECRET}"; void f() { eval(x); } }\n`,
    });
    const fakes = fakeEngines();
    // spawn throws at once for a command it rejects, as it does for a program Windows blocks.
    const throwing = analyzer(
      'quality',
      (ctx) =>
        Promise.resolve({
          run: {
            command: 'ast-grep\0.exe',
            args: [],
            cwd: ctx.root,
            sarifPath: path.join(ctx.workDir, 'out.sarif'),
            okExitCodes: [0],
          },
        }),
      ['java'],
    );
    const result = await analyzeFile(
      input(repo, 'app/A.java', { enabled: ['qualor', 'quality', 'gitleaks'] }),
      { analyzers: { qualor: fakes.qualor, gitleaks: fakes.gitleaks, quality: throwing } },
    );
    expect(result.skipped.map((s) => s.engine)).toEqual(['quality']);
    expect(result.findings.map((f) => f.ruleKey)).toEqual(
      expect.arrayContaining(['qualor:fake/eval-call', 'gitleaks:fake-secret']),
    );
  });

  it('reports a crashing engine with its fixed reason and keeps the others’ findings', async () => {
    const repo = repoWith({ 'app/a.py': `import os\nkey = "${SECRET}"\n` });
    const ruff = analyzer('ruff', (ctx) => Promise.resolve(nodeRun(ctx, 'process.exit(2)')), [
      'python',
    ]);
    const workDir = tmp('qualor-lsp-work-');
    const analyzers = { gitleaks: fakeEngines().gitleaks, ruff };
    const at = (level: 'info' | 'debug') => {
      const lines: string[] = [];
      return { lines, log: createLogger(level, (t) => lines.push(t)) };
    };
    // The caller logs `skipped` once per folder and engine: the runner's own lines stay at debug.
    const info = at('info');
    const result = await analyzeFile(
      input(repo, 'app/a.py', { enabled: ['gitleaks', 'ruff'], workDir }),
      { analyzers, log: info.log },
    );
    expect(result.skipped).toEqual([{ engine: 'ruff', reason: 'exited with code 2' }]);
    expect(result.findings.map((f) => f.ruleKey)).toEqual(['gitleaks:fake-secret']);
    expect(info.lines).toEqual([]);
    expect(readdirSync(workDir)).toEqual([]);
    const debug = at('debug');
    await analyzeFile(input(repo, 'app/a.py', { enabled: ['gitleaks', 'ruff'] }), {
      analyzers,
      log: debug.log,
    });
    expect(debug.lines).toContain('debug: ruff: failed (exited with code 2)\n');
    expect(debug.lines.every((l) => l.startsWith('debug: '))).toBe(true);
  });

  it("writes an engine's stderr to the log only after onSecrets, with the secret it found masked", async () => {
    const repo = repoWith({ 'app/a.py': `key = "${SECRET}"\n` });
    const outside = tmp('qualor-lsp-outside-');
    const sarif = path.join(outside, 'gitleaks.sarif');
    writeFileSync(
      sarif,
      JSON.stringify({
        version: '2.1.0',
        runs: [
          {
            tool: { driver: { name: 'gitleaks', version: '8.30.1', rules: [{ id: 'leak' }] } },
            results: [
              {
                ruleId: 'leak',
                message: { text: 'a secret' },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'app/a.py' },
                      region: {
                        startLine: 1,
                        startColumn: 8,
                        endColumn: 8 + SECRET.length,
                        snippet: { text: SECRET },
                      },
                    },
                  },
                ],
              },
            ],
          },
        ],
      }),
    );
    // A Gitleaks that prints what it found on stderr and writes its SARIF.
    const gitleaks = analyzer('gitleaks', (ctx) => {
      const prep = nodeRun(
        ctx,
        "const fs = require('fs'); process.stderr.write('found ' + process.argv[3] + '\\n'); fs.copyFileSync(process.argv[1], process.argv[2]);",
        [sarif, path.join(ctx.workDir, 'out.sarif'), SECRET],
      );
      return Promise.resolve(prep);
    });
    const events: string[] = [];
    const result = await analyzeFile(input(repo, 'app/a.py', { enabled: ['gitleaks'] }), {
      analyzers: { gitleaks },
      log: createLogger('debug', (t) => events.push(`log ${t}`)),
      onSecrets: (texts) => events.push(`secrets ${texts.length}`),
    });
    expect(result.findings.map((f) => f.ruleKey)).toEqual(['gitleaks:leak']);
    expect(events.join('')).not.toContain(SECRET);
    const secretsAt = events.indexOf('secrets 1');
    const stderrAt = events.findIndex((e) => e.includes(`found ${REDACTED}`));
    expect(secretsAt).toBeGreaterThanOrEqual(0);
    expect(stderrAt).toBeGreaterThan(secretsAt);
  });

  it("leaves out an aborted run's engine log lines, whose secrets are not known", async () => {
    const repo = repoWith({ 'app/a.py': 'import os\n' });
    const started = path.join(tmp('qualor-lsp-outside-'), 'pid.txt');
    const ruff = analyzer(
      'ruff',
      (ctx) =>
        Promise.resolve(
          nodeRun(
            ctx,
            `process.stderr.write('${SECRET}\\n'); require('fs').writeFileSync(process.argv[1], 'x'); setInterval(() => {}, 1000);`,
            [started],
          ),
        ),
      ['python'],
    );
    const lines: string[] = [];
    const controller = new AbortController();
    const run = analyzeFile(
      input(repo, 'app/a.py', { enabled: ['ruff'], signal: controller.signal }),
      { analyzers: { ruff }, log: createLogger('debug', (t) => lines.push(t)) },
    );
    await vi.waitFor(
      () => {
        if (!existsSync(started)) throw new Error('not yet');
      },
      { timeout: 15_000, interval: 50 },
    );
    controller.abort();
    await expect(run).rejects.toMatchObject({ name: 'AbortError' });
    expect(lines.join('')).not.toContain(SECRET);
    expect(lines.join('')).toMatch(/engine log line\(s\) left out/);
  });

  it("drops the other engines' free text when the secret engine's output cannot be read", async () => {
    const repo = repoWith({ 'app/a.py': 'print("hello")\n' });
    const gitleaks: Analyzer = {
      ...fakeEngines().gitleaks,
      prepare: () => collected({ version: '2.1.0', runs: 'none' }),
    };
    const result = await analyzeFile(input(repo, 'app/a.py', { enabled: ['gitleaks', 'ruff'] }), {
      analyzers: { gitleaks, ruff: fakeEngines().ruff },
    });
    expect(result.skipped).toEqual([
      { engine: 'gitleaks', reason: 'SARIF output does not match SARIF 2.1.0' },
    ]);
    expect(result.findings).toHaveLength(1);
    const [print] = result.findings;
    expect(print?.ruleKey).toBe('ruff:T201');
    expect(print?.finding.message).toBe('print');
    expect(print?.finding.snippet).toBeUndefined();
  });

  it("masks a secret Gitleaks found in every other finding's message, and hands its text to onSecrets only", async () => {
    const repo = repoWith({ 'app/a.py': `print("${SECRET}")\nexec("${SECRET}")\n` });
    const lines: string[] = [];
    const onSecrets = vi.fn();
    const workDir = tmp('qualor-lsp-work-');
    const result = await analyzeFile(input(repo, 'app/a.py', { workDir }), {
      analyzers: fakeEngines(),
      log: createLogger('debug', (t) => lines.push(t)),
      onSecrets,
    });
    expect(readdirSync(workDir)).toEqual([]);
    const keys = result.findings.map((f) => f.ruleKey);
    expect(keys).toEqual(
      expect.arrayContaining(['gitleaks:fake-secret', 'ruff:T201', 'qualor:fake/exec-call']),
    );
    for (const f of result.findings.filter((x) => x.ruleKey !== 'gitleaks:fake-secret')) {
      expect(f.finding.message).toContain(REDACTED);
    }
    expect(JSON.stringify(result)).not.toContain(SECRET);
    expect(lines.join('')).not.toContain(SECRET);
    expect(onSecrets).toHaveBeenCalledWith(expect.arrayContaining([SECRET]));
  });

  describe('engine log lines', () => {
    /** A Ruff that logs `count` lines, then prints `stderrBytes` on stderr and exits 2. */
    const chatty = (count: number, line: (i: number) => string, stderrBytes = 0) =>
      analyzer(
        'ruff',
        (ctx) => {
          for (let i = 0; i < count; i++) ctx.log.warn(line(i));
          return Promise.resolve(
            nodeRun(ctx, `process.stderr.write('e'.repeat(${stderrBytes})); process.exit(2);`),
          );
        },
        ['python'],
      );
    const LEFT_OUT = /^debug: (\d+) engine log line\(s\) left out here/;
    async function logged(repo: string, ruff: Analyzer) {
      const lines: string[] = [];
      await analyzeFile(input(repo, 'app/a.py', { enabled: ['ruff'] }), {
        analyzers: { ruff },
        log: createLogger('debug', (t) => lines.push(t)),
      });
      return {
        kept: lines.filter((l) => !LEFT_OUT.test(l)),
        leftOut: lines.filter((l) => LEFT_OUT.test(l)),
      };
    }

    it('holds at most HELD_LOG_LINES lines and HELD_LOG_BYTES, the first and the latest', async () => {
      const repo = repoWith({ 'app/a.py': 'import os\n' });
      // Many short lines, then a 1 MiB stderr (the runner keeps its last 64 KiB).
      const many = await logged(
        repo,
        chatty(5000, (i) => `line ${i}`, 1024 * 1024),
      );
      expect(many.kept).toHaveLength(HELD_LOG_LINES);
      expect(many.kept[0]).toBe('debug: line 0\n');
      expect(many.kept.some((l) => l.includes('e'.repeat(60 * 1024)))).toBe(true);
      expect(many.kept.at(-1)).toBe('debug: ruff: failed (exited with code 2)\n');
      expect(many.leftOut).toHaveLength(1);
      const dropped = Number(LEFT_OUT.exec(many.leftOut[0] ?? '')?.[1]);
      expect(dropped).toBeGreaterThanOrEqual(5000 - HELD_LOG_LINES);
      // Fewer, larger lines: the bytes bound them.
      const large = await logged(
        repo,
        chatty(100, (i) => `${i} ${'x'.repeat(8 * 1024)}`),
      );
      expect(Buffer.byteLength(large.kept.join(''))).toBeLessThanOrEqual(HELD_LOG_BYTES + 4096);
      expect(large.kept.length).toBeLessThan(100);
      expect(large.kept[0]).toMatch(/^debug: 0 x/);
      expect(large.kept.some((l) => l.startsWith('debug: 99 x'))).toBe(true);
      expect(large.leftOut).toHaveLength(1);
    });

    it('holds no line for a log that does not write debug', async () => {
      const repo = repoWith({ 'app/a.py': 'import os\n' });
      const debugCalls: string[] = [];
      const noop = () => undefined;
      const log: Logger = {
        level: 'info',
        error: noop,
        warn: noop,
        info: noop,
        debug: (m) => debugCalls.push(m),
      };
      await analyzeFile(input(repo, 'app/a.py', { enabled: ['ruff'] }), {
        analyzers: { ruff: chatty(50, (i) => `line ${i}`) },
        log,
      });
      expect(debugCalls).toEqual([]);
    });

    it("leaves out every line when the secret scan's output cannot be read, and says how many", async () => {
      const repo = repoWith({ 'app/a.py': 'print("hello")\n' });
      const fakes = fakeEngines();
      const gitleaks: Analyzer = {
        ...fakes.gitleaks,
        prepare: () => collected({ version: '2.1.0', runs: 'none' }),
      };
      const ruff: Analyzer = {
        ...fakes.ruff,
        prepare: (ctx) => {
          ctx.log.warn('ruff says hello');
          return fakes.ruff.prepare(ctx);
        },
      };
      const lines: string[] = [];
      const result = await analyzeFile(input(repo, 'app/a.py', { enabled: ['gitleaks', 'ruff'] }), {
        analyzers: { gitleaks, ruff },
        log: createLogger('debug', (t) => lines.push(t)),
      });
      expect(result.skipped).toEqual([
        { engine: 'gitleaks', reason: 'SARIF output does not match SARIF 2.1.0' },
      ]);
      expect(lines).toEqual([
        expect.stringMatching(
          /^debug: [1-9]\d* engine log line\(s\) left out: the run's secrets are not known\n$/,
        ),
      ]);
    });
  });

  it('refuses an engines or rules directory inside the workspace folder and never runs a binary planted on PATH or in the folder', async () => {
    const repo = repoWith({ 'app/a.py': 'import os\n' });
    const marker = path.join(tmp('qualor-lsp-outside-'), 'ran.txt');
    // On POSIX the stand-ins leave the marker when they run. On Windows a ruff.exe that was found
    // would change the skip reason ("ruff --version did not report a version"): the reasons below
    // are the evidence there.
    const script = `#!/bin/sh\necho ran >> '${marker}'\necho 'ruff 0.16.9'\n`;
    const bin = path.join(repo, 'bin');
    for (const dir of [repo, bin]) {
      mkdirSync(dir, { recursive: true });
      for (const name of ['ruff', 'ruff.exe']) {
        writeFileSync(path.join(dir, name), script);
        chmodSync(path.join(dir, name), 0o755);
      }
    }
    const deps: AnalyzeFileDeps = { env: { PATH: repo, Path: repo } };
    const ruffOnly = { enabled: ['ruff'] as LocalEngine[] };

    const empty = tmp('qualor-lsp-empty-');
    const notGiven = await analyzeFile(
      input(repo, 'app/a.py', { ...ruffOnly, enginesDir: empty }),
      deps,
    );
    expect(notGiven.skipped).toEqual([
      { engine: 'ruff', reason: directoryProblem(empty, repo, 'engines') },
    ]);
    const without = await analyzeFile(input(repo, 'app/a.py', ruffOnly), deps);
    expect(without.skipped).toEqual([
      { engine: 'ruff', reason: 'ruff is not in the engines directory' },
    ]);
    const inside = await analyzeFile(
      input(repo, 'app/a.py', { ...ruffOnly, enginesDir: bin }),
      deps,
    );
    expect(inside.skipped).toEqual([
      {
        engine: 'ruff',
        reason:
          '--engines-dir lies inside the workspace folder; engines are never taken from the repository',
      },
    ]);
    const rules = await analyzeFile(
      input(repo, 'app/a.py', { enabled: ['qualor'], rulesDir: path.join(repo, 'rules') }),
      deps,
    );
    expect(rules.skipped).toEqual([
      {
        engine: 'qualor',
        reason:
          '--rules-dir lies inside the workspace folder; rules are never taken from the repository',
      },
    ]);
    expect(existsSync(marker)).toBe(false);
  });

  it('keeps the workspace folder off the PATH an engine and its preparation see', async () => {
    const repo = repoWith({ 'app/a.py': 'import os\n' });
    const outside = tmp('qualor-lsp-outside-');
    const seen = path.join(outside, 'path.txt');
    let prepared: string | undefined;
    const ruff = analyzer(
      'ruff',
      (ctx) => {
        prepared = ctx.env['PATH'];
        return Promise.resolve(
          nodeRun(ctx, "require('fs').writeFileSync(process.argv[1], process.env.PATH ?? '')", [
            seen,
          ]),
        );
      },
      ['python'],
    );
    const env = {
      ...Object.fromEntries(
        Object.entries(process.env).filter(([k]) => k.toUpperCase() !== 'PATH'),
      ),
      PATH: [repo, path.join(repo, 'bin'), outside].join(path.delimiter),
    };
    const result = await analyzeFile(input(repo, 'app/a.py', { enabled: ['ruff'] }), {
      analyzers: { ruff },
      env,
    });
    expect(result.skipped).toEqual([{ engine: 'ruff', reason: 'produced no SARIF output' }]);
    expect(prepared).toBe(outside);
    expect(readFileSync(seen, 'utf8')).toBe(outside);
  });

  it("names a check's configuration error and a switched-off engine as their skip reasons", async () => {
    const repo = repoWith({ 'app/a.py': 'import os\n' });
    const config = parseConfig({
      version: 1,
      analyzers: { gitleaks: { configFile: '../outside.toml' }, ruff: { enabled: false } },
    });
    const { analyzers, spies } = spiedFakes();
    const result = await analyzeFile(input(repo, 'app/a.py', { config }), { analyzers });
    expect(result.skipped).toEqual([
      {
        engine: 'gitleaks',
        reason: 'analyzers.gitleaks: configFile ../outside.toml is outside the repository',
      },
      { engine: 'ruff', reason: 'disabled in qualor.yml' },
    ]);
    expect(result.findings.map((f) => f.ruleKey)).toEqual([]);
    expect(spies[0]).toHaveBeenCalledOnce();
    expect(spies[1]).not.toHaveBeenCalled();
    expect(spies[2]).not.toHaveBeenCalled();
  });

  it('rejects with the abort reason when the signal aborts, kills the run and leaves no run directory', async () => {
    const repo = repoWith({ 'app/a.py': 'import os\n' });
    const started = path.join(tmp('qualor-lsp-outside-'), 'pid.txt');
    const hanging = analyzer(
      'ruff',
      (ctx) =>
        Promise.resolve(
          nodeRun(
            ctx,
            "require('fs').writeFileSync(process.argv[1], String(process.pid)); setInterval(() => {}, 1000);",
            [started],
          ),
        ),
      ['python'],
    );
    const workDir = tmp('qualor-lsp-work-');
    const controller = new AbortController();
    const run = analyzeFile(
      input(repo, 'app/a.py', { enabled: ['ruff'], workDir, signal: controller.signal }),
      { analyzers: { ruff: hanging } },
    );
    await vi.waitFor(
      () => {
        if (!existsSync(started) || readFileSync(started, 'utf8') === '')
          throw new Error('not yet');
      },
      { timeout: 15_000, interval: 50 },
    );
    const pid = Number(readFileSync(started, 'utf8'));
    controller.abort();
    await expect(run).rejects.toMatchObject({ name: 'AbortError' });
    expect(readdirSync(workDir)).toEqual([]);
    expect(alive(pid)).toBe(false);
  });

  it('rejects at once for a signal aborted before the call', async () => {
    const repo = repoWith({ 'app/a.py': 'import os\n' });
    const { analyzers, spies } = spiedFakes();
    const controller = new AbortController();
    controller.abort(new Error('gone'));
    await expect(
      analyzeFile(input(repo, 'app/a.py', { signal: controller.signal }), { analyzers }),
    ).rejects.toThrow('gone');
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
  });

  it('installs no signal handler while it runs', async () => {
    const repo = repoWith({ 'app/a.py': 'import os\n' });
    const signals = ['SIGINT', 'SIGTERM', 'SIGHUP'] as const;
    const count = () => signals.map((s) => process.listenerCount(s));
    const before = count();
    let during: number[] = [];
    const fakes = fakeEngines();
    const ruff: Analyzer = {
      ...fakes.ruff,
      prepare: (ctx) => {
        during = count();
        return fakes.ruff.prepare(ctx);
      },
    };
    const result = await analyzeFile(input(repo, 'app/a.py'), { analyzers: { ...fakes, ruff } });
    expect(result.findings.length).toBeGreaterThan(0);
    expect(during).toEqual(before);
    expect(count()).toEqual(before);
  });

  it("reports each engine's time in timingsMs", async () => {
    const repo = repoWith({ 'app/a.py': 'import os\n', 'web/b.ts': 'eval(s);\n' });
    const fakes = fakeEngines();
    const ruff: Analyzer = {
      ...fakes.ruff,
      prepare: async (ctx) => {
        await new Promise((resolve) => setTimeout(resolve, 60));
        return fakes.ruff.prepare(ctx);
      },
    };
    const deps = { analyzers: { ...fakes, ruff } };
    const py = await analyzeFile(input(repo, 'app/a.py'), deps);
    expect(Object.keys(py.timingsMs).sort()).toEqual(['gitleaks', 'qualor', 'ruff']);
    expect(py.timingsMs.ruff).toBeGreaterThanOrEqual(50);
    expect(py.timingsMs.qualor).toBeGreaterThanOrEqual(0);
    // Ruff does not apply to TypeScript, and a switched-off engine is not applicable either.
    const ts = await analyzeFile(input(repo, 'web/b.ts', { enabled: ['qualor', 'ruff'] }), deps);
    expect(Object.keys(ts.timingsMs)).toEqual(['qualor']);
    expect(ts.skipped).toEqual([]);
  });

  it('analyses again after a temp cleaner removed the work directory, which it makes again', async () => {
    const repo = repoWith({ 'app/a.py': `key = "${SECRET}"\n` });
    const workDir = createLspWorkDir(tmp('qualor-lsp-tmproot-'));
    rmSync(workDir, { recursive: true, force: true });
    const result = await analyzeFile(input(repo, 'app/a.py', { workDir }), {
      analyzers: fakeEngines(),
    });
    expect(result.findings.map((f) => f.ruleKey)).toContain('gitleaks:fake-secret');
    expect(existsSync(path.join(workDir, 'owner.json'))).toBe(true);
  });

  it('writes nothing into the workspace folder', async () => {
    const repo = repoWith({
      'app/a.py': `import os\nprint("${SECRET}")\n`,
      '.gitleaks.toml': '[extend]\nuseDefault = true\n',
    });
    const before = treeState(repo);
    await analyzeFile(input(repo, 'app/a.py'), { analyzers: fakeEngines() });
    // The real adapters too, which find no engine and no pack here.
    await analyzeFile(input(repo, 'app/a.py'), {});
    expect(treeState(repo)).toEqual(before);
  });
});
