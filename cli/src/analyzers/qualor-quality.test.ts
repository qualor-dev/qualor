import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import {
  BUILTIN_EXCLUDES,
  ENGINE_MAPPINGS,
  engineMapping,
  parseConfig,
  QUALOR_QUALITY_PROPERTY,
  qualorManifestSchema,
  qualorRuleHelpUri,
  type QualorAstGrepRule,
  type SarifLog,
} from '@qualor/shared';
import { describe, expect, it } from 'vitest';
import { fakeContext, findingKeys, type FakeContextOptions } from '../../test/analyzers';
import { SECURITY_RULE, writeQualityPack, type QualityRuleSpec } from '../../test/quality-pack';
import { engineSarif } from '../../test/taint';
import { useTempDirs, writeTree } from '../../test/tmp';
import type { ScopeFile } from '../discovery/discover';
import { silentLogger, type Logger } from '../log';
import { fileLines, normalizeCaptures } from './normalize';
import { createQualorAnalyzer, loadQualorPack, QUALOR_LANGUAGES, withQualorRules } from './qualor';
import {
  applicableQualityRules,
  AST_GREP_NOT_INSTALLED,
  astGrepSarif,
  MAIN_KEPT_NOTE,
  NO_QUALITY_RULES,
  PART_KEPT_NOTE,
} from './qualor-quality';
import { TransformFailure } from './reason';
import { runAnalyzers } from './runner';
import type {
  Analyzer,
  AnalyzerCommand,
  AnalyzerContext,
  Preparation,
  SarifCapture,
  TaintRun,
} from './types';

const tmp = useTempDirs();
const OPENGREP = '/opt/qualor/bin/opengrep';
const AST_GREP = '/opt/qualor/bin/ast-grep';
const SARIF_OPTIONS = { root: '/repo', version: '0.51.3', packVersion: '2026.12.0' };

const JAVA_RULE = 'quality/java/errors/empty-catch.yml';
const CSHARP_RULE = 'quality/csharp/conditions/nan-comparison.yml';
const QUALITY: Record<string, QualityRuleSpec> = {
  [JAVA_RULE]: { text: 'id: java.empty-catch\n', language: 'java', quality: 'maintainability' },
  [CSHARP_RULE]: { text: 'id: csharp.nan-comparison\n', language: 'csharp', cwe: ['CWE-1077'] },
};

/**
 * OpenGrep rules of the languages these tests scan, so the quality rules are the OpenGrep run's
 * part (the security rules run only for the files' languages).
 */
const SECURITY = {
  [SECURITY_RULE]: 'rules: []\n',
  'rules/java/errors/a.yml': 'rules: []\n',
  'rules/js/errors/a.yml': 'rules: []\n',
};

/** A Java file with one Latin-1 byte (0xE9, `é`) in a comment: not UTF-8. */
const LATIN1_JAVA = Buffer.concat([
  Buffer.from('class L {\n  // caf'),
  Buffer.from([0xe9]),
  Buffer.from('\n  void f() { try { g(); } catch (Exception e) {} }\n}\n'),
]);

/** The pack's verified quality rules. */
function qualityRules(dir: string): readonly QualorAstGrepRule[] {
  const pack = loadQualorPack(dir);
  if ('problem' in pack) throw new Error(pack.problem);
  if (pack.quality === null || 'problem' in pack.quality) throw new Error('no quality rules');
  return pack.quality.rules;
}

/** A line of `ast-grep scan --json=stream` in the shape 0.51.3 writes (LOG-ast-grep-spike-output.md). */
function match(o: {
  ruleId: string;
  file: string;
  start: [number, number];
  end: [number, number];
  lines: string;
  text: string;
  message?: string;
}): string {
  const range = {
    byteOffset: { start: 0, end: 0 },
    start: { line: o.start[0], column: o.start[1] },
    end: { line: o.end[0], column: o.end[1] },
  };
  return JSON.stringify({
    text: o.text,
    range,
    file: o.file,
    lines: o.lines,
    charCount: { leading: o.start[1], trailing: 0 },
    language: 'CSharp',
    metaVariables: { single: {}, multi: {}, transformed: {} },
    ruleId: o.ruleId,
    severity: 'warning',
    note: null,
    message: o.message ?? 'A test rule.',
    labels: [{ text: o.text, range, style: 'primary' }],
  });
}

/**
 * Recorded from ast-grep 0.51.3 on Windows with a test rule of ours (`$A == double.NaN`): its
 * `column` counts code points, so the emoji counts once.
 */
const NAN_LINE =
  '{"text":"x == double.NaN","range":{"byteOffset":{"start":57,"end":72},"start":{"line":4,"column":20},"end":{"line":4,"column":35}},"file":"src/A.cs","lines":"    var s = \\"\u03a9\ud83d\ude42\\" + (x == double.NaN);","charCount":{"leading":20,"trailing":2},"language":"CSharp","metaVariables":{"single":{"A":{"text":"x","range":{"byteOffset":{"start":57,"end":58},"start":{"line":4,"column":20},"end":{"line":4,"column":21}}}},"multi":{},"transformed":{}},"ruleId":"csharp.nan-comparison","severity":"warning","note":null,"message":"A test rule.","labels":[{"text":"x == double.NaN","range":{"byteOffset":{"start":57,"end":72},"start":{"line":4,"column":20},"end":{"line":4,"column":35}},"style":"primary"}]}';
/** A file with a UTF-8 BOM and a match on line 1 (without the BOM). */
const BOM_SOURCE = 'class B { bool F(double x) => x == double.NaN; }\n';

/** Recorded from ast-grep 0.51.3 on a BOM + BOM_SOURCE: the BOM is column 0, so `x` is column 31. */
const BOM_LINE = match({
  ruleId: 'csharp.nan-comparison',
  file: 'src/B.cs',
  start: [0, 31],
  end: [0, 46],
  lines: `\uFEFF${BOM_SOURCE.trimEnd()}`,
  text: 'x == double.NaN',
});

const NAN_SOURCE = [
  'class A',
  '{',
  '  void F(double x)',
  '  {',
  '    var s = "\u03a9\ud83d\ude42" + (x == double.NaN);',
  '  }',
  '}',
  '',
].join('\n');

type Run = SarifLog['runs'][number];
const firstRun = (log: SarifLog): Run => log.runs[0]!;

/**
 * What ast-grep 0.51.3 prints on stderr after a scan with `--inspect summary` (recorded on
 * Windows; its `crates/cli/src/utils/inspect.rs` writes the same lines).
 */
const summary = (scanned: number, skipped: number) =>
  [
    'sg: summary|project: isProject=true,projectDir=\\\\?\\C:\\work',
    `sg: summary|file: scannedFileCount=${scanned},skippedFileCount=${skipped}`,
    'sg: summary|rule: effectiveRuleCount=1,skippedRuleCount=0',
    '',
  ].join('\n');

/** The reason of the `TransformFailure` `fn` throws, or null when it throws anything else or nothing. */
function failure(fn: () => unknown): string | null {
  try {
    fn();
  } catch (err) {
    return err instanceof TransformFailure ? err.reason : null;
  }
  return null;
}

const scopeFile = (
  root: string,
  rel: string,
  language: ScopeFile['language'],
  kind: ScopeFile['kind'] = 'main',
): ScopeFile => ({
  path: rel,
  absPath: path.join(root, ...rel.split('/')),
  language,
  grammar: null,
  kind,
  size: 1,
});

interface Recorded {
  ctx: AnalyzerContext;
  warnings: string[];
  asked: string[];
  execs: string[][];
}

function context(
  root: string,
  files: ScopeFile[],
  o: {
    binaries?: Record<string, string>;
    version?: string;
    config?: FakeContextOptions['config'];
  } = {},
): Recorded {
  const warnings: string[] = [];
  const asked: string[] = [];
  const execs: string[][] = [];
  const binaries = o.binaries ?? { opengrep: OPENGREP, 'ast-grep': AST_GREP };
  const base = fakeContext(root, {
    ...(o.config !== undefined && { config: o.config }),
    binaries,
    exec: (command, args) => {
      execs.push([command, ...args]);
      return {
        exitCode: 0,
        timedOut: false,
        durationMs: 1,
        stdout: `ast-grep ${o.version ?? '0.51.3'}\n`,
        stderr: '',
      };
    },
  });
  const log: Logger = { ...silentLogger, warn: (m: string) => warnings.push(m) };
  const ctx: AnalyzerContext = {
    ...base,
    files,
    workDir: tmp(),
    log,
    env: {},
    resolveBinary: (name) => {
      asked.push(name);
      return base.resolveBinary(name);
    },
  };
  return { ctx, warnings, asked, execs };
}

/** The preparation's part command (fails the test when there is none). */
function partCommand(
  prep: Preparation,
): Omit<AnalyzerCommand, 'salvage' | 'database' | 'warnings'> {
  if (!('run' in prep) || prep.part === undefined || 'unavailable' in prep.part.run) {
    throw new Error(`no ast-grep part: ${JSON.stringify(prep)}`);
  }
  return prep.part.run;
}

/** The files after `--`. */
const targets = (args: readonly string[]) => args.slice(args.indexOf('--') + 1);

/** A preparation as data: each function as its name, so two preparations compare by shape. */
const shape = (prep: Preparation): unknown =>
  JSON.parse(JSON.stringify(prep, (_k, v: unknown) => (typeof v === 'function' ? 'fn' : v)));

describe('astGrepSarif (0.18-7)', () => {
  const rules = () => qualityRules(writeQualityPack(tmp(), { quality: QUALITY }));

  it('astGrepSarif maps a JSON line to a SARIF result under the Qualor id', () => {
    const log = astGrepSarif(`${NAN_LINE}\n`, rules(), SARIF_OPTIONS);
    const run = firstRun(log);
    expect(log.version).toBe('2.1.0');
    expect(run.tool.driver).toMatchObject({
      name: 'ast-grep',
      version: '0.51.3 + qualor-rules 2026.12.0',
    });
    expect(run.results).toEqual([
      {
        ruleId: 'csharp/nan-comparison',
        message: { text: 'A test rule.' },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: 'src/A.cs' },
              region: { startLine: 5, startColumn: 22, endLine: 5, endColumn: 37 },
            },
          },
        ],
      },
    ]);
    // Without a probed version the driver names the engine, as OpenGrep's does.
    expect(
      firstRun(astGrepSarif(NAN_LINE, rules(), { ...SARIF_OPTIONS, version: null })).tool.driver
        .version,
    ).toBe('ast-grep + qualor-rules 2026.12.0');
  });

  it('maps ast-grep columns to SARIF UTF-16 columns', () => {
    const root = tmp();
    writeTree(root, { 'src/A.cs': NAN_SOURCE, 'src/B.cs': `\uFEFF${BOM_SOURCE}` });
    const sarif = astGrepSarif(`${NAN_LINE}\n${BOM_LINE}`, rules(), { ...SARIF_OPTIONS, root });
    const out = normalizeIn(root, ok(sarif), ['src/A.cs', 'src/B.cs']);
    const at = out.findings.find((f) => f.location?.path === 'src/A.cs')!.location!;
    expect(at).toMatchObject({ path: 'src/A.cs', startLine: 5, startColumn: 22, endColumn: 36 });
    // The region is the match itself, in the UTF-16 units every other engine's columns use.
    const line = NAN_SOURCE.split('\n')[4]!;
    expect(line.slice(at.startColumn! - 1, at.endColumn)).toBe('x == double.NaN');
    // ast-grep counts a UTF-8 BOM as a column of line 1; the lines the normaliser reads (and an
    // editor shows) have no BOM, so the column leaves it out.
    const bom = out.findings.find((f) => f.location?.path === 'src/B.cs')!.location!;
    expect(bom).toMatchObject({ startLine: 1, startColumn: 31, endColumn: 45 });
    expect(fileLines(root)('src/B.cs')![0]).toBe(BOM_SOURCE.trimEnd());
    expect(BOM_SOURCE.slice(bom.startColumn! - 1, bom.endColumn)).toBe('x == double.NaN');
    // A match over two lines: the end column counts along the last of its lines.
    const two = match({
      ruleId: 'java.empty-catch',
      file: 'src/A.java',
      start: [3, 2],
      end: [4, 3],
      lines: '  \u03a9 catch (E e) {\n\ud83d\ude42 }',
      text: 'catch (E e) {\n\ud83d\ude42 }',
    });
    const region = firstRun(astGrepSarif(two, rules(), SARIF_OPTIONS)).results![0]!.locations![0]!
      .physicalLocation!.region;
    expect(region).toEqual({ startLine: 4, startColumn: 3, endLine: 5, endColumn: 5 });
  });

  it('drops results of rules the manifest does not list', () => {
    const on = (ruleId: string) =>
      match({
        ruleId,
        file: 'src/A.cs',
        start: [4, 20],
        end: [4, 35],
        lines: '    var s = "" + (x == double.NaN);',
        text: 'x == double.NaN',
      });
    const stdout = [
      NAN_LINE,
      on('csharp.unlisted'),
      // ast-grep's own diagnostics of `ast-grep-ignore` comments.
      on('unused-suppression'),
      on('no-suppress-all'),
      // A rule id of the repository's own (never loaded; dropped all the same).
      on('repo-rule'),
      '',
    ].join('\n');
    const run = firstRun(astGrepSarif(stdout, rules(), SARIF_OPTIONS));
    expect(run.results?.map((r) => r.ruleId)).toEqual(['csharp/nan-comparison']);
    expect(run.tool.driver.rules?.map((r) => r.id)).toEqual(['csharp/nan-comparison']);
  });

  it('a truncated JSON line fails the part', async () => {
    for (const bad of [NAN_LINE.slice(0, 80), '[]', 'null', '1', '"text"', '{"ruleId":"x"}']) {
      expect(() => astGrepSarif(`${NAN_LINE}\n${bad}\n`, rules(), SARIF_OPTIONS), bad).toThrow();
    }
    // Through the runner: the engine is not ok, the reason is fixed, the security findings stay.
    const { root, files, pack } = cSharpSetup();
    const [c] = await runFaked(createQualorAnalyzer({ defaultDir: pack }), root, files, {
      opengrep: opengrepSarif('python.sql-injection', 'app.py'),
      astGrep: `${NAN_LINE}\n${NAN_LINE.slice(0, 80)}`,
    });
    expect(c).toMatchObject({
      status: 'failed',
      reason: `ast-grep: output could not be converted to SARIF; ${MAIN_KEPT_NOTE}`,
      salvaged: true,
    });
    expect(findingKeys(normalizeIn(root, c!).findings)).toEqual([
      'qualor:python/sql-injection app.py:1 [high]',
    ]);
  });

  it('rule descriptors carry kind, severity and quality from the manifest', () => {
    const java = match({
      ruleId: 'java.empty-catch',
      file: 'src/A.java',
      start: [1, 0],
      end: [1, 4],
      lines: 'try',
      text: 'try',
    });
    const sarif = astGrepSarif(`${java}\n${NAN_LINE}\n${NAN_LINE}`, rules(), SARIF_OPTIONS);
    const run = firstRun(sarif);
    expect(run.tool.driver.rules).toEqual([
      {
        id: 'csharp/nan-comparison',
        name: 'csharp/nan-comparison',
        shortDescription: { text: 'A synthetic quality rule' },
        helpUri: qualorRuleHelpUri('csharp/nan-comparison'),
        // The manifest's CWE as tags, as the taint engine's rules carry theirs; no `security` tag.
        properties: {
          qualorKind: 'issue',
          qualorSeverity: 'medium',
          qualorQuality: 'reliability',
          tags: ['CWE-1077'],
        },
      },
      {
        id: 'java/empty-catch',
        name: 'java/empty-catch',
        shortDescription: { text: 'A synthetic quality rule' },
        helpUri: qualorRuleHelpUri('java/empty-catch'),
        // `cwe: []`: no tags.
        properties: {
          qualorKind: 'issue',
          qualorSeverity: 'medium',
          qualorQuality: 'maintainability',
        },
      },
    ]);
    expect(ENGINE_MAPPINGS.qualor.rule!(run.tool.driver.rules![1]!)).toEqual({
      quality: 'maintainability',
      kind: 'issue',
      defaultSeverity: 'medium',
    });
    // In the report: the CWE on the C# rule, none on the Java rule.
    const root = tmp();
    writeTree(root, { 'src/A.cs': NAN_SOURCE, 'src/A.java': 'try\ntry\n' });
    const engine = normalizeIn(root, ok(sarif), ['src/A.cs', 'src/A.java']).engines[0]!;
    expect(engine.rules.find((r) => r.id === 'csharp/nan-comparison')).toMatchObject({
      cwe: [1077],
      quality: 'reliability',
    });
    expect(engine.rules.find((r) => r.id === 'java/empty-catch')?.cwe ?? []).toEqual([]);
  });
});

describe('applicableQualityRules (0.18-7)', () => {
  it("takes the rules whose ast-grep language is one of the scan's languages", () => {
    const rule = (language: string) =>
      ({ id: `java/r-${language}`, languages: [language] }) as unknown as QualorAstGrepRule;
    const all = ['csharp', 'java', 'python', 'go', 'javascript', 'typescript', 'tsx', 'kotlin'];
    const ids = (languages: ScopeFile['language'][]) =>
      applicableQualityRules(all.map(rule), new Set(languages)).map((r) => r.languages[0]);
    // A tsx rule analyses JavaScript and TypeScript; javascript and typescript rules never apply
    // (qualor-rules writes every JS/TS quality rule in tsx).
    expect(ids(['typescript'])).toEqual(['tsx']);
    expect(ids(['javascript'])).toEqual(['tsx']);
    expect(ids(['javascript', 'java'])).toEqual(['java', 'tsx']);
    expect(ids(['kotlin', 'php'])).toEqual([]);
    expect(ids(['csharp', 'python', 'go'])).toEqual(['csharp', 'python', 'go']);
    // A name that is not a language of the map, whatever it is.
    expect(applicableQualityRules([rule('constructor')], new Set(['java']))).toEqual([]);
  });
});

describe("the qualor analyzer's code quality part (0.18-7)", () => {
  it("part 'all' adds an ast-grep part only when a quality rule applies", async () => {
    const root = tmp();
    const pack = writeQualityPack(tmp(), { quality: QUALITY });
    const analyzer = createQualorAnalyzer({ defaultDir: pack });
    const python = context(root, [scopeFile(root, 'app.py', 'python')]);
    const none = await analyzer.prepare(python.ctx);
    expect('run' in none && none.part).toBeUndefined();
    expect(python.asked).not.toContain('ast-grep');

    writeTree(root, { 'src/A.java': 'class A {}\n' });
    const java = context(root, [
      scopeFile(root, 'app.py', 'python'),
      scopeFile(root, 'src/A.java', 'java'),
      scopeFile(root, 'src/test/ATest.java', 'java', 'test'),
    ]);
    const prep = await analyzer.prepare(java.ctx);
    if (!('run' in prep) || prep.part === undefined) throw new Error(JSON.stringify(prep));
    expect(prep.part).toMatchObject({
      name: 'ast-grep',
      mainKeptNote: MAIN_KEPT_NOTE,
      partKeptNote: PART_KEPT_NOTE,
    });
    const part = partCommand(prep);
    const sgconfig = path.join(java.ctx.workDir, 'sgconfig.yml');
    expect(part).toMatchObject({
      command: AST_GREP,
      cwd: root,
      sarifPath: path.join(java.ctx.workDir, 'ast-grep.jsonl'),
      stdoutToFile: true,
      outputFormat: 'text',
      okExitCodes: [0],
    });
    expect(part.args).toEqual([
      'scan',
      '--config',
      sgconfig,
      '--json=stream',
      ...['hidden', 'dot', 'exclude', 'global', 'parent', 'vcs'].flatMap((k) => ['--no-ignore', k]),
      '--warning',
      // The counts of the files it read and skipped, on stderr: the transform checks them.
      '--inspect',
      'summary',
      '--',
      'src/A.java',
    ]);
    // Only the directories of the rules that apply, from the pack itself, and their language's
    // extensions in any case (ast-grep 0.51.3 skips `V.JAVA` without saying so otherwise).
    expect(readFileSync(sgconfig, 'utf8')).toBe(
      `ruleDirs:\n  - ${JSON.stringify(path.join(pack, 'quality', 'java'))}\n` +
        'languageGlobs:\n  "java":\n    - "*.[jJ][aA][vV][aA]"\n',
    );
    // OpenGrep's run is today's: every in-scope main file.
    expect(targets(prep.run.args)).toEqual(['app.py', 'src/A.java']);
    expect(java.execs).toEqual([[AST_GREP, '--version']]);
    expect(java.warnings).toEqual([]);
  });

  it('warns once when ast-grep is not the version the pack is tested with', async () => {
    const root = tmp();
    writeTree(root, { 'src/A.java': 'class A {}\n' });
    const pack = writeQualityPack(tmp(), { security: SECURITY, quality: QUALITY });
    const { ctx, warnings, execs } = context(root, [scopeFile(root, 'src/A.java', 'java')], {
      version: '0.52.0',
    });
    const prep = await createQualorAnalyzer({ defaultDir: pack }).prepare(ctx);
    expect(execs).toEqual([[AST_GREP, '--version']]);
    expect(warnings).toEqual([
      'qualor: the rules pack 2026.12.0 is tested with ast-grep 0.51.3, not 0.52.0',
    ]);
    const lines = `${match({
      ruleId: 'java.empty-catch',
      file: 'src/A.java',
      start: [0, 0],
      end: [0, 3],
      lines: 'try',
      text: 'try',
    })}\n`;
    const log = partCommand(prep).transform!(lines, '', summary(1, 0)) as SarifLog;
    expect(firstRun(log).tool.driver.version).toBe('0.52.0 + qualor-rules 2026.12.0');
  });

  it("runs the quality rules alone when no security rule is of the files' languages", async () => {
    const root = tmp();
    writeTree(root, { 'src/A.java': 'class A {}\n' });
    // The pack's only OpenGrep rule is a Python one.
    const pack = writeQualityPack(tmp(), { quality: QUALITY });
    const { ctx, execs } = context(root, [scopeFile(root, 'src/A.java', 'java')]);
    const prep = await createQualorAnalyzer({ defaultDir: pack }).prepare(ctx);
    if (!('run' in prep)) throw new Error(JSON.stringify(prep));
    expect(prep.run.command).toBe(AST_GREP);
    expect(prep.part).toBeUndefined();
    expect(execs).toEqual([[AST_GREP, '--version']]);
  });

  it('an older pack runs exactly as before', async () => {
    const root = tmp();
    const pack = writeQualityPack(tmp());
    const files = [scopeFile(root, 'app.py', 'python'), scopeFile(root, 'src/A.java', 'java')];
    const older = context(root, files, { binaries: { opengrep: OPENGREP } });
    const all = await createQualorAnalyzer({ defaultDir: pack }).prepare(older.ctx);
    const plain = context(root, files, { binaries: { opengrep: OPENGREP } });
    const security = await createQualorAnalyzer({ defaultDir: pack, part: 'security' }).prepare(
      plain.ctx,
    );
    if (!('run' in all) || !('run' in security)) throw new Error(JSON.stringify(all));
    // The same command (its paths in each run's own work directory), conversion and no part.
    const inWorkDir = (p: Preparation, dir: string) =>
      JSON.stringify(shape(p)).replaceAll(JSON.stringify(dir).slice(1, -1), '<work>');
    expect(inWorkDir(all, older.ctx.workDir)).toBe(inWorkDir(security, plain.ctx.workDir));
    expect(all.part).toBeUndefined();
    const sarif = () => opengrepSarif('python.sql-injection', 'app.py');
    expect(all.run.transform!(sarif(), '')).toEqual(security.run.transform!(sarif(), ''));
    // Nothing looked for ast-grep, nothing ran, nothing was said.
    expect(older.asked).toEqual(['opengrep']);
    expect(older.execs).toEqual([]);
    expect(older.warnings).toEqual([]);
  });

  it("part 'quality' is unavailable with AST_GREP_NOT_INSTALLED when ast-grep is missing", async () => {
    const root = tmp();
    const files = [scopeFile(root, 'src/A.java', 'java')];
    const pack = writeQualityPack(tmp(), { quality: QUALITY });
    const analyzer = createQualorAnalyzer({ defaultDir: pack, part: 'quality' });
    expect(analyzer).toMatchObject({ id: 'qualor', variant: 'quality' });
    expect(createQualorAnalyzer({ defaultDir: pack }).variant).toBeUndefined();
    const missing = context(root, files, { binaries: { opengrep: OPENGREP } });
    expect(await analyzer.prepare(missing.ctx)).toEqual({ unavailable: AST_GREP_NOT_INSTALLED });

    // The ast-grep command is the only run, without OpenGrep.
    const present = context(root, files, { binaries: { 'ast-grep': AST_GREP } });
    writeTree(root, { 'src/A.java': 'class A {}\n' });
    const prep = await analyzer.prepare(present.ctx);
    if (!('run' in prep)) throw new Error(JSON.stringify(prep));
    expect(prep.part).toBeUndefined();
    expect(prep.run.command).toBe(AST_GREP);
    expect(targets(prep.run.args)).toEqual(['src/A.java']);

    const python = context(root, [scopeFile(root, 'app.py', 'python')]);
    expect(await analyzer.prepare(python.ctx)).toEqual({
      skip: 'no code quality rules for these languages',
    });
    expect(
      await createQualorAnalyzer({ defaultDir: writeQualityPack(tmp()), part: 'quality' }).prepare(
        context(root, files).ctx,
      ),
    ).toEqual({ skip: 'no code quality rules for these languages' });
  });

  it("a pack whose quality rules fail their check: the problem, as the part or as 'quality'", async () => {
    const root = tmp();
    const files = [scopeFile(root, 'src/A.java', 'java')];
    const pack = writeQualityPack(tmp(), { security: SECURITY, quality: QUALITY });
    writeFileSync(path.join(pack, ...JAVA_RULE.split('/')), 'id: changed\n');
    const problem = `the rules pack's code quality rule ${JAVA_RULE} does not match its manifest checksum`;
    const all = await createQualorAnalyzer({ defaultDir: pack }).prepare(context(root, files).ctx);
    if (!('run' in all)) throw new Error(JSON.stringify(all));
    expect(all.part?.run).toEqual({ unavailable: problem });
    expect(
      await createQualorAnalyzer({ defaultDir: pack, part: 'quality' }).prepare(
        context(root, files).ctx,
      ),
    ).toEqual({ unavailable: problem });
    // A language no listed quality rule covers is not concerned.
    const go = await createQualorAnalyzer({ defaultDir: pack }).prepare(
      context(root, [scopeFile(root, 'main.go', 'go')]).ctx,
    );
    expect('part' in go).toBe(false);
  });

  it('scans . and drops results outside the targets when the files do not fit', async () => {
    const root = tmp();
    writeTree(root, { 'src/A.java': 'class A {}\n', 'src/B.java': 'class B {}\n' });
    const pack = writeQualityPack(tmp(), { quality: QUALITY });
    const files = [
      scopeFile(root, 'src/A.java', 'java'),
      scopeFile(root, 'src/B.java', 'java'),
      scopeFile(root, 'src/test/ATest.java', 'java', 'test'),
    ];
    const { ctx, warnings } = context(root, files, {
      config: { sources: { exclude: ['**/gen/**', 'docs/**'] } },
    });
    const prep = await createQualorAnalyzer({
      defaultDir: pack,
      part: 'quality',
      maxTargetArgBytes: 1,
    }).prepare(ctx);
    if (!('run' in prep)) throw new Error(JSON.stringify(prep));
    expect(prep.run.args.slice(-2)).toEqual(['--', '.']);
    expect(prep.run.args).toContain('vcs');
    // What the scan never analyses stays out of ast-grep's walk, as out of OpenGrep's: the
    // built-in excludes and the project's `**/` ones, each `**/<dir>/**` as its directory too.
    const globs = prep.run.args.flatMap((a, i, all) => (all[i - 1] === '--globs' ? [a] : []));
    const excluded = [...BUILTIN_EXCLUDES, '**/gen/**'];
    expect(globs).toEqual(
      excluded.flatMap((g) => [
        `!${g}`,
        ...(g.startsWith('**/') && g.endsWith('/**') ? [`!${g.slice(0, -2)}`] : []),
      ]),
    );
    expect(globs).toContain('!**/node_modules/');
    expect(globs).toContain('!.qualor/**');
    expect(globs).not.toContain('!.qualor/');
    expect(globs.some((g) => g.includes('docs'))).toBe(false);
    expect(prep.run.args.indexOf('--globs')).toBeLessThan(prep.run.args.indexOf('--'));
    // Named files need none.
    const named = await createQualorAnalyzer({ defaultDir: pack, part: 'quality' }).prepare(
      context(root, files).ctx,
    );
    expect('run' in named && named.run.args).not.toContain('--globs');
    expect(warnings).toEqual([
      "qualor: 2 files do not fit one command line; ast-grep selects the files itself and findings outside the scan's scope are dropped",
    ]);
    const on = (file: string) =>
      match({
        ruleId: 'java.empty-catch',
        file,
        start: [0, 0],
        end: [0, 3],
        lines: 'try',
        text: 'try',
      });
    const stdout = [
      on('src/A.java'),
      on(process.platform === 'win32' ? 'src\\B.java' : './src/B.java'),
      on('src/test/ATest.java'),
      on('vendor/X.java'),
      on('target/Gen.java'),
    ].join('\n');
    const log = prep.run.transform!(stdout, '') as SarifLog;
    expect(
      firstRun(log).results?.map((r) => r.locations?.[0]?.physicalLocation?.artifactLocation?.uri),
    ).toEqual(['src/A.java', 'src/B.java']);
  });

  it('keeps quality findings on files the taint engine analysed', async () => {
    const { root, files, pack } = cSharpSetup();
    // OpenGrep's own C# result on the engine's file is dropped; ast-grep's stays.
    const [c] = await runFaked(
      createQualorAnalyzer({ defaultDir: pack }),
      root,
      files,
      {
        opengrep: opengrepSarif('csharp.sql-injection', 'src/A.cs'),
        astGrep: NAN_LINE,
      },
      taintOk(root),
    );
    expect(c).toMatchObject({ status: 'ok', reason: null });
    expect(findingKeys(normalizeIn(root, c!).findings)).toEqual([
      'qualor:csharp/nan-comparison src/A.cs:5 [medium]',
      'qualor:csharp/sql-injection src/A.cs:4 [high]',
    ]);
    expect(c!.args?.opengrep && targets(c!.args.opengrep)).toEqual(['app.py']);
    expect(c!.args?.astGrep && targets(c!.args.astGrep)).toEqual(['src/A.cs']);
  });

  it('runs the quality rules when the taint engine analysed every file, keeping its findings', async () => {
    const { root, pack } = cSharpSetup();
    const files = [scopeFile(root, 'src/A.cs', 'csharp')];
    const [c] = await runFaked(
      createQualorAnalyzer({ defaultDir: pack }),
      root,
      files,
      { astGrep: NAN_LINE },
      taintOk(root),
    );
    expect(c).toMatchObject({ status: 'ok', reason: null });
    // The engine's version, as when its findings were the whole run.
    expect(c!.version).toBe('qualor-taint unknown + qualor-rules 2026.12.0');
    expect(findingKeys(normalizeIn(root, c!).findings)).toEqual([
      'qualor:csharp/nan-comparison src/A.cs:5 [medium]',
      'qualor:csharp/sql-injection src/A.cs:4 [high]',
    ]);
    // Without ast-grep: skipped with its reason, the engine's findings kept.
    const [missing] = await runFaked(
      createQualorAnalyzer({ defaultDir: pack }),
      root,
      files,
      {},
      taintOk(root),
      { opengrep: OPENGREP },
    );
    // The reason the guide and the troubleshooting page quote: the kept findings are Qualor's
    // C# security findings.
    expect(missing).toMatchObject({
      status: 'skipped',
      reason:
        "ast-grep is not installed, so Qualor's code quality rules did not run; Qualor's security rules' findings are included",
      unavailable: true,
      salvaged: true,
    });
    expect(findingKeys(normalizeIn(root, missing!).findings)).toEqual([
      'qualor:csharp/sql-injection src/A.cs:4 [high]',
    ]);
    // Without quality rules for C#: the engine's run alone, as before.
    const older = writeQualityPack(tmp(), {
      security: { 'rules/csharp/sql/sql-injection.yml': 'rules: []\n' },
    });
    const engineOnly = await createQualorAnalyzer({ defaultDir: older }).prepare({
      ...context(root, files).ctx,
      dotnet: { kind: 'collected', merged: MERGED, taint: taintOk(root) },
    });
    expect('collected' in engineOnly).toBe(true);
  });

  it('fails when ast-grep fails after the taint engine analysed every file, keeping its findings', async () => {
    const { root, pack } = cSharpSetup();
    const files = [scopeFile(root, 'src/A.cs', 'csharp')];
    const [c] = await runFaked(
      createQualorAnalyzer({ defaultDir: pack }),
      root,
      files,
      { astGrep: `${NAN_LINE}\n${NAN_LINE.slice(0, 80)}` },
      taintOk(root),
    );
    // As in the composed run: the reason names ast-grep, not the taint engine or OpenGrep.
    expect(c).toMatchObject({
      status: 'failed',
      reason:
        "ast-grep: output could not be converted to SARIF; Qualor's security rules' findings are included",
      salvaged: true,
      version: 'qualor-taint unknown + qualor-rules 2026.12.0',
    });
    expect(findingKeys(normalizeIn(root, c!).findings)).toEqual([
      'qualor:csharp/sql-injection src/A.cs:4 [high]',
    ]);
    // A file it skipped without a word: its own fixed reason, named the same way.
    const [skipped] = await runFaked(
      createQualorAnalyzer({ defaultDir: pack }),
      root,
      files,
      { astGrep: NAN_LINE, astGrepStderr: summary(1, 1) },
      taintOk(root),
    );
    expect(skipped).toMatchObject({
      status: 'failed',
      reason: `ast-grep: ast-grep skipped 1 of the files it was given; ${MAIN_KEPT_NOTE}`,
      salvaged: true,
    });
  });

  it("names every applicable language's extensions, in any case, from discovery's map", async () => {
    const root = tmp();
    const rule = (language: string) => ({ text: `id: x.${language}\n`, language });
    const pack = writeQualityPack(tmp(), {
      quality: {
        'quality/js/a/b-ts.yml': rule('typescript'),
        'quality/js/a/b-tsx.yml': rule('tsx'),
        'quality/js/a/b-js.yml': rule('javascript'),
        'quality/python/a/b.yml': rule('python'),
        'quality/go/a/b.yml': rule('go'),
        [CSHARP_RULE]: QUALITY[CSHARP_RULE]!,
      },
    });
    const files = [
      scopeFile(root, 'a.ts', 'typescript'),
      scopeFile(root, 'b.js', 'javascript'),
      scopeFile(root, 'c.py', 'python'),
      scopeFile(root, 'd.go', 'go'),
      scopeFile(root, 'Store.CS', 'csharp'),
    ];
    writeTree(root, Object.fromEntries(files.map((f) => [f.path, 'x\n'])));
    const { ctx } = context(root, files);
    const prep = await createQualorAnalyzer({ defaultDir: pack, part: 'quality' }).prepare(ctx);
    if (!('run' in prep)) throw new Error(JSON.stringify(prep));
    expect(targets(prep.run.args)).toEqual(['a.ts', 'b.js', 'c.py', 'd.go', 'Store.CS']);
    const dirs = ['csharp', 'go', 'js', 'python'].map(
      (d) => `  - ${JSON.stringify(path.join(pack, 'quality', d))}\n`,
    );
    const globs = (language: string, patterns: string[]) =>
      `  "${language}":\n${patterns.map((p) => `    - "${p}"\n`).join('')}`;
    // tsx takes every extension of discovery's javascript, typescript and tsx grammars; the
    // javascript and typescript rules do not apply, so no extension is claimed twice.
    expect(readFileSync(path.join(ctx.workDir, 'sgconfig.yml'), 'utf8')).toBe(
      `ruleDirs:\n${dirs.join('')}languageGlobs:\n` +
        globs('csharp', ['*.[cC][sS]']) +
        globs('go', ['*.[gG][oO]']) +
        globs('python', ['*.[pP][yY]']) +
        globs('tsx', [
          '*.[jJ][sS]',
          '*.[mM][jJ][sS]',
          '*.[cC][jJ][sS]',
          '*.[jJ][sS][xX]',
          '*.[tT][sS]',
          '*.[mM][tT][sS]',
          '*.[cC][tT][sS]',
          '*.[tT][sS][xX]',
        ]),
    );
  });

  it('a tsx rule targets every JavaScript and TypeScript main file; javascript and typescript rules no longer apply', async () => {
    const root = tmp();
    const rule = (language: string) => ({ text: `id: x.${language}\n`, language });
    const files = [
      scopeFile(root, 'src/a.js', 'javascript'),
      scopeFile(root, 'src/b.jsx', 'javascript'),
      scopeFile(root, 'src/c.cjs', 'javascript'),
      scopeFile(root, 'src/d.ts', 'typescript'),
      scopeFile(root, 'src/e.mts', 'typescript'),
      scopeFile(root, 'src/f.tsx', 'typescript'),
      scopeFile(root, 'src/A.java', 'java'),
      scopeFile(root, 'src/a.test.ts', 'typescript', 'test'),
    ];
    writeTree(root, Object.fromEntries(files.map((f) => [f.path, 'x\n'])));
    const tsx = writeQualityPack(tmp(), {
      security: SECURITY,
      quality: { 'quality/js/a/b.yml': rule('tsx') },
    });
    for (const part of ['quality', 'all'] as const) {
      const { ctx } = context(root, files);
      const prep = await createQualorAnalyzer({ defaultDir: tsx, part }).prepare(ctx);
      const run = part === 'quality' && 'run' in prep ? prep.run : partCommand(prep);
      expect(targets(run.args), part).toEqual([
        'src/a.js',
        'src/b.jsx',
        'src/c.cjs',
        'src/d.ts',
        'src/e.mts',
        'src/f.tsx',
      ]);
    }
    // Only JavaScript, or only TypeScript, in scope: the tsx rule applies all the same.
    for (const only of [files.slice(0, 1), files.slice(4, 5)]) {
      const prep = await createQualorAnalyzer({ defaultDir: tsx, part: 'quality' }).prepare(
        context(root, only).ctx,
      );
      expect('run' in prep && targets(prep.run.args)).toEqual(only.map((f) => f.path));
    }
    // A pack whose JS/TS rules are javascript or typescript rules: no quality rule applies.
    const old = writeQualityPack(tmp(), {
      quality: {
        'quality/js/a/b-js.yml': rule('javascript'),
        'quality/js/a/b-ts.yml': rule('typescript'),
      },
    });
    expect(
      await createQualorAnalyzer({ defaultDir: old, part: 'quality' }).prepare(
        context(root, files).ctx,
      ),
    ).toEqual({ skip: NO_QUALITY_RULES });
    const all = context(root, files);
    const security = await createQualorAnalyzer({ defaultDir: old }).prepare(all.ctx);
    expect('part' in security).toBe(false);
    expect(all.asked).not.toContain('ast-grep');
  });

  it('leaves out the targets that are not UTF-8, saying so once', async () => {
    const root = tmp();
    const pack = writeQualityPack(tmp(), { security: SECURITY, quality: QUALITY });
    writeTree(root, {
      'src/A.java': 'class A {}\n',
      // A BOM is UTF-8.
      'src/Bom.java': '\uFEFFclass Bom {}\n',
      'src/L1.java': LATIN1_JAVA,
      'src/L2.java': LATIN1_JAVA,
      'src/L3.java': LATIN1_JAVA,
      'src/L4.java': LATIN1_JAVA,
    });
    const rels = ['src/A.java', 'src/Bom.java', 'src/L1.java', 'src/L2.java'];
    const two = context(
      root,
      rels.map((r) => scopeFile(root, r, 'java')),
    );
    const prep = await createQualorAnalyzer({ defaultDir: pack }).prepare(two.ctx);
    expect(targets(partCommand(prep).args)).toEqual(['src/A.java', 'src/Bom.java']);
    expect(two.warnings).toEqual([
      "qualor: Qualor's code quality rules read UTF-8 only and skipped 2 files that are not UTF-8 (src/L1.java, src/L2.java)",
    ]);
    // OpenGrep still reads them all; the engine's status does not depend on it.
    expect('run' in prep && targets(prep.run.args)).toEqual(rels);

    const four = context(
      root,
      [...rels, 'src/L3.java', 'src/L4.java'].map((r) => scopeFile(root, r, 'java')),
    );
    await createQualorAnalyzer({ defaultDir: pack }).prepare(four.ctx);
    expect(four.warnings).toEqual([
      "qualor: Qualor's code quality rules read UTF-8 only and skipped 4 files that are not UTF-8 (src/L1.java, src/L2.java, src/L3.java, …)",
    ]);

    // Nothing left to read: no part beside OpenGrep, and an empty run when the rules run alone.
    const latin = ['src/L1.java'].map((r) => scopeFile(root, r, 'java'));
    const one = context(root, latin);
    const all = await createQualorAnalyzer({ defaultDir: pack }).prepare(one.ctx);
    expect('run' in all && all.part).toBeUndefined();
    expect(one.warnings).toEqual([
      "qualor: Qualor's code quality rules read UTF-8 only and skipped 1 file that is not UTF-8 (src/L1.java)",
    ]);
    const alone = await createQualorAnalyzer({ defaultDir: pack, part: 'quality' }).prepare(
      context(root, latin).ctx,
    );
    if (!('collected' in alone)) throw new Error(JSON.stringify(alone));
    expect(alone.collected.version).toBeNull();
    expect((alone.collected.sarif as SarifLog).runs.map((r) => r.results)).toEqual([[]]);
  });

  it('leaves out the targets ast-grep skips for their size and those it cannot read, saying so once', async () => {
    const root = tmp();
    const pack = writeQualityPack(tmp(), { security: SECURITY, quality: QUALITY });
    // ast-grep 0.51.3 skips a file of more than 3,000,000 bytes that also has more than 200,000
    // lines, as Rust's `str::lines` counts them: one per `\n`, and a last one without it.
    const lines = (n: number) => `${'x'.repeat(15)}\n`.repeat(n);
    writeTree(root, {
      'src/A.java': 'class A {}\n',
      'src/Big.java': lines(200_001),
      'src/Tail.java': `${lines(200_000)}}`,
      // 3,200,000 bytes, 200,000 lines; 3,000,001 bytes on one line: both read.
      'src/Long.java': lines(200_000),
      'src/Wide.java': 'x'.repeat(3_000_001),
      // 200,001 lines, 400,002 bytes: read.
      'src/Many.java': '}\n'.repeat(200_001),
      'src/Latin.java': LATIN1_JAVA,
      'src/Big2.java': lines(200_001),
    });
    const rels = [
      'src/A.java',
      'src/Big.java',
      'src/Tail.java',
      'src/Long.java',
      'src/Wide.java',
      'src/Many.java',
      'src/Latin.java',
      // Gone since discovery: the CLI cannot read it either.
      'src/Gone.java',
      'src/Big2.java',
    ];
    const { ctx, warnings } = context(
      root,
      rels.map((r) => scopeFile(root, r, 'java')),
    );
    const prep = await createQualorAnalyzer({ defaultDir: pack, part: 'quality' }).prepare(ctx);
    if (!('run' in prep)) throw new Error(JSON.stringify(prep));
    expect(targets(prep.run.args)).toEqual([
      'src/A.java',
      'src/Long.java',
      'src/Wide.java',
      'src/Many.java',
    ]);
    expect(warnings).toEqual([
      "qualor: Qualor's code quality rules read UTF-8 only and skipped 1 file that is not UTF-8 (src/Latin.java)",
      "qualor: Qualor's code quality rules skipped 4 files that ast-grep does not read (src/Big.java, src/Tail.java, src/Gone.java, …)",
    ]);

    const one = context(root, [
      scopeFile(root, 'src/A.java', 'java'),
      scopeFile(root, 'src/Big.java', 'java'),
    ]);
    await createQualorAnalyzer({ defaultDir: pack }).prepare(one.ctx);
    expect(one.warnings).toEqual([
      "qualor: Qualor's code quality rules skipped 1 file that ast-grep does not read (src/Big.java)",
    ]);
  });

  it('fails the part when ast-grep skips more of the named files than the empty ones', async () => {
    const root = tmp();
    const pack = writeQualityPack(tmp(), { quality: QUALITY });
    writeTree(root, {
      'src/A.java': 'class A {}\n',
      'src/B.java': 'class B {}\n',
      'src/E.java': '',
    });
    const files = ['src/A.java', 'src/B.java', 'src/E.java'].map((r) => scopeFile(root, r, 'java'));
    const prep = await createQualorAnalyzer({ defaultDir: pack, part: 'quality' }).prepare(
      context(root, files).ctx,
    );
    if (!('run' in prep)) throw new Error(JSON.stringify(prep));
    // An empty file is named too: ast-grep skips it, as the pre-filter knows.
    expect(targets(prep.run.args)).toEqual(['src/A.java', 'src/B.java', 'src/E.java']);
    const convert = (stderr?: string) => () => prep.run.transform!('', '', stderr);
    const skipped = (n: number) => `ast-grep skipped ${n} of the files it was given`;
    expect(convert(summary(3, 1))).not.toThrow();
    expect(failure(convert(summary(3, 2)))).toBe(skipped(1));
    expect(failure(convert(summary(3, 3)))).toBe(skipped(2));
    // A named file it never found (it prints an ERROR line and counts nothing).
    expect(failure(convert(`ERROR: src/B.java: not found\n${summary(2, 1)}`))).toBe(skipped(1));
    // The last summary counts: a path in an earlier line cannot forge one.
    expect(failure(convert(`${summary(3, 1)}${summary(3, 2)}`))).toBe(skipped(1));
    // No summary: not knowing what it read is a conversion failure, never ok.
    for (const stderr of ['', undefined]) {
      expect(convert(stderr)).toThrow();
      expect(failure(convert(stderr))).toBeNull();
    }
    // Below `.`, the counts take in files outside the targets: only the pre-filter applies.
    const all = await createQualorAnalyzer({
      defaultDir: pack,
      part: 'quality',
      maxTargetArgBytes: 1,
    }).prepare(context(root, files).ctx);
    if (!('run' in all)) throw new Error(JSON.stringify(all));
    expect(all.run.args).toContain('summary');
    expect(() => all.run.transform!('', '', summary(9, 5))).not.toThrow();
    expect(() => all.run.transform!('', '', '')).not.toThrow();
  });

  it('a skip the pre-filter did not explain fails the part, keeping the security findings', async () => {
    const { root, files, pack } = cSharpSetup();
    const [c] = await runFaked(createQualorAnalyzer({ defaultDir: pack }), root, files, {
      opengrep: opengrepSarif('python.sql-injection', 'app.py'),
      astGrep: '',
      astGrepStderr: summary(1, 1),
    });
    expect(c).toMatchObject({
      status: 'failed',
      reason: `ast-grep: ast-grep skipped 1 of the files it was given; ${MAIN_KEPT_NOTE}`,
      salvaged: true,
    });
    expect(findingKeys(normalizeIn(root, c!).findings)).toEqual([
      'qualor:python/sql-injection app.py:1 [high]',
    ]);
  });
});

describe("qualorRule's quality (0.18-7)", () => {
  it("an OpenGrep rule descriptor carries the manifest entry's quality", () => {
    const manifest = qualorManifestSchema.parse({
      version: '2026.12.0',
      opengrep: '1.30.0',
      rules: ['with', 'without'].map((name) => ({
        id: `python/${name}`,
        path: `rules/python/x/${name}.yml`,
        sha256: '0'.repeat(64),
        languages: ['python'],
        kind: 'issue',
        severity: 'high',
        cwe: [],
        title: name,
        ...(name === 'with' && { quality: 'security', engine: 'opengrep' }),
      })),
    });
    const log = {
      runs: [
        {
          tool: {
            driver: {
              semanticVersion: '1.30.0',
              rules: [{ id: 'python.with' }, { id: 'python.without', properties: { tags: [] } }],
            },
          },
        },
      ],
    };
    withQualorRules(log, manifest);
    const [withQuality, without] = log.runs[0]!.tool.driver.rules as {
      properties: Record<string, unknown>;
    }[];
    expect(withQuality!.properties[QUALOR_QUALITY_PROPERTY]).toBe('security');
    expect(without!.properties).toEqual({ tags: [], qualorKind: 'issue', qualorSeverity: 'high' });
  });
});

// --- Running the analyzer's commands through the runner, with recorded outputs -------------------

const MERGED = {
  sarif: { version: '2.1.0', runs: [] },
  version: '5.9.0',
  results: 0,
  duplicates: 0,
};

/** A checkout with a Python and a C# file; a pack with their security rules and a C# quality rule. */
function cSharpSetup() {
  const root = tmp();
  writeTree(root, { 'src/A.cs': NAN_SOURCE, 'app.py': 'print(1)\n' });
  const files = [scopeFile(root, 'app.py', 'python'), scopeFile(root, 'src/A.cs', 'csharp')];
  const pack = writeQualityPack(tmp(), {
    security: {
      [SECURITY_RULE]: 'rules: []\n',
      'rules/csharp/sql/sql-injection.yml': 'rules: []\n',
    },
    quality: { [CSHARP_RULE]: QUALITY[CSHARP_RULE]! },
  });
  return { root, files, pack };
}

/** The taint engine's complete run on src/A.cs. */
const taintOk = (root: string): TaintRun => ({
  kind: 'ok',
  sources: ['src/A.cs'],
  sarif: engineSarif(root, [
    { rule: 'csharp.sql-injection', uri: 'src/A.cs', line: 4 },
  ]) as SarifLog,
});

/** OpenGrep's SARIF with one result of `rule` on line 1 of `file`. */
function opengrepSarif(rule: string, file: string) {
  return {
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: { name: 'Opengrep OSS', semanticVersion: '1.30.0', rules: [{ id: rule }] },
        },
        results: [
          {
            ruleId: rule,
            message: { text: 'OpenGrep says so' },
            locations: [
              { physicalLocation: { artifactLocation: { uri: file }, region: { startLine: 1 } } },
            ],
          },
        ],
      },
    ],
  };
}

const FAKE_TOOL = [
  "import { copyFileSync, readFileSync } from 'node:fs';",
  'const [mode, from, to, err] = process.argv.slice(2);',
  "if (mode === 'copy') copyFileSync(from, to);",
  'else {',
  '  process.stdout.write(readFileSync(from));',
  '  process.stderr.write(readFileSync(err));',
  '}',
  '',
].join('\n');

type FakedCapture = SarifCapture & {
  args?: { opengrep?: readonly string[]; astGrep?: readonly string[] };
};

/**
 * Runs `analyzer` through the runner with each prepared command replaced by a node script that
 * hands the runner a recorded output: OpenGrep's SARIF file, ast-grep's stdout and stderr (by
 * default the summary of a run that read every named file). The prepared arguments are kept on
 * the capture (`args`).
 */
async function runFaked(
  analyzer: Analyzer,
  root: string,
  files: ScopeFile[],
  outputs: { opengrep?: unknown; astGrep?: string; astGrepStderr?: string },
  taint?: TaintRun,
  binaries: Record<string, string> = { opengrep: OPENGREP, 'ast-grep': AST_GREP },
): Promise<FakedCapture[]> {
  const dir = tmp();
  const tool = path.join(dir, 'tool.mjs');
  writeFileSync(tool, FAKE_TOOL);
  const args: NonNullable<FakedCapture['args']> = {};
  const fake = <T extends Omit<AnalyzerCommand, 'salvage' | 'database' | 'warnings'>>(
    run: T,
  ): T => {
    const astGrep = run.command === AST_GREP;
    const from = path.join(dir, astGrep ? 'ast-grep.out' : 'opengrep.sarif');
    writeFileSync(from, astGrep ? (outputs.astGrep ?? '') : JSON.stringify(outputs.opengrep ?? {}));
    const err = path.join(dir, 'ast-grep.err');
    writeFileSync(err, outputs.astGrepStderr ?? summary(targets(run.args).length, 0));
    args[astGrep ? 'astGrep' : 'opengrep'] = run.args;
    const mode = run.stdoutToFile === true ? 'print' : 'copy';
    return { ...run, command: process.execPath, args: [tool, mode, from, run.sarifPath, err] };
  };
  const faked: Analyzer = {
    ...analyzer,
    prepare: async (ctx) => {
      const prep = await analyzer.prepare(ctx);
      if (!('run' in prep)) return prep;
      const part = prep.part;
      return {
        run: fake(prep.run),
        ...(part !== undefined && {
          part: { ...part, run: 'unavailable' in part.run ? part.run : fake(part.run) },
        }),
      };
    },
  };
  // No cache directory: the runner never warms OpenGrep's (a fake) cache.
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !/^(LOCALAPPDATA|HOME|XDG_CACHE_HOME)$/i.test(k)),
  );
  const captures = await runAnalyzers([faked], {
    root,
    config: parseConfig({ version: 1 }),
    files,
    log: silentLogger,
    env,
    signalHandlers: false,
    resolveBinary: (name) => binaries[name] ?? null,
    ...(taint !== undefined && { dotnet: { kind: 'collected', merged: MERGED, taint } }),
  });
  return captures.map((c) => ({ ...c, args }));
}

function normalizeIn(
  root: string,
  c: SarifCapture,
  known: readonly string[] = ['app.py', 'src/A.cs'],
) {
  return normalizeCaptures([c], {
    repoRoot: root,
    readLines: fileLines(root),
    knownPaths: new Set(known),
    log: silentLogger,
  });
}

/** An ok capture of the qualor engine holding `sarif`. */
function ok(sarif: unknown): SarifCapture {
  return {
    engineId: 'qualor',
    kind: 'builtin',
    status: 'ok',
    reason: null,
    durationMs: 1,
    version: null,
    required: false,
    sarif,
    mapping: engineMapping('qualor')!,
    ruleLanguages: QUALOR_LANGUAGES,
  };
}
