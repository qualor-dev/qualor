import { spawnSync } from 'node:child_process';
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { gunzipSync } from 'node:zlib';
import { parseConfig, reportSchema } from '@qualor/shared';
import { describe, expect, it } from 'vitest';
import { findingKeys } from '../../test/analyzers';
import { commitAll, gitSync, initRepo, SCAN_TEST_ENV } from '../../test/git';
import { captureIO } from '../../test/io';
import { testAstGrep, testOpengrep, writeQualityPack } from '../../test/quality-pack';
import { useTempDirs, writeTree } from '../../test/tmp';
import { parseCommandLine } from '../args';
import type { ScopeFile } from '../discovery/discover';
import { silentLogger } from '../log';
import { runScan } from '../scan/run';
import { fileLines, normalizeCaptures } from './normalize';
import { createQualorAnalyzer } from './qualor';
import { MAIN_KEPT_NOTE } from './qualor-quality';
import { runAnalyzers } from './runner';
import type { Analyzer } from './types';

const tmp = useTempDirs();
const AST_GREP = testAstGrep();
const OPENGREP = testOpengrep();

/** Our own test rule (never one of the qualor-rules pack): an empty catch block. `error`, so only the severity override keeps ast-grep's exit 0. */
const EMPTY_CATCH = [
  'id: java.empty-catch',
  'language: java',
  'severity: error',
  'message: This catch block is empty.',
  'rule:',
  '  kind: catch_clause',
  '  has:',
  '    field: body',
  '    regex: ^\\{\\s*\\}$',
  '',
].join('\n');

/** A rule ast-grep refuses (exit 8): a field its rule schema does not have. */
const BROKEN = [
  'id: java.broken',
  'language: java',
  'severity: warning',
  'message: m',
  'rule:',
  '  pattern: foo($A)',
  '  bogus: 1',
  '',
].join('\n');

/** Our own OpenGrep test rule: a command run through Runtime.exec. */
const EXEC_RULE = [
  'rules:',
  '  - id: java.test-exec',
  '    languages: [java]',
  '    severity: ERROR',
  '    message: A test rule.',
  '    pattern: Runtime.getRuntime().exec($X)',
  '',
].join('\n');

const JAVA = [
  'class Main {',
  '  void run(String cmd) throws Exception {',
  '    Runtime.getRuntime().exec(cmd);',
  '    try {',
  '      cmd.trim();',
  '    } catch (RuntimeException e) {}',
  '  }',
  '}',
  '',
].join('\n');

/** Our own C# test rule: a comparison with NaN. */
const NAN_TEST = [
  'id: csharp.nan-test',
  'language: csharp',
  'severity: warning',
  'message: A test rule.',
  'rule:',
  '  pattern: $A == double.NaN',
  '',
].join('\n');

const CSHARP = ['class Store', '{', '  bool F(double x) => x == double.NaN;', '}', ''].join('\n');

/** Our own JS/TS test rule, in the tsx grammar every JS/TS quality rule uses: a debugger statement. */
const DEBUGGER_TEST = [
  'id: js.debugger-test',
  'language: tsx',
  'severity: warning',
  'message: A test rule.',
  'rule:',
  '  kind: debugger_statement',
  '',
].join('\n');
const DEBUGGER_RULE = 'quality/js/statements/debugger-test.yml';

/** An 18-byte line: JAVA's 8 lines and 200,000 - 8 of these make more than 3,000,000 bytes. */
const FILLER = '// generated line\n';

/** JAVA with one Latin-1 byte (0xE9) in a comment: not UTF-8. */
const LATIN1_JAVA = Buffer.concat([
  Buffer.from('// caf'),
  Buffer.from([0xe9]),
  Buffer.from(`\n${JAVA}`),
]);

const QUALITY_RULE = 'quality/java/errors/empty-catch.yml';
const SECURITY_RULE = 'rules/java/exec/test-exec.yml';

const scopeFile = (
  root: string,
  rel: string,
  kind: ScopeFile['kind'] = 'main',
  language: ScopeFile['language'] = 'java',
): ScopeFile => ({
  path: rel,
  absPath: path.join(root, ...rel.split('/')),
  language,
  grammar: null,
  kind,
  size: 1,
});

/** The tools the real tests run, never anything else on PATH. */
const binaries = (name: string): string | null =>
  ({ 'ast-grep': AST_GREP, opengrep: OPENGREP })[name] ?? null;

async function capture(analyzer: Analyzer, root: string, files: ScopeFile[], log = silentLogger) {
  const [c] = await runAnalyzers([analyzer], {
    root,
    config: parseConfig({ version: 1 }),
    files,
    log,
    signalHandlers: false,
    resolveBinary: binaries,
  });
  if (c === undefined) throw new Error('no capture');
  const out = normalizeCaptures([c], {
    repoRoot: root,
    readLines: fileLines(root),
    knownPaths: new Set(files.map((f) => f.path)),
    log: silentLogger,
  });
  return { c, out, keys: findingKeys(out.findings) };
}

describe.skipIf(AST_GREP === null)("Qualor's code quality rules with real ast-grep 0.51.3", () => {
  it(
    "runs only the pack's rules on the named files whatever the repository configures",
    { timeout: 120_000 },
    async () => {
      const pack = writeQualityPack(tmp(), {
        quality: { [QUALITY_RULE]: { text: EMPTY_CATCH, language: 'java' } },
      });
      const root = tmp();
      writeTree(root, {
        'src/Main.java': JAVA,
        '.config/Hidden.java': JAVA,
        // Below a directory whose name starts like an excluded one (`**/build/**`).
        'src/builder/Tool.java': JAVA,
        // What the scan never analyses (and ast-grep, below `.`, never reads).
        'node_modules/dep/Dep.java': JAVA,
        'target/Gen.java': JAVA,
        // Not in the scan's scope, and a test file: never reported.
        'src/Other.java': JAVA,
        'src/test/MainTest.java': JAVA,
        // The repository ignores its own target, and brings ast-grep rules of its own: one that
        // reports every class under the pack's id, one ast-grep refuses (exit 8) if it loads it.
        '.gitignore': 'src/Main.java\n.config/\n',
        '.ignore': 'src/\n',
        'sgconfig.yml': 'ruleDirs:\n  - rules\nutilDirs:\n  - utils\n',
        'rules/everything.yml':
          'id: java.empty-catch\nlanguage: java\nseverity: error\nmessage: x\nrule:\n  kind: class_declaration\n',
        'rules/broken.yml': BROKEN,
      });
      initRepo(root);
      gitSync(root, 'add', '-f', '-A');
      gitSync(root, 'commit', '-q', '-m', 'fixture');
      const files = [
        scopeFile(root, 'src/Main.java'),
        scopeFile(root, '.config/Hidden.java'),
        scopeFile(root, 'src/builder/Tool.java'),
        scopeFile(root, 'src/test/MainTest.java', 'test'),
      ];
      // Named on the command line, and below `.` when the list does not fit one.
      for (const maxTargetArgBytes of [undefined, 1]) {
        const analyzer = createQualorAnalyzer({
          defaultDir: pack,
          part: 'quality',
          ...(maxTargetArgBytes !== undefined && { maxTargetArgBytes }),
        });
        const { c, keys } = await capture(analyzer, root, files);
        expect(c.status, `${String(maxTargetArgBytes)}: ${c.reason ?? ''}`).toBe('ok');
        expect(keys, String(maxTargetArgBytes)).toEqual([
          'qualor:java/empty-catch .config/Hidden.java:6 [medium]',
          'qualor:java/empty-catch src/Main.java:6 [medium]',
          'qualor:java/empty-catch src/builder/Tool.java:6 [medium]',
        ]);
        expect(c.variant).toBe('quality');
      }
    },
  );

  it(
    'reads upper-case extensions and leaves out the files that are not UTF-8',
    { timeout: 120_000 },
    async () => {
      const pack = writeQualityPack(tmp(), {
        quality: {
          [QUALITY_RULE]: { text: EMPTY_CATCH, language: 'java' },
          'quality/csharp/conditions/nan-test.yml': { text: NAN_TEST, language: 'csharp' },
        },
      });
      const root = tmp();
      writeTree(root, {
        'src/V.JAVA': JAVA,
        'src/Store.CS': CSHARP,
        'src/Latin.java': LATIN1_JAVA,
        'src/Ok.java': JAVA,
      });
      const files = [
        scopeFile(root, 'src/V.JAVA'),
        scopeFile(root, 'src/Store.CS', 'main', 'csharp'),
        scopeFile(root, 'src/Latin.java'),
        scopeFile(root, 'src/Ok.java'),
      ];
      for (const maxTargetArgBytes of [undefined, 1]) {
        const warnings: string[] = [];
        const log = { ...silentLogger, warn: (m: string) => warnings.push(m) };
        const analyzer = createQualorAnalyzer({
          defaultDir: pack,
          part: 'quality',
          ...(maxTargetArgBytes !== undefined && { maxTargetArgBytes }),
        });
        const { c, keys } = await capture(analyzer, root, files, log);
        expect(c.status, `${String(maxTargetArgBytes)}: ${c.reason ?? ''}`).toBe('ok');
        expect(keys, String(maxTargetArgBytes)).toEqual([
          'qualor:csharp/nan-test src/Store.CS:3 [medium]',
          'qualor:java/empty-catch src/Ok.java:6 [medium]',
          'qualor:java/empty-catch src/V.JAVA:6 [medium]',
        ]);
        expect(warnings).toContain(
          "qualor: Qualor's code quality rules read UTF-8 only and skipped 1 file that is not UTF-8 (src/Latin.java)",
        );
      }
    },
  );

  it(
    'runs a tsx rule on every JavaScript and TypeScript file, JSX and TypeScript syntax included',
    { timeout: 120_000 },
    async () => {
      const pack = writeQualityPack(tmp(), {
        quality: { [DEBUGGER_RULE]: { text: DEBUGGER_TEST, language: 'tsx' } },
      });
      const root = tmp();
      const stop = 'function stop() {\n  debugger;\n}\n';
      writeTree(root, {
        'src/a.js': stop,
        'src/b.jsx': `export const B = () => <div className="b" />;\n${stop}`,
        'src/c.mjs': stop,
        'src/d.ts': `export function d(x: number): number {\n  debugger;\n  return x;\n}\n`,
        'src/E.MTS': `export type E = { e: string };\n${stop}`,
        'src/f.tsx': `export const F = (p: { n: number }) => <b>{p.n as number}</b>;\n${stop}`,
        'src/g.test.ts': stop,
      });
      const files = [
        scopeFile(root, 'src/a.js', 'main', 'javascript'),
        scopeFile(root, 'src/b.jsx', 'main', 'javascript'),
        scopeFile(root, 'src/c.mjs', 'main', 'javascript'),
        scopeFile(root, 'src/d.ts', 'main', 'typescript'),
        scopeFile(root, 'src/E.MTS', 'main', 'typescript'),
        scopeFile(root, 'src/f.tsx', 'main', 'typescript'),
        scopeFile(root, 'src/g.test.ts', 'test', 'typescript'),
      ];
      // Named on the command line, and below `.` when the list does not fit one.
      for (const maxTargetArgBytes of [undefined, 1]) {
        const analyzer = createQualorAnalyzer({
          defaultDir: pack,
          part: 'quality',
          ...(maxTargetArgBytes !== undefined && { maxTargetArgBytes }),
        });
        const { c, keys } = await capture(analyzer, root, files);
        expect(c.status, `${String(maxTargetArgBytes)}: ${c.reason ?? ''}`).toBe('ok');
        expect(keys, String(maxTargetArgBytes)).toEqual([
          'qualor:js/debugger-test src/E.MTS:3 [medium]',
          'qualor:js/debugger-test src/a.js:2 [medium]',
          'qualor:js/debugger-test src/b.jsx:3 [medium]',
          'qualor:js/debugger-test src/c.mjs:2 [medium]',
          'qualor:js/debugger-test src/d.ts:2 [medium]',
          'qualor:js/debugger-test src/f.tsx:3 [medium]',
        ]);
      }
    },
  );

  it(
    "leaves out a file over ast-grep's size limit, saying so, and keeps the other findings",
    { timeout: 120_000 },
    async () => {
      const pack = writeQualityPack(tmp(), {
        quality: { [QUALITY_RULE]: { text: EMPTY_CATCH, language: 'java' } },
      });
      const root = tmp();
      // A generated file: more than 3,000,000 bytes and more than 200,000 lines, with a match.
      // Edge.java has 200,000 lines: ast-grep reads it.
      writeTree(root, {
        'src/Small.java': JAVA,
        'src/Big.java': `${JAVA}${FILLER.repeat(200_001 - 8)}`,
        'src/Edge.java': `${JAVA}${FILLER.repeat(200_000 - 8)}`,
      });
      // The limit the pre-filter applies is ast-grep's own: it skips Big.java, never Edge.java.
      const sgconfig = path.join(tmp(), 'sgconfig.yml');
      writeFileSync(sgconfig, `ruleDirs:\n  - ${JSON.stringify(path.join(pack, 'quality'))}\n`);
      const inspect = spawnSync(
        AST_GREP!,
        [
          'scan',
          '--config',
          sgconfig,
          '--inspect',
          'entity',
          '--',
          'src/Big.java',
          'src/Edge.java',
        ],
        { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
      );
      expect(inspect.stderr).toContain('src/Big.java: skipped=fileTooLarge');
      expect(inspect.stderr).toContain('src/Edge.java: language=Java');
      const files = ['src/Small.java', 'src/Big.java', 'src/Edge.java'].map((r) =>
        scopeFile(root, r),
      );
      for (const maxTargetArgBytes of [undefined, 1]) {
        const warnings: string[] = [];
        const log = { ...silentLogger, warn: (m: string) => warnings.push(m) };
        const analyzer = createQualorAnalyzer({
          defaultDir: pack,
          part: 'quality',
          ...(maxTargetArgBytes !== undefined && { maxTargetArgBytes }),
        });
        const { c, keys } = await capture(analyzer, root, files, log);
        expect(c.status, `${String(maxTargetArgBytes)}: ${c.reason ?? ''}`).toBe('ok');
        expect(keys, String(maxTargetArgBytes)).toEqual([
          'qualor:java/empty-catch src/Edge.java:6 [medium]',
          'qualor:java/empty-catch src/Small.java:6 [medium]',
        ]);
        expect(warnings).toContain(
          "qualor: Qualor's code quality rules skipped 1 file that ast-grep does not read (src/Big.java)",
        );
      }
    },
  );

  it(
    'fails the part when ast-grep skips a named file the pre-filter could not know of',
    { timeout: 120_000 },
    async () => {
      const pack = writeQualityPack(tmp(), {
        quality: { [QUALITY_RULE]: { text: EMPTY_CATCH, language: 'java' } },
      });
      // After the pre-filter read it, the file changes: Latin-1 (ast-grep skips it and counts
      // the skip), or gone (ast-grep logs an error and counts nothing). Both exit 0.
      const changes: Record<string, (file: string) => void> = {
        'not UTF-8': (file) => writeFileSync(file, LATIN1_JAVA),
        gone: (file) => rmSync(file),
      };
      for (const [what, change] of Object.entries(changes)) {
        const root = tmp();
        writeTree(root, { 'src/Main.java': JAVA, 'src/Ok.java': JAVA, 'src/Empty.java': '' });
        const files = ['src/Main.java', 'src/Ok.java', 'src/Empty.java'].map((r) =>
          scopeFile(root, r),
        );
        const analyzer = createQualorAnalyzer({ defaultDir: pack, part: 'quality' });
        const { c } = await capture(
          changedAfterPrepare(analyzer, () => change(path.join(root, 'src', 'Main.java'))),
          root,
          files,
        );
        expect(c, what).toMatchObject({
          status: 'failed',
          reason: 'ast-grep skipped 1 of the files it was given',
        });
        // Unchanged, the empty file is the only skip, and that loses nothing.
        writeTree(root, { 'src/Main.java': JAVA });
        const { c: plain, keys } = await capture(analyzer, root, files);
        expect(plain.status, what).toBe('ok');
        expect(keys, what).toEqual([
          'qualor:java/empty-catch src/Main.java:6 [medium]',
          'qualor:java/empty-catch src/Ok.java:6 [medium]',
        ]);
      }
    },
  );

  it('qualor scan reports a quality finding with its quality', { timeout: 300_000 }, async () => {
    const pack = writeQualityPack(tmp(), {
      quality: {
        [QUALITY_RULE]: { text: EMPTY_CATCH, language: 'java', title: 'Empty catch block' },
      },
    });
    const { report, code, stderr } = await scanRepo(
      createQualorAnalyzer({ defaultDir: pack, part: 'quality' }),
    );
    expect(code, stderr).toBe(0);
    expect(
      report.findings.map(
        (f) => `${f.engineId}:${f.ruleId} ${f.location?.path}:${f.location?.startLine}`,
      ),
    ).toEqual(['qualor:java/empty-catch src/main/java/Main.java:6']);
    const engine = report.engines.find((e) => e.id === 'qualor');
    expect(engine).toMatchObject({ status: 'ok', version: '0.51.3 + qualor-rules 2026.12.0' });
    expect(engine?.rules.find((r) => r.id === 'java/empty-catch')).toMatchObject({
      quality: 'reliability',
      kind: 'issue',
      defaultSeverity: 'medium',
    });
  });

  it.runIf(OPENGREP !== null)(
    'qualor scan runs the security rules and the quality rules as one engine',
    { timeout: 300_000 },
    async () => {
      const pack = writeQualityPack(tmp(), {
        security: { [SECURITY_RULE]: EXEC_RULE },
        quality: { [QUALITY_RULE]: { text: EMPTY_CATCH, language: 'java' } },
      });
      const { report, code, stderr } = await scanRepo(createQualorAnalyzer({ defaultDir: pack }));
      expect(code, stderr).toBe(0);
      expect(report.findings.map((f) => `${f.engineId}:${f.ruleId}`).sort()).toEqual([
        'qualor:java/empty-catch',
        'qualor:java/test-exec',
      ]);
      const engine = report.engines.find((e) => e.id === 'qualor');
      expect(engine?.status).toBe('ok');
      expect(engine?.rules.find((r) => r.id === 'java/empty-catch')?.quality).toBe('reliability');
      expect(engine?.rules.find((r) => r.id === 'java/test-exec')?.quality).toBe('security');
    },
  );

  it.runIf(OPENGREP !== null)(
    'a part that exits with an unexpected code makes the engine fail and keeps the security findings',
    { timeout: 300_000 },
    async () => {
      const pack = writeQualityPack(tmp(), {
        security: { [SECURITY_RULE]: EXEC_RULE },
        quality: { 'quality/java/errors/broken.yml': { text: BROKEN, language: 'java' } },
      });
      const root = tmp();
      writeTree(root, { 'src/Main.java': JAVA });
      const { c, keys } = await capture(createQualorAnalyzer({ defaultDir: pack }), root, [
        scopeFile(root, 'src/Main.java'),
      ]);
      expect(c).toMatchObject({
        status: 'failed',
        reason: `ast-grep: exited with code 8; ${MAIN_KEPT_NOTE}`,
        salvaged: true,
      });
      expect(keys).toEqual(['qualor:java/test-exec src/Main.java:3 [high]']);
    },
  );

  it.runIf(OPENGREP !== null)(
    'a file ast-grep skips without a word makes the engine fail and keeps the security findings',
    { timeout: 300_000 },
    async () => {
      const pack = writeQualityPack(tmp(), {
        security: { [SECURITY_RULE]: EXEC_RULE },
        quality: { [QUALITY_RULE]: { text: EMPTY_CATCH, language: 'java' } },
      });
      const root = tmp();
      writeTree(root, { 'src/Main.java': JAVA });
      const main = path.join(root, 'src', 'Main.java');
      const analyzer = changedAfterPrepare(createQualorAnalyzer({ defaultDir: pack }), () =>
        writeFileSync(main, LATIN1_JAVA),
      );
      const { c, keys } = await capture(analyzer, root, [scopeFile(root, 'src/Main.java')]);
      expect(c).toMatchObject({
        status: 'failed',
        reason: `ast-grep: ast-grep skipped 1 of the files it was given; ${MAIN_KEPT_NOTE}`,
        salvaged: true,
      });
      expect(keys).toEqual(['qualor:java/test-exec src/Main.java:4 [high]']);
    },
  );
});

/** `analyzer` with `change` made once its preparation is done, before anything runs. */
function changedAfterPrepare(analyzer: Analyzer, change: () => void): Analyzer {
  return {
    ...analyzer,
    prepare: async (ctx) => {
      const prep = await analyzer.prepare(ctx);
      change();
      return prep;
    },
  };
}

/** `qualor scan --dry-run` of a repository holding JAVA, with `analyzer` only; the tools from PATH. */
async function scanRepo(analyzer: Analyzer) {
  const repo = path.join(tmp(), 'repo');
  writeTree(repo, { 'qualor.yml': 'version: 1\n', 'src/main/java/Main.java': JAVA });
  initRepo(repo);
  commitAll(repo, 'fixture');
  const command = parseCommandLine([
    'scan',
    '--dry-run',
    '--output',
    'r.json.gz',
    '--project-key',
    'fixtures/quality',
  ]);
  if (command.name !== 'scan') throw new Error('not a scan');
  // The tools the tests found, first on PATH (runScan resolves binaries from it).
  const tools = [AST_GREP, OPENGREP]
    .filter((b): b is string => b !== null)
    .map((b) => path.dirname(b));
  const env: Record<string, string | undefined> = {
    ...SCAN_TEST_ENV,
    PATH: [...tools, process.env['PATH'] ?? process.env['Path'] ?? ''].join(path.delimiter),
  };
  // Windows spells it Path: one entry only, ours.
  delete env['Path'];
  const c = captureIO({ cwd: repo, env });
  const code = await runScan(command.flags, c.io, silentLogger, { analyzers: [analyzer] });
  const json = gunzipSync(readFileSync(path.join(repo, 'r.json.gz'))).toString('utf8');
  return { code, stderr: c.stderr(), report: reportSchema.parse(JSON.parse(json)) };
}
