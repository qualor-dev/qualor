import { readFileSync } from 'node:fs';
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

const QUALITY_RULE = 'quality/java/errors/empty-catch.yml';
const SECURITY_RULE = 'rules/java/exec/test-exec.yml';

const scopeFile = (root: string, rel: string, kind: ScopeFile['kind'] = 'main'): ScopeFile => ({
  path: rel,
  absPath: path.join(root, ...rel.split('/')),
  language: 'java',
  grammar: null,
  kind,
  size: 1,
});

/** The tools the real tests run, never anything else on PATH. */
const binaries = (name: string): string | null =>
  ({ 'ast-grep': AST_GREP, opengrep: OPENGREP })[name] ?? null;

async function capture(analyzer: Analyzer, root: string, files: ScopeFile[]) {
  const [c] = await runAnalyzers([analyzer], {
    root,
    config: parseConfig({ version: 1 }),
    files,
    log: silentLogger,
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
        ]);
        expect(c.variant).toBe('quality');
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
});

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
