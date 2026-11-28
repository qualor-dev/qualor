import { copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseConfig, type Report, type ReportFinding } from '@qualor/shared';
import { parse } from 'yaml';
import { describe, expect, it } from 'vitest';
import { createLogger } from '../log';
import { gitleaksAnalyzer } from '../analyzers/gitleaks';
import { createQualorAnalyzer } from '../analyzers/qualor';
import { ruffAnalyzer } from '../analyzers/ruff';
import { sonarjsAnalyzer } from '../analyzers/sonarjs';
import { describeWithLocalEngines, localEnginesDir, localRulesDir } from '../../test/analyzers';
import { FIXTURES_DIR } from '../../test/fixtures';
import { commitAll, gitSync, initRepo, SCAN_TEST_ENV } from '../../test/git';
import { testAstGrep, writeQualityPack } from '../../test/quality-pack';
import { dryRunReport, localRows, reportRows } from '../../test/lsp-parity';
import { useTempDirs } from '../../test/tmp';
import { analyzeFile, type AnalyzeFileResult, type LocalEngine } from './analyze-file';
import { SonarjsWorker } from './sonarjs-worker';

const tmp = useTempDirs();

const ALL: readonly LocalEngine[] = ['qualor', 'gitleaks', 'ruff'];
const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);
/** The engine each fixture is there for: its findings must not be empty. */
const FIXTURE_ENGINE: Readonly<Record<string, LocalEngine>> = {
  'qualor-security': 'qualor',
  'mixed-secrets': 'gitleaks',
  'python-basic': 'ruff',
  'llm-prompts': 'gitleaks',
};
/**
 * Skip reasons that say an engine has nothing to analyse (in the scan, or in one file): the
 * runner's (`no python files in scope`) and the adapters' own.
 */
const NOTHING_TO_ANALYSE =
  /^no (main|Python|JavaScript, TypeScript, Python, Java, Go or C#|[a-z]+(?:\/[a-z]+)*) files in scope$/;

interface Engines {
  enginesDir: string;
  rulesDir: string;
  /** The scan's and `analyzeFile`'s environment: the engines directory first on PATH, the pack. */
  env: Record<string, string | undefined>;
}

/** The engines directory and the pack, which the run requires. */
function engines(): Engines {
  const enginesDir = localEnginesDir();
  const rulesDir = localRulesDir();
  expect(
    enginesDir,
    'opengrep, gitleaks and ruff are not installed in one directory (tools/analyzers/install.sh)',
  ).not.toBeNull();
  expect(
    rulesDir,
    'the rules pack is not installed (tools/analyzers/install-qualor-rules.sh)',
  ).not.toBeNull();
  const dirs = enginesDir as string;
  // git (the scan needs its history) keeps its own place on PATH, after the engines.
  const PATH = [dirs, SCAN_TEST_ENV['PATH']].filter((p) => p !== undefined).join(path.delimiter);
  return {
    enginesDir: dirs,
    rulesDir: rulesDir as string,
    env: { ...SCAN_TEST_ENV, PATH, QUALOR_RULES_DIR: rulesDir as string },
  };
}

/** A one-commit git copy of `fixture`, `prepare` applied before the commit. */
function gitCopy(fixture: string, prepare: (dir: string) => void = () => undefined): string {
  const dir = tmp('qualor-lsp-real-');
  cpSync(path.join(FIXTURES_DIR, fixture), dir, { recursive: true });
  prepare(dir);
  initRepo(dir);
  commitAll(dir, 'fixture');
  return dir;
}

/** `qualor scan --dry-run` of `repo` with the scan's adapters for the three local engines. */
function scan(repo: string, e: Engines): Promise<Report> {
  return dryRunReport(repo, [createQualorAnalyzer(), gitleaksAnalyzer, ruffAnalyzer], e.env);
}

/** `analyzeFile` on `relPath` of `repo`, the buffer being the file on disk unless `text` is given. */
function analyze(
  repo: string,
  relPath: string,
  e: Engines,
  text = readFileSync(path.join(repo, ...relPath.split('/')), 'utf8'),
): Promise<AnalyzeFileResult> {
  return analyzeFile(
    {
      root: repo,
      relPath,
      text,
      config: parseConfig(parse(readFileSync(path.join(repo, 'qualor.yml'), 'utf8'))),
      engines: { enginesDir: e.enginesDir, rulesDir: e.rulesDir, enabled: new Set(ALL) },
      workDir: tmp('qualor-lsp-work-'),
      signal: new AbortController().signal,
    },
    { env: e.env },
  );
}

/** Every local engine of the scan ran, or had nothing to analyse. */
function expectEnginesRan(report: Report): void {
  for (const engine of report.engines.filter((x) => (ALL as string[]).includes(x.id))) {
    const fine = engine.status === 'ok' || NOTHING_TO_ANALYSE.test(engine.reason ?? '');
    expect(fine, `${engine.id}: ${engine.status} ${engine.reason ?? ''}`).toBe(true);
  }
}

/** The file's local engines ran, or had nothing to analyse in it. */
function expectRan(result: AnalyzeFileResult, file: string): void {
  expect(
    result.skipped.filter((s) => !NOTHING_TO_ANALYSE.test(s.reason)),
    file,
  ).toEqual([]);
}

const ofEngine = (findings: readonly ReportFinding[], engine: string) =>
  findings.filter((f) => f.engineId === engine);

describeWithLocalEngines()(
  'analyzeFile and qualor scan --dry-run (real OpenGrep, Gitleaks, Ruff and pack)',
  { timeout: 600_000 },
  () => {
    it.each(['qualor-security', 'mixed-secrets', 'python-basic', 'llm-prompts'])(
      "gives the scan's rule keys, severities, qualities, messages and fingerprints for every file of %s",
      async (fixture) => {
        const e = engines();
        const repo = gitCopy(fixture);
        const report = await scan(repo, e);
        expectEnginesRan(report);
        const files = gitSync(repo, 'ls-files').split('\n');
        const listed = new Set(report.files.map((f) => f.path));
        for (const p of listed) expect(files, p).toContain(p);
        const local: ReportFinding[] = [];
        for (const file of files) {
          const result = await analyze(repo, file, e);
          if (!listed.has(file)) {
            expect(result.inScope, file).toBe(false);
            continue;
          }
          expect(result.inScope, file).toBe(true);
          expectRan(result, file);
          expect(localRows(result), file).toEqual(reportRows(report, file));
          local.push(...result.findings.map((f) => f.finding));
        }
        const engine = FIXTURE_ENGINE[fixture] as LocalEngine;
        expect(ofEngine(local, engine), engine).not.toEqual([]);
        expect(local).toHaveLength(
          report.findings.filter((f) => (ALL as string[]).includes(f.engineId)).length,
        );
      },
    );

    it('keeps a .gitleaksignore entry working on one file', async () => {
      const e = engines();
      const [leak] = ofEngine((await scan(gitCopy('mixed-secrets'), e)).findings, 'gitleaks');
      const at = leak?.location;
      if (leak === undefined || at === null || at === undefined) {
        throw new Error('the scan of mixed-secrets found no Gitleaks finding');
      }
      const entry = `${at.path}:${leak.ruleId}:${at.startLine}`;
      const repo = gitCopy('mixed-secrets', (dir) => {
        writeFileSync(path.join(dir, '.gitleaksignore'), `${entry}\n`);
      });
      const report = await scan(repo, e);
      expectEnginesRan(report);
      expect(ofEngine(report.findings, 'gitleaks'), entry).toEqual([]);
      const result = await analyze(repo, at.path, e);
      expectRan(result, at.path);
      expect(result.timingsMs.gitleaks, 'gitleaks ran').toBeDefined();
      expect(
        ofEngine(
          result.findings.map((f) => f.finding),
          'gitleaks',
        ),
      ).toEqual([]);
      expect(localRows(result)).toEqual(reportRows(report, at.path));
    });

    it("gives a CRLF copy of python-basic/app/store.py the scan's findings", async () => {
      const e = engines();
      const file = 'app/store.py';
      const repo = gitCopy('python-basic', (dir) => {
        const abs = path.join(dir, 'app', 'store.py');
        const lf = readFileSync(abs, 'utf8').replaceAll('\r\n', '\n');
        writeFileSync(abs, lf.replaceAll('\n', '\r\n'));
      });
      const text = readFileSync(path.join(repo, 'app', 'store.py'), 'utf8');
      expect(text).toMatch(/^[^\n]*\r\n/);
      const report = await scan(repo, e);
      expectEnginesRan(report);
      const rows = reportRows(report, file);
      expect(rows.map((r) => r.ruleKey)).toContain('ruff:F401');
      const result = await analyze(repo, file, e, text);
      expectRan(result, file);
      expect(localRows(result)).toEqual(rows);
    });

    it("sees a CRLF line's end as the scan does: a Gitleaks secret and a Ruff match that end their lines", async () => {
      const e = engines();
      const file = 'app/store.py';
      // The fixture's own fake key (allowed by path in the repository's .gitleaks.toml).
      const config = readFileSync(path.join(FIXTURES_DIR, 'mixed-secrets/src/config.ts'), 'utf8');
      const key = /"([A-Za-z0-9]+)"/.exec(config)?.[1];
      if (key === undefined) throw new Error('mixed-secrets/src/config.ts holds no quoted key');
      const repo = gitCopy('python-basic', (dir) => {
        const abs = path.join(dir, 'app', 'store.py');
        const lf = `${readFileSync(abs, 'utf8').replaceAll('\r\n', '\n')}# api_key: ${key}\n`;
        writeFileSync(abs, lf.replaceAll('\n', '\r\n'));
      });
      const text = readFileSync(path.join(repo, 'app', 'store.py'), 'utf8');
      const lines = text.split('\r\n');
      const report = await scan(repo, e);
      expectEnginesRan(report);
      const rows = reportRows(report, file);
      const lineOf = (row: { startLine: number }) => lines[row.startLine - 1] ?? '';
      // The secret is its line's last token: Gitleaks' match takes the line's \r with it, so the
      // scan's end column lies one past the visible text (an LF copy would end one column earlier).
      const leak = rows.find((r) => r.ruleKey === 'gitleaks:generic-api-key');
      expect(leak, 'the secret ending its CRLF line').toBeDefined();
      expect(lineOf(leak!).endsWith(key)).toBe(true);
      expect(leak!.endColumn).toBe(lineOf(leak!).length + 1);
      // Ruff's S608 (the query built with %) and F401 (import os) end at the end of their lines.
      for (const code of ['ruff:S608', 'ruff:F401']) {
        const match = rows.find((r) => r.ruleKey === code);
        expect(match, code).toBeDefined();
        expect(match!.endColumn, code).toBe(lineOf(match!).length);
      }
      const result = await analyze(repo, file, e, text);
      expectRan(result, file);
      expect(localRows(result)).toEqual(rows);
    });

    it("gives a UTF-8 file with a BOM the scan's line-1 findings, unmodified and edited as the editor would save it", async () => {
      const e = engines();
      const file = 'app/bom.py';
      // The fixture's own fake key (allowed by path in the repository's .gitleaks.toml).
      const config = readFileSync(path.join(FIXTURES_DIR, 'mixed-secrets/src/config.ts'), 'utf8');
      const key = /"([A-Za-z0-9]+)"/.exec(config)?.[1];
      if (key === undefined) throw new Error('mixed-secrets/src/config.ts holds no quoted key');
      // What the editor shows: the text without the BOM it hides. LF line ends only.
      const unmodified = `import os  # api_key: ${key}\n`;
      const edited = `${unmodified}value = 1\n`;
      const withBom = (text: string) => (dir: string) => {
        writeFileSync(path.join(dir, file), Buffer.concat([UTF8_BOM, Buffer.from(text, 'utf8')]));
      };
      const repo = gitCopy('python-basic', withBom(unmodified));
      // The edited buffer saved: the editor writes the BOM back.
      const saved = gitCopy('python-basic', withBom(edited));
      for (const [scanned, text] of [
        [repo, unmodified],
        [saved, edited],
      ] as const) {
        const report = await scan(scanned, e);
        expectEnginesRan(report);
        const rows = reportRows(report, file);
        const onLine1 = rows.filter((r) => r.startLine === 1).map((r) => r.ruleKey);
        expect(onLine1).toEqual(expect.arrayContaining(['gitleaks:generic-api-key', 'ruff:F401']));
        // The buffer of the file on disk in `repo`, as it is or edited.
        const result = await analyze(repo, file, e, text);
        expectRan(result, file);
        expect(localRows(result), text === edited ? 'edited' : 'unmodified').toEqual(rows);
      }
    });

    it('names a file whose name starts with "-" after --, so Gitleaks reads it as a file, not a flag', async () => {
      const e = engines();
      // The fixture's own fake key (allowed by path in the repository's .gitleaks.toml).
      const secret = readFileSync(path.join(FIXTURES_DIR, 'mixed-secrets/src/config.ts'), 'utf8');
      const names = ['-x.ts', '--report-path=x.ts'];
      const repo = gitCopy('python-basic', (dir) => {
        for (const name of names) writeFileSync(path.join(dir, name), secret);
      });
      const report = await scan(repo, e);
      expectEnginesRan(report);
      for (const name of names) {
        const rows = reportRows(report, name);
        expect(
          rows.map((r) => r.ruleKey),
          name,
        ).toContain('gitleaks:generic-api-key');
        const result = await analyze(repo, name, e);
        expectRan(result, name);
        expect(localRows(result), name).toEqual(rows);
      }
    });
  },
);

/** Our own test rules (never the qualor-rules pack's): two ast-grep rules for Java. */
const EMPTY_CATCH_RULE = [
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
const PRINT_RULE = [
  'id: java.print-line',
  'language: java',
  'severity: warning',
  'message: Do not print to standard output.',
  'rule:',
  '  pattern: System.out.println($A)',
  '',
].join('\n');

describe.skipIf(testAstGrep() === null)(
  "analyzeFile and qualor scan --dry-run: Qualor's code quality rules (real ast-grep)",
  { timeout: 300_000 },
  () => {
    it('gives the same key, severity, quality and fingerprint in analyzeFile and in qualor scan, with non-ASCII text before a match on its line', async () => {
      const astGrep = testAstGrep() as string;
      const pack = writeQualityPack(tmp('qualor-lsp-pack-'), {
        quality: {
          'quality/java/errors/empty-catch.yml': { text: EMPTY_CATCH_RULE, language: 'java' },
          'quality/java/style/print-line.yml': {
            text: PRINT_RULE,
            language: 'java',
            quality: 'maintainability',
          },
        },
      });
      const file = 'src/main/java/Main.java';
      const java =
        [
          'class Main {',
          '  void run(String s) {',
          '    String t = "Ω🙂"; try { s.trim(); } catch (RuntimeException e) {}',
          '    System.out.println(t);',
          '    System.out.println(t);',
          '  }',
          '}',
        ].join('\n') + '\n';
      const repo = tmp('qualor-lsp-repo-');
      writeFileSync(path.join(repo, 'qualor.yml'), 'version: 1\n');
      mkdirSync(path.join(repo, 'src', 'main', 'java'), { recursive: true });
      writeFileSync(path.join(repo, file), java);
      initRepo(repo);
      commitAll(repo, 'fixture');
      // The scan finds the tool on PATH, the editor in the engines folder: the same binary.
      const enginesDir = tmp('qualor-lsp-engines-');
      copyFileSync(astGrep, path.join(enginesDir, path.basename(astGrep)));
      const env: Record<string, string | undefined> = {
        ...SCAN_TEST_ENV,
        PATH: [enginesDir, process.env['PATH'] ?? process.env['Path'] ?? ''].join(path.delimiter),
      };
      // Windows spells it Path: one entry only, ours.
      delete env['Path'];
      const report = await dryRunReport(
        repo,
        [createQualorAnalyzer({ defaultDir: pack, part: 'quality' })],
        env,
      );
      const expected = reportRows(report, file);
      expect(expected.map((r) => [r.ruleKey, r.quality, r.severity, r.startLine])).toEqual([
        ['qualor:java/empty-catch', 'reliability', 'medium', 3],
        ['qualor:java/print-line', 'maintainability', 'medium', 4],
        ['qualor:java/print-line', 'maintainability', 'medium', 5],
      ]);
      const result = await analyzeFile(
        {
          root: repo,
          relPath: file,
          text: java,
          config: parseConfig({ version: 1 }),
          engines: { enginesDir, rulesDir: pack, enabled: new Set<LocalEngine>(['quality']) },
          workDir: tmp('qualor-lsp-work-'),
          signal: new AbortController().signal,
        },
        { env },
      );
      expect(result.skipped).toEqual([]);
      expect(result.findings.every((f) => f.source === 'quality')).toBe(true);
      expect(localRows(result)).toEqual(expected);
      // UTF-16 columns: the catch starts after "Ω🙂" (the emoji is two UTF-16 units).
      expect(expected[0]?.startColumn).toBe((java.split('\n')[2]?.indexOf('catch') ?? -2) + 1);
    });
  },
);

/**
 * The sonarjs pass, found as tools/analyzers/sonarjs/run.test.ts finds it: QUALOR_SONARJS_DIR, else
 * /opt/qualor/sonarjs when it holds run.mjs, else the source folder. The LSP takes the folder's
 * parent as its engines directory (<enginesDir>/sonarjs/worker.mjs), so the folder must be named
 * `sonarjs`.
 */
function sonarjsPass(): string | null {
  const configured = process.env['QUALOR_SONARJS_DIR'];
  const installed = '/opt/qualor/sonarjs';
  const dir = configured
    ? path.resolve(configured)
    : existsSync(path.join(installed, 'run.mjs'))
      ? installed
      : path.resolve('tools/analyzers/sonarjs');
  const complete = ['worker.mjs', 'node_modules/eslint-plugin-sonarjs', 'categories.json'].every(
    (p) => existsSync(path.join(dir, p)),
  );
  return complete && path.basename(dir) === 'sonarjs' ? dir : null;
}

const SONARJS_TS =
  [
    'export function pick(a: number, b: number): string {',
    '  const label = "Ω🙂"; let unused = 1; const other = 2;',
    '  if (a === b) {',
    '    return label;',
    '  } else if (a === b) {',
    '    return label;',
    '  }',
    '  switch (a) {',
    '    case 1:',
    '      return "one";',
    '  }',
    '  const nums: number[] = [1, 2, 3];',
    '  delete nums[0];',
    '  return label + String(b == 0);',
    '}',
  ].join('\n') + '\n';

describe.skipIf(sonarjsPass() === null)(
  'analyzeFile and qualor scan --dry-run: sonarjs (the real warm worker)',
  { timeout: 300_000 },
  () => {
    it('the same TS file gives the same sonarjs keys, lines and columns in analyzeFile and in qualor scan', async () => {
      const dir = sonarjsPass() as string;
      const file = 'src/pick.ts';
      const repo = tmp('qualor-lsp-repo-');
      writeFileSync(path.join(repo, 'qualor.yml'), 'version: 1\n');
      writeFileSync(
        path.join(repo, 'tsconfig.json'),
        JSON.stringify({ compilerOptions: { strict: true, target: 'es2020' }, include: ['src'] }),
      );
      mkdirSync(path.join(repo, 'src'));
      writeFileSync(path.join(repo, file), SONARJS_TS);
      initRepo(repo);
      commitAll(repo, 'fixture');
      const env: Record<string, string | undefined> = {
        PATH: [path.dirname(process.execPath), SCAN_TEST_ENV['PATH']]
          .filter((p) => p !== undefined)
          .join(path.delimiter),
        QUALOR_SONARJS_DIR: dir,
      };
      const report = await dryRunReport(repo, [sonarjsAnalyzer], env);
      expect(report.engines.find((x) => x.id === 'sonarjs')?.status).toBe('ok');
      const expected = reportRows(report, file);
      expect(expected.length).toBeGreaterThan(0);
      // S2870 needs type information: the typed path is what both sides ran.
      expect(expected.map((r) => r.ruleKey)).toContain('sonarjs:S2870');
      const worker = new SonarjsWorker({
        node: process.execPath,
        script: path.join(dir, 'worker.mjs'),
        env: SCAN_TEST_ENV,
        log: createLogger('error', () => undefined),
        roots: () => [repo],
      });
      try {
        const result = await analyzeFile(
          {
            root: repo,
            relPath: file,
            text: SONARJS_TS,
            config: parseConfig({ version: 1 }),
            engines: {
              enginesDir: path.dirname(dir),
              rulesDir: path.dirname(dir),
              enabled: new Set<LocalEngine>(['sonarjs']),
            },
            workDir: tmp('qualor-lsp-work-'),
            signal: new AbortController().signal,
          },
          { env, sonarjs: worker },
        );
        expect(result.skipped).toEqual([]);
        expect(result.findings.every((f) => f.source === 'sonarjs')).toBe(true);
        expect(localRows(result).map((r) => r.ruleKey)).toContain('sonarjs:S2870');
        expect(localRows(result)).toEqual(expected);
      } finally {
        await worker.dispose();
      }
    });
  },
);
