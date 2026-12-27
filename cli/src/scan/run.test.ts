import { createHash } from 'node:crypto';
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { gunzipSync, gzipSync } from 'node:zlib';
import {
  compareFixture,
  REDACTED,
  reportFingerprints,
  reportSchema,
  type Report,
} from '@qualor/shared';
import { describe, expect, it, vi } from 'vitest';
import { trivyArchive } from '@qualor/shared/test/trivy-archive';
import { FIXTURES_DIR, loadFixture } from '../../test/fixtures';
import {
  codeQualityValidator,
  dependencyScanningValidator,
  sastValidator,
} from '../../test/gitlab-schema';
import { commitAll, gitSync, initRepo, SCAN_TEST_ENV } from '../../test/git';
import { json, problem, useTestServers } from '../../test/http';
import { captureIO } from '../../test/io';
import { useTempDirs, writeTree } from '../../test/tmp';
import { parseCommandLine, type ScanFlags } from '../args';
import { CliError } from '../errors';
import { VERSION } from '../index';
import { createLogger, silentLogger } from '../log';
import { runGuardPass } from '../guard/pass';
import { main } from '../main';
import { clangTidyAnalyzer } from '../analyzers/clang-tidy';
import { eslintAnalyzer } from '../analyzers/eslint';
import { pmdAnalyzer } from '../analyzers/pmd';
import type { ProcessResult, ProcessSpec } from '../analyzers/process';
import { builtinAnalyzers } from '../analyzers/registry';
import { trivyJsonToSarif } from '../analyzers/trivy-output';
import type { Analyzer, Preparation } from '../analyzers/types';
import { ANALYZER_OUTPUT_DIR } from '../../test/analyzers';
import { logDiscoverySummary, runScan, unnamedHead } from './run';
import { resolveVulnerabilityDb } from './vulndb';

const tmp = useTempDirs();
const serve = useTestServers();
const SECRET = 'Zx9Qe4Lr8Tn2Vb7Mk3Hs6Jp1';

function fixtureRepo(name: string): string {
  const repo = path.join(tmp(), 'repo');
  cpSync(path.join(FIXTURES_DIR, name), repo, { recursive: true });
  initRepo(repo);
  commitAll(repo, 'fixture');
  return repo;
}

function scanFlags(argv: string[]): ScanFlags {
  const command = parseCommandLine(['scan', ...argv]);
  if (command.name !== 'scan') throw new Error('not a scan');
  return command.flags;
}

function readReport(file: string): Report {
  return reportSchema.parse(JSON.parse(gunzipSync(readFileSync(file)).toString('utf8')));
}

describe('unnamedHead', () => {
  const ci = (provider: 'gitlab' | 'github' | 'azure' | 'none', gitlab: object | null = null) =>
    ({ provider, gitlab }) as never;

  it("names GitHub's variables for github, GitLab's for gitlab, and GitLab's again when there is no CI", () => {
    expect(unnamedHead(ci('github'))).toBe("the event's pull_request.head.sha is not a commit id");
    expect(unnamedHead(ci('gitlab', { mergeRequestEventType: 'merge_train' }))).toBe(
      'CI_MERGE_REQUEST_SOURCE_BRANCH_SHA is not a commit id in this merge train pipeline',
    );
    expect(unnamedHead(ci('gitlab'))).toBe('CI_COMMIT_SHA is not a commit id');
    expect(unnamedHead(ci('none'))).toBe('CI_COMMIT_SHA is not a commit id');
  });

  it('names the Azure Pipelines variable and the merge commit fallback', () => {
    expect(unnamedHead(ci('azure'))).toBe(
      'SYSTEM_PULLREQUEST_SOURCECOMMITID is not a commit id and the merge commit has no second parent',
    );
  });
});

describe('logDiscoverySummary', () => {
  const file = (
    p: string,
    language: 'typescript' | 'javascript' | 'html',
    size: number,
    kind: 'main' | 'test' = 'main',
  ) => ({
    path: p,
    absPath: `/repo/${p}`,
    language,
    grammar: null,
    kind,
    size,
  });

  it('logs counts by kind and language and omits largest-files when all files are under 256 KiB', () => {
    const lines: string[] = [];
    const log = { ...silentLogger, debug: (m: string) => lines.push(m) };
    logDiscoverySummary(
      [
        file('src/a.ts', 'typescript', 1024, 'main'),
        file('src/b.ts', 'typescript', 2048, 'test'),
        file('src/c.html', 'html', 512, 'main'),
      ],
      log,
    );
    expect(lines).toEqual(['discovered 3 files (2 main, 1 test; 3.5 KiB): typescript=2, html=1']);
  });

  it('lists up to 5 largest files of 256 KiB or more sorted by size descending', () => {
    const lines: string[] = [];
    const log = { ...silentLogger, debug: (m: string) => lines.push(m) };
    const KiB = 1024;
    logDiscoverySummary(
      [
        file('a.ts', 'typescript', 256 * KiB),
        file('b.ts', 'typescript', 300 * KiB),
        file('c.ts', 'typescript', 400 * KiB),
        file('d.ts', 'typescript', 500 * KiB),
        file('e.ts', 'typescript', 600 * KiB),
        file('f.ts', 'typescript', 2 * 1024 * KiB),
        file('small.ts', 'typescript', 255 * KiB),
      ],
      log,
    );
    expect(lines).toEqual([
      'discovered 7 files (7 main, 0 test; 4.3 MiB): typescript=7',
      'largest files in scope: f.ts (2.0 MiB), e.ts (600.0 KiB), d.ts (500.0 KiB), c.ts (400.0 KiB), b.ts (300.0 KiB)',
    ]);
  });
});

describe('qualor scan --dry-run: Azure Pipelines head fallback', () => {
  it('takes the pull request head from the merge commit when SYSTEM_PULLREQUEST_SOURCECOMMITID is missing', async () => {
    const repo = path.join(tmp(), 'azure-repo');
    mkdirSync(repo);
    initRepo(repo);
    writeTree(repo, { 'a.ts': 'export const a = 1;\n' });
    const main = commitAll(repo, 'a');
    gitSync(repo, 'checkout', '-q', '-b', 'feature');
    writeTree(repo, { 'b.ts': 'export const b = 2;\n' });
    const head = commitAll(repo, 'b');
    gitSync(repo, 'checkout', '-q', 'main');
    gitSync(repo, 'merge', '--no-ff', '-q', '-m', 'merge', 'feature');
    const merge = gitSync(repo, 'rev-parse', 'HEAD');
    gitSync(repo, 'update-ref', 'refs/remotes/origin/main', main);
    // The pipeline's head checkout step: HEAD is the merge commit's second parent.
    gitSync(repo, 'checkout', '-q', '--detach', head);
    const env = {
      ...SCAN_TEST_ENV,
      TF_BUILD: 'True',
      BUILD_REPOSITORY_PROVIDER: 'TfsGit',
      BUILD_REASON: 'PullRequest',
      BUILD_SOURCEVERSION: merge,
      BUILD_SOURCEBRANCH: 'refs/pull/7/merge',
      SYSTEM_PULLREQUEST_PULLREQUESTID: '7',
      SYSTEM_PULLREQUEST_SOURCEBRANCH: 'refs/heads/feature',
      SYSTEM_PULLREQUEST_TARGETBRANCH: 'refs/heads/main',
    };
    const c = captureIO({ cwd: repo, env });
    const code = await runScan(
      scanFlags(['--dry-run', '--output', 'out/r.json.gz', '--project-key', 'acme/azure']),
      c.io,
      silentLogger,
      { analyzers: [] },
    );
    expect(code, c.stderr()).toBe(0);
    const { scm } = readReport(path.join(repo, 'out', 'r.json.gz'));
    // Without the fallback the revision would be the merge commit and there would be no checkout.
    // The dry run exposes the report only (the review snapshot needs a server), so the wiring is
    // shown by scm.revision and scm.azure.checkout.
    expect(scm.provider).toBe('azure');
    expect(scm.revision).toBe(head);
    expect(scm.azure).toEqual({ checkout: 'head' });
    expect(scm.mergeRequest).toMatchObject({ id: '7', targetBranch: 'main' });
  });
});

describe('qualor scan: the committed files left out', () => {
  async function scan(files: Record<string, string>, extra: string[] = []) {
    const repo = path.join(tmp(), 'repo');
    writeTree(repo, files);
    initRepo(repo);
    commitAll(repo, 'init');
    const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
    const code = await runScan(
      scanFlags(['--dry-run', '--output', 'out/r.json.gz', '--project-key', 'k', ...extra]),
      c.io,
      silentLogger,
      { analyzers: [] },
    );
    expect(code, c.stderr()).toBe(0);
    return readReport(path.join(repo, 'out', 'r.json.gz'));
  }

  it('puts them into the report', async () => {
    const report = await scan({ 'src/a.ts': 'export const a = 1;\n', 'build/x.ts': 'x\n' });
    expect(report.notScanned).toEqual({
      files: 1,
      binaryFiles: 0,
      entries: [
        {
          path: 'build/x.ts',
          directory: false,
          files: 1,
          reason: 'built-in',
          pattern: '**/build/**',
        },
      ],
    });
  });

  it('says so when every committed file was scanned', async () => {
    const report = await scan({ 'src/a.ts': 'export const a = 1;\n' });
    expect(report.notScanned).toEqual({ files: 0, binaryFiles: 0, entries: [] });
  });

  it('leaves the field out of a version scan, which has no Code tab', async () => {
    const report = await scan({ 'build/x.ts': 'x\n' }, ['--tag', 'v1.0.0']);
    expect(report.notScanned).toBeUndefined();
  });
});

describe('qualor scan: secrets in hidden files', () => {
  /** Gitleaks as the runner sees it: a process that names SECRET wherever `dir .` would read it. */
  const GITLEAKS = `import { readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
const [out, secret, ...remove] = process.argv.slice(2);
const results = [];
for (const e of readdirSync('.', { recursive: true, withFileTypes: true })) {
  const file = (e.parentPath === '.' ? '' : e.parentPath.replaceAll('\\\\', '/') + '/') + e.name;
  if (!e.isFile() || file.startsWith('.git/')) continue;
  readFileSync(file, 'utf8').split('\\n').forEach((line, i) => {
    const at = line.indexOf(secret);
    if (at === -1) return;
    const region = { startLine: i + 1, startColumn: at + 1, endLine: i + 1, endColumn: at + 1 + secret.length, snippet: { text: secret } };
    results.push({ ruleId: 'generic-api-key', message: { text: 'found ' + secret }, locations: [{ physicalLocation: { artifactLocation: { uri: encodeURI(file) }, region } }] });
  });
}
for (const file of remove) rmSync(file);
writeFileSync(out, JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: 'gitleaks', rules: [{ id: 'generic-api-key' }] } }, results }] }));
`;
  const ENV = `# production\nDB_PASSWORD=hunter2\nAPI_KEY=${SECRET}\nSMTP_PASSWORD=letmein\n`;

  async function scan(o: {
    committed: Record<string, string>;
    /** Written after the commit, as a CI job does. */
    later?: Record<string, string>;
    /** Gone once Gitleaks has read them. */
    removed?: string[];
  }) {
    const repo = path.join(tmp(), 'repo');
    writeTree(repo, o.committed);
    initRepo(repo);
    commitAll(repo, 'init');
    writeTree(repo, o.later ?? {});
    const tools = tmp();
    writeTree(tools, { 'gitleaks.mjs': GITLEAKS });
    const gitleaks: Analyzer = {
      id: 'gitleaks',
      languages: [],
      prepare: (ctx) => {
        const out = path.join(ctx.workDir, 'gitleaks.sarif');
        const args = [path.join(tools, 'gitleaks.mjs'), out, SECRET, ...(o.removed ?? [])];
        return Promise.resolve({
          run: {
            command: process.execPath,
            args,
            cwd: ctx.root,
            sarifPath: out,
            okExitCodes: [0],
          },
        });
      },
    };
    const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
    const output = path.join(tools, 'r.json.gz');
    const code = await runScan(
      scanFlags(['--dry-run', '--output', output, '--project-key', 'k']),
      c.io,
      silentLogger,
      { analyzers: [gitleaks] },
    );
    expect(code, c.stderr()).toBe(0);
    const report = readReport(output);
    expect(JSON.stringify(report)).not.toContain(SECRET);
    return report;
  }
  const paths = (report: Report) => report.findings.map((f) => f.location?.path);

  it('reports the secret of a committed .env, and of that file nothing but its name', async () => {
    const report = await scan({ committed: { '.env': ENV, 'src/a.ts': 'export const a = 1;\n' } });
    expect(report.findings).toEqual([
      expect.objectContaining({
        engineId: 'gitleaks',
        severity: 'blocker',
        location: expect.objectContaining({ path: '.env', startLine: 3 }),
        snippet: { startLine: 3, lines: [`API_KEY=${REDACTED}`] },
      }),
    ]);
    expect(JSON.stringify(report)).not.toMatch(/hunter2|letmein/);
    expect(report.files).toEqual([
      expect.objectContaining({ path: '.env', language: 'other', kind: 'main', lines: 4 }),
      expect.objectContaining({ path: 'src/a.ts' }),
    ]);
    // Every other analyzer still leaves the file out.
    expect(report.notScanned?.entries).toEqual([
      { path: '.env', directory: false, files: 1, reason: 'hidden' },
    ]);
    expect(report.warnings.map((w) => w.code)).not.toContain('FINDING_OUT_OF_SCOPE');
  });

  it('lists a hidden file only when it holds a secret, and measures none', async () => {
    const report = await scan({
      committed: {
        '.eslintrc.js': `module.exports = { key: '${SECRET}' };\n`,
        '.prettierrc.js': 'module.exports = {};\n',
        'src/a.ts': 'export const a = 1;\n',
      },
    });
    expect(report.files.map((f) => [f.path, f.metrics !== undefined])).toEqual([
      ['.eslintrc.js', false],
      ['src/a.ts', true],
    ]);
  });

  it('reports a committed file that .gitignore names, and nothing the CI job wrote', async () => {
    const report = await scan({
      committed: { '.env': ENV, 'src/a.ts': 'x\n' },
      later: { '.gitignore': '.env*\n', '.npmrc': ENV, '.m2/settings.xml': ENV, '.env.local': ENV },
    });
    expect(paths(report)).toEqual(['.env']);
    expect(report.warnings).toContainEqual(
      expect.objectContaining({ code: 'FINDING_OUT_OF_SCOPE', count: 3 }),
    );
  });

  it('keeps to the excludes', async () => {
    const report = await scan({
      committed: {
        '.env.example': ENV,
        '.venv/x.py': ENV,
        'qualor.yml': "version: 1\nsources:\n  exclude: ['**/.env.example']\n",
        'src/a.ts': 'x\n',
      },
    });
    expect(paths(report)).toEqual([]);
  });

  it('leaves binary files out, as the scan does everywhere', async () => {
    const report = await scan({
      committed: { '.cache.db': `${ENV}${String.fromCharCode(0)}`, 'src/a.ts': 'x\n' },
    });
    expect(paths(report)).toEqual([]);
    expect(report.warnings.map((w) => w.code)).toContain('FINDING_OUT_OF_SCOPE');
  });

  it('drops the finding of a file that can no longer be read, and the scan goes on', async () => {
    const report = await scan({
      committed: { '.env': ENV, '.npmrc': ENV, 'src/a.ts': 'x\n' },
      removed: ['.env'],
    });
    expect(paths(report)).toEqual(['.npmrc']);
    expect(report.warnings.map((w) => w.code)).toContain('FILE_UNREADABLE');
  });
});

describe('qualor scan --dry-run', () => {
  it(
    'scans ts-basic offline into a valid report that matches expected.json apart from analyzer findings',
    { timeout: 60_000 },
    async () => {
      const repo = fixtureRepo('ts-basic');
      const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      // No analyzers: this is the pipeline without tools (the adapters have their own tests and
      // the fixture harness runs them for real), so the result cannot depend on what is installed.
      const code = await runScan(
        scanFlags([
          '--dry-run',
          '--output',
          'out/report.json.gz',
          '--project-key',
          'fixtures/ts-basic',
        ]),
        c.io,
        silentLogger,
        { analyzers: [] },
      );
      expect(code, c.stderr()).toBe(0);
      const report = readReport(path.join(repo, 'out', 'report.json.gz'));
      expect(report.scanner).toMatchObject({ name: 'qualor-cli', version: VERSION });
      expect(report.project).toEqual({ key: 'fixtures/ts-basic', name: 'ts-basic' });
      expect(report.scm).toMatchObject({
        provider: 'none',
        branch: 'main',
        mainBranch: 'main',
        baseline: { revision: null, kind: 'server_baseline', status: 'unavailable' },
      });
      expect(report.files.every((f) => f.newLines === undefined)).toBe(true);
      expect(report.engines).toEqual([]);
      expect(report.warnings.map((w) => w.code)).toContain('BASELINE_SERVER_NOT_CONFIGURED');
      const mismatches = compareFixture(loadFixture('ts-basic').expected, report);
      expect(mismatches.filter((m) => m.kind !== 'engine' && m.kind !== 'missing-finding')).toEqual(
        [],
      );
      expect(new Set(mismatches.map((m) => m.kind))).toEqual(
        new Set(['engine', 'missing-finding']),
      );
    },
  );

  it('main() scans with the default analyzer registry', { timeout: 60_000 }, async () => {
    // The other dry-run tests pass analyzers: [] so their results cannot depend on installed tools;
    // this one keeps main() wired to builtinAnalyzers(). The repository has no TypeScript,
    // JavaScript, Java, Kotlin, Swift, C#, HTML, CSS, PHP, Ruby or Go, so ESLint, sonarjs, PMD,
    // SpotBugs, detekt, swiftlint, roslyn, stylelint, htmlhint, phpstan, rubocop, staticcheck, govet,
    // gosec and qualor are skipped wherever it runs; Gitleaks is auto so a
    // missing binary is a skip, not exit 3; Trivy runs where its database is installed and finds no
    // lockfile (plan 2B), and its licence pass (6M) runs where Trivy is installed, after them.
    const repo = path.join(tmp(), 'repo');
    writeTree(repo, {
      'README.md': '# docs only\n',
      'qualor.yml': 'version: 1\nanalyzers:\n  gitleaks:\n    enabled: auto\n',
    });
    initRepo(repo);
    commitAll(repo, 'docs');
    const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
    const code = await main(
      ['scan', '--dry-run', '--output', 'out/r.json.gz', '--project-key', 'docs'],
      c.io,
    );
    expect(code, c.stderr()).toBe(0);
    const report = readReport(path.join(repo, 'out', 'r.json.gz'));
    expect(report.engines.map((e) => e.id)).toEqual([
      ...builtinAnalyzers().map((a) => a.id),
      'trivy-licenses',
    ]);
    expect(report.engines.map((e) => e.id)).toEqual(
      expect.arrayContaining(['stylelint', 'htmlhint', 'phpstan']),
    );
    const skipped = [
      'eslint',
      'sonarjs',
      'ruff',
      'pmd',
      'spotbugs',
      'detekt',
      'swiftlint',
      'stylelint',
      'htmlhint',
      'phpstan',
      'rubocop',
      'staticcheck',
      'govet',
      'gosec',
      'qualor',
    ];
    expect(report.engines.filter((e) => skipped.includes(e.id)).map((e) => e.status)).toEqual(
      skipped.map(() => 'skipped'),
    );
  });

  it(
    'keeps the mixed-secrets secret out of the report when Gitleaks SARIF comes in via --sarif',
    { timeout: 60_000 },
    async () => {
      const repo = fixtureRepo('mixed-secrets');
      const sample = readFileSync(
        path.join(
          FIXTURES_DIR,
          '..',
          'packages',
          'shared',
          'test',
          'sarif-samples',
          'gitleaks.sarif',
        ),
        'utf8',
      ).replaceAll('file:///fixture-root', pathToFileURL(repo).href);
      const out = tmp();
      writeTree(out, { 'gitleaks.sarif': sample });
      const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      const code = await runScan(
        scanFlags([
          '--dry-run',
          '--output',
          path.join(out, 'r.json.gz'),
          '--project-key',
          'fixtures/mixed-secrets',
          '--sarif',
          path.join(out, 'gitleaks.sarif'),
        ]),
        c.io,
        silentLogger,
        { analyzers: [] },
      );
      expect(code, c.stderr()).toBe(0);
      const bytes = readFileSync(path.join(out, 'r.json.gz'));
      expect(bytes.includes(SECRET)).toBe(false);
      const json = gunzipSync(bytes).toString('utf8');
      expect(json).not.toContain(SECRET);
      const report = reportSchema.parse(JSON.parse(json));
      expect(report.findings).toEqual([
        expect.objectContaining({
          engineId: 'ext-gitleaks',
          ruleId: 'generic-api-key',
          severity: 'blocker',
          location: expect.objectContaining({ path: 'src/config.ts', startLine: 2 }),
        }),
      ]);
    },
  );

  it(
    'writes the GitLab Code Quality and SAST reports from the redacted report, without the secret (scm.md §9)',
    { timeout: 60_000 },
    async () => {
      const repo = fixtureRepo('mixed-secrets');
      const sample = readFileSync(
        path.join(
          FIXTURES_DIR,
          '..',
          'packages',
          'shared',
          'test',
          'sarif-samples',
          'gitleaks.sarif',
        ),
        'utf8',
      ).replaceAll('file:///fixture-root', pathToFileURL(repo).href);
      const out = tmp();
      // A second, non-secret engine whose rule is named after the secret and whose message quotes
      // it: only the redaction keeps the secret out of the GitLab files.
      const lint = JSON.stringify({
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'team-lint',
                rules: [
                  {
                    id: 'config-literal',
                    name: `Config literal ${SECRET}`,
                    properties: { qualor: { quality: 'security' } },
                  },
                ],
              },
            },
            results: [
              {
                ruleId: 'config-literal',
                level: 'warning',
                message: { text: `the key ${SECRET} is inlined` },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'src/config.ts' },
                      region: { startLine: 4 },
                    },
                  },
                ],
              },
            ],
          },
        ],
      });
      writeTree(out, { 'gitleaks.sarif': sample, 'lint.sarif': lint });
      const scan = async (codeQuality: string, sast: string) => {
        const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
        const code = await runScan(
          scanFlags([
            '--dry-run',
            '--output',
            path.join(out, 'r.json.gz'),
            '--project-key',
            'fixtures/mixed-secrets',
            '--sarif',
            path.join(out, 'gitleaks.sarif'),
            '--sarif',
            path.join(out, 'lint.sarif'),
            '--gitlab-code-quality',
            codeQuality,
            '--gitlab-sast',
            sast,
          ]),
          c.io,
          silentLogger,
          { analyzers: [] },
        );
        expect(code, c.stderr()).toBe(0);
        const bytes = readFileSync(path.join(repo, codeQuality));
        expect(bytes.includes(SECRET)).toBe(false);
        expect(bytes.includes(REDACTED)).toBe(true);
        const sastBytes = readFileSync(path.join(repo, sast));
        expect(sastBytes.includes(SECRET)).toBe(false);
        expect(sastBytes.includes(REDACTED)).toBe(true);
        expect(gunzipSync(readFileSync(path.join(out, 'r.json.gz'))).includes(SECRET)).toBe(false);
        return { text: bytes.toString('utf8'), sastText: sastBytes.toString('utf8') };
      };
      // In the working directory, as the CI component writes them.
      const { text, sastText } = await scan('gl-code-quality-report.json', 'gl-sast-report.json');
      const sast = JSON.parse(sastText) as {
        scan: { status: string };
        vulnerabilities: { id: string; name: string; description: string; severity: string }[];
      };
      const validateSast = sastValidator();
      expect(validateSast(sast), JSON.stringify(validateSast.errors)).toBe(true);
      expect(sast.scan.status).toBe('success');
      expect(sast.vulnerabilities).toEqual([
        expect.objectContaining({
          severity: 'Critical',
          location: expect.objectContaining({ file: 'src/config.ts', start_line: 2 }),
        }),
        // The rule name held the secret, so the rule key stands in for it.
        expect.objectContaining({
          name: 'team-lint:config-literal',
          description: '` the key «redacted» is inlined `',
          severity: 'Medium',
          location: expect.objectContaining({ file: 'src/config.ts', start_line: 4 }),
        }),
      ]);
      const validateCodeQuality = codeQualityValidator();
      expect(
        validateCodeQuality(JSON.parse(text)),
        JSON.stringify(validateCodeQuality.errors),
      ).toBe(true);
      const report = readReport(path.join(out, 'r.json.gz'));
      const fingerprints = reportFingerprints(report.findings);
      const at = (engineId: string) => report.findings.findIndex((f) => f.engineId === engineId);
      expect(JSON.parse(text)).toEqual([
        {
          description: report.findings[at('ext-gitleaks')]?.message,
          check_name: 'ext-gitleaks:generic-api-key',
          fingerprint: fingerprints[at('ext-gitleaks')],
          severity: 'blocker',
          location: { path: 'src/config.ts', lines: { begin: 2 } },
        },
        {
          description: 'the key «redacted» is inlined',
          check_name: 'team-lint:config-literal',
          fingerprint: fingerprints[at('team-lint')],
          severity: 'major',
          location: { path: 'src/config.ts', lines: { begin: 4 } },
        },
      ]);
      // A second run of the same commit gives GitLab the same fingerprints.
      const again = await scan('again-cq.json', 'again-sast.json');
      expect(
        (JSON.parse(again.text) as { fingerprint: string }[]).map((e) => e.fingerprint),
      ).toEqual((JSON.parse(text) as { fingerprint: string }[]).map((e) => e.fingerprint));
      expect((JSON.parse(again.sastText) as typeof sast).vulnerabilities.map((v) => v.id)).toEqual(
        sast.vulnerabilities.map((v) => v.id),
      );
    },
  );

  it(
    'writes no Code Quality file and a failed SAST scan when an engine did not complete (ruling G6)',
    { timeout: 60_000 },
    async () => {
      const repo = fixtureRepo('ts-basic');
      const run = async (analyzers: Analyzer[]) => {
        const lines: string[] = [];
        const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
        rmSync(path.join(repo, 'cq.json'), { force: true });
        const code = await runScan(
          scanFlags([
            '--dry-run',
            '--output',
            'r.json.gz',
            '--project-key',
            'fixtures/ts-basic',
            '--gitlab-code-quality',
            'cq.json',
            '--gitlab-sast',
            'sast.json',
          ]),
          c.io,
          createLogger('info', (t) => lines.push(t)),
          { analyzers },
        );
        expect(code, c.stderr()).toBe(0);
        const sast = JSON.parse(readFileSync(path.join(repo, 'sast.json'), 'utf8')) as {
          scan: { status: string };
        };
        expect(sastValidator()(sast)).toBe(true);
        return {
          lines: lines.join(''),
          status: sast.scan.status,
          cq: existsSync(path.join(repo, 'cq.json')),
        };
      };
      // A tool that could not run: its findings are missing, not fixed.
      const missing = await run([
        {
          ...pmdAnalyzer,
          languages: [],
          prepare: () => Promise.resolve({ unavailable: 'PMD is not installed' }),
        },
      ]);
      expect(missing).toMatchObject({ status: 'failure', cq: false });
      expect(missing.lines).toContain(
        'warn: --gitlab-code-quality: not written, because not every analyzer completed (pmd)',
      );
      expect(missing.lines).toContain(
        'warn: --gitlab-sast: the scan is marked failed, because not every analyzer completed (pmd)',
      );
      // PMD with no Java file to analyse had nothing to do: that is complete.
      expect(await run([pmdAnalyzer])).toMatchObject({ status: 'success', cq: true });
      // A configuration skip (no ESLint configuration, no rulesets, no compiled classes...) did
      // what the configuration asked: complete.
      const configured = await run([
        {
          ...pmdAnalyzer,
          languages: [],
          prepare: () => Promise.resolve({ skip: 'no PMD rulesets configured' }),
        },
      ]);
      expect(configured).toMatchObject({ status: 'success', cq: true });
      expect(configured.lines).not.toContain('not every analyzer completed');
      // Disabled in qualor.yml: complete, whatever the tool would do.
      writeTree(repo, { 'qualor.yml': 'version: 1\nanalyzers:\n  pmd:\n    enabled: false\n' });
      expect(
        await run([
          {
            ...pmdAnalyzer,
            languages: [],
            prepare: () => Promise.resolve({ unavailable: 'PMD is not installed' }),
          },
        ]),
      ).toMatchObject({ status: 'success', cq: true });
    },
  );

  it(
    'warns and still finishes the scan when a GitLab file cannot be written after the scan',
    { timeout: 60_000 },
    async () => {
      const repo = fixtureRepo('ts-basic');
      const lines: string[] = [];
      const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      const code = await runScan(
        scanFlags([
          '--dry-run',
          '--output',
          'r.json.gz',
          '--project-key',
          'fixtures/ts-basic',
          '--gitlab-sast',
          'sast.json',
        ]),
        c.io,
        createLogger('info', (t) => lines.push(t)),
        {
          analyzers: [
            {
              ...pmdAnalyzer,
              languages: [],
              // Something in the job puts a directory where the file goes, after the first check.
              prepare: () => {
                mkdirSync(path.join(repo, 'sast.json'));
                return Promise.resolve({ skip: 'test' });
              },
            },
          ],
        },
      );
      expect(code, c.stderr()).toBe(0);
      expect(existsSync(path.join(repo, 'r.json.gz'))).toBe(true);
      expect(lines.join('')).toContain(
        'warn: --gitlab-sast sast.json: is a directory; the analysis goes on without it',
      );
    },
  );

  it('exits 2 before scanning when a GitLab report cannot be written', async () => {
    const repo = fixtureRepo('ts-basic');
    const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
    const scanned: string[] = [];
    const run = (file: string) =>
      runScan(
        scanFlags(['--dry-run', '--output', 'r.json.gz', '--gitlab-code-quality', file]),
        c.io,
        silentLogger,
        {
          analyzers: [
            {
              ...pmdAnalyzer,
              prepare: () => {
                scanned.push('pmd');
                return Promise.resolve({ kind: 'skip', reason: 'test' } as never);
              },
            },
          ],
        },
      );
    await expect(run('no/such/dir/cq.json')).rejects.toMatchObject({
      exitCode: 2,
      message: '--gitlab-code-quality no/such/dir/cq.json: its directory does not exist',
    });
    await expect(run('../cq.json')).rejects.toMatchObject({
      exitCode: 2,
      message: '--gitlab-code-quality ../cq.json: is outside the working directory',
    });
    await expect(
      runScan(
        scanFlags(['--dry-run', '--output', 'r.json.gz', '--gitlab-sast', 'src']),
        c.io,
        silentLogger,
        { analyzers: [] },
      ),
    ).rejects.toMatchObject({ exitCode: 2, message: '--gitlab-sast src: is a directory' });
    expect(scanned).toEqual([]);
  });

  it(
    'never writes QUALOR_TOKEN into the report, even through a double-interpolation trick in qualor.yml',
    { timeout: 60_000 },
    async () => {
      const TOKEN = 'qlr_pat_e2e_bypass_token_value';
      const repo = path.join(tmp(), 'repo');
      writeTree(repo, {
        'qualor.yml':
          'version: 1\n' +
          'project:\n' +
          '  key: acme/app\n' +
          '  version: "$${QUALOR_TOKEN}{QUALOR_TOKEN}"\n' +
          '  name: "x-${INDIRECT}"\n' +
          // No analyzer runs (Gitleaks is required by default and may not be installed here, and
          // trivy-iac is unavailable without the Trivy binary: both leave the scan incomplete), so
          // the scan is complete and both GitLab files are always written (ruling G6). sonarjs is
          // left on auto: without /opt/qualor/sonarjs it is skipped, not unavailable (fix round 1,
          // controller ruling 12), so it does not need disabling here either.
          'analyzers:\n' +
          ['eslint', 'pmd', 'spotbugs', 'semgrep', 'gitleaks', 'trivy-iac']
            .map((id) => `  ${id}:\n    enabled: false\n`)
            .join(''),
        'src/a.ts': 'export const a = 1;\n',
        [`src/${TOKEN}.ts`]: 'export const b = 2;\n',
      });
      initRepo(repo);
      commitAll(repo, 'init');
      const c = captureIO({
        cwd: repo,
        env: { ...SCAN_TEST_ENV, QUALOR_TOKEN: TOKEN, INDIRECT: '${QUALOR_TOKEN}' },
      });
      const code = await main(
        [
          'scan',
          '--dry-run',
          '--output',
          'r.json.gz',
          '--gitlab-code-quality',
          'cq.json',
          '--gitlab-sast',
          'sast.json',
        ],
        c.io,
      );
      expect(code, c.stderr()).toBe(0);
      const json = gunzipSync(readFileSync(path.join(repo, 'r.json.gz'))).toString('utf8');
      expect(json).not.toContain(TOKEN);
      for (const file of ['cq.json', 'sast.json']) {
        expect(readFileSync(path.join(repo, file)).includes(TOKEN)).toBe(false);
      }
      const report = reportSchema.parse(JSON.parse(json));
      expect(report.project.version).toBe('${QUALOR_TOKEN}');
      expect(report.files.map((f) => f.path)).toContain('src/«redacted».ts');
      expect(c.stderr()).not.toContain(TOKEN);
    },
  );

  it(
    'rejects a bad --sarif file with exit 2 before running git or asking the server anything',
    { timeout: 60_000 },
    async () => {
      const repo = path.join(tmp(), 'repo');
      writeTree(repo, { 'src/a.ts': 'export const a = 1;\n', 'bad.sarif': 'not json' });
      const calls: string[] = [];
      const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      const run = (sarif: string) =>
        runScan(
          {
            sarif: [sarif],
            coverage: [],
            wait: true,
            dryRun: true,
            output: 'r.json.gz',
            projectKey: 'acme/a',
          },
          c.io,
          createLogger('error', c.io.stderr),
          {
            git: (args) => {
              calls.push(`git ${args.join(' ')}`);
              return Promise.resolve({ code: 1, stdout: '', stderr: 'unexpected' });
            },
            baselineClient: {
              fetchBaseline: () => {
                calls.push('baseline');
                return Promise.resolve({ revision: null, warnings: [] });
              },
            },
          },
        ).catch((err: unknown) => err);
      for (const sarif of ['missing.sarif', 'bad.sarif']) {
        const err = await run(sarif);
        expect(err, sarif).toMatchObject({ exitCode: 2 });
        expect((err as Error).message, sarif).toContain(sarif);
      }
      expect(calls).toEqual([]);
    },
  );

  it(
    'warns when the token would go to a server.url that only qualor.yml set',
    { timeout: 60_000 },
    async () => {
      const repo = path.join(tmp(), 'repo');
      writeTree(repo, {
        'qualor.yml': 'version: 1\nserver:\n  url: https://repo-chosen.invalid\n',
        'src/a.ts': 'export const a = 1;\n',
      });
      initRepo(repo);
      commitAll(repo, 'init');
      const scan = async (env: Record<string, string>) => {
        const c = captureIO({ cwd: repo, env: { ...SCAN_TEST_ENV, ...env } });
        const code = await runScan(
          {
            sarif: [],
            coverage: [],
            wait: true,
            dryRun: true,
            output: 'r.json.gz',
            projectKey: 'acme/a',
          },
          c.io,
          createLogger('warn', c.io.stderr),
          { baselineClient: null, analyzers: [] },
        );
        expect(code).toBe(0);
        return c.stderr();
      };
      expect(await scan({ QUALOR_TOKEN: 'qlr_x' })).toContain('or pass --server-url');
      expect(await scan({ QUALOR_TOKEN: 'qlr_x', QUALOR_URL: 'https://ci.invalid' })).not.toContain(
        'or pass --server-url',
      );
      expect(await scan({})).not.toContain('or pass --server-url');
    },
  );

  it(
    'sends the token only to a URL from --server-url or QUALOR_URL, never to one only qualor.yml names',
    { timeout: 60_000 },
    async () => {
      const server = await serve((_req, res) => json(res, 200, { revision: null, warnings: [] }));
      const repo = path.join(tmp(), 'repo');
      writeTree(repo, {
        'qualor.yml': `version: 1\nserver:\n  url: ${server.url}\nscm:\n  mainBranch: main\n`,
        'src/a.ts': 'export const a = 1;\n',
      });
      initRepo(repo);
      commitAll(repo, 'init');
      const TOKEN = 'qlr_prj_q_b9_token_value';
      const scan = async (argv: string[], env: Record<string, string> = {}) => {
        const c = captureIO({ cwd: repo, env: { ...SCAN_TEST_ENV, QUALOR_TOKEN: TOKEN, ...env } });
        const log = createLogger('warn', c.io.stderr);
        const code = await runScan(scanFlags([...argv, '--project-key', 'acme/a']), c.io, log, {
          analyzers: [],
        }).catch((err: unknown) => {
          if (!(err instanceof CliError)) throw err;
          log.error(err.message);
          return err.exitCode;
        });
        expect(c.stderr()).not.toContain(TOKEN);
        return { code, stderr: c.stderr() };
      };
      // Upload to a repo-chosen URL: exit 2 before any request.
      const upload = await scan([]);
      expect(upload.code).toBe(2);
      expect(upload.stderr).toContain('or pass --server-url');
      // --dry-run: a warning, and still no request.
      const dry = await scan(['--dry-run', '--output', 'r.json.gz']);
      expect(dry.code).toBe(0);
      expect(dry.stderr).toContain('or pass --server-url');
      expect(readReport(path.join(repo, 'r.json.gz')).warnings).toContainEqual(
        expect.objectContaining({ code: 'BASELINE_SERVER_NOT_CONFIGURED' }),
      );
      expect(server.requests).toHaveLength(0);
      // The same URL from the command line or from QUALOR_URL receives the token.
      const flag = await scan(['--dry-run', '--output', 'r.json.gz', '--server-url', server.url]);
      expect([flag.code, flag.stderr]).toEqual([0, '']);
      const env = await scan(['--dry-run', '--output', 'r.json.gz'], { QUALOR_URL: server.url });
      expect([env.code, env.stderr]).toEqual([0, '']);
      // Each scan asks for the server version and the baseline.
      expect(server.requests.map((r) => r.headers.authorization)).toEqual(
        Array.from({ length: 4 }, () => `Bearer ${TOKEN}`),
      );
      expect(readReport(path.join(repo, 'r.json.gz')).scm.baseline.status).toBe('first_analysis');
    },
  );

  it(
    'refuses an upload with a server.caFile only qualor.yml names, and ignores it under --dry-run (V8)',
    { timeout: 60_000 },
    async () => {
      const server = await serve((_req, res) => json(res, 200, { revision: null, warnings: [] }));
      const repo = path.join(tmp(), 'repo');
      writeTree(repo, {
        'qualor.yml':
          'version: 1\nserver:\n  caFile: certs/repo-ca.pem\nscm:\n  mainBranch: main\n',
        'src/a.ts': 'export const a = 1;\n',
      });
      initRepo(repo);
      commitAll(repo, 'init');
      const scan = async (argv: string[]) => {
        const c = captureIO({
          cwd: repo,
          env: { ...SCAN_TEST_ENV, QUALOR_TOKEN: 'qlr_prj_v8', QUALOR_URL: server.url },
        });
        const log = createLogger('warn', c.io.stderr);
        const code = await runScan(scanFlags([...argv, '--project-key', 'acme/a']), c.io, log, {
          analyzers: [],
        }).catch((err: unknown) => {
          if (!(err instanceof CliError)) throw err;
          log.error(err.message);
          return err.exitCode;
        });
        return { code, stderr: c.stderr() };
      };
      const upload = await scan([]);
      expect(upload.code).toBe(2);
      expect(upload.stderr).toContain('QUALOR_CA_FILE');
      expect(server.requests).toHaveLength(0);
      // --dry-run: a warning, the file is never read (it does not exist), the request still goes out.
      const dry = await scan(['--dry-run', '--output', 'r.json.gz']);
      expect(dry.code).toBe(0);
      expect(dry.stderr).toContain('QUALOR_CA_FILE');
      // The server version (its answer is no version: only a debug line), then the baseline.
      expect(server.requests).toHaveLength(2);
      expect(readReport(path.join(repo, 'r.json.gz')).scm.baseline.status).toBe('first_analysis');
    },
  );

  it(
    'exits 4 on 404 PROJECT_NOT_FOUND under --dry-run and never calls POST /api/v0/projects/ensure',
    { timeout: 60_000 },
    async () => {
      const server = await serve((req, res) => {
        const u = new URL(req.url ?? '/', 'http://x');
        if (u.pathname === '/api/v0/system/version') json(res, 200, { version: VERSION });
        else if (u.pathname === '/api/v0/projects/new-code-baseline') {
          problem(res, 404, 'PROJECT_NOT_FOUND');
        } else {
          problem(res, 404, 'NOT_FOUND');
        }
      });
      const repo = path.join(tmp(), 'repo');
      writeTree(repo, { 'qualor.yml': 'version: 1\n', 'src/a.ts': 'export const a = 1;\n' });
      initRepo(repo);
      commitAll(repo, 'init');
      const c = captureIO({
        cwd: repo,
        env: { ...SCAN_TEST_ENV, QUALOR_URL: server.url, QUALOR_TOKEN: 'qlr_prj_dry' },
      });
      const log = createLogger('info', c.io.stderr);
      const code = await runScan(
        scanFlags(['--dry-run', '--output', 'r.json.gz', '--project-key', 'acme/a']),
        c.io,
        log,
        { analyzers: [] },
      ).catch((err: unknown) => {
        if (!(err instanceof CliError)) throw err;
        log.error(err.message);
        return err.exitCode;
      });
      expect(code).toBe(4);
      expect(c.stderr()).toContain('project acme/a does not exist on the server');
      expect(
        server.requests.map((r) => `${r.method} ${new URL(r.url ?? '/', 'http://x').pathname}`),
      ).toEqual(['GET /api/v0/system/version', 'GET /api/v0/projects/new-code-baseline']);
    },
  );

  it(
    'writes the report and exits 3 when a required analyzer cannot run',
    { timeout: 60_000 },
    async () => {
      const repo = path.join(tmp(), 'repo');
      writeTree(repo, {
        'qualor.yml': 'version: 1\nanalyzers:\n  pmd:\n    enabled: true\n',
        'src/A.java': 'class A {}\n',
      });
      initRepo(repo);
      commitAll(repo, 'init');
      const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      const code = await runScan(
        {
          sarif: [],
          coverage: [],
          wait: true,
          dryRun: true,
          output: 'r.json.gz',
          projectKey: 'acme/a',
        },
        c.io,
        createLogger('error', c.io.stderr),
        {
          analyzers: [
            {
              id: 'pmd',
              languages: ['java'],
              prepare: () => Promise.resolve({ skip: 'pmd binary not found' }),
            },
          ],
        },
      );
      expect(code).toBe(3);
      expect(readReport(path.join(repo, 'r.json.gz')).engines).toEqual([
        expect.objectContaining({ id: 'pmd', status: 'failed', reason: 'pmd binary not found' }),
      ]);
      expect(c.stderr()).toContain('required analyzers failed: pmd');
    },
  );

  it(
    'exits 2 before scanning when a PMD ruleset references a URL (ruling V4), unless PMD is disabled',
    { timeout: 60_000 },
    async () => {
      const repo = path.join(tmp(), 'repo');
      const ruleset =
        '<?xml version="1.0"?>\n<ruleset name="r" xmlns="http://pmd.sourceforge.net/ruleset/2.0.0">\n' +
        '  <description>r</description>\n  <rule ref="http://127.0.0.1:8123/remote.xml"/>\n</ruleset>\n';
      writeTree(repo, {
        'qualor.yml': 'version: 1\nanalyzers:\n  pmd:\n    rulesets: [config/r.xml]\n',
        'config/r.xml': ruleset,
        'src/A.java': 'class A {}\n',
      });
      initRepo(repo);
      commitAll(repo, 'init');
      const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      expect(
        await main(['scan', '--dry-run', '--output', 'r.json.gz', '--project-key', 'a/b'], c.io),
      ).toBe(2);
      expect(c.stderr()).toContain(
        'analyzers.pmd: ruleset config/r.xml: rule ref "http://127.0.0.1:8123/remote.xml" is a URL',
      );
      writeTree(repo, {
        'qualor.yml':
          'version: 1\nanalyzers:\n  pmd:\n    enabled: false\n    rulesets: [config/r.xml]\n',
      });
      const off = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      const code = await runScan(
        scanFlags(['--dry-run', '--output', 'r.json.gz', '--project-key', 'a/b']),
        off.io,
        silentLogger,
        { analyzers: [pmdAnalyzer] },
      );
      expect(code, off.stderr()).toBe(0);
    },
  );

  it(
    'exits 2 without a server (unless --dry-run), without a project key and for a bad --output',
    { timeout: 60_000 },
    async () => {
      const repo = fixtureRepo('ts-basic');
      const noServer = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      expect(await main(['scan'], noServer.io)).toBe(2);
      expect(noServer.stderr()).toContain('QUALOR_URL');
      const noKey = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      expect(await main(['scan', '--dry-run', '--output', 'r.gz'], noKey.io)).toBe(2);
      expect(noKey.stderr()).toContain('no project key');
      const badOutput = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      expect(
        await main(['scan', '--dry-run', '--output', 'src', '--project-key', 'a/b'], badOutput.io),
      ).toBe(2);
      expect(badOutput.stderr()).toContain('cannot write the report');
    },
  );
});

describe('qualor scan .trivyignore ids and tags (versions)', () => {
  async function dryRun(
    repo: string,
    extra: string[] = [],
    deps: { analyzers: Analyzer[] } = { analyzers: [] },
  ) {
    const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
    const code = await runScan(
      scanFlags([
        '--dry-run',
        '--output',
        'out/report.json.gz',
        '--project-key',
        'fixtures/ts-basic',
        ...extra,
      ]),
      c.io,
      silentLogger,
      deps,
    );
    expect(code, c.stderr()).toBe(0);
    return readReport(path.join(repo, 'out', 'report.json.gz'));
  }

  it('reports the ids of the root .trivyignore', async () => {
    const repo = fixtureRepo('ts-basic');
    writeFileSync(path.join(repo, '.trivyignore'), '# note\nCVE-2026-1 exp:2026-12-31\nGHSA-x\n');
    const report = await dryRun(repo);
    expect(report.dependencyIgnores).toEqual([
      { id: 'CVE-2026-1', expiresAt: '2026-12-31' },
      { id: 'GHSA-x' },
    ]);
  });

  it('omits dependencyIgnores without a .trivyignore or with trivy disabled', async () => {
    const repo = fixtureRepo('ts-basic');
    expect((await dryRun(repo)).dependencyIgnores).toBeUndefined();
    writeFileSync(path.join(repo, '.trivyignore'), 'CVE-1\n');
    writeFileSync(
      path.join(repo, 'qualor.yml'),
      'version: 1\nanalyzers:\n  trivy:\n    enabled: false\n',
    );
    expect((await dryRun(repo)).dependencyIgnores).toBeUndefined();
  });

  it('warns TRIVYIGNORE_TRUNCATED past 10 000 ids', async () => {
    const repo = fixtureRepo('ts-basic');
    writeFileSync(
      path.join(repo, '.trivyignore'),
      Array.from({ length: 10_001 }, (_, i) => `CVE-${i}`).join('\n'),
    );
    const report = await dryRun(repo);
    expect(report.dependencyIgnores).toHaveLength(10_000);
    expect(report.warnings.map((w) => w.code)).toContain('TRIVYIGNORE_TRUNCATED');
  });

  it('records --tag as scm.tag with a null branch, and null otherwise', async () => {
    const repo = fixtureRepo('ts-basic');
    expect((await dryRun(repo, ['--tag', 'v1.2.0'])).scm).toMatchObject({
      tag: 'v1.2.0',
      branch: null,
    });
    expect((await dryRun(repo)).scm).toMatchObject({ tag: null, branch: 'main' });
  });
});

describe('qualor scan on a tag: version mode', () => {
  /** An analyzer that must never run in version mode. */
  const forbidden: Analyzer = {
    id: 'pmd',
    languages: [],
    prepare: () => {
      throw new Error('an analyzer ran in version mode');
    },
  };
  const inventory = {
    SchemaVersion: 2,
    Trivy: { Version: '0.74.0' },
    Results: [
      {
        Target: 'web/package-lock.json',
        Class: 'lang-pkgs',
        Type: 'npm',
        Packages: [{ Name: 'minimist', Version: '1.2.5', Relationship: 'direct' }],
      },
    ],
  };
  const licensePass = {
    resolveBinary: () => '/opt/qualor/bin/trivy',
    runProcess: (spec: ProcessSpec): Promise<ProcessResult> => {
      const out = spec.args[spec.args.indexOf('--output') + 1];
      if (out !== undefined) writeFileSync(out, JSON.stringify(inventory));
      return Promise.resolve({
        exitCode: 0,
        timedOut: false,
        durationMs: 1,
        stdout: '',
        stderr: '',
      });
    },
  };

  async function tagScan(
    repo: string,
    extra: string[] = [],
    o: { env?: Record<string, string>; licensePass?: typeof licensePass } = {},
  ) {
    const c = captureIO({ cwd: repo, env: { ...SCAN_TEST_ENV, ...o.env } });
    const code = await runScan(
      scanFlags([
        '--dry-run',
        '--output',
        'out/report.json.gz',
        '--project-key',
        'fixtures/deps-vulnerable',
        '--tag',
        'v1.2.0',
        ...extra,
      ]),
      c.io,
      silentLogger,
      { analyzers: [forbidden], licensePass: o.licensePass ?? licensePass },
    );
    return {
      code,
      stderr: c.stderr(),
      report: () => readReport(path.join(repo, 'out/report.json.gz')),
    };
  }

  it('leaves a QUALOR_TRIVY_CACHE_DIR inside the repository out of the inventory and the licence pass (D13-1, D13-5)', async () => {
    const repo = fixtureRepo('deps-vulnerable');
    const planted = 'ci-cache/trivy/package-lock.json';
    writeTree(repo, { [planted]: '{"lockfileVersion":3,"packages":{}}\n' });
    const seen: string[][] = [];
    const run = await tagScan(repo, [], {
      env: { QUALOR_TRIVY_CACHE_DIR: path.join(repo, 'ci-cache', 'trivy') },
      licensePass: {
        ...licensePass,
        // Trivy as if it had read the planted lockfile too.
        runProcess: async (spec: ProcessSpec) => {
          seen.push([...spec.args]);
          const result = await licensePass.runProcess(spec);
          const out = spec.args[spec.args.indexOf('--output') + 1] ?? '';
          const results = [...inventory.Results, { ...inventory.Results[0], Target: planted }];
          writeFileSync(out, JSON.stringify({ ...inventory, Results: results }));
          return result;
        },
      },
    });
    expect(run.code, run.stderr).toBe(0);
    expect(run.report().dependencies?.map((d) => d.path)).toEqual(['web/package-lock.json']);
    expect(seen).toHaveLength(1);
    const args = seen[0] ?? [];
    expect(args).toContain('ci-cache/trivy');
    expect(args[args.indexOf('ci-cache/trivy') - 1]).toBe('--skip-dirs');
  });

  it('reports the inventory and .trivyignore ids only, even with licenses: false', async () => {
    const repo = fixtureRepo('deps-vulnerable');
    writeFileSync(path.join(repo, '.trivyignore'), 'CVE-2026-1\n');
    writeFileSync(
      path.join(repo, 'qualor.yml'),
      'version: 1\nproject:\n  version: 1.2.0\nanalyzers:\n  trivy:\n    licenses: false\n',
    );
    const run = await tagScan(repo);
    expect(run.code, run.stderr).toBe(0);
    const report = run.report();
    expect(report.scm).toMatchObject({ tag: 'v1.2.0', branch: null, mergeRequest: null });
    expect(report.files).toEqual([]);
    expect(report.findings).toEqual([]);
    expect(report.duplications).toEqual([]);
    expect(report.dependencies).toMatchObject([{ name: 'minimist', version: '1.2.5' }]);
    expect(report.dependencyIgnores).toEqual([{ id: 'CVE-2026-1' }]);
    expect(report.project.version).toBe('1.2.0');
  });

  it('warns LICENSE_SCAN_FAILED when Trivy is not installed', async () => {
    const repo = fixtureRepo('deps-vulnerable');
    const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
    const code = await runScan(
      scanFlags(['--dry-run', '--output', 'o.gz', '--project-key', 'k', '--tag', 'v1']),
      c.io,
      silentLogger,
      { analyzers: [forbidden], licensePass: { resolveBinary: () => null } },
    );
    expect(code, c.stderr()).toBe(0);
    const report = readReport(path.join(repo, 'o.gz'));
    expect(report.dependencies).toBeUndefined();
    expect(report.warnings.map((w) => w.code)).toContain('LICENSE_SCAN_FAILED');
  });

  it('is a usage error with analyzers.trivy.enabled: false', async () => {
    const repo = fixtureRepo('deps-vulnerable');
    writeFileSync(
      path.join(repo, 'qualor.yml'),
      'version: 1\nanalyzers:\n  trivy:\n    enabled: false\n',
    );
    await expect(tagScan(repo)).rejects.toMatchObject({
      exitCode: 2,
      message: expect.stringContaining(
        'A tag scan records the dependency list and needs Trivy (analyzers.trivy.enabled)',
      ) as string,
    });
  });

  it('still runs the trivy analyzer config guard', async () => {
    const repo = fixtureRepo('deps-vulnerable');
    mkdirSync(path.join(repo, '.trivyignore'));
    const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
    await expect(
      runScan(
        scanFlags(['--dry-run', '--output', 'o.gz', '--project-key', 'k', '--tag', 'v1']),
        c.io,
        silentLogger,
        { analyzers: builtinAnalyzers(), licensePass },
      ),
    ).rejects.toMatchObject({ exitCode: 2 });
  });

  it('does not read --sarif or --coverage files and says so', async () => {
    const repo = fixtureRepo('deps-vulnerable');
    const run = await tagScan(repo, ['--sarif', 'missing.sarif', '--coverage', 'missing.xml']);
    expect(run.code, run.stderr).toBe(0);
    expect(run.report().warnings.map((w) => w.code)).toContain('TAG_SCAN_IGNORES_INPUTS');
  });

  it('takes the tag of a CI tag pipeline, and rejects an invalid one with a usage error', async () => {
    const repo = fixtureRepo('deps-vulnerable');
    const flags = scanFlags(['--dry-run', '--output', 'o.gz', '--project-key', 'k']);
    const deps = { analyzers: [forbidden], licensePass };
    const ok = captureIO({
      cwd: repo,
      env: { ...SCAN_TEST_ENV, GITLAB_CI: 'true', CI_COMMIT_TAG: 'v2.0.0' },
    });
    expect(await runScan(flags, ok.io, silentLogger, deps)).toBe(0);
    expect(readReport(path.join(repo, 'o.gz')).scm.tag).toBe('v2.0.0');
    const bad = captureIO({
      cwd: repo,
      env: { ...SCAN_TEST_ENV, GITLAB_CI: 'true', CI_COMMIT_TAG: 'bad..tag' },
    });
    await expect(runScan(flags, bad.io, silentLogger, deps)).rejects.toMatchObject({
      exitCode: 2,
    });
  });
});

describe('qualor scan --gitlab-dependency-scanning (scm.md §9, plan 2B)', () => {
  /** Trivy as the runner sees it: a process writing its recorded JSON, converted like the adapter. */
  const recordedTrivy = (tool: string, edit: (sarif: unknown) => unknown = (x) => x): Analyzer => ({
    id: 'trivy',
    languages: [],
    prepare: (ctx) => {
      const out = path.join(ctx.workDir, 'trivy.json');
      return Promise.resolve({
        run: {
          command: process.execPath,
          args: [tool, out],
          cwd: ctx.root,
          sarifPath: out,
          okExitCodes: [0],
          database: { name: 'trivy-db', updatedAt: '2026-09-25T06:36:11.019457553Z' },
          transform: (output) => edit(trivyJsonToSarif(output, ctx.root)),
        },
      });
    },
  });

  it(
    'writes the three GitLab files: the vulnerable dependencies in Dependency Scanning, not in SAST',
    { timeout: 60_000 },
    async () => {
      const repo = fixtureRepo('deps-vulnerable');
      const tool = path.join(tmp(), 'trivy.mjs');
      writeTree(path.dirname(tool), {
        'trivy.mjs': `import { copyFileSync } from 'node:fs';\ncopyFileSync(${JSON.stringify(
          path.join(ANALYZER_OUTPUT_DIR, 'trivy-deps-vulnerable.json'),
        )}, process.argv[2]);\n`,
      });
      const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      const code = await runScan(
        scanFlags([
          '--dry-run',
          '--output',
          'r.json.gz',
          '--project-key',
          'fixtures/deps-vulnerable',
          '--gitlab-code-quality',
          'gl-code-quality-report.json',
          '--gitlab-sast',
          'gl-sast-report.json',
          '--gitlab-dependency-scanning',
          'gl-dependency-scanning-report.json',
        ]),
        c.io,
        silentLogger,
        { analyzers: [recordedTrivy(tool)], licensePass: { resolveBinary: () => null } },
      );
      expect(code, c.stderr()).toBe(0);
      const read = (file: string) =>
        JSON.parse(readFileSync(path.join(repo, file), 'utf8')) as unknown;
      const ds = read('gl-dependency-scanning-report.json') as {
        scan: { status: string };
        vulnerabilities: { name: string; location: unknown }[];
      };
      const validate = dependencyScanningValidator();
      expect(validate(ds), JSON.stringify(validate.errors)).toBe(true);
      expect(ds.scan.status).toBe('success');
      expect(ds.vulnerabilities.map((v) => [v.name, v.location])).toEqual([
        [
          'CVE-2015-7501',
          {
            file: 'java/gradle.lockfile',
            dependency: {
              package: { name: 'commons-collections:commons-collections' },
              version: '3.2.1',
            },
          },
        ],
        [
          'CVE-2021-44906',
          {
            file: 'tools/pnpm-lock.yaml',
            dependency: { package: { name: 'minimist' }, version: '1.2.5', direct: true },
          },
        ],
        [
          'CVE-2021-44906',
          {
            file: 'web/package-lock.json',
            dependency: { package: { name: 'minimist' }, version: '1.2.5', direct: true },
          },
        ],
        [
          'CVE-2015-6420',
          {
            file: 'java/gradle.lockfile',
            dependency: {
              package: { name: 'commons-collections:commons-collections' },
              version: '3.2.1',
            },
          },
        ],
      ]);
      expect(
        (read('gl-sast-report.json') as { vulnerabilities: unknown[] }).vulnerabilities,
      ).toEqual([]);
      const cq = read('gl-code-quality-report.json');
      expect(codeQualityValidator()(cq)).toBe(true);
      expect(cq).toHaveLength(4);
      const report = readReport(path.join(repo, 'r.json.gz'));
      expect(report.engines).toEqual([
        expect.objectContaining({
          id: 'trivy',
          status: 'ok',
          version: '0.74.0',
          database: { name: 'trivy-db', updatedAt: '2026-09-25T06:36:11.019457553Z' },
        }),
        expect.objectContaining({ id: 'trivy-licenses', status: 'skipped' }),
      ]);
      expect(report.dependencies).toBeUndefined();
    },
  );

  it(
    'warns when a finding without its package makes the Dependency Scanning scan a failure',
    { timeout: 60_000 },
    async () => {
      const repo = fixtureRepo('deps-vulnerable');
      const tool = path.join(tmp(), 'trivy.mjs');
      writeTree(path.dirname(tool), {
        'trivy.mjs': `import { copyFileSync } from 'node:fs';
copyFileSync(${JSON.stringify(
          path.join(ANALYZER_OUTPUT_DIR, 'trivy-deps-vulnerable.json'),
        )}, process.argv[2]);
`,
      });
      // The first result loses its package, as when a finding's properties were dropped.
      const drop = (sarif: unknown) => {
        const run = (sarif as { runs: { results: { properties?: Record<string, unknown> }[] }[] })
          .runs[0]!;
        delete run.results[0]!.properties!['dependency'];
        return sarif;
      };
      const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      const code = await runScan(
        scanFlags([
          '--dry-run',
          '--output',
          'r.json.gz',
          '--project-key',
          'fixtures/deps-vulnerable',
          '--gitlab-dependency-scanning',
          'gl-dependency-scanning-report.json',
        ]),
        c.io,
        createLogger('warn', c.io.stderr),
        { analyzers: [recordedTrivy(tool, drop)], licensePass: { resolveBinary: () => null } },
      );
      expect(code, c.stderr()).toBe(0);
      const ds = JSON.parse(
        readFileSync(path.join(repo, 'gl-dependency-scanning-report.json'), 'utf8'),
      ) as { scan: { status: string }; vulnerabilities: unknown[] };
      expect(ds.scan.status).toBe('failure');
      expect(ds.vulnerabilities).toHaveLength(3);
      expect(c.stderr()).toContain(
        '--gitlab-dependency-scanning: the scan is marked failed, because 1 dependency finding(s) have no package: GitLab would take them as fixed',
      );
    },
  );

  /** The vulnerability pass's recorded output, copied by a fake trivy (as in the tests above). */
  const recordedTool = () => {
    const tool = path.join(tmp(), 'trivy.mjs');
    writeTree(path.dirname(tool), {
      'trivy.mjs': `import { copyFileSync } from 'node:fs';
copyFileSync(${JSON.stringify(
        path.join(ANALYZER_OUTPUT_DIR, 'trivy-deps-vulnerable.json'),
      )}, process.argv[2]);
`,
    });
    return tool;
  };
  /** The licence pass's process, faked: writes `output` (if any) to --output and returns `r`. */
  const licenceProcess =
    (output: unknown, r: Partial<ProcessResult> = {}) =>
    (spec: ProcessSpec): Promise<ProcessResult> => {
      const out = spec.args[spec.args.indexOf('--output') + 1];
      if (output !== undefined && out !== undefined) writeFileSync(out, JSON.stringify(output));
      return Promise.resolve({
        exitCode: 0,
        timedOut: false,
        durationMs: 1,
        stdout: '',
        stderr: '',
        ...r,
      });
    };
  const gitlabFlags = [
    '--dry-run',
    '--output',
    'r.json.gz',
    '--project-key',
    'fixtures/deps-vulnerable',
    '--gitlab-code-quality',
    'gl-code-quality-report.json',
    '--gitlab-dependency-scanning',
    'gl-dependency-scanning-report.json',
  ];

  it(
    'keeps the vulnerability findings when the licence pass times out (Review Focus 3)',
    { timeout: 60_000 },
    async () => {
      const repo = fixtureRepo('deps-vulnerable');
      const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      const code = await runScan(scanFlags(gitlabFlags), c.io, silentLogger, {
        analyzers: [recordedTrivy(recordedTool())],
        licensePass: {
          resolveBinary: () => '/opt/qualor/bin/trivy',
          runProcess: licenceProcess(undefined, { exitCode: null, timedOut: true }),
        },
      });
      expect(code, c.stderr()).toBe(0);
      const report = readReport(path.join(repo, 'r.json.gz'));
      expect(report.findings.map((f) => `${f.engineId}:${f.ruleId}`).sort()).toEqual([
        'trivy:CVE-2015-6420',
        'trivy:CVE-2015-7501',
        'trivy:CVE-2021-44906',
        'trivy:CVE-2021-44906',
      ]);
      expect(report.engines.map((e) => [e.id, e.status])).toEqual([
        ['trivy', 'ok'],
        ['trivy-licenses', 'timeout'],
      ]);
      expect(report.warnings.filter((w) => w.code.startsWith('LICENSE_'))).toEqual([
        {
          code: 'LICENSE_SCAN_TIMEOUT',
          message: expect.stringContaining('300 s') as string,
          count: 1,
        },
      ]);
      expect(report.dependencies).toBeUndefined();
      // GitLab's files carry no licence data: the pass's timeout leaves them complete.
      const ds = JSON.parse(
        readFileSync(path.join(repo, 'gl-dependency-scanning-report.json'), 'utf8'),
      ) as { scan: { status: string }; vulnerabilities: unknown[] };
      expect(ds.scan.status).toBe('success');
      expect(ds.vulnerabilities).toHaveLength(4);
      expect(existsSync(path.join(repo, 'gl-code-quality-report.json'))).toBe(true);
    },
  );

  it(
    'reports the inventory of lockfiles that are files of the report, after the vulnerability pass',
    { timeout: 60_000 },
    async () => {
      const repo = fixtureRepo('deps-vulnerable');
      // Task 11 C1: a gitignored in-repository Go module cache and a built-in-excluded folder hold
      // lockfiles Trivy reads, but the scan does not analyse them.
      const cached = '.go/pkg/mod/github.com/bytedance/sonic@v1.9.1/go.mod';
      writeTree(repo, {
        '.gitignore': '.go/\n',
        [cached]: 'module github.com/bytedance/sonic\n\nrequire example.com/b v1.0.0\n',
        'web/testdata/package-lock.json': '{}\n',
      });
      const output = {
        SchemaVersion: 2,
        Trivy: { Version: '0.74.0' },
        Results: [
          {
            Target: 'web/package-lock.json',
            Class: 'lang-pkgs',
            Type: 'npm',
            Packages: [
              {
                Name: 'minimist',
                Version: '1.2.5',
                Licenses: ['MIT'],
                Relationship: 'direct',
                Locations: [{ StartLine: 14, EndLine: 19 }],
              },
            ],
          },
          { Target: 'web/package-lock.json', Class: 'license', Licenses: [] },
          {
            Target: 'tools/pnpm-lock.yaml',
            Class: 'lang-pkgs',
            Type: 'pnpm',
            Packages: [{ Name: 'minimist', Version: '1.2.5', Relationship: 'direct' }],
          },
          {
            Target: cached,
            Class: 'lang-pkgs',
            Type: 'gomod',
            Packages: [{ Name: 'example.com/b', Version: 'v1.0.0', Licenses: ['GPL-3.0'] }],
          },
          {
            Target: 'web/testdata/package-lock.json',
            Class: 'lang-pkgs',
            Type: 'npm',
            Packages: [{ Name: 'left-pad', Version: '1.3.0' }],
          },
        ],
      };
      const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      const code = await runScan(scanFlags(gitlabFlags), c.io, silentLogger, {
        analyzers: [recordedTrivy(recordedTool())],
        licensePass: {
          resolveBinary: () => '/opt/qualor/bin/trivy',
          runProcess: licenceProcess(output),
        },
      });
      expect(code, c.stderr()).toBe(0);
      const report = readReport(path.join(repo, 'r.json.gz'));
      expect(report.engines.map((e) => [e.id, e.status, e.version])).toEqual([
        ['trivy', 'ok', '0.74.0'],
        ['trivy-licenses', 'ok', '0.74.0'],
      ]);
      expect(report.findings).toHaveLength(4);
      expect(report.dependencies).toEqual([
        {
          ecosystem: 'pnpm',
          path: 'tools/pnpm-lock.yaml',
          line: 17,
          name: 'minimist',
          version: '1.2.5',
          licenses: [],
          direct: true,
        },
        {
          ecosystem: 'npm',
          path: 'web/package-lock.json',
          line: 15,
          name: 'minimist',
          version: '1.2.5',
          licenses: ['MIT'],
          direct: true,
        },
      ]);
      // New-code classification of a licence finding needs its lockfile among the files.
      const files = new Set(report.files.map((f) => f.path));
      for (const d of report.dependencies ?? []) expect(files, d.path).toContain(d.path);
      // The gitignored module cache counts; web/testdata/ is a built-in exclude, left out silently.
      expect(report.warnings.filter((w) => w.code === 'DEPENDENCIES_OUT_OF_SCOPE')).toEqual([
        {
          code: 'DEPENDENCIES_OUT_OF_SCOPE',
          message: expect.stringContaining('1 dependencies from 1 lockfiles') as string,
          count: 1,
        },
      ]);
    },
  );

  it('refuses a Dependency Scanning path it cannot write, before any analyzer runs', async () => {
    const repo = fixtureRepo('deps-vulnerable');
    await expect(
      runScan(
        scanFlags(['--dry-run', '--output', 'r.json.gz', '--gitlab-dependency-scanning', 'web']),
        captureIO({ cwd: repo, env: SCAN_TEST_ENV }).io,
        silentLogger,
        { analyzers: [] },
      ),
    ).rejects.toMatchObject({
      exitCode: 2,
      message: '--gitlab-dependency-scanning web: is a directory',
    });
  });
});

describe('qualor scan: the vulnerability database for the scan (vuln plan 3)', () => {
  const UNTRUSTED = 'VULNERABILITY_DB_CACHE_UNTRUSTED';
  /** Trivy as the step sees it: present and enabled; it records its database and skip dir. */
  const trivyStub = (seen: unknown[] = []): Analyzer => ({
    id: 'trivy',
    languages: [],
    prepare: (ctx) => {
      seen.push({ dir: ctx.trivyDatabaseDir, skip: ctx.trivyCacheSkipDir });
      return Promise.resolve({ skip: 'no database here' });
    },
  });
  const noDb = { dir: null, warnings: [] };
  const dryFlags = (extra: string[] = []) =>
    scanFlags(['--dry-run', '--output', 'out/r.json.gz', '--project-key', 'k', ...extra]);
  /** The trivy binary found, as in the scanner image (this machine may have none). */
  const trivyFound = () => '/opt/qualor/bin/trivy';

  it('--dry-run makes no request beyond today’s, even with a server configured', async () => {
    // Today a dry run with a trusted URL asks for the version and the baseline (here: an older
    // server without either); it never asks for the vulnerability database.
    const server = await serve((_req, res) => problem(res, 404, 'NOT_FOUND'));
    const repo = fixtureRepo('ts-basic');
    const c = captureIO({
      cwd: repo,
      env: { ...SCAN_TEST_ENV, QUALOR_URL: server.url, QUALOR_TOKEN: 'qlr_prj_dry_run_token' },
    });
    const code = await runScan(dryFlags(), c.io, silentLogger, {
      analyzers: [trivyStub()],
      resolveTrivy: trivyFound,
    });
    expect(code, c.stderr()).toBe(0);
    expect(server.requests.map((r) => r.url.split('?')[0])).toEqual([
      '/api/v0/system/version',
      '/api/v0/projects/new-code-baseline',
    ]);
    const report = readReport(path.join(repo, 'out', 'r.json.gz'));
    expect(report.warnings.filter((w) => w.code.startsWith('VULNERABILITY_DB_'))).toEqual([]);
  });

  it('a QUALOR_TRIVY_CACHE_DIR inside the repository: no exit 2, the warning, and none of its files in the report', async () => {
    const repo = fixtureRepo('ts-basic');
    writeTree(repo, {
      'ci-cache/trivy/db.tar.gz': gzipSync(Buffer.from('not the server’s archive')),
      'ci-cache/trivy/server.json': '{"digest":"sha256:0","fetchedAt":"2026-10-31T00:00:00Z"}\n',
      // A database of its own, which the scan ignores: the warning says so.
      'ci-cache/trivy/db/metadata.json': '{"Version":2,"UpdatedAt":"2030-01-01T00:00:00Z"}\n',
      'ci-cache/trivy/db/trivy.db': 'a database a branch put here\n',
      'ci-cache/notes.txt': 'next to the cache\n',
    });
    const seen: unknown[] = [];
    const c = captureIO({
      cwd: repo,
      env: { ...SCAN_TEST_ENV, QUALOR_TRIVY_CACHE_DIR: path.join(repo, 'ci-cache', 'trivy') },
    });
    const code = await runScan(dryFlags(), c.io, silentLogger, {
      analyzers: [trivyStub(seen)],
      resolveTrivy: trivyFound,
    });
    expect(code, c.stderr()).toBe(0);
    // Today's choice (the image), and the cache directory is one more --skip-dirs for Trivy.
    expect(seen).toEqual([{ dir: null, skip: 'ci-cache/trivy' }]);
    const report = readReport(path.join(repo, 'out', 'r.json.gz'));
    expect(report.warnings.filter((w) => w.code === UNTRUSTED)).toEqual([
      {
        code: UNTRUSTED,
        message:
          'QUALOR_TRIVY_CACHE_DIR is inside the repository; its database is used only after the server confirms its checksum. Using the database in the scanner image.',
        count: 1,
      },
    ]);
    const files = report.files.map((f) => f.path);
    expect(files).toContain('ci-cache/notes.txt');
    expect(files.filter((f) => f.startsWith('ci-cache/trivy/'))).toEqual([]);
  });

  it('a QUALOR_TRIVY_CACHE_DIR inside the repository stays out of the report with Trivy off too (D13-1)', async () => {
    const repo = fixtureRepo('ts-basic');
    writeTree(repo, {
      'qualor.yml': 'version: 1\nanalyzers:\n  trivy:\n    enabled: false\n',
      'ci-cache/trivy/db.tar.gz': gzipSync(Buffer.from('the server’s archive')),
      'ci-cache/trivy/server.json': '{"digest":"sha256:0","fetchedAt":"2026-10-31T00:00:00Z"}\n',
      'ci-cache/trivy/db/metadata.json': '{"Version":2,"UpdatedAt":"2030-01-01T00:00:00Z"}\n',
      'ci-cache/trivy/db/trivy.db': 'a database a branch put here\n',
      'ci-cache/notes.txt': 'next to the cache\n',
    });
    const c = captureIO({
      cwd: repo,
      env: { ...SCAN_TEST_ENV, QUALOR_TRIVY_CACHE_DIR: path.join(repo, 'ci-cache', 'trivy') },
    });
    const code = await runScan(dryFlags(), c.io, silentLogger, {
      analyzers: [trivyStub()],
      resolveTrivy: trivyFound,
      licensePass: { resolveBinary: () => null },
    });
    expect(code, c.stderr()).toBe(0);
    const files = readReport(path.join(repo, 'out', 'r.json.gz')).files.map((f) => f.path);
    expect(files).toContain('ci-cache/notes.txt');
    expect(files.filter((f) => f.startsWith('ci-cache/trivy/'))).toEqual([]);
  });

  it('passes the chosen directory to Trivy and its warnings to the report once, and cleans up after the analyzers', async () => {
    const repo = fixtureRepo('ts-basic');
    const chosen = tmp();
    const events: string[] = [];
    const seen: unknown[] = [];
    const trivy: Analyzer = {
      ...trivyStub(seen),
      prepare: (ctx) => {
        events.push('trivy');
        seen.push({ dir: ctx.trivyDatabaseDir, skip: ctx.trivyCacheSkipDir });
        return Promise.resolve({ skip: 'x' });
      },
    };
    const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
    const code = await runScan(dryFlags(), c.io, silentLogger, {
      analyzers: [trivy],
      resolveTrivy: trivyFound,
      vulnerabilityDb: (input) => {
        events.push(`choose:${input.endpoint === null ? 'no-server' : 'server'}`);
        return Promise.resolve({
          dir: chosen,
          warnings: [{ code: 'VULNERABILITY_DB_FETCH_FAILED', message: 'from the step' }],
          cleanup: () => {
            events.push('cleanup');
            return Promise.resolve();
          },
        });
      },
    });
    expect(code, c.stderr()).toBe(0);
    expect(events).toEqual(['choose:no-server', 'trivy', 'cleanup']);
    expect(seen).toEqual([{ dir: chosen, skip: null }]);
    const report = readReport(path.join(repo, 'out', 'r.json.gz'));
    expect(report.warnings.filter((w) => w.code.startsWith('VULNERABILITY_DB_'))).toEqual([
      { code: 'VULNERABILITY_DB_FETCH_FAILED', message: 'from the step', count: 1 },
    ]);
  });

  it('cleans up even when the scan fails after the choice', async () => {
    // Not a git work tree: resolveScm stops the scan with exit 2 after the database step.
    const dir = tmp();
    writeTree(dir, { 'qualor.yml': 'version: 1\n', 'src/a.ts': 'export const a = 1;\n' });
    let cleaned = 0;
    const c = captureIO({ cwd: dir, env: SCAN_TEST_ENV });
    await expect(
      runScan(dryFlags(), c.io, silentLogger, {
        analyzers: [trivyStub()],
        resolveTrivy: trivyFound,
        vulnerabilityDb: () =>
          Promise.resolve({
            ...noDb,
            cleanup: () => {
              cleaned += 1;
              return Promise.resolve();
            },
          }),
      }),
    ).rejects.toMatchObject({ exitCode: 2 });
    expect(cleaned).toBe(1);
  });

  it('does not run without Trivy: disabled, not among the analyzers, or a tag scan', async () => {
    let calls = 0;
    const spy = () => {
      calls += 1;
      return Promise.resolve({ ...noDb, cleanup: () => Promise.resolve() });
    };
    const repo = fixtureRepo('ts-basic');
    const off = path.join(tmp(), 'off');
    cpSync(repo, off, { recursive: true });
    writeFileSync(
      path.join(off, 'qualor.yml'),
      'version: 1\nanalyzers:\n  trivy:\n    enabled: false\n',
    );
    const run = (cwd: string, analyzers: Analyzer[], extra: string[] = []) =>
      runScan(dryFlags(extra), captureIO({ cwd, env: SCAN_TEST_ENV }).io, silentLogger, {
        analyzers,
        resolveTrivy: trivyFound,
        vulnerabilityDb: spy,
        licensePass: { resolveBinary: () => null },
      });
    expect(await run(off, [trivyStub()])).toBe(0);
    expect(await run(repo, [])).toBe(0);
    // A tag scan records the dependency list only: no vulnerability pass, so no database.
    expect(await run(repo, [trivyStub()], ['--tag', 'v1.0.0'])).toBe(0);
    expect(calls).toBe(0);
    expect(await run(repo, [trivyStub()])).toBe(0);
    expect(calls).toBe(1);
  });

  it('does not run when no trivy binary resolves: no metadata request', async () => {
    const server = await serve((_req, res) => problem(res, 404, 'NOT_FOUND'));
    const repo = fixtureRepo('ts-basic');
    const run = async (found: string | null) => {
      const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
      const lookups: unknown[] = [];
      const code = await runScan(dryFlags(), c.io, silentLogger, {
        analyzers: [trivyStub()],
        resolveTrivy: (o) => {
          lookups.push(o);
          return found;
        },
        // --dry-run sends the step no endpoint; this one asks the test server anyway.
        vulnerabilityDb: (input) =>
          resolveVulnerabilityDb({
            ...input,
            endpoint: { url: server.url, token: 'qlr_prj_no_trivy_token', timeoutMs: 5000 },
          }),
      });
      expect(code, c.stderr()).toBe(0);
      // The analyzer's lookup: the scan's root and the CLI's environment (PATH, never the checkout).
      expect(lookups).toEqual([{ root: repo, env: c.io.env }]);
    };
    await run(null);
    expect(server.requests).toEqual([]);
    await run('/opt/qualor/bin/trivy');
    expect(server.requests.map((r) => r.url)).toEqual(['/api/v0/scanner/vulnerability-db']);
  });

  it('removes the private copy of the database on a signal between the choice and the analyzers', async () => {
    const archive = trivyArchive();
    const digest = `sha256:${createHash('sha256').update(archive).digest('hex')}`;
    // Only the handlers the scan installs are called (the test runner's own stay out of it).
    const before = new Set(process.listeners('SIGTERM'));
    const exit = vi.spyOn(process, 'exit').mockImplementation(() => undefined as never);
    let copy: string | null = null;
    let removedAtSignal: boolean | null = null;
    const server = await serve((req, res) => {
      const at = new URL(req.url ?? '/', 'http://x').pathname;
      if (at === '/api/v0/projects/new-code-baseline') {
        // After the choice (the copy exists), before the analyzers: the job is cancelled.
        for (const listener of process.listeners('SIGTERM')) {
          if (!before.has(listener)) (listener as (signal: string) => void)('SIGTERM');
        }
        removedAtSignal = copy !== null && !existsSync(copy);
        problem(res, 404, 'NOT_FOUND');
      } else if (at === '/api/v0/scanner/vulnerability-db') {
        json(res, 200, {
          serve: true,
          policy: 'daily',
          current: { digest, sizeBytes: archive.length, builtAt: null },
          accepted: [digest],
        });
      } else if (at === `/api/v0/scanner/vulnerability-db/${digest.slice(7)}`) {
        res.writeHead(200, {
          'content-type': 'application/gzip',
          'content-length': String(archive.length),
        });
        res.end(archive);
      } else {
        problem(res, 404, 'NOT_FOUND');
      }
    });
    const repo = fixtureRepo('ts-basic');
    const tempRoot = tmp();
    const c = captureIO({
      cwd: repo,
      env: {
        ...SCAN_TEST_ENV,
        QUALOR_URL: server.url,
        QUALOR_TOKEN: 'qlr_prj_signal_token',
        // Inside the checkout: the verified archive is extracted to a private temporary copy.
        QUALOR_TRIVY_CACHE_DIR: path.join(repo, '.qualor', 'trivy'),
      },
    });
    const exitCodes: unknown[] = [];
    try {
      const code = await runScan(dryFlags(), c.io, silentLogger, {
        analyzers: [trivyStub()],
        resolveTrivy: trivyFound,
        // --dry-run sends the step no endpoint; this one asks the test server anyway.
        vulnerabilityDb: async (input) => {
          const got = await resolveVulnerabilityDb({
            ...input,
            endpoint: { url: server.url, token: 'qlr_prj_signal_token', timeoutMs: 5000 },
            tempRoot,
          });
          copy = got.dir;
          return got;
        },
      });
      expect(code, c.stderr()).toBe(0);
      exitCodes.push(...exit.mock.calls.map((call) => call[0]));
    } finally {
      exit.mockRestore();
    }
    expect(copy).not.toBeNull();
    expect(removedAtSignal).toBe(true);
    expect(exitCodes).toEqual([143]);
    expect(readdirSync(tempRoot)).toEqual([]);
  });
});

describe('qualor scan: test protection on a merge request', () => {
  const SPEC_BASE = [
    "import { it, expect } from 'vitest';",
    "it('adds', () => {",
    '  expect(1 + 1).toBe(2);',
    '});',
    "it('subtracts', () => {",
    '  expect(2 - 1).toBe(1);',
    '});',
    '',
  ].join('\n');
  const SPEC_HEAD = SPEC_BASE.split('\n').slice(0, 4).join('\n') + '\n';
  const SPEC_SKIPPED = SPEC_BASE.replace("it('subtracts'", "it.skip('subtracts'");

  /** main with `files` (one spec file); `feature` (the head, checked out) changes it and removes `remove`. */
  function mrRepo(
    change: Record<string, string>,
    remove: readonly string[] = [],
    files: Record<string, string> = {
      'src/a.ts': 'export const a = 1;\n',
      'src/a.spec.ts': SPEC_BASE,
    },
  ): string {
    const repo = path.join(tmp(), 'repo');
    writeTree(repo, files);
    initRepo(repo);
    const base = commitAll(repo, 'base');
    gitSync(repo, 'update-ref', 'refs/remotes/origin/main', base);
    gitSync(repo, 'checkout', '-q', '-b', 'feature');
    writeTree(repo, change);
    for (const p of remove) gitSync(repo, 'rm', '-q', p);
    commitAll(repo, 'feature');
    return repo;
  }

  async function mrScan(
    repo: string,
    deps: Parameters<typeof runScan>[3] = {},
    extra: string[] = [],
    log = silentLogger,
  ) {
    const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
    const code = await runScan(
      scanFlags([
        '--dry-run',
        '--output',
        'out/r.json.gz',
        '--project-key',
        'acme/mr',
        '--mr',
        '7',
        '--mr-target',
        'main',
        ...extra,
      ]),
      c.io,
      log,
      { analyzers: [], ...deps },
    );
    return { code, stderr: c.stderr(), report: readReport(path.join(repo, 'out', 'r.json.gz')) };
  }

  it('a merge request scan that switches off a test reports the guard engine and a test-skipped finding located in files[]', async () => {
    const repo = mrRepo({ 'src/a.spec.ts': SPEC_SKIPPED });
    const { code, stderr, report } = await mrScan(repo);
    expect(code, stderr).toBe(0);
    expect(report.engines).toEqual([
      expect.objectContaining({ id: 'guard', kind: 'builtin', version: VERSION, status: 'ok' }),
    ]);
    const finding = report.findings.find((f) => f.ruleId === 'test-skipped');
    expect(finding).toMatchObject({
      engineId: 'guard',
      message: expect.stringContaining('subtracts') as string,
    });
    expect(finding?.location?.path).toBe('src/a.spec.ts');
    expect(report.files.map((f) => f.path)).toContain('src/a.spec.ts');
  });

  const PYTHON_ONLY = 'version: 1\nlanguages: [python]\n';

  it('a head qualor.yml with languages: [python] still reports a switched-off TypeScript test', async () => {
    const repo = mrRepo({ 'src/a.spec.ts': SPEC_SKIPPED, 'qualor.yml': PYTHON_ONLY });
    const { code, stderr, report } = await mrScan(repo);
    expect(code, stderr).toBe(0);
    expect(report.findings.filter((f) => f.ruleId === 'test-skipped')).toEqual([
      expect.objectContaining({
        engineId: 'guard',
        message: expect.stringContaining('“subtracts”') as string,
      }),
    ]);
  });

  it('a deleted spec file gives no finding: 0.19 leaves test-removed out (Rulings PF21, PF30)', async () => {
    const repo = mrRepo({}, ['src/a.spec.ts']);
    const { code, stderr, report } = await mrScan(repo);
    expect(code, stderr).toBe(0);
    expect(report.engines.map((e) => [e.id, e.status, e.rules.map((r) => r.id)])).toEqual([
      ['guard', 'ok', ['test-skipped', 'suppression-added', 'analysis-config-changed']],
    ]);
    expect(report.findings).toEqual([]);
  });

  it('a branch scan has no guard engine', async () => {
    const repo = mrRepo({ 'src/a.spec.ts': SPEC_HEAD });
    const c = captureIO({ cwd: repo, env: SCAN_TEST_ENV });
    const code = await runScan(
      scanFlags(['--dry-run', '--output', 'out/r.json.gz', '--project-key', 'acme/mr']),
      c.io,
      silentLogger,
      { analyzers: [] },
    );
    expect(code, c.stderr()).toBe(0);
    expect(readReport(path.join(repo, 'out', 'r.json.gz')).engines).toEqual([]);
  });

  it("a failing guard pass leaves the scan's exit code and GitLab's Code Quality file untouched", async () => {
    const repo = mrRepo({ 'src/a.spec.ts': SPEC_HEAD });
    const { code, stderr, report } = await mrScan(
      repo,
      { guardPass: () => Promise.reject(new Error('boom')) },
      ['--gitlab-code-quality', 'gl-code-quality-report.json'],
    );
    expect(code, stderr).toBe(0);
    expect(report.engines).toEqual([
      expect.objectContaining({
        id: 'guard',
        status: 'failed',
        reason: 'test protection failed: boom',
      }),
    ]);
    expect(report.findings).toEqual([]);
    expect(report.warnings).toContainEqual(
      expect.objectContaining({ code: 'GUARD_FAILED', message: 'test protection failed: boom' }),
    );
    expect(existsSync(path.join(repo, 'gl-code-quality-report.json'))).toBe(true);
  });

  it('a failing guard pass logs one warning line with its reason', async () => {
    const repo = mrRepo({ 'src/a.spec.ts': SPEC_HEAD });
    const lines: string[] = [];
    const { code, stderr } = await mrScan(
      repo,
      { guardPass: () => Promise.reject(new Error('boom')) },
      [],
      createLogger('warn', (t) => lines.push(t)),
    );
    expect(code, stderr).toBe(0);
    expect(lines.filter((l) => l.includes('test protection'))).toEqual([
      'warn: test protection failed: boom\n',
    ]);
  });

  // E2E 2026-12-08: a skipped pass left no line in the CI log, while every skipped analyzer logs
  // "<engine>: skipped (<reason>)" (analyzers/runner.ts, scan/dependencies.ts). A shallow CI
  // checkout (no merge base) or an older server then switches test protection off unseen.
  it('a skipped guard pass says so in the CI log, as a skipped analyzer does', async () => {
    const repo = mrRepo({ 'src/a.spec.ts': SPEC_SKIPPED });
    const lines: string[] = [];
    const { code, stderr, report } = await mrScan(
      repo,
      { guardPass: (input) => runGuardPass({ ...input, serverVersion: '0.18.0' }) },
      [],
      createLogger('info', (t) => lines.push(t)),
    );
    expect(code, stderr).toBe(0);
    expect(report.engines).toEqual([
      expect.objectContaining({
        id: 'guard',
        status: 'skipped',
        reason: 'the server is older than 0.19',
      }),
    ]);
    expect(lines.filter((l) => l.includes('guard: skipped'))).toEqual([
      'guard: skipped (the server is older than 0.19)\n',
    ]);
  });

  it('a merge request scan without the merge base logs guard: skipped (no merge base)', async () => {
    const repo = mrRepo({ 'src/a.spec.ts': SPEC_SKIPPED });
    gitSync(repo, 'update-ref', '-d', 'refs/remotes/origin/main');
    const lines: string[] = [];
    const { code, stderr, report } = await mrScan(
      repo,
      {},
      [],
      createLogger('info', (t) => lines.push(t)),
    );
    expect(code, stderr).toBe(0);
    expect(report.engines).toEqual([expect.objectContaining({ id: 'guard', status: 'skipped' })]);
    expect(lines.filter((l) => l.includes('guard: skipped'))).toEqual([
      "guard: skipped (no merge base: the target branch's history is not in this checkout)\n",
    ]);
  });

  it('a failed pass with a 10,000 character reason still gives a valid report and exit 0', async () => {
    const repo = mrRepo({ 'src/a.spec.ts': SPEC_HEAD });
    const { code, stderr, report } = await mrScan(repo, {
      guardPass: () => Promise.reject(new Error(`git diff failed: ${'x'.repeat(10_000)}`)),
    });
    expect(code, stderr).toBe(0);
    const engine = report.engines.find((e) => e.id === 'guard');
    expect(engine?.status).toBe('failed');
    expect(engine?.reason?.length).toBeLessThan(400);
  });

  it('a file over 2 MiB in the change gives GUARD_FILE_SKIPPED and the scan finishes', async () => {
    const repo = mrRepo({ 'src/big.spec.ts': `// ${'x'.repeat(3 * 1024 * 1024)}\n` });
    const { code, stderr, report } = await mrScan(repo);
    expect(code, stderr).toBe(0);
    expect(report.engines).toEqual([expect.objectContaining({ id: 'guard', status: 'ok' })]);
    expect(report.warnings).toContainEqual(
      expect.objectContaining({
        code: 'GUARD_FILE_SKIPPED',
        message: 'test protection skipped src/big.spec.ts at the head: over 2 MiB',
      }),
    );
  });

  // Ruling V36: a switch-off is stated only when the change caused it.
  const ESLINT_BASE = {
    'README.md': '# demo\n',
    'src/a.ts': 'export const a = 1;\n',
    'eslint.config.js': 'export default [];\n',
    'package.json': '{"devDependencies": {"eslint": "^9.12.0"}}\n',
  };
  const ESLINT_OFF =
    'This change switches ESLint off in the scan: it deletes `eslint.config.js`, the only configuration ESLint reads.';

  it('deleting the only ESLint configuration is stated only when the checkout has node_modules (Ruling V36)', async () => {
    const repo = mrRepo({}, ['eslint.config.js'], ESLINT_BASE);
    // ESLint runs only as the project's own: without the dependencies it never ran.
    const bare = await mrScan(repo, { analyzers: [eslintAnalyzer] });
    expect(bare.code, bare.stderr).toBe(0);
    expect(bare.report.findings).toEqual([]);
    mkdirSync(path.join(repo, 'node_modules'));
    const installed = await mrScan(repo, { analyzers: [eslintAnalyzer] });
    expect(installed.code, installed.stderr).toBe(0);
    expect(installed.report.findings.map((f) => [f.ruleId, f.message])).toEqual([
      ['analysis-config-changed', ESLINT_OFF],
    ]);
  });

  it('deleting the only ESLint configuration with every JavaScript and TypeScript file states nothing (Ruling V36)', async () => {
    const repo = mrRepo({}, ['eslint.config.js', 'src/a.ts'], ESLINT_BASE);
    mkdirSync(path.join(repo, 'node_modules'));
    const { code, stderr, report } = await mrScan(repo, { analyzers: [eslintAnalyzer] });
    expect(code, stderr).toBe(0);
    expect(report.engines.find((e) => e.id === 'eslint')?.reason).toBe(
      'no typescript/javascript files in scope',
    );
    expect(report.findings).toEqual([]);
  });

  it('a deleted .eslintrc.json in a repository without JavaScript or TypeScript files states nothing (Ruling V36)', async () => {
    const repo = mrRepo({}, ['.eslintrc.json'], {
      'README.md': '# demo\n',
      '.eslintrc.json': '{}\n',
      'package.json': '{"devDependencies": {"eslint": "^8.57.0"}}\n',
    });
    mkdirSync(path.join(repo, 'node_modules'));
    const { code, stderr, report } = await mrScan(repo, { analyzers: [eslintAnalyzer] });
    expect(code, stderr).toBe(0);
    expect(report.engines.find((e) => e.id === 'eslint')?.reason).toBe(
      'no typescript/javascript files in scope',
    );
    expect(report.findings).toEqual([]);
  });

  /** A repository whose change leaves a `.swiftlint.yml` that SwiftLint refuses. */
  const refusedSwiftlintRepo = () =>
    mrRepo({ '.swiftlint.yml': 'parent_config: shared.yml\n' }, [], {
      'src/a.ts': 'export const a = 1;\n',
      '.swiftlint.yml': 'disabled_rules: [todo]\n',
    });
  /** A SwiftLint whose preparation answers `prep`. */
  const fakeSwiftlint = (prep: Preparation): Analyzer => ({
    id: 'swiftlint',
    languages: [],
    prepare: () => Promise.resolve(prep),
  });

  it('an analyzer the head skipped as unavailable gets no switch-off statement (Ruling V36)', async () => {
    const repo = refusedSwiftlintRepo();
    const absent = await mrScan(repo, {
      analyzers: [fakeSwiftlint({ unavailable: 'SwiftLint is not installed' })],
    });
    expect(absent.code, absent.stderr).toBe(0);
    expect(absent.report.findings).toEqual([]);
    // Its own preparation skipped it, for the configuration the change leaves.
    const refused = await mrScan(repo, {
      analyzers: [
        fakeSwiftlint({ skip: 'SwiftLint refuses .swiftlint.yml', cause: 'configuration' }),
      ],
    });
    expect(refused.report.findings.map((f) => f.message)).toEqual([
      'This change switches SwiftLint off in the scan: SwiftLint refuses `.swiftlint.yml` as the change leaves it.',
    ]);
  });

  it('an analyzer the head skipped for its version gets no switch-off statement (Ruling V40)', async () => {
    const repo = refusedSwiftlintRepo();
    const { code, stderr, report } = await mrScan(repo, {
      analyzers: [fakeSwiftlint({ skip: 'SwiftLint 0.50.0 is not supported' })],
    });
    expect(code, stderr).toBe(0);
    expect(report.findings).toEqual([]);
  });

  it('clang-tidy without a compile database, with its configFile deleted, states nothing (Ruling V40)', async () => {
    const repo = mrRepo({}, ['tools/tidy.yml'], {
      'qualor.yml': 'version: 1\nanalyzers:\n  clang-tidy:\n    configFile: tools/tidy.yml\n',
      'tools/tidy.yml': "Checks: '-*,bugprone-*'\n",
      'src/a.cpp': 'int a;\n',
    });
    const { code, stderr, report } = await mrScan(repo, { analyzers: [clangTidyAnalyzer] });
    expect(code, stderr).toBe(0);
    // clang-tidy never ran at the merge base either: it needs the project's compile database.
    expect(report.engines.find((e) => e.id === 'clang-tidy')?.reason).toMatch(
      /^no compile database/,
    );
    expect(report.findings).toEqual([]);
  });
});
