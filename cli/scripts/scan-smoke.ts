import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { gunzipSync } from 'node:zlib';

/**
 * A real parse through a built CLI: `qualor scan --dry-run` in a one-commit git repository holding
 * one Python function, with every analyzer off, so it needs no tool and no network. The report must
 * carry the function's metrics, which only a tree-sitter parse gives. build-node.test.ts runs it on
 * this Node, the VS Code extension's cli.itest.ts on the editor's runtime. No top-level await and no
 * import.meta, so that CommonJS test bundle can hold it.
 */

/** The ids of builtinAnalyzers() (src/analyzers/registry.ts); build-node.test.ts keeps them equal. */
export const SMOKE_ANALYZERS = [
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
  'trivy-iac',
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

const APP = 'def add(a, b):\n    return a + b\n';
const METRICS: Readonly<Record<string, number>> = {
  ncloc: 2,
  functions: 1,
  statements: 1,
  complexity: 1,
};

/** CI detection must not see the host's pipeline; QUALOR_ variables are the scan's own input. */
const HOST_ONLY = /^(CI|CI_.*|GITHUB_.*|GITLAB_.*|QUALOR_.*|TF_BUILD|BUILD_.*|SYSTEM_.*)$/i;

export interface ScanSmokeOptions {
  /** The program to start. */
  command: string;
  /** The arguments before `scan`: none for the binary, the bundle for the Node build. */
  prefix?: readonly string[];
  /** An empty directory for the repository, the git configuration and the report. */
  dir: string;
  /** The process environment, before the CI and QUALOR_ variables are dropped; this one's by default. */
  env?: NodeJS.ProcessEnv;
}

/** Null when the scan exited 0 and reported app.py's metrics, else why not. */
export function scanSmoke(o: ScanSmokeOptions): string | null {
  const repo = path.join(o.dir, 'repo');
  mkdirSync(repo, { recursive: true });
  const gitconfig = path.join(o.dir, 'empty.gitconfig');
  writeFileSync(gitconfig, '');
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(o.env ?? process.env)) {
    if (value !== undefined && !HOST_ONLY.test(key)) env[key] = value;
  }
  Object.assign(env, {
    GIT_CONFIG_GLOBAL: gitconfig,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Qualor Smoke',
    GIT_AUTHOR_EMAIL: 'smoke@qualor.invalid',
    GIT_COMMITTER_NAME: 'Qualor Smoke',
    GIT_COMMITTER_EMAIL: 'smoke@qualor.invalid',
    QUALOR_TELEMETRY: 'false',
  });
  const off = SMOKE_ANALYZERS.map((id) => `  ${id}: { enabled: false }\n`).join('');
  writeFileSync(path.join(repo, 'app.py'), APP);
  writeFileSync(
    path.join(repo, 'qualor.yml'),
    `version: 1\nproject:\n  key: smoke/node\nanalyzers:\n${off}`,
  );
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['add', '-A'],
    ['commit', '-q', '--no-verify', '-m', 'smoke'],
  ]) {
    execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false', ...args], {
      cwd: repo,
      env,
      stdio: ['ignore', 'ignore', 'pipe'],
    });
  }
  const report = path.join(o.dir, 'report.json.gz');
  const r = spawnSync(o.command, [...(o.prefix ?? []), 'scan', '--dry-run', '--output', report], {
    cwd: repo,
    env,
    encoding: 'utf8',
    timeout: 60_000,
  });
  if (r.error !== undefined) return `the scan did not run: ${r.error.message}`;
  if (r.status !== 0) return `the scan exited ${String(r.status ?? r.signal)}: ${r.stderr.trim()}`;
  return metricsVerdict(readFileSync(report));
}

/** Null when the gzipped report has app.py as Python with METRICS, else why not. */
export function metricsVerdict(gzipped: Buffer): string | null {
  const parsed = JSON.parse(gunzipSync(gzipped).toString('utf8')) as {
    files?: { path: string; language?: string; metrics?: Record<string, number> }[];
  };
  const app = parsed.files?.find((f) => f.path === 'app.py');
  if (app === undefined) return 'the report has no app.py';
  const wrong = Object.entries(METRICS).some(([key, value]) => app.metrics?.[key] !== value);
  if (app.language === 'python' && !wrong) return null;
  const found = JSON.stringify({ language: app.language, metrics: app.metrics });
  return `app.py is ${found}, expected python with ${JSON.stringify(METRICS)}`;
}
