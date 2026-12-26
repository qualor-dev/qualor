import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { gunzipSync } from 'node:zlib';

/**
 * `node cli/scripts/outside-scan.ts <qualor binary>`: a built CLI on a machine without the scanner
 * image. The first scan of a small repository downloads the engine bundle into an empty cache; the
 * second, offline, must use it and find the same. On macOS the program's code signature is checked
 * first: macOS 26 still starts a program with a wrong one, macOS 27 does not.
 *
 * nightly.yml runs it on both kinds of Mac. It imports nothing but Node, which strips the types, so
 * the job needs no `pnpm install`. The bundle is the one of the binary's own version, so the
 * version must be published.
 */

/** The analyzers the bundle has a tool for and the sample has files for. */
const FROM_THE_BUNDLE = ['gitleaks', 'qualor', 'ruff', 'sonarjs'];
const DOWNLOAD = /^downloading Qualor engines/m;
/** Built here, so that no secret scanner finds it in this repository. It opens nothing. */
const FAKE_TOKEN = ['ghp', 'R7mKq2Vx9LbT4wZc8NdY1sHf6JgP3aUe5Xo0'].join('_');
const FILES = {
  'app.py': `import os
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/run")
def run():
    return subprocess.check_output(request.args["cmd"], shell=True)
`,
  'app.ts': 'export function calc(source: string): unknown {\n  return eval(source);\n}\n',
  'deploy.sh': `curl -H "Authorization: token ${FAKE_TOKEN}" https://api.github.com/user\n`,
  'qualor.yml': 'version: 1\nproject:\n  key: smoke/outside\n',
};
/** CI detection must not see the host's pipeline; QUALOR_ variables are the scan's own input. */
const HOST_ONLY = /^(CI|CI_.*|GITHUB_.*|GITLAB_.*|QUALOR_.*|TF_BUILD|BUILD_.*|SYSTEM_.*)$/i;

interface Report {
  engines: { id: string; status: string; reason?: string }[];
  findings: { engineId: string; ruleId: string }[];
}

function sampleRepository(dir: string, env: Record<string, string>): string {
  const repo = path.join(dir, 'repo');
  mkdirSync(repo);
  for (const [name, text] of Object.entries(FILES)) writeFileSync(path.join(repo, name), text);
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['add', '-A'],
    ['commit', '-q', '--no-verify', '-m', 'smoke'],
  ]) {
    execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false', ...args], {
      cwd: repo,
      env,
      stdio: ['ignore', 'ignore', 'inherit'],
    });
  }
  return repo;
}

function environment(home: string): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined && !HOST_ONLY.test(key)) env[key] = value;
  }
  return {
    ...env,
    // The engine cache is under one of these on every system, and empty.
    HOME: home,
    XDG_CACHE_HOME: path.join(home, '.cache'),
    LOCALAPPDATA: home,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Qualor Smoke',
    GIT_AUTHOR_EMAIL: 'smoke@qualor.invalid',
    GIT_COMMITTER_NAME: 'Qualor Smoke',
    GIT_COMMITTER_EMAIL: 'smoke@qualor.invalid',
    QUALOR_TELEMETRY: 'false',
  };
}

function main(binary: string): void {
  const dir = mkdtempSync(path.join(tmpdir(), 'qualor-outside-'));
  const env = environment(dir);
  const run = (command: string, args: string[], cwd = dir): string => {
    const started = Date.now();
    const r = spawnSync(command, args, { cwd, env, encoding: 'utf8', timeout: 300_000 });
    const log = `${r.stdout ?? ''}${r.stderr ?? ''}`;
    process.stdout.write(`$ ${path.basename(command)} ${args.join(' ')}\n${log}`);
    process.stdout.write(`(${((Date.now() - started) / 1000).toFixed(1)} s)\n`);
    if (r.error !== undefined) throw r.error;
    if (r.status !== 0) throw new Error(`exit ${String(r.status ?? r.signal)}`);
    return log;
  };
  const scan = (
    repo: string,
    name: string,
    ...flags: string[]
  ): { log: string; rules: string[] } => {
    const output = path.join(dir, `${name}.json.gz`);
    const log = run(binary, ['scan', '--dry-run', '--output', output, ...flags], repo);
    const report = JSON.parse(gunzipSync(readFileSync(output)).toString('utf8')) as Report;
    for (const id of FROM_THE_BUNDLE) {
      const engine = report.engines.find((e) => e.id === id);
      if (engine?.status !== 'ok') {
        throw new Error(`${name} scan: ${id} is ${JSON.stringify(engine) ?? 'not in the report'}`);
      }
    }
    return {
      log,
      rules: report.findings
        .map((f) => `${f.engineId}:${f.ruleId}`)
        .sort((a, b) => a.localeCompare(b)),
    };
  };
  try {
    if (process.platform === 'darwin') {
      run('codesign', ['--verify', '--strict', '--verbose=2', binary]);
    }
    run(binary, ['version']);
    const repo = sampleRepository(dir, env);
    const first = scan(repo, 'first');
    if (!DOWNLOAD.test(first.log)) throw new Error('the first scan downloaded no engine bundle');
    // The sample has a problem for each: an engine can end well and still detect nothing.
    const silent = FROM_THE_BUNDLE.filter((id) => !first.rules.some((r) => r.startsWith(`${id}:`)));
    if (silent.length > 0) throw new Error(`the first scan has no finding of ${silent.join(', ')}`);
    const second = scan(repo, 'second', '--offline');
    if (DOWNLOAD.test(second.log)) throw new Error('the second scan downloaded again');
    if (second.rules.join() !== first.rules.join()) {
      throw new Error(`the scans differ: ${first.rules.join()} and ${second.rules.join()}`);
    }
    process.stdout.write(
      `ok: ${first.rules.length} findings in both scans: ${first.rules.join(', ')}\n`,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const [binary] = process.argv.slice(2);
if (binary === undefined) {
  process.stderr.write('usage: node cli/scripts/outside-scan.ts <qualor binary>\n');
  process.exitCode = 2;
} else {
  main(path.resolve(binary));
}
