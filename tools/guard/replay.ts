/**
 * Replays test protection over a repository's first-parent history (plan TC-2):
 * `pnpm guard:replay --repo <path or URL> [--sha <sha>] [--name <label>] [--ref main]
 * [--unit merge|commit] [--limit 400] [--max-files 2000] [--no-edits] [--cache <dir>] --out <dir>`
 * or `--repos tools/guard/repos.json --out <dir>` for every pinned public entry.
 * Each change is a commit against its first parent, read from git objects only. Against a
 * repository it did not clone, the tool runs only `rev-list`, `log`, `diff`, `ls-tree`, `ls-files`
 * and `cat-file`. Writes `<out>/<name>.changes.jsonl` and `<out>/<name>.summary.json`.
 */
import { existsSync, readFileSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import type { GuardRuleId } from '@qualor/shared';
import { z } from 'zod';
import { createGit, GIT_FETCH_TIMEOUT_MS, gitText } from '../../cli/src/git/git';
import { GUARD_RULES, guardStatementOf } from '../../cli/src/guard/findings';
import { guardFindings } from '../../cli/src/guard/pass';
import { loadParsers } from '../../cli/src/parse/grammars';
import { sidesAtCommits } from './sides';

export interface ReplayOptions {
  /** The repository to read: a local folder. */
  repo: string;
  /** The label written into every record and the output file names. */
  name: string;
  /** The start commit: a ref or a SHA. */
  ref: string;
  unit: 'merge' | 'commit';
  limit: number;
  maxFiles: number;
  reportEdits: boolean;
  /** Test only: replaces `guardFindings`, to inject a failure. */
  guardFindingsOverride?: typeof guardFindings;
}

export interface ChangeRecord {
  repo: string;
  sha: string;
  base: string | null;
  prLike: boolean;
  outcome: 'replayed' | 'skipped' | 'error';
  /** skipped: 'no parent' | 'too many files'; error: the message. */
  reason: string | null;
  files: number;
  durationMs: number;
  findings: {
    ruleId: GuardRuleId;
    path: string;
    line: number | null;
    message: string;
    names: string[];
  }[];
  warnings: string[];
}

export interface RuleRate {
  ruleId: GuardRuleId;
  prLikeChanges: number;
  prLikeWithFinding: number;
  allChanges: number;
  allWithFinding: number;
  findings: number;
}

export interface ReplayResult {
  rates: RuleRate[];
  p50Ms: number;
  p95Ms: number;
  skipped: number;
  errors: number;
  replayed: number;
  /** The commit the walk started from (40 hex). */
  start: string;
}

const SHA40 = /^[0-9a-f]{40}$/;

/** Nearest-rank percentile of an ascending list; 0 for an empty one. */
function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0;
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)] ?? 0;
}

/** `rev-list --first-parent --parents`: each commit with its parents, newest first. */
function parseWalk(text: string): { sha: string; parents: string[] }[] {
  return text
    .split('\n')
    .filter((l) => l !== '')
    .map((l) => {
      const [sha = '', ...parents] = l.split(' ');
      return { sha, parents };
    });
}

function newRates(): Map<GuardRuleId, RuleRate> {
  return new Map<GuardRuleId, RuleRate>(
    GUARD_RULES.map((r) => [
      r.id as GuardRuleId,
      {
        ruleId: r.id as GuardRuleId,
        prLikeChanges: 0,
        prLikeWithFinding: 0,
        allChanges: 0,
        allWithFinding: 0,
        findings: 0,
      },
    ]),
  );
}

/** Counts one replayed change into every rule's rates. */
function tallyRates(rates: Map<GuardRuleId, RuleRate>, record: ChangeRecord): void {
  const hit = new Set(record.findings.map((f) => f.ruleId));
  for (const rate of rates.values()) {
    rate.allChanges += 1;
    if (record.prLike) rate.prLikeChanges += 1;
    if (hit.has(rate.ruleId)) {
      rate.allWithFinding += 1;
      if (record.prLike) rate.prLikeWithFinding += 1;
    }
  }
  for (const f of record.findings) {
    const rate = rates.get(f.ruleId);
    if (rate !== undefined) rate.findings += 1;
  }
}

function toRecordFinding(
  f: Parameters<typeof guardStatementOf>[0],
): ChangeRecord['findings'][number] {
  const s = guardStatementOf(f);
  if (s === undefined) throw new Error(`a ${f.ruleId} finding has no statement`);
  return { ruleId: s.ruleId, path: s.path, line: s.line, message: s.message, names: [...s.names] };
}

/**
 * Replays one change against its first parent and fills `record`. A failure becomes an `error`
 * outcome with its message; a change over the file limit stays `skipped`.
 */
async function replayChange(
  o: ReplayOptions,
  git: ReturnType<typeof createGit>,
  parsers: Awaited<ReturnType<typeof loadParsers>>,
  record: ChangeRecord,
  base: string,
): Promise<void> {
  const findFiles = o.guardFindingsOverride ?? guardFindings;
  const sha = record.sha;
  try {
    const changed = (await gitText(git, ['diff', '--name-only', '-z', '--no-renames', base, sha]))
      .split('\u0000')
      .filter((p) => p !== '');
    record.files = changed.length;
    if (changed.length > o.maxFiles) {
      record.reason = 'too many files';
      return;
    }
    const started = performance.now();
    const sides = await sidesAtCommits(
      git,
      { base, head: sha },
      { env: {}, reportEdits: o.reportEdits },
    );
    const { findings, warnings } = await findFiles(sides, parsers);
    record.durationMs = performance.now() - started;
    record.findings = findings.map(toRecordFinding);
    record.warnings = warnings.map((w) => w.code);
    record.outcome = 'replayed';
  } catch (error) {
    record.outcome = 'error';
    record.reason = error instanceof Error ? error.message : String(error);
    record.findings = [];
    record.warnings = [];
  }
}

export async function replay(
  o: ReplayOptions,
  onChange: (r: ChangeRecord) => void,
): Promise<ReplayResult> {
  const git = createGit(o.repo);
  const walk = parseWalk(await gitText(git, ['rev-list', '--first-parent', '--parents', o.ref]));
  const parsers = await loadParsers();
  const rates = newRates();
  const durations: number[] = [];
  let skipped = 0;
  let errors = 0;
  let prLikeSeen = 0;

  try {
    for (const { sha, parents } of walk) {
      const prLike = o.unit === 'commit' || parents.length > 1;
      if (prLike) prLikeSeen += 1;
      const record: ChangeRecord = {
        repo: o.name,
        sha,
        base: parents[0] ?? null,
        prLike,
        outcome: 'skipped',
        reason: null,
        files: 0,
        durationMs: 0,
        findings: [],
        warnings: [],
      };
      const base = parents[0];
      if (base === undefined) record.reason = 'no parent';
      else await replayChange(o, git, parsers, record, base);
      if (record.outcome === 'skipped') skipped += 1;
      else if (record.outcome === 'error') errors += 1;
      else {
        durations.push(record.durationMs);
        tallyRates(rates, record);
      }
      onChange(record);
      if (prLikeSeen >= o.limit) break;
    }
  } finally {
    parsers.delete();
  }

  const sorted = [...durations].sort((a, b) => a - b);
  return {
    rates: [...rates.values()],
    p50Ms: percentile(sorted, 50),
    p95Ms: percentile(sorted, 95),
    skipped,
    errors,
    replayed: durations.length,
    start: walk[0]?.sha ?? '',
  };
}

// ---------------------------------------------------------------- the command line

const RepoEntry = z.object({
  name: z.string().min(1),
  url: z.string().min(1),
  licence: z.string(),
  language: z.string(),
  sha: z.string(),
  unit: z.enum(['merge', 'commit']),
  why: z.string(),
});
export type RepoEntry = z.infer<typeof RepoEntry>;

/** The entries of a repos file; an entry whose sha is not 40 hex is refused and named. */
export function loadRepoEntries(file: string): { entries: RepoEntry[]; refused: string[] } {
  const all = z.array(RepoEntry).parse(JSON.parse(readFileSync(file, 'utf8')));
  return {
    entries: all.filter((e) => SHA40.test(e.sha)),
    refused: all
      .filter((e) => !SHA40.test(e.sha))
      .map((e) => `${e.name}: its sha is not 40 hex characters, so it is not replayed`),
  };
}

const isUrl = (repo: string) => /^[a-z][a-z0-9+.-]*:\/\//i.test(repo) || repo.startsWith('git@');

function stripTrailingSeparators(value: string): string {
  let end = value.length;
  while (end > 0 && (value.charCodeAt(end - 1) === 47 || value.charCodeAt(end - 1) === 92)) {
    end--;
  }
  return end === value.length ? value : value.slice(0, end);
}

/** A label from a folder or a URL's last segment, without `.git`. */
export function nameFromRepo(repo: string): string {
  const last =
    stripTrailingSeparators(repo)
      .split(/[\\/:]/)
      .pop() ?? repo;
  return last.replace(/\.git$/, '') || 'repo';
}

/** The folder of a repository given by URL: cloned once into `<cache>/<name>`, then reused. */
export async function cloneInto(
  url: string,
  name: string,
  sha: string,
  cache: string,
): Promise<string> {
  const dest = path.join(cache, name);
  if (!existsSync(path.join(dest, '.git'))) {
    await mkdir(cache, { recursive: true });
    const clone = createGit(cache, process.env, { timeoutMs: GIT_FETCH_TIMEOUT_MS });
    await gitText(clone, ['clone', '--no-checkout', url, dest]);
  }
  const r = await createGit(dest)(['cat-file', '-e', `${sha}^{commit}`]);
  if (r.code !== 0) {
    throw new Error(
      `${sha} is not in the clone ${dest}; delete that folder to clone again (the replay never fetches)`,
    );
  }
  return dest;
}

export interface RunSpec {
  name: string;
  /** A URL or a local path. */
  repo: string;
  sha: string | undefined;
  ref: string;
  unit: 'merge' | 'commit';
}

/** Replays one repository and writes its two files into `v.out`. */
export async function runRepo(
  spec: RunSpec,
  v: { limit: number; maxFiles: number; reportEdits: boolean; cache: string; out: string },
): Promise<ReplayResult> {
  let folder = spec.repo;
  let url: string | null = null;
  if (isUrl(spec.repo)) {
    if (spec.sha === undefined) throw new Error(`${spec.name}: a URL needs --sha`);
    url = spec.repo;
    folder = await cloneInto(spec.repo, spec.name, spec.sha, v.cache);
  }
  const start = spec.sha ?? spec.ref;
  const lines: string[] = [];
  const result = await replay(
    {
      repo: folder,
      name: spec.name,
      ref: start,
      unit: spec.unit,
      limit: v.limit,
      maxFiles: v.maxFiles,
      reportEdits: v.reportEdits,
    },
    (r) => {
      lines.push(JSON.stringify(r));
    },
  );
  await mkdir(v.out, { recursive: true });
  await writeFile(
    path.join(v.out, `${spec.name}.changes.jsonl`),
    lines.map((l) => `${l}\n`).join(''),
  );
  await writeFile(
    path.join(v.out, `${spec.name}.summary.json`),
    `${JSON.stringify({ name: spec.name, url, path: folder, unit: spec.unit, limit: v.limit, maxFiles: v.maxFiles, reportEdits: v.reportEdits, ...result }, null, 2)}\n`,
  );
  return result;
}

const report = (name: string, r: ReplayResult) =>
  process.stdout.write(
    `${name}: ${r.replayed} replayed, ${r.skipped} skipped, ${r.errors} errors
`,
  );

async function main(): Promise<void> {
  const { values } = parseArgs({
    options: {
      repo: { type: 'string' },
      repos: { type: 'string' },
      sha: { type: 'string' },
      name: { type: 'string' },
      ref: { type: 'string', default: 'main' },
      unit: { type: 'string', default: 'merge' },
      limit: { type: 'string', default: '400' },
      'max-files': { type: 'string', default: '2000' },
      'no-edits': { type: 'boolean', default: false },
      cache: { type: 'string', default: path.join(os.tmpdir(), 'qualor-guard-replay') },
      out: { type: 'string' },
    },
  });
  if (values.out === undefined) throw new Error('--out <dir> is required');
  if (values.unit !== 'merge' && values.unit !== 'commit') {
    throw new Error('--unit is merge or commit');
  }
  const limit = Number(values.limit);
  const maxFiles = Number(values['max-files']);
  // NaN (a non-number argument) must be refused too, so `< 1` alone would not do.
  if (Number.isNaN(limit) || Number.isNaN(maxFiles) || limit < 1 || maxFiles < 1)
    throw new Error('--limit and --max-files are positive');
  const common = {
    limit,
    maxFiles,
    reportEdits: !values['no-edits'],
    cache: values.cache,
    out: values.out,
  };
  if (values.repos !== undefined) {
    const { entries, refused } = loadRepoEntries(values.repos);
    for (const message of refused) process.stderr.write(`${message}\n`);
    if (refused.length > 0) process.exitCode = 1;
    for (const e of entries) {
      const spec = { name: e.name, repo: e.url, sha: e.sha, ref: values.ref, unit: e.unit };
      report(e.name, await runRepo(spec, common));
    }
    return;
  }
  if (values.repo === undefined)
    throw new Error('--repo <path or URL> or --repos <file> is required');
  const name = values.name ?? nameFromRepo(values.repo);
  const result = await runRepo(
    {
      name,
      repo: values.repo,
      sha: values.sha,
      ref: values.ref,
      unit: values.unit,
    },
    common,
  );
  report(name, result);
}

if (
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  main().catch((error: unknown) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  });
}
