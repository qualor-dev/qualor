/**
 * Draws a seeded sample of test protection findings into a Markdown sheet to label by hand (plan TC-2):
 * `pnpm guard:sample --in <run dir> --out <file> [--seed N] [--per-rule N] [--rules a,b]`.
 * Reads every `<name>.changes.jsonl` and `<name>.summary.json` of a replay run. The same seed and
 * input give the same sample whatever the order of the files, and one rule's draw never depends on
 * another's. The tally of the filled sheet is `pnpm guard:tally` (`tally.ts`).
 */
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { GUARD_RULE_IDS, type GuardRuleId } from '@qualor/shared';
import { createGit } from '../../cli/src/git/git';
import type { ChangeRecord } from './replay';

export const SAMPLE_SEED = 20261205;
export const SAMPLE_PER_RULE = 30;

/** The most lines of a diff excerpt in the sheet. */
const EXCERPT_LINES = 40;

export interface SampledFinding {
  repo: string;
  sha: string;
  base: string | null;
  ruleId: GuardRuleId;
  path: string;
  line: number | null;
  message: string;
  names: string[];
}

export interface DrawOptions {
  seed: number;
  perRule: number;
  /** Only these rules; every rule when absent. */
  rules?: readonly GuardRuleId[];
}

// ------------------------------------------------------------------------------ the draw

/** A small seeded generator (mulberry32). */
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** One stream per (seed, rule), so a subset of rules draws what a full draw draws. */
function streamFor(seed: number, ruleId: string): () => number {
  const digest = createHash('sha256').update(`${seed}:${ruleId}`).digest();
  return mulberry32(digest.readUInt32BE(0));
}

const compare = (a: string | number, b: string | number) => (a < b ? -1 : a > b ? 1 : 0);

function byCanonical(a: SampledFinding, b: SampledFinding): number {
  return (
    compare(a.repo, b.repo) ||
    compare(a.sha, b.sha) ||
    compare(a.path, b.path) ||
    compare(a.line ?? 0, b.line ?? 0) ||
    compare(a.message, b.message)
  );
}

function flatten(records: readonly ChangeRecord[]): SampledFinding[] {
  return records
    .filter((r) => r.outcome === 'replayed')
    .flatMap((r) =>
      r.findings.map((f) => ({
        repo: r.repo,
        sha: r.sha,
        base: r.base,
        ruleId: f.ruleId,
        path: f.path,
        line: f.line,
        message: f.message,
        names: f.names,
      })),
    );
}

interface Share {
  repo: string;
  count: number;
  take: number;
}

/** The remainder of a repository's quota, scaled by the total so it stays an integer. */
const remainderOf = (s: Share, total: number, perRule: number) =>
  s.count * perRule - s.take * total;

/** The repository, among `pool`, with the extreme remainder; ties go to the first by name. */
function pick(pool: Share[], total: number, perRule: number, largest: boolean): Share | undefined {
  let best: Share | undefined;
  for (const s of pool) {
    if (best === undefined) {
      best = s;
      continue;
    }
    const d = remainderOf(s, total, perRule) - remainderOf(best, total, perRule);
    if (largest ? d > 0 : d < 0) best = s;
  }
  return best;
}

/** How many findings to take from each repository (R4); the shares are sorted by name. */
export function allocate(shares: Share[], perRule: number): void {
  const total = shares.reduce((n, s) => n + s.count, 0);
  if (total <= perRule) {
    for (const s of shares) s.take = s.count;
    return;
  }
  for (const s of shares) {
    s.take = Math.min(s.count, Math.max(1, Math.floor((s.count * perRule) / total)));
  }
  for (;;) {
    const sum = shares.reduce((n, s) => n + s.take, 0);
    const chosen =
      sum < perRule
        ? pick(
            shares.filter((s) => s.take < s.count),
            total,
            perRule,
            true,
          )
        : sum > perRule
          ? pick(
              shares.filter((s) => s.take > 1),
              total,
              perRule,
              false,
            )
          : undefined;
    if (chosen === undefined) return;
    chosen.take += sum < perRule ? 1 : -1;
  }
}

/** `take` items drawn uniformly without replacement (a partial Fisher-Yates). */
function drawFrom<T>(items: readonly T[], take: number, next: () => number): T[] {
  const pool = [...items];
  for (let i = 0; i < take; i += 1) {
    const j = i + Math.floor(next() * (pool.length - i));
    [pool[i], pool[j]] = [pool[j] as T, pool[i] as T];
  }
  return pool.slice(0, take);
}

function drawRule(
  findings: readonly SampledFinding[],
  ruleId: GuardRuleId,
  o: DrawOptions,
): SampledFinding[] {
  const byRepo = new Map<string, SampledFinding[]>();
  for (const f of findings) byRepo.set(f.repo, [...(byRepo.get(f.repo) ?? []), f]);
  const shares: Share[] = [...byRepo.keys()]
    .sort(compare)
    .map((repo) => ({ repo, count: byRepo.get(repo)?.length ?? 0, take: 0 }));
  allocate(shares, o.perRule);
  const next = streamFor(o.seed, ruleId);
  return shares.flatMap((s) => drawFrom(byRepo.get(s.repo) ?? [], s.take, next)).sort(byCanonical);
}

export function drawSample(
  records: readonly ChangeRecord[],
  o: DrawOptions,
): Map<GuardRuleId, SampledFinding[]> {
  const asked = o.rules ?? GUARD_RULE_IDS;
  for (const id of asked) {
    if (!GUARD_RULE_IDS.includes(id)) throw new Error(`unknown rule id: ${String(id)}`);
  }
  const all = flatten(records).sort(byCanonical);
  const sample = new Map<GuardRuleId, SampledFinding[]>();
  for (const ruleId of GUARD_RULE_IDS.filter((id) => asked.includes(id))) {
    sample.set(
      ruleId,
      drawRule(
        all.filter((f) => f.ruleId === ruleId),
        ruleId,
        o,
      ),
    );
  }
  return sample;
}

// ------------------------------------------------------------------------------ the sheet

export interface SheetMeta {
  perRule: number;
  /** Each repository's URL, `null` for ours. */
  urls: ReadonlyMap<string, string | null | undefined>;
}

/** A fence longer than any backtick run inside the text. */
function fenceFor(text: string): string {
  const longest = Math.max(0, ...(text.match(/`+/g) ?? []).map((run) => run.length));
  return '`'.repeat(Math.max(3, longest + 1));
}

function commitCell(f: SampledFinding, urls: SheetMeta['urls']): string {
  const label = `${f.repo}@${f.sha.slice(0, 7)}`;
  const url = urls.get(f.repo);
  if (url === undefined || url === null) return label;
  return `[${label}](${url.replace(/\.git$/, '')}/commit/${f.sha})`;
}

const oneLine = (text: string) => text.replace(/\s+/g, ' ').trim();

async function rowMarkdown(
  f: SampledFinding,
  n: number,
  excerpt: (f: SampledFinding) => Promise<string>,
  meta: SheetMeta,
): Promise<string> {
  const text = (await excerpt(f)).replace(/\s+$/, '');
  const fence = fenceFor(text);
  const where = f.line === null ? `${f.path} (no line)` : `\`${f.path}:${f.line}\``;
  return [
    `### ${f.ruleId} ${n}`,
    '',
    `- commit: ${commitCell(f, meta.urls)}`,
    `- message: ${oneLine(f.message)}`,
    `- location: ${where}`,
    '',
    `${fence}diff`,
    text,
    fence,
    '',
    '- true:',
    '- wanted:',
    '- note:',
    '',
  ].join('\n');
}

export async function sheetMarkdown(
  sample: Map<GuardRuleId, SampledFinding[]>,
  excerpt: (f: SampledFinding) => Promise<string>,
  meta: SheetMeta = { perRule: SAMPLE_PER_RULE, urls: new Map() },
): Promise<string> {
  const parts = [
    '# Test protection sample',
    '',
    "For every row answer `true` (did the statement's fact happen as written, with the right names, files and counts) and `wanted` (would a reviewer want to see it) with yes or no. `note` is free text. The tally fails on a row left unanswered.",
    '',
  ];
  for (const [ruleId, findings] of sample) {
    const small = findings.length < meta.perRule;
    parts.push(
      `## ${ruleId}`,
      '',
      `Target: ${meta.perRule}. Rows: ${findings.length}.${small ? ' Small sample: every finding was taken.' : ''}`,
      '',
    );
    for (const [i, f] of findings.entries()) {
      parts.push(await rowMarkdown(f, i + 1, excerpt, meta));
    }
  }
  return `${parts.join('\n')}\n`;
}

// ------------------------------------------------------------------------------ the excerpt

const NO_DIFF = '(no diff for this path between the two commits)';
const HUNK = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/;

/** The new-file line at body index `i` of a hunk that starts at `start`. */
function hunkIndexOf(body: readonly string[], start: number, line: number): number {
  let current = start;
  for (const [i, l] of body.entries()) {
    if (l.startsWith('-')) continue;
    if (current === line) return i;
    current += 1;
  }
  return -1;
}

/** At most 40 lines of `diff`: around the hunk that holds `line`, else the start of the diff. */
export function cutExcerpt(diff: string, line: number | null): string {
  if (diff.trim() === '') return NO_DIFF;
  const lines = diff.replace(/\n$/, '').split('\n');
  const head = lines.slice(0, EXCERPT_LINES).join('\n');
  if (line === null) return head;
  for (const [h, l] of lines.entries()) {
    const m = HUNK.exec(l);
    if (m === null) continue;
    const start = Number(m[1]);
    const end = lines.findIndex((x, k) => k > h && x.startsWith('@@'));
    const body = lines.slice(h + 1, end === -1 ? undefined : end);
    const at = hunkIndexOf(body, start, line);
    if (at === -1) continue;
    const from = Math.max(0, Math.min(at - 18, body.length - (EXCERPT_LINES - 1)));
    return [l, ...body.slice(from, from + EXCERPT_LINES - 1)].join('\n');
  }
  return head;
}

/** `git diff -M <base> <sha> -- <path>` in `folder` (a merge against its first parent), cut. */
export async function diffExcerpt(
  folder: string,
  f: { base: string | null; sha: string; path: string; line: number | null },
): Promise<string> {
  if (f.base === null) return NO_DIFF;
  const r = await createGit(folder)([
    '--literal-pathspecs',
    'diff',
    '--no-color',
    '--no-ext-diff',
    '-M',
    f.base,
    f.sha,
    '--',
    f.path,
  ]);
  return r.code === 0 ? cutExcerpt(r.stdout, f.line) : `(git diff failed: ${r.stderr.trim()})`;
}

// ------------------------------------------------------------------------------ the command line

/** Every `<name>.changes.jsonl` of a run folder. */
export function readRecords(dir: string): ChangeRecord[] {
  return readdirSync(dir)
    .filter((f) => f.endsWith('.changes.jsonl'))
    .sort(compare)
    .flatMap((f) =>
      readFileSync(path.join(dir, f), 'utf8')
        .split('\n')
        .filter((l) => l.trim() !== '')
        .map((l) => JSON.parse(l) as ChangeRecord),
    );
}

/** Every summary's repository folder and URL, by name. */
export function readSummaries(dir: string): Map<string, { path: string; url: string | null }> {
  const out = new Map<string, { path: string; url: string | null }>();
  for (const f of readdirSync(dir).filter((x) => x.endsWith('.summary.json'))) {
    const s = JSON.parse(readFileSync(path.join(dir, f), 'utf8')) as {
      name: string;
      path: string;
      url: string | null;
    };
    out.set(s.name, { path: s.path, url: s.url });
  }
  return out;
}

function positiveInt(text: string, flag: string): number {
  const n = Number(text);
  if (!Number.isInteger(n) || n < 1) throw new Error(`${flag} is a positive integer`);
  return n;
}

function parseRules(text: string | undefined): GuardRuleId[] | undefined {
  if (text === undefined) return undefined;
  return text.split(',').map((raw) => {
    const id = raw.trim();
    const known = GUARD_RULE_IDS.find((r) => r === id);
    if (known === undefined) throw new Error(`unknown rule id: ${id}`);
    return known;
  });
}

async function main(): Promise<void> {
  const { values } = parseArgs({
    options: {
      in: { type: 'string' },
      out: { type: 'string' },
      seed: { type: 'string', default: String(SAMPLE_SEED) },
      'per-rule': { type: 'string', default: String(SAMPLE_PER_RULE) },
      rules: { type: 'string' },
    },
  });
  if (values.in === undefined || values.out === undefined) {
    throw new Error('--in <run dir> and --out <file> are required');
  }
  const perRule = positiveInt(values['per-rule'], '--per-rule');
  const rules = parseRules(values.rules);
  const sample = drawSample(readRecords(values.in), {
    seed: positiveInt(values.seed, '--seed'),
    perRule,
    ...(rules === undefined ? {} : { rules }),
  });
  const summaries = readSummaries(values.in);
  const urls = new Map([...summaries].map(([name, s]) => [name, s.url]));
  const markdown = await sheetMarkdown(
    sample,
    (f) => {
      const folder = summaries.get(f.repo)?.path;
      return folder === undefined ? Promise.resolve(NO_DIFF) : diffExcerpt(folder, f);
    },
    { perRule, urls },
  );
  await writeFile(values.out, markdown);
  for (const [ruleId, findings] of sample) {
    process.stdout.write(`${ruleId}: ${findings.length} rows\n`);
  }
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
