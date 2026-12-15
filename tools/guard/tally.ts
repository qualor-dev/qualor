/**
 * Tallies a filled sample sheet against the release bar of §8.7 (plan TC-2):
 * `pnpm guard:tally --sheet <file> --summaries <run dir>`.
 * A rule ships when at least 95% of its read statements are true and it fires on at most 1 in 10
 * PR-like changes. Prints a Markdown table; exits non-zero and names the row when an answer is
 * missing or is not yes or no.
 */
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { GUARD_RULE_IDS, type GuardRuleId } from '@qualor/shared';
import type { RuleRate } from './replay';
import { SAMPLE_PER_RULE } from './sample';

export interface Tally {
  ruleId: GuardRuleId;
  read: number;
  trueCount: number;
  wanted: number;
  prLikeRate: number;
  allRate: number;
  smallSample: boolean;
  verdict: 'ships' | 'below the bar';
}

interface Row {
  number: number;
  answers: Map<string, string>;
}

interface Section {
  ruleId: GuardRuleId;
  target: number;
  rows: Row[];
}

const SECTION = /^##\s+(\S+)\s*$/;
const ROW = /^###\s+\S+\s+(\d+)\s*$/;
const TARGET = /^Target:\s*(\d+)/i;
const ANSWER = /^-\s*(true|wanted|note)\s*:(.*)$/i;
const FENCE = /^(`{3,})/;

const ruleIdOf = (text: string): GuardRuleId | undefined => GUARD_RULE_IDS.find((r) => r === text);

/** Whether `line` closes a fence opened with `open` (only backticks, at least as many). */
const closesFence = (line: string, open: string) =>
  /^`+\s*$/.test(line.trim()) && line.trim().length >= open.length;

/** The sections of a sheet, in order. Lines inside fenced excerpts are never read. */
function parseSheet(markdown: string): Section[] {
  const sections: Section[] = [];
  let fence: string | null = null;
  for (const line of markdown.split(/\r?\n/)) {
    if (fence !== null) {
      if (closesFence(line, fence)) fence = null;
      continue;
    }
    const open = FENCE.exec(line)?.[1];
    if (open !== undefined) {
      fence = open;
      continue;
    }
    readSheetLine(sections, line);
  }
  return sections;
}

/** Applies one line outside a fence to the sheet read so far: a section, target, row or answer. */
function readSheetLine(sections: Section[], line: string): void {
  const section = sections.at(-1);
  const id = ruleIdOf(SECTION.exec(line)?.[1] ?? '');
  if (id !== undefined) {
    sections.push({ ruleId: id, target: SAMPLE_PER_RULE, rows: [] });
    return;
  }
  const target = TARGET.exec(line)?.[1];
  if (section !== undefined && target !== undefined && section.rows.length === 0) {
    section.target = Number(target);
    return;
  }
  const rowNumber = ROW.exec(line)?.[1];
  if (section !== undefined && rowNumber !== undefined) {
    section.rows.push({ number: Number(rowNumber), answers: new Map() });
    return;
  }
  const answer = ANSWER.exec(line);
  const row = section?.rows.at(-1);
  if (answer !== null && row !== undefined) {
    row.answers.set((answer[1] ?? '').toLowerCase(), (answer[2] ?? '').trim());
  }
}

const yesNo = (value: string | undefined): boolean | undefined => {
  const v = value?.trim().toLowerCase();
  if (v === 'yes') return true;
  return v === 'no' ? false : undefined;
};

/** One message per row whose `true` or `wanted` is not yes or no. */
function unanswered(section: Section): string[] {
  return section.rows.flatMap((row) =>
    ['true', 'wanted']
      .filter((key) => yesNo(row.answers.get(key)) === undefined)
      .map((key) => `${section.ruleId} row ${row.number}: ${key} is not answered with yes or no`),
  );
}

const countYes = (section: Section, key: string) =>
  section.rows.filter((r) => yesNo(r.answers.get(key)) === true).length;

const rateOf = (withFinding: number, changes: number) =>
  changes === 0 ? 0 : withFinding / changes;

function tallyOf(section: Section, rate: RuleRate | undefined): Tally {
  const read = section.rows.length;
  const trueCount = countYes(section, 'true');
  const withFinding = rate?.prLikeWithFinding ?? 0;
  const changes = rate?.prLikeChanges ?? 0;
  const truthOk = read === 0 || trueCount * 100 >= read * 95;
  return {
    ruleId: section.ruleId,
    read,
    trueCount,
    wanted: countYes(section, 'wanted'),
    prLikeRate: rateOf(withFinding, changes),
    allRate: rateOf(rate?.allWithFinding ?? 0, rate?.allChanges ?? 0),
    smallSample: read < section.target,
    verdict: truthOk && withFinding * 10 <= changes ? 'ships' : 'below the bar',
  };
}

export function tallySheet(markdown: string, rates: readonly RuleRate[]): Tally[] {
  const sections = parseSheet(markdown);
  const failures = sections.flatMap(unanswered);
  if (failures.length > 0)
    throw new Error(`the sheet is not fully answered:\n${failures.join('\n')}`);
  return sections.map((s) =>
    tallyOf(
      s,
      rates.find((r) => r.ruleId === s.ruleId),
    ),
  );
}

/** Each rule's rates summed over every summary in a run folder. */
export function pooledRates(dir: string): RuleRate[] {
  const pooled = new Map<GuardRuleId, RuleRate>(
    GUARD_RULE_IDS.map((ruleId) => [
      ruleId,
      {
        ruleId,
        prLikeChanges: 0,
        prLikeWithFinding: 0,
        allChanges: 0,
        allWithFinding: 0,
        findings: 0,
      },
    ]),
  );
  for (const f of readdirSync(dir).filter((x) => x.endsWith('.summary.json'))) {
    const summary = JSON.parse(readFileSync(path.join(dir, f), 'utf8')) as { rates: RuleRate[] };
    for (const r of summary.rates) {
      const sum = pooled.get(r.ruleId);
      if (sum === undefined) continue;
      sum.prLikeChanges += r.prLikeChanges;
      sum.prLikeWithFinding += r.prLikeWithFinding;
      sum.allChanges += r.allChanges;
      sum.allWithFinding += r.allWithFinding;
      sum.findings += r.findings;
    }
  }
  return [...pooled.values()];
}

const percent = (rate: number) => `${(rate * 100).toFixed(1)}%`;

export function tallyTable(rows: readonly Tally[]): string {
  return [
    '| Rule | Read | True | Wanted | PR-like rate | All rate | Small sample | Verdict |',
    '| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |',
    ...rows.map(
      (t) =>
        `| ${t.ruleId} | ${t.read} | ${t.trueCount} | ${t.wanted} | ${percent(t.prLikeRate)} | ${percent(t.allRate)} | ${t.smallSample ? 'yes' : 'no'} | ${t.verdict} |`,
    ),
    '',
  ].join('\n');
}

function main(): void {
  const { values } = parseArgs({
    options: { sheet: { type: 'string' }, summaries: { type: 'string' } },
  });
  if (values.sheet === undefined || values.summaries === undefined) {
    throw new Error('--sheet <file> and --summaries <run dir> are required');
  }
  const rows = tallySheet(readFileSync(values.sheet, 'utf8'), pooledRates(values.summaries));
  process.stdout.write(tallyTable(rows));
}

if (
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  try {
    main();
  } catch (error: unknown) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  }
}
