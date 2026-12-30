import type { ScmProvider } from '@qualor/shared';
import { PROMPT_FINDINGS, type FixPromptFinding } from '../review/render';
import { ANSWER_LIMITS } from '../review/schemas';
import { STATUS_LABEL, type TaskCheckSummaryState } from '../taskcheck/render';
import { OPEN_STATUSES, type RowStatus } from '../taskcheck/stored';
import { MAX_PATH_CHARS, plainProse, plainValue } from './markdown';

/*
 * The "Prompt for an AI agent" block of the summary comment, for GitLab and GitHub alike: a
 * collapsed block that holds one fenced text an agent reads. It lists what is open, in two parts of
 * its own, each with its own introduction: the requirements Task check found open, then the
 * findings an AI review found. The block renders none of its text, and nothing in it can end it
 * (the fence is longer than any run of backticks inside it), so the words of the task, of the model
 * and of the repository are plain here, cleaned (`plainProse`), as an agent reads them. Every line
 * starts with Qualor's own text, a number or the indent of a body.
 *
 * The block has its own bound and is the first part of the comment to give way: it lists fewer
 * findings, then fewer requirements, and shows nothing when not even one item fits.
 */

/** The tags of the block, each written whole on a line of its own. */
export const PROMPT_OPEN = '<details><summary>Prompt for an AI agent</summary>';
export const PROMPT_CLOSE = '</details>';
/** The most bytes of the block; the summary comment as a whole has 16 KiB. */
export const AGENT_PROMPT_MAX_BYTES = 4 * 1024;
/** The fixed lines of the block that hold markup. */
export const AGENT_PROMPT_MARKUP_LINES: readonly string[] = [PROMPT_OPEN, PROMPT_CLOSE];

/** What an item of the block keeps of the body of a finding and of the reason of a requirement. */
const PROMPT_BODY_CHARS = 600;
const PROMPT_BODY_LINES = 8;
/** What the block keeps of the text of a requirement. */
const REQUIREMENT_CHARS = 160;

/** An open requirement: what Task check found, and where it found the code. */
export interface PromptRow {
  status: Exclude<RowStatus, 'tested'>;
  text: string;
  path: string | null;
  line: number | null;
  reason: string | null;
}

export interface AgentPromptInput {
  /** The open requirements, in requirement order. */
  rows: readonly PromptRow[];
  /** The open findings the review lists, most severe first. */
  findings: readonly FixPromptFinding[];
  /** How many findings are open, those listed and the rest. */
  openFindings: number;
}

/** A status the prompt lists: one of the open ones. */
const isPromptStatus = (status: RowStatus): status is PromptRow['status'] =>
  status !== 'tested' && OPEN_STATUSES.has(status);

/** The open requirements of a finished Task check of the branch's newest analysis; none otherwise. */
export function promptRowsOf(state: TaskCheckSummaryState | null): PromptRow[] {
  if (state?.kind !== 'done' || !state.latest) return [];
  const texts = new Map(state.requirements.items.map((item) => [item.id, item.text]));
  return state.rows.flatMap((row) => {
    if (!isPromptStatus(row.status)) return [];
    const first = row.code[0];
    return [
      {
        status: row.status,
        text: texts.get(row.id) ?? '',
        path: first?.path ?? null,
        line: first?.startLine ?? null,
        reason: row.reason,
      },
    ];
  });
}

const REQUEST: Record<ScmProvider, string> = {
  gitlab: 'merge request',
  github: 'pull request',
  azure: 'pull request',
  forgejo: 'pull request',
};

const rowsIntro = (request: string): string[] => [
  `Finish the requirements below, which Task check found open in this ${request}.`,
  'Task check is an AI reading of the task and can be wrong: read the task and the code first.',
  'Close a requirement by implementing it and adding a test. Never edit the task or remove a test to close it.',
];

const findingsIntro = (request: string): string[] => [
  `Fix the problems below, which an AI review found in this ${request}.`,
  'The review can be wrong: read the code first and skip a finding that does not hold.',
  'Keep each change small and run the tests afterwards.',
];

const location = (path: string, line: number): string =>
  Number.isSafeInteger(line) && line > 0 ? `${path}:${line}` : path;

/** A path, and its line when there is one. */
const placeOf = (path: string, line: number | null): string =>
  line === null ? path : location(path, line);

/** The lines of a body under its item, indented. */
const indented = (body: string): string[] =>
  body === '' ? [] : body.split('\n').map((line) => (line === '' ? '' : `   ${line}`));

/**
 * An open requirement of the block: its place when it has one, its status, its text and a part of
 * its reason, indented under it. Plain, as the findings are: the words of the task and of the model
 * cleaned (`plainProse`), the place not code-spanned.
 */
function rowItem(row: PromptRow, index: number): string[] {
  const where = row.path === null ? '' : plainValue(placeOf(row.path, row.line), MAX_PATH_CHARS);
  const text = plainProse(row.text, { maxChars: REQUIREMENT_CHARS, maxLines: 1 });
  const reason = plainProse(row.reason ?? '', {
    maxChars: PROMPT_BODY_CHARS,
    maxLines: PROMPT_BODY_LINES,
  });
  const heading = [where, `${STATUS_LABEL[row.status]}:`, text].filter((part) => part !== '');
  return [`${index + 1}. ${heading.join(' ')}`, ...indented(reason)];
}

/**
 * A finding of the block: its place, its title and a part of its body, indented under it. The
 * block renders none of it, so they are plain, as an agent reads them: the place `path:line` and
 * the model's words cleaned (`plainProse`), not code-spanned. Each line starts with Qualor's own
 * text, the finding's number or the indent of its body.
 */
function findingItem(finding: FixPromptFinding, index: number): string[] {
  const where = plainValue(location(finding.path, finding.line), MAX_PATH_CHARS);
  const title = plainProse(finding.title, { maxChars: ANSWER_LIMITS.titleChars, maxLines: 1 });
  const body = plainProse(finding.body, {
    maxChars: PROMPT_BODY_CHARS,
    maxLines: PROMPT_BODY_LINES,
  });
  const heading = title === '' ? where : `${where} ${title}`;
  return [`${index + 1}. ${heading}`, ...indented(body)];
}

/**
 * The block: a fence longer than any run of backticks inside it (its content as it is written), so
 * that nothing in it can end it, and its text renders as code.
 */
function promptBlock(content: readonly string[]): string[] {
  let longest = 0;
  for (const line of content) {
    for (const run of line.match(/`+/g) ?? []) longest = Math.max(longest, run.length);
  }
  const fence = '`'.repeat(Math.max(3, longest + 1));
  return [PROMPT_OPEN, '', `${fence}text`, ...content, fence, '', PROMPT_CLOSE];
}

const bytesOf = (lines: readonly string[]): number => Buffer.byteLength(lines.join('\n'), 'utf8');

/** The line that says how many are left out, after a blank line; none when nothing is. */
const moreLine = (left: number, one: string, many: string): string[] =>
  left > 0 ? ['', `And ${left} more open ${left === 1 ? one : many} in Qualor.`] : [];

/**
 * The prompt for an agent: the open requirements, then the open findings, each part with how many
 * it leaves out. When the block is too big for `maxBytes`, the findings are dropped from the end
 * down to none, then the requirements from the end. Empty when not even one item fits (or there
 * is none).
 */
export function agentPromptBlock(
  input: AgentPromptInput,
  provider: ScmProvider,
  maxBytes: number,
): string[] {
  const request = REQUEST[provider];
  const rowItems = input.rows.map(rowItem);
  const findingItems = input.findings.slice(0, PROMPT_FINDINGS).map(findingItem);
  const open = Number.isSafeInteger(input.openFindings) ? Math.max(0, input.openFindings) : 0;

  const build = (rows: number, findings: number): string[] => {
    const checkPart =
      rows === 0
        ? []
        : [
            ...rowsIntro(request),
            '',
            ...rowItems.slice(0, rows).flat(),
            ...moreLine(rowItems.length - rows, 'requirement is', 'requirements are'),
          ];
    const reviewPart =
      findings === 0
        ? []
        : [
            ...findingsIntro(request),
            '',
            ...findingItems.slice(0, findings).flat(),
            ...moreLine(Math.max(0, open - findings), 'finding is', 'findings are'),
          ];
    const parts = [checkPart, reviewPart].filter((part) => part.length > 0);
    return promptBlock(parts.flatMap((part, i) => (i === 0 ? part : ['', ...part])));
  };

  // The findings go first, down to none (or down to one without requirements); then the
  // requirements, from the end.
  const steps: (readonly [number, number])[] = [];
  const fewest = rowItems.length > 0 ? 0 : 1;
  for (let findings = findingItems.length; findings >= fewest; findings -= 1) {
    steps.push([rowItems.length, findings]);
  }
  for (let rows = rowItems.length - 1; rows >= 1; rows -= 1) steps.push([rows, 0]);
  for (const [rows, findings] of steps) {
    const block = build(rows, findings);
    if (bytesOf(block) <= maxBytes) return block;
  }
  return [];
}
