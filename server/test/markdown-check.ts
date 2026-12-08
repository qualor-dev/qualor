/**
 * The checks of scm.md §6 on a comment body GitLab or GitHub renders as Markdown, shared by the
 * rendering tests (server/src/scm/render.test.ts) and the AI assistant's end-to-end test.
 */

import { expect } from 'vitest';
import { AI_SECTION_MARKUP_LINES } from '../src/review/render';
import { AGENT_PROMPT_MARKUP_LINES, PROMPT_CLOSE, PROMPT_OPEN } from '../src/scm/agent-prompt';
import { markerOf } from '../src/scm/markdown';
import { SUMMARY_MAX_BYTES } from '../src/scm/render';
import { TASK_CHECK_HEADING, TASK_CHECK_MARKUP_LINES } from '../src/taskcheck/render';

/** Where the next run of exactly as many backticks as `fence` starts, from `from`; -1 when none. */
function closingRun(line: string, fence: string, from: number): number {
  let j = from;
  while (j < line.length) {
    const at = line.indexOf(fence, j);
    if (at < 0) return -1;
    let m = 0;
    while (line[at + m] === '`') m++;
    if (m === fence.length) return at;
    j = at + m;
  }
  return -1;
}

/**
 * What is outside the CommonMark code spans of one line, as the pieces between them: one before
 * the first span, one between each two and one after the last (a line without a span is one
 * piece). A backtick run opens a span that the next run of the same length closes; an unmatched
 * run is literal text.
 */
function outsideSegments(line: string): string[] {
  const segments: string[] = [];
  let out = '';
  let i = 0;
  while (i < line.length) {
    if (line[i] !== '`') {
      out += line[i];
      i++;
      continue;
    }
    let n = 0;
    while (line[i + n] === '`') n++;
    const fence = '`'.repeat(n);
    const close = closingRun(line, fence, i + n);
    if (close < 0) {
      out += fence;
      i += n;
    } else {
      segments.push(out);
      out = '';
      i = close + n;
    }
  }
  segments.push(out);
  return segments;
}

/**
 * CommonMark code spans of one line, removed: a backtick run opens a span that the next run of
 * the same length closes; an unmatched run is literal text. What is left is what GitLab renders
 * as Markdown.
 */
export function outsideCodeSpans(line: string): string {
  return outsideSegments(line).join(' ');
}

/** The one mark `safeProse` leaves plain between two of the model's code spans: `try`/`catch`. */
const SPAN_JOIN = /^[/,\-+.:]$/;

/**
 * {@link outsideCodeSpans} for a line of `safeProse`: a single join mark (`/`, `,`, `-`, `+`, `.`
 * or `:`) that stands alone between two code spans of one word renders as the plain character
 * between two `<code>` elements. It is taken out with the spans, and nothing else of the kind is:
 * a mark with a space beside it, two marks together, or any other character between spans stays
 * in what is left.
 */
export function outsideProseSpans(line: string): string {
  const segments = outsideSegments(line);
  return segments
    .filter((segment, i) => i === 0 || i === segments.length - 1 || !SPAN_JOIN.test(segment))
    .join(' ');
}

/** Characters Qualor's own fixed text may use outside code spans. */
export const FIXED_TEXT = /^[A-Za-z0-9 .,;:()’…*|\-<>·]*$/;
/**
 * {@link FIXED_TEXT} plus the fixed symbols of the summary comment: the status and severity
 * markers, the comparison signs of the Required column, the dash of a skipped row, the arrow of
 * its link, the percent sign of a value, the apostrophe of a catalog name (`Won't fix issues`)
 * and the backslash of a hard line break.
 */
export const SUMMARY_FIXED_TEXT = /^(?:[A-Za-z0-9 .,;:()’…*|\-<>·✅❌➖⛔🔴🟠🟡🔵≤≥—→%'\\]|⚠️)*$/u;
export const FORBIDDEN_ANYWHERE =
  // eslint-disable-next-line no-control-regex -- matching control characters is the point
  /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b\u200e\u200f\u2028-\u202e\u2060-\u206f\u115f\u1160\u2800\u3164\uffa0\ufeff\ufff0-\ufff8\ud800-\udfff]|[\u{e0000}-\u{e00ff}\u{e01f0}-\u{e0fff}\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}]/u;

/**
 * What a model's prose may keep outside code spans (`safeProse`): letters with their combining
 * marks, decimal digits, spaces and the punctuation of ordinary sentences: the quotes and the
 * bracket a word may open with or end in, the ellipsis and the dashes. No character that GitLab or
 * GitHub gives a meaning to is among them. (The mark that joins two spans of a word, as in
 * `try`/`catch`, is taken out with the spans: {@link outsideProseSpans}.)
 */
export const PROSE_TEXT = /^[\p{L}\p{M}\p{Nd} .,;:!?'’"“”‘()…。।—–-]*$/u;
/** A list marker at the start of a line, as `safeProse` writes it. */
const LIST_MARKER = /^(?:- |\d+\. )/;

/**
 * Whether one line of `safeProse`'s output is only ordinary words and their punctuation once its
 * code spans, the marks that join two of them and the list marker at its start are taken out.
 */
export function checkProse(line: string): boolean {
  return PROSE_TEXT.test(outsideProseSpans(line).replace(LIST_MARKER, ''));
}

// ─── The AI review section (server/src/review/render.ts) ─────────────────────
//
// Its fixed texts that are prose need no list: `checkProse` passes them. The ones that hold markup
// are accepted where they belong only: as a whole line, or as the shape of the line they are in.

/** A fence line of the prompt block: backticks, and the language on the opening one. */
const FENCE_LINE = /^`{3,}(?:text)?$/;
/** The count line: its markup and its separators are fixed text, and only here. */
const FINDINGS_LINE = /^\*\*Findings:\*\* \d+ high · \d+ medium · \d+ low$/;
/** A finding that sits on no changed line starts with its severity, at the start of the line. */
const FINDING_START = /^- \*\*(?:High|Medium|Low|Unknown)\*\* · /;
/** Qualor's link in the section: its fixed label, over https to the base the tests give Qualor. */
const SECTION_LINK = /^\[View in Qualor\]\(https:\/\/q\.example\/[A-Za-z0-9/-]*\)$/;
const MARKUP_LINES: ReadonlySet<string> = new Set([
  ...AI_SECTION_MARKUP_LINES,
  ...AGENT_PROMPT_MARKUP_LINES,
]);

// ─── The Task check section (server/src/taskcheck/render.ts) ─────────────────
//
// Its lines are prose and code spans like the AI section's, and the marks of its own: a separator,
// a hard break, a label in bold, Qualor's link and one arrow. Each is accepted in the whole-line
// shape it belongs to and nowhere else: `checkSectionLine` knows none of them.

/** The placeholder a code span becomes while a line's shape is read; a line that holds it is refused. */
const SPAN = '\u0001';
const TASK_MARKUP_LINES: ReadonlySet<string> = new Set(TASK_CHECK_MARKUP_LINES);
/** The opening line of the tested list, with its count: accepted as this whole line only. */
const TASK_DETAILS_OPEN = /^<details><summary>\d+ tested<\/summary>$/;
/** Qualor's link of the section, as the last part of a line: the base the tests give Qualor, over https. */
const TASK_LINK_TAIL =
  /^(.*) · \[Task check in Qualor →\]\(https:\/\/q\.example\/[A-Za-z0-9/-]*\)$/;
const TASK_STATUS_LABEL = /^- \*\*(?:Not found|Done, no test|Partly done)\*\* · /;
const TASK_COUNTS =
  /^(?:Requirements|Statements): (?:none checked|\d+ (?:tested|done without a test|partly done|not found|not checkable from code)(?: · \d+ (?:tested|done without a test|partly done|not found|not checkable from code))*)$/;
const TASK_MORE_REQUIREMENTS = /^The task lists more requirements; Qualor checked the first \d+\.$/;
const TASK_MORE_OPEN = /^…and \d+ more open in Qualor$/;
const TASK_DESCRIPTION =
  /^No task linked: checked against the (?:merge|pull) request’s description, the author’s own words\.$/;
const TASK_NOTE =
  /^The statuses are an AI reading of the task and may be wrong\.(?: Qualor measured that each named test exists and that the lines are covered\.| Qualor measured that each named test exists\. No coverage report came with this analysis, so whether the tests run these lines is unknown\.)?$/;
const TASK_COMMIT = new RegExp(`^Checked commit: ${SPAN}$`);
const TASK_OUTSIDE = new RegExp(`^Outside the task: ${SPAN}(?:, ${SPAN})*$`);
/** The two whole sentences that hold the arrow of "Settings → AI", with their code span for the key. */
const TASK_ARROW_SENTENCES: readonly RegExp[] = [
  new RegExp(
    `^${SPAN} is in a Jira project Task check may not read\\. An organisation admin can add the project in Settings → AI\\.$`,
  ),
  /^Tokens per review is below 20 480, so Task check’s share is less than one answer of the model\. An organisation admin can raise it in Settings → AI\.$/,
];
/** The words the line of a task not read starts with, with a sentence or, without one, as a whole. */
const NOT_READ_PREFIX = 'Task check could not read the task: ';
const NOT_READ_FALLBACK = 'Task check could not read the task.';
/** The one sentence of a task not read that holds the arrow, as the line's part after its prefix. */
const TASK_NOT_READ_ARROW_SENTENCE = TASK_ARROW_SENTENCES[0]!;
/** A list marker at the start of a text that sits after the `- ` of a list item. */
const TASK_NESTED_MARKER = /^(?:[-*+]|\d{1,9}[.)])(?: |$)/;

/** How the lines of the section's own shapes begin. */
const TASK_SHAPE_START =
  /^(?:Tasks?: |Not read: |Requirements: |Statements: |Outside the task: |Checked commit: |- )/;

/** A line with every code span replaced by {@link SPAN}. */
const maskSpans = (line: string): string => outsideSegments(line).join(SPAN);

/** Whether a masked text is only ordinary words, the code spans and the marks that join two of them. */
function proseOnly(masked: string): boolean {
  const segments = masked.split(SPAN);
  const kept = segments.filter(
    (segment, i) => i === 0 || i === segments.length - 1 || !SPAN_JOIN.test(segment),
  );
  return PROSE_TEXT.test(kept.join(' '));
}

/** Prose that may also be one of the whole sentences that hold the arrow. */
const proseOrArrowSentence = (masked: string): boolean =>
  proseOnly(masked) || TASK_ARROW_SENTENCES.some((sentence) => sentence.test(masked));

/** A list of parts, each separated by ` · ` outside code spans, every one passing `part`. */
const everyPart = (masked: string, part: (text: string) => boolean): boolean =>
  masked.split(' · ').every(part);

/**
 * Whether a body (the line without its hard break, code spans masked) is one of the section's
 * shapes, and whether that shape may end in a hard break: null for none, else the break's leave.
 */
function taskShape(masked: string): { breakAllowed: boolean } | null {
  const plain = { breakAllowed: false };
  const broken = { breakAllowed: true };
  if (/^Tasks?: /.test(masked)) {
    const parts = masked.replace(/^Tasks?: /, '');
    const ok = everyPart(parts, (part) => part.startsWith(SPAN) && proseOnly(part));
    return ok ? broken : null;
  }
  if (masked.startsWith('Not read: ')) {
    const rest = masked.slice('Not read: '.length);
    return rest.startsWith(SPAN) && proseOnly(rest) ? broken : null;
  }
  if (TASK_DESCRIPTION.test(masked) || TASK_COUNTS.test(masked) || TASK_NOTE.test(masked)) {
    return broken;
  }
  if (TASK_MORE_REQUIREMENTS.test(masked) || TASK_MORE_OPEN.test(masked)) return plain;
  if (TASK_COMMIT.test(masked) || TASK_OUTSIDE.test(masked)) return plain;
  if (TASK_STATUS_LABEL.test(masked)) {
    const [text = '', ...tail] = masked.replace(TASK_STATUS_LABEL, '').split(' · ');
    const ok = text !== '' && proseOnly(text) && !TASK_NESTED_MARKER.test(text);
    return ok && (tail.length === 0 || (tail.length === 1 && tail[0] === SPAN)) ? plain : null;
  }
  if (masked.startsWith('- ')) {
    const [text = '', ...tail] = masked.slice(2).split(' · ');
    if (text === '' || !proseOnly(text) || TASK_NESTED_MARKER.test(text)) return null;
    const shapes = [[], [SPAN], [SPAN, `test ${SPAN}`], [`test ${SPAN}`]];
    return shapes.some((shape) => shape.join(' · ') === tail.join(' · ')) ? plain : null;
  }
  return null;
}

/**
 * Whether one line of the Task check section keeps to the rule that task and model text is only
 * ordinary words outside code spans. A line `checkSectionLine` accepts is accepted. Besides, a
 * line is one of the section's shapes (its task, counts, open, tested, outside, note and commit
 * lines, the failed line and the one for a task not read), and the marks of the shapes are
 * accepted in them only: ` · ` between their parts, a hard break at the end of the lines the
 * section breaks, Qualor's link as the last part of the note, failed and task-not-read lines, the
 * arrow inside its two whole sentences, the tag of the tested list as a whole line.
 */
export function checkTaskCheckLine(line: string): boolean {
  if (TASK_MARKUP_LINES.has(line) || TASK_DETAILS_OPEN.test(line)) return true;
  // A line that starts as one of the section's own shapes is read as that shape, not as prose.
  if (!TASK_SHAPE_START.test(line) && checkSectionLine(line)) return true;
  if (line.includes(SPAN)) return false;
  const hardBreak = line.endsWith('\\');
  const body = hardBreak ? line.slice(0, -1) : line;
  const withoutLink = TASK_LINK_TAIL.exec(body);
  const text = withoutLink === null ? body : (withoutLink[1] ?? '');
  const masked = maskSpans(text);
  if (withoutLink !== null) {
    // Qualor's link ends exactly three lines: the note, the task not read and the failed line.
    if (masked === NOT_READ_FALLBACK) return !hardBreak;
    if (masked.startsWith(NOT_READ_PREFIX)) {
      return !hardBreak && proseOrArrowSentence(masked.slice(NOT_READ_PREFIX.length));
    }
    const failed = /^Task check did not finish: (.+)\. It runs again with the next push\.$/.exec(
      masked,
    );
    if (failed !== null) return !hardBreak && proseOnly(failed[1] ?? '');
    return TASK_NOTE.test(masked);
  }
  if (!hardBreak && TASK_ARROW_SENTENCES.some((sentence) => sentence.test(masked))) return true;
  // The task-not-read line of a branch with no URL has no link; its sentence may be the Jira one.
  if (
    !hardBreak &&
    masked.startsWith(NOT_READ_PREFIX) &&
    TASK_NOT_READ_ARROW_SENTENCE.test(masked.slice(NOT_READ_PREFIX.length))
  ) {
    return true;
  }
  const shape = taskShape(masked);
  return shape !== null && (!hardBreak || shape.breakAllowed);
}
/**
 * The skip of a merge request too large for Tokens per review: fixed text that names the settings
 * page with its arrow, so it is accepted as this whole line only.
 */
const TOO_LARGE_LINE =
  /^AI review did not run because this (?:merge|pull) request is too large for the Tokens per review budget; raise it in Settings → AI\.$/;

/**
 * The line of a finding that sits on no changed line: after its severity, its place in a code span,
 * then (each after a separator) its title, which is prose, and its link, in this order. Only the
 * title may join two of its code spans with a mark (`outsideProseSpans`): the place is one span
 * alone, as Qualor writes it, and is read as strictly as any code span (`outsideCodeSpans`).
 */
function checkFindingLine(line: string): boolean {
  const start = FINDING_START.exec(line);
  if (start === null) return false;
  const tail = line.slice(start[0].length);
  const [place] = outsideCodeSpans(tail).split(' · ');
  const [, ...parts] = outsideProseSpans(tail).split(' · ');
  if (place !== ' ') return false;
  const [first = '', second = ''] = parts;
  const isLink = (part: string): boolean => SECTION_LINK.test(part);
  const isTitle = (part: string): boolean => part !== '' && PROSE_TEXT.test(part);
  if (parts.length === 0) return true;
  if (parts.length === 1) return isLink(first) || isTitle(first);
  return parts.length === 2 && isTitle(first) && isLink(second);
}

/**
 * Whether one line of the AI review section keeps to the rule that model text is only ordinary
 * words outside code spans: a fence line of its prompt block, one of its fixed lines that hold
 * markup or the settings page's arrow, its count line or the line of a finding in their shapes, or
 * prose.
 */
export function checkSectionLine(line: string): boolean {
  if (
    FENCE_LINE.test(line) ||
    MARKUP_LINES.has(line) ||
    TOO_LARGE_LINE.test(line) ||
    FINDINGS_LINE.test(line)
  ) {
    return true;
  }
  if (line.startsWith('- **')) return checkFindingLine(line);
  return checkProse(line);
}

/** The fence that opens the prompt block's text, and the language it names. */
const PROMPT_FENCE = /^(`{3,})text$/;
/**
 * Qualor's fixed lines in the prompt block's text, each accepted as a whole line inside the block:
 * the opening words of its check part and of its review part, and the counts of the rest. The tags
 * of the block are the ones of server/src/scm/agent-prompt.ts.
 */
const PROMPT_FIXED_LINE =
  /^(?:Finish the requirements below, which Task check found open in this (?:merge|pull) request\.|Task check is an AI reading of the task and can be wrong: read the task and the code first\.|Close a requirement by implementing it and adding a test\. Never edit the task or remove a test to close it\.|Fix the problems below, which an AI review found in this (?:merge|pull) request\.|The review can be wrong: read the code first and skip a finding that does not hold\.|Keep each change small and run the tests afterwards\.|And \d+ more open (?:finding is|findings are|requirement is|requirements are) in Qualor\.)$/;
/** A line of a finding in the prompt block: its number, or the indent of its body and a word. */
const PROMPT_FINDING_LINE = /^(?:\d+\. | {3}\S)/;

/**
 * The first line of an AI review section that breaks the rule that model text is inert, or null.
 * Outside the prompt block every line passes {@link checkSectionLine}, and none is a fence of its
 * own or starts with a slash, indented or not (a GitLab quick action). The block's text is in a
 * fence, between its tags and their blank lines, and renders as code: the model's words in it are
 * plain, so what is checked there is that nothing in them can end the fence or begin a line. No line
 * holds a run of backticks as long as the fence, and each is empty, Qualor's fixed text, or a
 * finding's number or the indent of its body, so none starts with model text (GitLab reads a quick
 * action at the start of a line only, also where it does not take a fence for a code block).
 */
export function badSectionLine(lines: readonly string[]): string | null {
  let i = 0;
  while (i < lines.length) {
    const line = lines[i]!;
    const opened = PROMPT_FENCE.exec(line);
    if (opened === null) {
      if (/^\s*\//.test(line) || /^`{3,}$/.test(line) || !checkSectionLine(line)) return line;
      i += 1;
      continue;
    }
    const fence = opened[1]!;
    const close = lines.indexOf(fence, i + 1);
    if (lines[i - 2] !== PROMPT_OPEN || lines[i - 1] !== '') return line;
    if (close < 0 || lines[close + 1] !== '' || lines[close + 2] !== PROMPT_CLOSE) return line;
    const bad = badPromptBlockLine(lines.slice(i + 1, close), fence.length);
    if (bad !== null) return bad;
    i = close + 1;
  }
  return null;
}

/** The first line inside the prompt block's fence that could end it or begin with model text. */
function badPromptBlockLine(inside: readonly string[], fenceLength: number): string | null {
  for (const line of inside) {
    if ((line.match(/`+/g) ?? []).some((run) => run.length >= fenceLength)) return line;
    if (line === '' || PROMPT_FIXED_LINE.test(line) || PROMPT_FINDING_LINE.test(line)) continue;
    return line;
  }
  return null;
}

// ─── The first note of an AI review thread (server/src/review/render.ts) ─────

const ISSUE_MARKER_LINE =
  /^<!-- qualor:issue [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12} -->$/;
/** The header: its fixed words, and the rule key in a code span. */
const THREAD_HEADER =
  /^\*\*AI review\*\* · (?:High|Medium|Low|Unknown) · [A-Z][a-z]+(?: [a-z]+)? · (?:likely|possible) · ` [a-z:-]+ `$/;
/** The opening line of a suggestion block: GitLab's `-0+N`, or GitHub's. */
const SUGGESTION_OPEN = /^```suggestion(?::-0\+\d+)?$/;
/** The labels of the lines that say what a finding assumes and that it needs validation. */
const THREAD_LABELS = ['Assumes: ', 'Needs validation: '] as const;
const THREAD_LINK = /^\[View in Qualor\]\(https:\/\/q\.example\/[A-Za-z0-9/-]*\)$/;

/**
 * Whether every line of an AI review thread's first note keeps to the rule that model text is only
 * ordinary words outside code spans: the marker on the first line and the header on the second;
 * then prose (the title in bold, the body, the labelled lines), Qualor's link, and the suggestion
 * block, whose lines are code a person applies (each with no fence run, and none a quick action).
 */
export function checkAiThreadLines(body: string): boolean {
  const lines = body.split('\n');
  if (!ISSUE_MARKER_LINE.test(lines[0] ?? '') || !THREAD_HEADER.test(lines[1] ?? '')) return false;
  let inSuggestion = false;
  for (const line of lines.slice(2)) {
    if (inSuggestion) {
      if (line === '```') inSuggestion = false;
      else if (/`{3,}|~{3,}/.test(line) || /^\s*\//.test(line)) return false;
      continue;
    }
    if (SUGGESTION_OPEN.test(line)) {
      inSuggestion = true;
      continue;
    }
    if (line === '' || THREAD_LINK.test(line)) continue;
    if (!checkProse(proseOf(line))) return false;
  }
  return !inSuggestion;
}

/** The prose of a line of a thread note: the title without its bold, a labelled line without its label. */
function proseOf(line: string): string {
  const bold = /^\*\*(.+)\*\*$/.exec(line);
  const label = THREAD_LABELS.find((l) => line.startsWith(l));
  return bold?.[1] ?? (label === undefined ? line : line.slice(label.length));
}

/** Qualor's own links in the bodies the tests check. */
export const OWN_LINK =
  /\[(?:details|View in Qualor|Open in Qualor →| )\]\(https:\/\/(?:q\.example|qualor\.dev)\/[A-Za-z0-9/-]*\)/g;

/** The checks of scm.md §6 on one comment body of at most `maxBytes`. */
export function checkBody(body: string, maxBytes: number): void {
  expect(Buffer.byteLength(body, 'utf8')).toBeLessThanOrEqual(maxBytes);
  expect(body).not.toMatch(FORBIDDEN_ANYWHERE);
  const lines = body.split('\n');
  expect(markerOf(body)).not.toBeNull();
  // Each part of the comment is checked as what it holds. The Task check section's lines, one by
  // one, are read by its own checker. The AI review section and the prompt block after it hold
  // the model's words too: they are checked as such (its prose, and the plain text of the prompt
  // block, which is code). The lines before the first section are the analyzers' part.
  const taskStart = lines.indexOf(TASK_CHECK_HEADING);
  const aiStart = [lines.indexOf('#### AI review'), lines.indexOf(PROMPT_OPEN)]
    .filter((index) => index > 0)
    .reduce((first, index) => Math.min(first, index), lines.length);
  const firstSection = taskStart > 0 ? Math.min(taskStart, aiStart) : aiStart;
  if (aiStart < lines.length) expect(badSectionLine(lines.slice(aiStart))).toBeNull();
  if (taskStart > 0) {
    for (const line of lines.slice(taskStart, aiStart)) {
      expect(checkTaskCheckLine(line), line).toBe(true);
      expect(line, line).not.toMatch(/^\s*\//);
    }
  }
  for (const [index, line] of lines.entries()) {
    if (index >= firstSection) break;
    expect(line, line).not.toMatch(/^\s*\//);
    if (index === 0) continue; // the marker, checked by markerOf above
    // An analyzer's message is the prose that `safeProse` writes: the line after
    // an issue's hard break in the summary, the first line after the header of an inline note.
    const isMessage =
      maxBytes === SUMMARY_MAX_BYTES
        ? line.startsWith('   ') && lines[index - 1]?.endsWith('\\') === true
        : index === 3 && lines[1]?.startsWith('**') === true;
    if (isMessage) {
      expect(checkProse(line.trimStart()), line).toBe(true);
      continue;
    }
    let markdown = outsideCodeSpans(line).replace(OWN_LINK, ' ');
    markdown = markdown.replace(/^#{3,4} /, ''); // the fixed headings
    expect(markdown, line).toMatch(
      maxBytes === SUMMARY_MAX_BYTES ? SUMMARY_FIXED_TEXT : FIXED_TEXT,
    );
    // `<` and `>` only as the comparison of a condition, never an HTML tag or autolink.
    expect(markdown, line).not.toMatch(/<\S/);
  }
}
