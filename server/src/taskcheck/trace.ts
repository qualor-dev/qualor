import { parseModelJson, safeMultilineText, safePlainValue } from '@qualor/shared';
import type { ReviewContext } from '../review/context';
import { newNonce } from '../review/envelope';
import { scrubKeyDeep } from '../review/key-scrub';
import { answerCharLimit } from '../review/pipeline';
import { specialistData } from '../review/prompts';
import { traceUser, type TraceData } from './prompts';
import type { Converse } from './requirements';
import {
  MAX_CITATION_LINES,
  MAX_CODE_CITATIONS,
  MAX_OUTSIDE,
  MAX_ROW_REASON,
  MAX_ROW_TESTS,
  ROW_STATUSES,
  type RowStatus,
  type StoredRequirements,
} from './stored';

const MAX_PATH = 1024;
const MAX_TEST_NAME = 300;

/** What the model claims of one requirement, cut to the caps; Task 6 checks it. */
export interface TraceClaim {
  id: string;
  status: RowStatus;
  code: { path: string; startLine: number; endLine: number }[];
  tests: { path: string; name: string }[];
  reason: string | null;
  /** The model gave a row for it; false for a requirement the trace left out. */
  answered: boolean;
}

export type TraceResult =
  | { kind: 'traced'; claims: TraceClaim[]; outside: { path: string; text: string }[] }
  | { kind: 'failed'; reason: 'provider_error' | 'bad_answer' | 'time_limit' }
  | { kind: 'stopped' };

/** What the trace call is shown: the requirements, the changed files and the diff slices, no coverage. */
export function traceData(context: ReviewContext, requirements: StoredRequirements): TraceData {
  const shown = specialistData(context);
  return {
    requirements: requirements.items.map(({ id, text, quote }) => ({ id, text, quote })),
    changes: shown.changes,
    slices: shown.slices,
    omitted: {
      fromSlices: context.omittedFromSlices.length + context.unlistedFromSlices,
      unlisted: shown.unlistedChanges,
    },
  };
}

const asRecord = (value: unknown): Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};

const plain = (value: unknown, max: number): string =>
  typeof value === 'string' ? safePlainValue(value, max).trim() : '';

function citations(raw: unknown): TraceClaim['code'] {
  const kept: TraceClaim['code'] = [];
  for (const entry of Array.isArray(raw) ? raw : []) {
    const fields = asRecord(entry);
    const path = plain(fields['path'], MAX_PATH);
    const start = fields['startLine'];
    const end = fields['endLine'];
    if (path === '' || !Number.isInteger(start) || !Number.isInteger(end)) continue;
    const startLine = start as number;
    const endLine = end as number;
    if (startLine < 1 || endLine < startLine) continue;
    kept.push({
      path,
      startLine,
      endLine: Math.min(endLine, startLine + MAX_CITATION_LINES - 1),
    });
    if (kept.length === MAX_CODE_CITATIONS) break;
  }
  return kept;
}

function testsOf(raw: unknown): TraceClaim['tests'] {
  const kept: TraceClaim['tests'] = [];
  for (const entry of Array.isArray(raw) ? raw : []) {
    const fields = asRecord(entry);
    const path = plain(fields['path'], MAX_PATH);
    const name = plain(fields['name'], MAX_TEST_NAME);
    if (path === '' || name === '') continue;
    kept.push({ path, name });
    if (kept.length === MAX_ROW_TESTS) break;
  }
  return kept;
}

/** The claim of one row, or undefined when the row is not one. */
function claimOf(entry: unknown): TraceClaim | undefined {
  const fields = asRecord(entry);
  const id = fields['id'];
  if (typeof id !== 'string') return undefined;
  const status = ROW_STATUSES.find((candidate) => candidate === fields['status']);
  const reason =
    typeof fields['reason'] === 'string' ? safeMultilineText(fields['reason'], MAX_ROW_REASON) : '';
  return {
    id,
    status: status ?? 'cant_check',
    code: citations(fields['code']),
    tests: testsOf(fields['tests']),
    reason: reason === '' ? null : reason,
    answered: true,
  };
}

interface ParsedTrace {
  /** The first row of each known requirement. */
  rows: Map<string, TraceClaim>;
  outside: { path: string; text: string }[];
}

/** What an answer says, or undefined when it is not the answer asked for. */
function readTrace(
  text: string,
  ids: ReadonlySet<string>,
  providerKey: string | null,
): ParsedTrace | undefined {
  const parsed = parseModelJson(text, answerCharLimit('task-trace'));
  if (parsed === undefined) return undefined;
  const scrubbed = asRecord(scrubKeyDeep(parsed, providerKey));
  const list = scrubbed['rows'];
  if (!Array.isArray(list)) return undefined;
  const rows = new Map<string, TraceClaim>();
  for (const entry of list) {
    const claim = claimOf(entry);
    if (claim !== undefined && ids.has(claim.id) && !rows.has(claim.id)) rows.set(claim.id, claim);
  }
  const outside: ParsedTrace['outside'] = [];
  for (const entry of Array.isArray(scrubbed['outside']) ? scrubbed['outside'] : []) {
    const fields = asRecord(entry);
    const path = plain(fields['path'], MAX_PATH);
    const note =
      typeof fields['text'] === 'string' ? safeMultilineText(fields['text'], MAX_ROW_REASON) : '';
    if (path === '' || note === '') continue;
    outside.push({ path, text: note });
    if (outside.length === MAX_OUTSIDE) break;
  }
  return { rows, outside };
}

/**
 * What `accept` answers for a trace that was read (or not): `true`, or what to tell the model. An
 * answer that did not read has no words of its own: blank text makes the conversation use its
 * generic retry text.
 */
function acceptTrace(read: ParsedTrace | undefined, order: readonly string[]): true | string {
  if (read === undefined) return '';
  const missing = order.filter((id) => !read.rows.has(id));
  return missing.length === 0
    ? true
    : `Your answer has no row for these requirements: ${missing.join(', ')}. Answer again with one row for each requirement, in the required JSON.`;
}

/**
 * One `task-trace` conversation: where the merge request does each requirement and which test
 * proves it. An answer that misses requirements is asked for once more, naming the missing ids; if
 * a second answer is refused, the latest one that parsed is kept and its missing requirements are
 * filled in as `cant_check` (R6, K24).
 */
export async function traceRequirements(input: {
  data: TraceData;
  converse: Converse;
  tokenBudget: number;
  providerKey: string | null;
  deadline: number;
}): Promise<TraceResult> {
  const { data, providerKey } = input;
  const order = data.requirements.map((requirement) => requirement.id);
  const ids = new Set(order);
  const kept: { latest?: ParsedTrace } = {};
  const nonce = newNonce();
  const result = await input.converse({
    role: 'task-trace',
    user: traceUser(data, nonce),
    nonce,
    tokenBudget: input.tokenBudget,
    accept: (text) => {
      const read = readTrace(text, ids, providerKey);
      if (read !== undefined) kept.latest = read;
      return acceptTrace(read, order);
    },
    deadline: input.deadline,
  });
  if (result.kind === 'stopped') return { kind: 'stopped' };
  let read: ParsedTrace | undefined;
  if (result.kind === 'answer') {
    read = readTrace(result.text, ids, providerKey);
    if (read === undefined) return { kind: 'failed', reason: 'bad_answer' };
  } else if (result.timeLimit === true) {
    return { kind: 'failed', reason: 'time_limit' };
  } else if (result.reason === 'bad_answer' && kept.latest !== undefined) {
    read = kept.latest;
  } else {
    return {
      kind: 'failed',
      reason: result.reason === 'bad_answer' ? 'bad_answer' : 'provider_error',
    };
  }
  const rows = read.rows;
  const claims = order.map(
    (id): TraceClaim =>
      rows.get(id) ?? {
        id,
        status: 'cant_check',
        code: [],
        tests: [],
        reason: null,
        answered: false,
      },
  );
  return { kind: 'traced', claims, outside: read.outside };
}
