import { parseModelJson, safeMultilineText } from '@qualor/shared';
import type { ConversationResult } from '../review/conversation';
import { newNonce } from '../review/envelope';
import { scrubKeyDeep } from '../review/key-scrub';
import { answerCharLimit } from '../review/pipeline';
import type { RoleCall } from '../review/tool-conversation';
import { requirementsUser, TEXT_NOT_KEPT } from './prompts';
import {
  MAX_REQUIREMENT_QUOTE,
  MAX_REQUIREMENT_TEXT,
  MAX_REQUIREMENTS,
  type StoredRequirements,
} from './stored';

/**
 * A call of a check. `keptUser` is what a kept prompt shows in place of the first message, when
 * that message holds what Qualor does not store: the text of a task (design §7.7).
 */
export interface CheckCall extends RoleCall {
  keptUser?: string;
}

/** A check's own sender and the ledger behind it. */
export type Converse = (call: CheckCall) => Promise<ConversationResult>;

export interface TaskText {
  /** The task's key; '' for the merge request description. */
  key: string;
  title: string;
  text: string;
  sha256: string;
  source: 'task' | 'description';
}

type Item = StoredRequirements['items'][number];

export type ListRequirementsResult =
  | { kind: 'listed'; requirements: StoredRequirements }
  | { kind: 'failed'; reason: 'provider_error' | 'bad_answer' | 'time_limit' }
  | { kind: 'stopped' };

/** Runs of whitespace become one space, trimmed. */
export function normalizeWs(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}

/** The quote, whitespace aside, is in the task's title or text. */
export function quoteFound(quote: string, task: TaskText): boolean {
  const wanted = normalizeWs(quote);
  return wanted !== '' && normalizeWs(`${task.title}\n${task.text}`).includes(wanted);
}

/** The raw items of an answer, or undefined when it is not the answer asked for. */
function readAnswer(text: string, providerKey: string | null): unknown[] | undefined {
  const parsed = parseModelJson(text, answerCharLimit('task-requirements'));
  if (parsed === undefined) return undefined;
  const scrubbed = scrubKeyDeep(parsed, providerKey) as Record<string, unknown>;
  const list = scrubbed['requirements'];
  return Array.isArray(list) ? list : undefined;
}

/** The kept items of one task, and how many were dropped: not an item, empty, or no quote in the task. */
function cleanItems(raw: unknown[], task: TaskText): { kept: Omit<Item, 'id'>[]; dropped: number } {
  const kept: Omit<Item, 'id'>[] = [];
  let dropped = 0;
  for (const entry of raw) {
    const fields =
      typeof entry === 'object' && entry !== null ? (entry as Record<string, unknown>) : {};
    const text =
      typeof fields['text'] === 'string'
        ? safeMultilineText(fields['text'], MAX_REQUIREMENT_TEXT)
        : '';
    const quote =
      typeof fields['quote'] === 'string'
        ? safeMultilineText(fields['quote'], MAX_REQUIREMENT_QUOTE)
        : '';
    if (text === '' || !quoteFound(quote, task)) dropped += 1;
    else kept.push({ task: task.key, text, quote });
  }
  return { kept, dropped };
}

type TaskListing =
  | { kind: 'cleaned'; cleaned: { kept: Omit<Item, 'id'>[]; dropped: number } }
  | { kind: 'failed'; reason: 'provider_error' | 'bad_answer' | 'time_limit' }
  | { kind: 'stopped' };

/** One `task-requirements` call for a task: its cleaned items, or why the listing ended. */
async function listTask(
  task: TaskText,
  call: Pick<CheckCall, 'tokenBudget' | 'deadline'> & {
    converse: Converse;
    providerKey: string | null;
  },
): Promise<TaskListing> {
  const { converse, providerKey } = call;
  const nonce = newNonce();
  const result = await converse({
    role: 'task-requirements',
    user: requirementsUser(task, nonce),
    keptUser: requirementsUser({ ...task, text: TEXT_NOT_KEPT }, nonce),
    nonce,
    tokenBudget: call.tokenBudget,
    accept: (text) => readAnswer(text, providerKey) !== undefined,
    deadline: call.deadline,
  });
  if (result.kind === 'stopped') return { kind: 'stopped' };
  if (result.kind === 'failed') {
    if (result.timeLimit === true) return { kind: 'failed', reason: 'time_limit' };
    return {
      kind: 'failed',
      reason: result.reason === 'bad_answer' ? 'bad_answer' : 'provider_error',
    };
  }
  const raw = readAnswer(result.text, providerKey);
  if (raw === undefined) return { kind: 'failed', reason: 'bad_answer' };
  return { kind: 'cleaned', cleaned: cleanItems(raw, task) };
}

/**
 * Gives each chosen item its id: the one it kept, else the id of an item of `ids` with the same
 * normalised quote that no kept item uses, else the next `r<n>`.
 */
function assignIds(
  chosen: readonly { id: string | null; item: Omit<Item, 'id'> }[],
  ids: StoredRequirements | null,
  previous: StoredRequirements | null,
): { items: Item[]; nextId: number } {
  // Ids a previous item had, by its quote, that no kept item has used yet.
  const free = new Map<string, string[]>();
  const used = new Set(chosen.flatMap((entry) => (entry.id === null ? [] : [entry.id])));
  for (const old of ids?.items ?? []) {
    if (used.has(old.id)) continue;
    const key = normalizeWs(old.quote);
    free.set(key, [...(free.get(key) ?? []), old.id]);
  }
  let nextId = Math.max(ids?.nextId ?? 1, previous?.nextId ?? 1);
  const items = chosen.map(({ id, item }): Item => {
    if (id !== null) return { id, ...item };
    const taken = free.get(normalizeWs(item.quote))?.shift();
    if (taken !== undefined) return { id: taken, ...item };
    const fresh = `r${nextId}`;
    nextId += 1;
    return { id: fresh, ...item };
  });
  return { items, nextId };
}

/**
 * The requirements of the tasks, each with a quote the task contains. A task whose sha256 is the
 * previous check's keeps its items; the others are listed by one `task-requirements` call each.
 * Ids are stable per merge request (R5, K49): a reused item keeps its id, a new item takes the id
 * of an item of `ids` with the same whitespace-normalised quote that no kept item uses, and any
 * other gets `r<nextId>`, counted from the larger `nextId` of `ids` and `previous`. `ids` is the
 * branch's newest listing, which Check again keeps; `previous`, the previous done check's, is the
 * source of reuse.
 */
export async function listRequirements(input: {
  tasks: readonly TaskText[];
  previous: StoredRequirements | null;
  /** Where ids and nextId come from (K49); `previous` stays the source of reuse. */
  ids: StoredRequirements | null;
  previousShas: ReadonlyMap<string, string>;
  converse: Converse;
  tokenBudget: number;
  providerKey: string | null;
  deadline: number;
}): Promise<ListRequirementsResult> {
  const { tasks, previous, previousShas, converse, providerKey } = input;
  const unchanged = (task: TaskText): boolean =>
    previous !== null && previousShas.get(task.key) === task.sha256;
  // A cut listing (`more`) cannot tell which task was cut, so unless every task is unchanged all
  // are listed again. `dropped` counts this listing's calls only: the stored shape has no per-task
  // count, so a reused task's earlier drops are not kept.
  const allUnchanged = tasks.every(unchanged);
  const reused = (task: TaskText): boolean =>
    unchanged(task) && (allUnchanged || previous?.more !== true);
  const calls = tasks.filter((task) => !reused(task)).length;
  const tokenBudget = Math.max(1, Math.floor(input.tokenBudget / Math.max(1, calls)));

  let dropped = 0;
  let more = false;
  // Per task, in task order: its items, with an id when they keep one.
  const listed: { id: string | null; item: Omit<Item, 'id'> }[][] = [];
  for (const task of tasks) {
    if (previous !== null && reused(task)) {
      const own = previous.items.filter((item) => item.task === task.key);
      listed.push(own.map(({ id, ...item }) => ({ id, item })));
      continue;
    }
    const one = await listTask(task, {
      converse,
      tokenBudget,
      providerKey,
      deadline: input.deadline,
    });
    if (one.kind !== 'cleaned') return one;
    dropped += one.cleaned.dropped;
    listed.push(one.cleaned.kept.map((item) => ({ id: null, item })));
  }
  if (calls === 0 && previous !== null) {
    dropped = previous.dropped;
    more = previous.more;
  }

  // The first 20 over all tasks, in task order; the rest only set `more`.
  const flat = listed.flat();
  if (flat.length > MAX_REQUIREMENTS) more = true;
  const chosen = flat.slice(0, MAX_REQUIREMENTS);

  const { items, nextId } = assignIds(chosen, input.ids, previous);
  return { kind: 'listed', requirements: { items, more, dropped, nextId } };
}
