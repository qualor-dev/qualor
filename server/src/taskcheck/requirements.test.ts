import { describe, expect, it } from 'vitest';
import type { ConversationResult } from '../review/conversation';
import type { RoleCall } from '../review/tool-conversation';
import {
  listRequirements,
  normalizeWs,
  quoteFound,
  type Converse,
  type TaskText,
} from './requirements';
import { storedRequirementsSchema, type StoredRequirements } from './stored';

const COUNTS = {
  inputTokens: 0,
  outputTokens: 0,
  cacheReadTokens: 0,
  cacheWriteTokens: 0,
  turns: 1,
  toolCalls: 0,
};

/** Answers each call with the next scripted text; an answer `accept` refuses is replaced by the next one, once. */
function scripted(texts: string[]): { converse: Converse; calls: RoleCall[] } {
  const calls: RoleCall[] = [];
  const queue = [...texts];
  const converse: Converse = (call) => {
    calls.push(call);
    let text = queue.shift() ?? '';
    if (call.accept(text) !== true) {
      text = queue.shift() ?? '';
      if (call.accept(text) !== true) {
        return Promise.resolve({ kind: 'failed', reason: 'bad_answer', ...COUNTS });
      }
    }
    return Promise.resolve({ kind: 'answer', text, wrappedUp: null, ...COUNTS });
  };
  return { converse, calls };
}

const answer = (items: { text: string; quote: string }[]): string =>
  JSON.stringify({ requirements: items });

const task = (key: string, text: string, sha256 = `sha-${key}`): TaskText => ({
  key,
  title: `Title ${key}`,
  text,
  sha256,
  source: key === '' ? 'description' : 'task',
});

const base = { tokenBudget: 9000, providerKey: null, deadline: 0, ids: null };

describe('listRequirements', () => {
  it('a quote not in the task is dropped and counted', async () => {
    const { converse } = scripted([
      answer([
        { text: 'Reject empty names', quote: 'Names must not be empty' },
        { text: 'Invented', quote: 'Something the task never says' },
      ]),
    ]);
    const result = await listRequirements({
      ...base,
      tasks: [task('A-1', 'Names must not be empty.')],
      previous: null,
      previousShas: new Map(),
      converse,
    });
    expect(result.kind).toBe('listed');
    if (result.kind !== 'listed') return;
    expect(result.requirements.items.map((i) => i.text)).toEqual(['Reject empty names']);
    expect(result.requirements.dropped).toBe(1);
    expect(storedRequirementsSchema.parse(result.requirements)).toEqual(result.requirements);
  });

  it('whitespace and line breaks do not stop a quote from matching', async () => {
    const t = task('A-1', 'Names   must\nnot   be\n\nempty.');
    expect(normalizeWs('  a \n\t b  ')).toBe('a b');
    expect(quoteFound('Names must not be empty', t)).toBe(true);
    expect(quoteFound('   ', t)).toBe(false);
    const { converse } = scripted([
      answer([{ text: 'Reject empty names', quote: 'Names must\n not be   empty' }]),
    ]);
    const result = await listRequirements({
      ...base,
      tasks: [t],
      previous: null,
      previousShas: new Map(),
      converse,
    });
    expect(result.kind === 'listed' && result.requirements.items).toHaveLength(1);
  });

  it('25 requirements over two tasks keep the first 20 in task order and set more', async () => {
    const make = (prefix: string, n: number): string =>
      Array.from({ length: n }, (_, i) => `${prefix}${i} item`).join('. ');
    const items = (prefix: string, n: number) =>
      Array.from({ length: n }, (_, i) => ({
        text: `do ${prefix}${i}`,
        quote: `${prefix}${i} item`,
      }));
    const { converse } = scripted([answer(items('a', 12)), answer(items('b', 13))]);
    const result = await listRequirements({
      ...base,
      tasks: [task('A-1', make('a', 12)), task('B-2', make('b', 13))],
      previous: null,
      previousShas: new Map(),
      converse,
    });
    expect(result.kind).toBe('listed');
    if (result.kind !== 'listed') return;
    const { items: got, more } = result.requirements;
    expect(got).toHaveLength(20);
    expect(more).toBe(true);
    expect(got.slice(0, 12).every((i) => i.task === 'A-1')).toBe(true);
    expect(got.slice(12).every((i) => i.task === 'B-2')).toBe(true);
    expect(got.map((i) => i.id)).toEqual(Array.from({ length: 20 }, (_, i) => `r${i + 1}`));
    expect(result.requirements.nextId).toBe(21);
  });

  it('an unchanged task reuses its items and ids without a call', async () => {
    const previous: StoredRequirements = {
      items: [
        { id: 'r4', task: 'A-1', text: 'Reject empty names', quote: 'Names must not be empty' },
      ],
      more: false,
      dropped: 2,
      nextId: 5,
    };
    const { converse, calls } = scripted([]);
    const result = await listRequirements({
      ...base,
      tasks: [task('A-1', 'Names must not be empty.', 'same')],
      previous,
      ids: previous,
      previousShas: new Map([['A-1', 'same']]),
      converse,
    });
    expect(calls).toHaveLength(0);
    expect(result).toEqual({ kind: 'listed', requirements: previous });
  });

  it('an edited task keeps the id of a requirement whose quote is unchanged and numbers new ones after the highest id used', async () => {
    const previous: StoredRequirements = {
      items: [
        { id: 'r1', task: 'A-1', text: 'Reject empty names', quote: 'Names must not be empty' },
        { id: 'r2', task: 'A-1', text: 'Old', quote: 'Old thing' },
        { id: 'r7', task: '', text: 'Describe', quote: 'Describe it' },
      ],
      more: false,
      dropped: 0,
      nextId: 8,
    };
    const { converse, calls } = scripted([
      answer([
        { text: 'Reject blank names', quote: 'Names  must not\nbe empty' },
        { text: 'New thing', quote: 'Brand new' },
      ]),
    ]);
    const result = await listRequirements({
      ...base,
      tasks: [
        task('A-1', 'Names must not be empty. Brand new.', 'new-sha'),
        task('', 'Describe it', 'd'),
      ],
      previous,
      ids: previous,
      previousShas: new Map([
        ['A-1', 'old-sha'],
        ['', 'd'],
      ]),
      converse,
    });
    expect(calls).toHaveLength(1);
    expect(result.kind).toBe('listed');
    if (result.kind !== 'listed') return;
    expect(result.requirements.items.map((i) => [i.id, i.task])).toEqual([
      ['r1', 'A-1'],
      ['r8', 'A-1'],
      ['r7', ''],
    ]);
    expect(result.requirements.nextId).toBe(9);
  });

  it('ids come from the given listing, and nextId from the larger of the two', async () => {
    // The listing Check again kept: its quotes give their ids back, whatever the order.
    const ids: StoredRequirements = {
      items: [
        { id: 'r1', task: 'A-1', text: 'One', quote: 'First thing' },
        { id: 'r2', task: 'A-1', text: 'Two', quote: 'Second thing' },
        { id: 'r3', task: 'A-1', text: 'Three', quote: 'Third thing' },
      ],
      more: false,
      dropped: 0,
      nextId: 4,
    };
    const answers = (nextId: number) => ({
      items: [] as StoredRequirements['items'],
      more: false,
      dropped: 0,
      nextId,
    });
    const run = async (previous: StoredRequirements | null) => {
      const { converse } = scripted([
        answer([
          { text: 'Three', quote: 'Third  thing' },
          { text: 'Brand new', quote: 'Brand new' },
          { text: 'One', quote: 'First thing' },
        ]),
      ]);
      return listRequirements({
        ...base,
        tasks: [task('A-1', 'First thing. Second thing. Third thing. Brand new.', 'new')],
        previous,
        ids,
        previousShas: new Map(),
        converse,
      });
    };
    const kept = await run(null);
    expect(kept.kind === 'listed' && kept.requirements.items.map((i) => i.id)).toEqual([
      'r3',
      'r4',
      'r1',
    ]);
    expect(kept.kind === 'listed' && kept.requirements.nextId).toBe(5);
    // A previous done check that numbered further on wins.
    const further = await run(answers(9));
    expect(further.kind === 'listed' && further.requirements.items.map((i) => i.id)).toEqual([
      'r3',
      'r9',
      'r1',
    ]);
    expect(further.kind === 'listed' && further.requirements.nextId).toBe(10);
  });

  it('two bad answers end in bad_answer', async () => {
    const { converse, calls } = scripted(['not json', '{"requirements": 3}']);
    const result = await listRequirements({
      ...base,
      tasks: [task('A-1', 'x'), task('B-2', 'y')],
      previous: null,
      previousShas: new Map(),
      converse,
    });
    expect(result).toEqual({ kind: 'failed', reason: 'bad_answer' });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.role).toBe('task-requirements');
  });

  it('model text with a link, a mention and bidi characters is stored inert', async () => {
    const quote = 'See [docs](http://x.test) and @admin now';
    const { converse } = scripted([
      answer([{ text: 'Open [docs](http://x.test) for @admin\u202eevil', quote }]),
    ]);
    const result = await listRequirements({
      ...base,
      tasks: [task('A-1', `${quote}.`)],
      previous: null,
      previousShas: new Map(),
      converse,
    });
    expect(result.kind).toBe('listed');
    if (result.kind !== 'listed') return;
    const [item] = result.requirements.items;
    expect(item?.text).toBe('Open [docs](http://x.test) for @admin evil');
    expect(item?.text).not.toMatch(/\u202e/);
    expect(item?.quote).toBe(quote);
  });

  it('a cut previous listing lists every task again when only some changed', async () => {
    const previous: StoredRequirements = {
      items: [{ id: 'r1', task: 'A-1', text: 'Old', quote: 'Names must not be empty' }],
      more: true,
      dropped: 0,
      nextId: 2,
    };
    const { converse, calls } = scripted([
      answer([{ text: 'Reject empty names', quote: 'Names must not be empty' }]),
      answer([{ text: 'Second', quote: 'Second thing' }]),
    ]);
    const result = await listRequirements({
      ...base,
      tasks: [
        task('A-1', 'Names must not be empty.', 'same'),
        task('B-2', 'Second thing', 'edited'),
      ],
      previous,
      ids: previous,
      previousShas: new Map([
        ['A-1', 'same'],
        ['B-2', 'old'],
      ]),
      converse,
    });
    expect(calls).toHaveLength(2);
    expect(result.kind === 'listed' && result.requirements.more).toBe(false);
    expect(result.kind === 'listed' && result.requirements.items.map((i) => i.id)).toEqual([
      'r1',
      'r2',
    ]);
  });

  it('an uncut previous listing reuses unchanged tasks and counts only the new drops', async () => {
    const previous: StoredRequirements = {
      items: [{ id: 'r1', task: 'A-1', text: 'Reject', quote: 'Names must not be empty' }],
      more: false,
      dropped: 3,
      nextId: 2,
    };
    const { converse, calls } = scripted([
      answer([
        { text: 'Second', quote: 'Second thing' },
        { text: 'Invented', quote: 'Never said' },
      ]),
    ]);
    const result = await listRequirements({
      ...base,
      tasks: [
        task('A-1', 'Names must not be empty.', 'same'),
        task('B-2', 'Second thing', 'edited'),
      ],
      previous,
      ids: previous,
      previousShas: new Map([
        ['A-1', 'same'],
        ['B-2', 'old'],
      ]),
      converse,
    });
    expect(calls).toHaveLength(1);
    expect(result.kind === 'listed' && result.requirements.dropped).toBe(1);
    expect(result.kind === 'listed' && result.requirements.items).toHaveLength(2);
  });

  it('maps failures and stops without a further call', async () => {
    const fail = (r: Partial<Extract<ConversationResult, { kind: 'failed' }>>): Converse => {
      return () => Promise.resolve({ kind: 'failed', reason: 'provider_error', ...COUNTS, ...r });
    };
    const run = (converse: Converse) =>
      listRequirements({
        ...base,
        tasks: [task('A-1', 'x')],
        previous: null,
        previousShas: new Map(),
        converse,
      });
    expect(await run(fail({ timeLimit: true }))).toEqual({ kind: 'failed', reason: 'time_limit' });
    expect(await run(fail({ reason: 'window_full' }))).toEqual({
      kind: 'failed',
      reason: 'provider_error',
    });
    expect(await run(() => Promise.resolve({ kind: 'stopped', ...COUNTS }))).toEqual({
      kind: 'stopped',
    });
  });
});
