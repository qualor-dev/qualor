import { describe, expect, it } from 'vitest';
import type { ConversationResult } from '../review/conversation';
import type { ReviewableChange, ReviewContext } from '../review/context';
import { LIST_CAP_STEPS } from '../review/prompts';
import type { RoleCall } from '../review/tool-conversation';
import type { Converse } from './requirements';
import type { StoredRequirements } from './stored';
import { traceData, traceRequirements } from './trace';
import type { TraceData } from './prompts';

const COUNTS = {
  inputTokens: 0,
  outputTokens: 0,
  cacheReadTokens: 0,
  cacheWriteTokens: 0,
  turns: 1,
  toolCalls: 0,
};

/**
 * Answers the call with the next scripted text; an answer `accept` refuses is replaced by the next
 * one, once, and a second refusal ends the conversation as a bad answer.
 */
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

const ending =
  (result: Partial<ConversationResult> & { kind: ConversationResult['kind'] }): Converse =>
  () =>
    Promise.resolve({ ...COUNTS, ...result } as ConversationResult);

const data: TraceData = {
  requirements: [
    { id: 'r1', text: 'Reject empty names', quote: 'Names must not be empty' },
    { id: 'r2', text: 'Log rejections', quote: 'Rejections are logged' },
  ],
  changes: [],
  slices: '',
  omitted: { fromSlices: 0, unlisted: 0 },
};

const base = { data, tokenBudget: 9000, providerKey: null, deadline: 0 };

const row = (id: string, over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id,
  status: 'tested',
  code: [{ path: 'src/a.ts', startLine: 3, endLine: 9 }],
  tests: [{ path: 'src/a.test.ts', name: 'rejects an empty name' }],
  reason: 'The check is in validate.',
  ...over,
});

const answer = (rows: Record<string, unknown>[], outside: unknown[] = []): string =>
  JSON.stringify({ rows, outside });

describe('traceRequirements', () => {
  it('a full answer gives one claim per requirement and the outside list', async () => {
    const { converse, calls } = scripted([
      answer(
        [row('r2', { status: 'done_no_test', tests: [] }), row('r1')],
        [{ path: 'src/x.ts', text: 'Renames a helper.' }],
      ),
    ]);
    const result = await traceRequirements({ ...base, converse });
    expect(result).toEqual({
      kind: 'traced',
      claims: [
        {
          id: 'r1',
          status: 'tested',
          code: [{ path: 'src/a.ts', startLine: 3, endLine: 9 }],
          tests: [{ path: 'src/a.test.ts', name: 'rejects an empty name' }],
          reason: 'The check is in validate.',
          answered: true,
        },
        {
          id: 'r2',
          status: 'done_no_test',
          code: [{ path: 'src/a.ts', startLine: 3, endLine: 9 }],
          tests: [],
          reason: 'The check is in validate.',
          answered: true,
        },
      ],
      outside: [{ path: 'src/x.ts', text: 'Renames a helper.' }],
    });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.role).toBe('task-trace');
    expect(calls[0]?.tokenBudget).toBe(9000);
  });

  it('a missing id is asked for once, and is cant_check when still missing', async () => {
    const { converse, calls } = scripted([answer([row('r1')]), answer([row('r1')])]);
    const result = await traceRequirements({ ...base, converse });
    expect(calls).toHaveLength(1);
    expect(result.kind).toBe('traced');
    if (result.kind !== 'traced') return;
    expect(result.claims[1]).toEqual({
      id: 'r2',
      status: 'cant_check',
      code: [],
      tests: [],
      reason: null,
      answered: false,
    });
    // The refusal names the missing id and nothing the model wrote.
    const refusal = calls[0]?.accept(answer([row('r1')]));
    expect(typeof refusal).toBe('string');
    expect(refusal).toContain('r2');
    expect(refusal).not.toContain('r1');
    expect(calls[0]?.accept(answer([row('r1'), row('r2')]))).toBe(true);
  });

  it('a second refusal keeps the first answer that parsed', async () => {
    const converse: Converse = (call) => {
      expect(call.accept(answer([row('r1')]))).not.toBe(true);
      expect(call.accept('not json at all')).not.toBe(true);
      return Promise.resolve({ kind: 'failed', reason: 'bad_answer', ...COUNTS });
    };
    const result = await traceRequirements({ ...base, converse });
    expect(result.kind).toBe('traced');
    if (result.kind !== 'traced') return;
    expect(result.claims.map((c) => [c.id, c.answered])).toEqual([
      ['r1', true],
      ['r2', false],
    ]);
  });

  it('a 60-line citation is cut to 40 lines, and a fourth test is dropped', async () => {
    const tests = [1, 2, 3, 4].map((n) => ({ path: `t${n}.test.ts`, name: `test ${n}` }));
    const code = [
      { path: 'src/long.ts', startLine: 10, endLine: 69 },
      { path: 'src/b.ts', startLine: 1, endLine: 2 },
      { path: 'src/c.ts', startLine: 1, endLine: 2 },
      { path: 'src/d.ts', startLine: 1, endLine: 2 },
      { path: 'src/bad.ts', startLine: 5, endLine: 2 },
    ];
    const outside = [1, 2, 3, 4, 5, 6].map((n) => ({ path: `o${n}.ts`, text: `Does ${n}.` }));
    const { converse } = scripted([
      answer([row('r1', { code, tests }), row('r2', { status: 'bogus' })], outside),
    ]);
    const result = await traceRequirements({ ...base, converse });
    expect(result.kind).toBe('traced');
    if (result.kind !== 'traced') return;
    expect(result.claims[0]?.code).toEqual([
      { path: 'src/long.ts', startLine: 10, endLine: 49 },
      { path: 'src/b.ts', startLine: 1, endLine: 2 },
      { path: 'src/c.ts', startLine: 1, endLine: 2 },
    ]);
    expect(result.claims[0]?.tests).toHaveLength(3);
    expect(result.claims[1]?.status).toBe('cant_check');
    expect(result.outside).toHaveLength(5);
  });

  it('an answer that never parses ends in bad_answer', async () => {
    const { converse } = scripted(['nope', 'still nope']);
    expect(await traceRequirements({ ...base, converse })).toEqual({
      kind: 'failed',
      reason: 'bad_answer',
    });
  });

  it('a stopped conversation and the other failures are mapped', async () => {
    expect(await traceRequirements({ ...base, converse: ending({ kind: 'stopped' }) })).toEqual({
      kind: 'stopped',
    });
    expect(
      await traceRequirements({
        ...base,
        converse: ending({ kind: 'failed', reason: 'provider_error', timeLimit: true }),
      }),
    ).toEqual({ kind: 'failed', reason: 'time_limit' });
    expect(
      await traceRequirements({
        ...base,
        converse: ending({ kind: 'failed', reason: 'window_full' }),
      }),
    ).toEqual({ kind: 'failed', reason: 'provider_error' });
  });

  it('cleans model strings, ignores unknown and repeated ids, and drops empty outside text', async () => {
    const { converse } = scripted([
      answer(
        [
          row('r1', { reason: 'ok\u0000 fine' }),
          row('r1', { status: 'not_found' }),
          row('zz'),
          row('r2'),
        ],
        [{ path: 'src/x.ts', text: '   ' }],
      ),
    ]);
    const result = await traceRequirements({ ...base, converse });
    expect(result.kind).toBe('traced');
    if (result.kind !== 'traced') return;
    expect(result.claims.map((c) => c.id)).toEqual(['r1', 'r2']);
    expect(result.claims[0]?.status).toBe('tested');
    expect(result.claims[0]?.reason).not.toContain('\u0000');
    expect(result.outside).toEqual([]);
  });
});

describe('traceData', () => {
  it('lists the changed files and the slices, and no coverage', () => {
    const change = (path: string): ReviewableChange =>
      ({
        path,
        oldPath: null,
        status: 'modified',
        since: null,
        hasPatch: true,
        patchUsable: true,
        lines: 40,
        text: null,
        added: new Set([3]),
        removalPoints: [],
        changedLines: 1,
        sensitive: false,
        removed: [],
        unshown: null,
      }) as ReviewableChange;
    const context = {
      meta: {
        snapshotId: null,
        headSha: 'a'.repeat(40),
        baseSha: 'b'.repeat(40),
        sinceSha: null,
        targetBranch: 'main',
        mrTitle: 't',
        mrDescription: null,
        instructions: [],
        partial: false,
      },
      reviewed: [change('src/a.ts'), change('src/b.ts')],
      skipped: [],
      slices: '@@ src/a.ts @@\n 3+x',
      omittedFromSlices: ['src/b.ts: no text'],
      unlistedFromSlices: 2,
      listCaps: LIST_CAP_STEPS[0],
      analyzer: [],
      prior: [],
      redactions: 0,
    } as ReviewContext;
    const requirements: StoredRequirements = {
      items: [{ id: 'r1', task: 'A-1', text: 'Reject empty names', quote: 'q' }],
      more: false,
      dropped: 0,
      nextId: 2,
    };
    const result = traceData(context, requirements);
    expect(Object.keys(result).sort()).toEqual(['changes', 'omitted', 'requirements', 'slices']);
    expect(result.requirements).toEqual([{ id: 'r1', text: 'Reject empty names', quote: 'q' }]);
    expect(result.changes.map((c) => c.path)).toEqual(['src/a.ts', 'src/b.ts']);
    expect(result.slices).toBe(context.slices);
    expect(result.omitted).toEqual({ fromSlices: 3, unlisted: 0 });
    expect(JSON.stringify(result)).not.toMatch(/coverage/i);
  });
});
