import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { blockedReason } from '../analyzers/process';
import {
  GO_UNSAVED,
  LOCAL_ENGINES,
  type AnalyzeFileResult,
  type LocalEngine,
} from './analyze-file';
import { EngineStatusBoard } from './engine-status';
import type { EnginesParams } from './engines-protocol';

const FOLDER = 'file:///w/a';
const ALL = new Set<LocalEngine>(LOCAL_ENGINES);

const result = (o: Partial<AnalyzeFileResult>): AnalyzeFileResult => ({
  inScope: true,
  file: null,
  findings: [],
  skipped: [],
  timingsMs: {},
  warnings: [],
  ...o,
});

function setup() {
  const sent: EnginesParams[] = [];
  const board = new EngineStatusBoard({ send: (p) => sent.push(p), now: () => Date.now() });
  return { sent, board };
}
const state = (p: EnginesParams | undefined, engine: LocalEngine) =>
  p?.engines.find((e) => e.engine === engine);

describe('EngineStatusBoard', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-11-29T10:00:00.000Z'));
  });
  afterEach(() => vi.useRealTimers());

  it('a new folder starts idle or off', () => {
    const { sent, board } = setup();
    board.folderAdded(FOLDER, new Set([...ALL].filter((e) => e !== 'ruff')));
    expect(sent).toHaveLength(1);
    expect(sent[0]?.folderUri).toBe(FOLDER);
    expect(sent[0]?.engines.map((e) => e.engine)).toEqual([...LOCAL_ENGINES]);
    for (const e of sent[0]?.engines ?? []) {
      expect(e.state).toBe(e.engine === 'ruff' ? 'off' : 'idle');
      expect([e.reason, e.lastFile, e.durationMs]).toEqual([null, null, null]);
    }
  });

  it('ran, skipped and blocked', () => {
    const { sent, board } = setup();
    board.folderAdded(FOLDER, ALL);
    const blocked = blockedReason('C:/e/gitleaks.exe');
    board.analysed(
      FOLDER,
      'src/a.py',
      result({
        timingsMs: { qualor: 120, ruff: 30 },
        skipped: [
          { engine: 'quality', reason: 'no code quality rules for these languages' },
          { engine: 'gitleaks', reason: blocked },
        ],
      }),
    );
    vi.advanceTimersByTime(1000);
    expect(sent).toHaveLength(2);
    const last = sent[1];
    expect(state(last, 'qualor')).toMatchObject({
      state: 'ran',
      lastFile: 'src/a.py',
      durationMs: 120,
      reason: null,
    });
    expect(state(last, 'ruff')).toMatchObject({ state: 'ran', durationMs: 30 });
    expect(state(last, 'quality')).toMatchObject({
      state: 'skipped',
      reason: 'no code quality rules for these languages',
    });
    expect(state(last, 'gitleaks')).toMatchObject({ state: 'blocked', reason: blocked });
    expect(state(last, 'pmd')?.state).toBe('idle');
    expect(state(last, 'qualor')?.at).toBe('2026-11-29T10:00:00.000Z');
  });

  it('unsaved Go changes keep the last state', () => {
    const { sent, board } = setup();
    board.folderAdded(FOLDER, ALL);
    board.analysed(FOLDER, 'a.go', result({ skipped: [{ engine: 'govet', reason: GO_UNSAVED }] }));
    vi.advanceTimersByTime(2000);
    expect(sent).toHaveLength(1);
  });

  it('off wins', () => {
    const { sent, board } = setup();
    board.folderAdded(FOLDER, ALL);
    board.analysed(FOLDER, 'a.py', result({ timingsMs: { qualor: 5 } }));
    vi.advanceTimersByTime(1000);
    board.settings(FOLDER, new Set([...ALL].filter((e) => e !== 'qualor')));
    vi.advanceTimersByTime(1000);
    expect(state(sent.at(-1), 'qualor')).toMatchObject({ state: 'off', lastFile: null });
    board.analysed(FOLDER, 'b.py', result({ timingsMs: { qualor: 7 } }));
    vi.advanceTimersByTime(1000);
    expect(state(sent.at(-1), 'qualor')?.state).toBe('off');
    board.settings(FOLDER, ALL);
    vi.advanceTimersByTime(1000);
    expect(state(sent.at(-1), 'qualor')).toMatchObject({ state: 'idle', durationMs: null });
  });

  it('at most once a second, never twice the same', () => {
    const { sent, board } = setup();
    board.folderAdded(FOLDER, ALL);
    for (const ms of [1, 2, 3]) {
      board.analysed(FOLDER, 'a.py', result({ timingsMs: { qualor: ms } }));
      vi.advanceTimersByTime(200);
    }
    expect(sent).toHaveLength(1);
    vi.advanceTimersByTime(1000);
    expect(sent).toHaveLength(2);
    expect(state(sent[1], 'qualor')?.durationMs).toBe(3);
    board.analysed(FOLDER, 'a.py', result({ timingsMs: { qualor: 3 } }));
    vi.advanceTimersByTime(2000);
    expect(sent).toHaveLength(2);
  });

  it('a removed folder sends nothing more', () => {
    const { sent, board } = setup();
    board.folderAdded(FOLDER, ALL);
    board.analysed(FOLDER, 'a.py', result({ timingsMs: { qualor: 1 } }));
    board.folderRemoved(FOLDER);
    board.analysed(FOLDER, 'a.py', result({ timingsMs: { qualor: 2 } }));
    vi.advanceTimersByTime(5000);
    expect(sent).toHaveLength(1);
  });
});
