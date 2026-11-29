import { isBlockedReason } from '../analyzers/process';
import {
  GO_UNSAVED,
  LOCAL_ENGINES,
  type AnalyzeFileResult,
  type LocalEngine,
} from './analyze-file';
import type { EngineStatus, EnginesParams } from './engines-protocol';

const SEND_DELAY_MS = 1000;

interface FolderBoard {
  entries: Map<LocalEngine, EngineStatus>;
  timer: ReturnType<typeof setTimeout> | null;
  /** The content (without `at`) last sent, to never send the same twice. */
  sent: string | null;
}

/** The content of a status, without its time of change. */
const content = (s: EngineStatus): Omit<EngineStatus, 'at'> => {
  const { engine, state, reason, lastFile, durationMs } = s;
  return { engine, state, reason, lastFile, durationMs };
};
const sameContent = (a: EngineStatus, b: EngineStatus): boolean =>
  JSON.stringify(content(a)) === JSON.stringify(content(b));

/**
 * What each local engine did in each folder (`qualor/engines`). A change is sent at most once a
 * second per folder, and never twice with the same content.
 */
export class EngineStatusBoard {
  private readonly folders = new Map<string, FolderBoard>();
  private readonly send: (p: EnginesParams) => void;
  private readonly now: () => number;
  private readonly delayMs: number;

  constructor(o: { send: (p: EnginesParams) => void; now: () => number; delayMs?: number }) {
    this.send = o.send;
    this.now = o.now;
    this.delayMs = o.delayMs ?? SEND_DELAY_MS;
  }

  folderAdded(folderUri: string, enabled: ReadonlySet<LocalEngine>): void {
    this.folderRemoved(folderUri);
    const at = new Date(this.now()).toISOString();
    const entries = new Map<LocalEngine, EngineStatus>();
    for (const engine of LOCAL_ENGINES) {
      entries.set(engine, blank(engine, enabled.has(engine) ? 'idle' : 'off', at));
    }
    const board: FolderBoard = { entries, timer: null, sent: null };
    this.folders.set(folderUri, board);
    this.flush(folderUri, board);
  }

  folderRemoved(folderUri: string): void {
    const board = this.folders.get(folderUri);
    if (board?.timer) clearTimeout(board.timer);
    this.folders.delete(folderUri);
  }

  settings(folderUri: string, enabled: ReadonlySet<LocalEngine>): void {
    const board = this.folders.get(folderUri);
    if (board === undefined) return;
    let changed = false;
    for (const engine of LOCAL_ENGINES) {
      const entry = board.entries.get(engine);
      if (entry === undefined) continue;
      const on = enabled.has(engine);
      // Off wins; enabling it again starts over as idle.
      if (!on && entry.state !== 'off') {
        this.set(board, blank(engine, 'off', this.at()));
        changed = true;
      } else if (on && entry.state === 'off') {
        this.set(board, blank(engine, 'idle', this.at()));
        changed = true;
      }
    }
    if (changed) this.schedule(folderUri, board);
  }

  analysed(folderUri: string, relPath: string, result: AnalyzeFileResult): void {
    const board = this.folders.get(folderUri);
    if (board === undefined) return;
    let changed = false;
    const update = (next: EngineStatus): void => {
      const old = board.entries.get(next.engine);
      if (old === undefined || old.state === 'off' || sameContent(old, next)) return;
      this.set(board, next);
      changed = true;
    };
    for (const engine of LOCAL_ENGINES) {
      const ms = result.timingsMs[engine];
      if (ms === undefined) continue;
      update({
        engine,
        state: 'ran',
        reason: null,
        lastFile: relPath,
        durationMs: ms,
        at: this.at(),
      });
    }
    for (const { engine, reason } of result.skipped) {
      if (reason === GO_UNSAVED) continue;
      update({
        ...blank(engine, isBlockedReason(reason) ? 'blocked' : 'skipped', this.at()),
        reason,
      });
    }
    if (changed) this.schedule(folderUri, board);
  }

  dispose(): void {
    for (const board of this.folders.values()) if (board.timer) clearTimeout(board.timer);
    this.folders.clear();
  }

  private at(): string {
    return new Date(this.now()).toISOString();
  }

  private set(board: FolderBoard, next: EngineStatus): void {
    board.entries.set(next.engine, next);
  }

  private schedule(folderUri: string, board: FolderBoard): void {
    if (board.timer !== null) return;
    board.timer = setTimeout(() => {
      board.timer = null;
      this.flush(folderUri, board);
    }, this.delayMs);
  }

  private flush(folderUri: string, board: FolderBoard): void {
    const engines = LOCAL_ENGINES.flatMap((e) => board.entries.get(e) ?? []);
    const key = JSON.stringify(engines.map(content));
    if (key === board.sent) return;
    board.sent = key;
    this.send({ folderUri, engines });
  }
}

function blank(engine: LocalEngine, state: EngineStatus['state'], at: string): EngineStatus {
  return { engine, state, reason: null, lastFile: null, durationMs: null, at };
}
