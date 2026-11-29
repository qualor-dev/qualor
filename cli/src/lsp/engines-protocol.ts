/** The `qualor/engines` message of `qualor lsp` (contract C8): the state of each local engine. */
import type { LocalEngine } from './analyze-file';

export const ENGINES = 'qualor/engines';

export interface EngineStatus {
  engine: LocalEngine;
  state: 'idle' | 'ran' | 'skipped' | 'off' | 'blocked';
  /** skipped and blocked. */
  reason: string | null;
  /** ran: the folder-relative path of the last file it checked. */
  lastFile: string | null;
  /** ran. */
  durationMs: number | null;
  /** ISO 8601 of the last change. */
  at: string | null;
}

/** Server to client; one entry per local engine, in LOCAL_ENGINES order. */
export interface EnginesParams {
  folderUri: string;
  engines: EngineStatus[];
}
