import { folderKey } from '../folders';
import { STATE_KEYS } from '../constants';
import type { SelectProjectParams, SelectProjectResult } from '../protocol';
import type { Memento } from '../settings/confirmations';

type Candidates = SelectProjectParams['candidates'];

function folderName(uri: string): string {
  const last = uri.replace(/\/+$/, '').split('/').pop() ?? '';
  try {
    return decodeURIComponent(last);
  } catch {
    return last;
  }
}

/** Answers qualor/selectProject: from the folder's remembered choice (E7), else by asking. */
export class ProjectPicker {
  private queue: Promise<unknown> = Promise.resolve();
  private readonly candidates = new Map<string, Candidates>();

  constructor(
    private readonly deps: {
      memory: Memento;
      platform: NodeJS.Platform;
      pick: (items: Candidates, folderName: string) => Promise<string | undefined>;
    },
  ) {}

  private key(folderUri: string): string {
    return folderKey(folderUri, this.deps.platform);
  }

  /** One picker at a time; never rejects (a failed pick answers null). */
  answer(p: SelectProjectParams): Promise<SelectProjectResult> {
    const run = this.queue.then(
      () => this.answerNow(p),
      () => this.answerNow(p),
    );
    this.queue = run.catch(() => undefined);
    return run.catch(() => ({ projectId: null }));
  }

  /** The candidates of the last request for the folder, or null before any. */
  lastCandidates(folderUri: string): Candidates | null {
    return this.candidates.get(this.key(folderUri)) ?? null;
  }

  async choose(folderUri: string, projectId: string): Promise<void> {
    await this.deps.memory.update(STATE_KEYS.project(this.key(folderUri)), projectId);
  }

  async forget(folderUri: string): Promise<void> {
    await this.deps.memory.update(STATE_KEYS.project(this.key(folderUri)), undefined);
  }

  private async answerNow(p: SelectProjectParams): Promise<SelectProjectResult> {
    const key = this.key(p.folderUri);
    this.candidates.set(key, p.candidates);
    const remembered = this.deps.memory.get<unknown>(STATE_KEYS.project(key));
    if (typeof remembered === 'string' && p.candidates.some((c) => c.id === remembered)) {
      return { projectId: remembered };
    }
    if (p.candidates.length === 0) return { projectId: null };
    const picked = await this.deps.pick(p.candidates, folderName(p.folderUri));
    if (picked === undefined || !p.candidates.some((c) => c.id === picked)) {
      return { projectId: null };
    }
    await this.choose(p.folderUri, picked);
    return { projectId: picked };
  }
}
