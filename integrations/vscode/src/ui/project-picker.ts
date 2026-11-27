import { folderKey } from '../folders';
import { STATE_KEYS } from '../constants';
import type { SelectProjectParams, SelectProjectResult } from '../protocol';
import type { Memento } from '../settings/confirmations';

type Candidates = SelectProjectParams['candidates'];

/** Answers qualor/selectProject: from the folder's remembered choice (E7), else by asking. */
export class ProjectPicker {
  private queue: Promise<unknown> = Promise.resolve();
  private readonly candidates = new Map<string, Candidates>();

  constructor(
    private readonly deps: {
      memory: Memento;
      platform: NodeJS.Platform;
      /** The workspace folder's name, for the placeholder. */
      folderName: (folderUri: string) => string;
      pick: (items: Candidates, folderName: string) => Promise<string | undefined>;
    },
  ) {}

  private key(folderUri: string): string {
    return folderKey(folderUri, this.deps.platform);
  }

  /** One picker at a time; never rejects (a failed pick answers null). */
  answer(p: SelectProjectParams): Promise<SelectProjectResult> {
    return this.serial(() => this.answerNow(p)).catch(() => ({ projectId: null }));
  }

  /**
   * qualor.selectProject: asks again with the last candidates, through the same queue as answer(),
   * so only one picker shows at a time. 'none' when the folder has no candidates.
   */
  pickAgain(folderUri: string): Promise<'none' | 'dismissed' | 'chosen'> {
    return this.serial(async () => {
      const candidates = this.lastCandidates(folderUri);
      if (candidates === null || candidates.length === 0) return 'none';
      const picked = await this.deps.pick(candidates, this.deps.folderName(folderUri));
      if (picked === undefined || !candidates.some((c) => c.id === picked)) return 'dismissed';
      await this.choose(folderUri, picked);
      return 'chosen';
    });
  }

  /** The test API's reset: the in-memory candidates go (the remembered choices live in memory). */
  reset(): void {
    this.candidates.clear();
  }

  /** The queue never holds a rejection: a task's failure goes to its own caller only. */
  private serial<T>(task: () => Promise<T>): Promise<T> {
    const run = this.queue.then(task);
    this.queue = run.catch(() => undefined);
    return run;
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
    const picked = await this.deps.pick(p.candidates, this.deps.folderName(p.folderUri));
    if (picked === undefined || !p.candidates.some((c) => c.id === picked)) {
      return { projectId: null };
    }
    await this.choose(p.folderUri, picked);
    return { projectId: picked };
  }
}
