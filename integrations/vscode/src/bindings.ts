import { folderKey } from './folders';
import type { QualorBinding } from './protocol';

/** The latest binding the LSP reported per workspace folder. */
export class BindingStore {
  private readonly bindings = new Map<string, QualorBinding>();
  private readonly listeners = new Set<() => void>();

  constructor(private readonly platform: NodeJS.Platform = process.platform) {}

  set(b: QualorBinding): void {
    this.bindings.set(folderKey(b.folderUri, this.platform), b);
    for (const listener of [...this.listeners]) listener();
  }

  get(folderUri: string): QualorBinding | undefined {
    return this.bindings.get(folderKey(folderUri, this.platform));
  }

  all(): QualorBinding[] {
    return [...this.bindings.values()];
  }

  /** A removed folder's binding goes. */
  prune(folderUris: readonly string[]): void {
    const keep = new Set(folderUris.map((uri) => folderKey(uri, this.platform)));
    for (const key of [...this.bindings.keys()]) {
      if (!keep.has(key)) this.bindings.delete(key);
    }
  }

  reset(): void {
    this.bindings.clear();
  }

  /** Resolves at the next binding set, or after `timeoutMs`. */
  changed(timeoutMs: number): Promise<void> {
    return new Promise<void>((resolve) => {
      const finish = (): void => {
        clearTimeout(timer);
        this.listeners.delete(finish);
        resolve();
      };
      const timer = setTimeout(finish, timeoutMs);
      this.listeners.add(finish);
    });
  }

  /** Resolves when every folder has a binding, or after `timeoutMs`, whichever comes first. */
  settled(folderUris: readonly string[], timeoutMs: number): Promise<void> {
    const done = (): boolean => folderUris.every((uri) => this.get(uri) !== undefined);
    if (done()) return Promise.resolve();
    return new Promise<void>((resolve) => {
      const finish = (): void => {
        clearTimeout(timer);
        this.listeners.delete(check);
        resolve();
      };
      const check = (): void => {
        if (done()) finish();
      };
      const timer = setTimeout(finish, timeoutMs);
      this.listeners.add(check);
    });
  }
}
