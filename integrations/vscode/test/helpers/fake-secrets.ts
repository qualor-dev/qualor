import type { SecretStore } from '../../src/auth/secret-store';

type Listener = (key: string) => void;

const sleep = (ms: number): Promise<void> =>
  ms > 0 ? new Promise((resolve) => setTimeout(resolve, ms)) : Promise.resolve();

/** One shared backing map; `view(latencyMs)` is one host's window onto it. */
export class FakeSecretStore implements SecretStore {
  readonly data = new Map<string, string>();
  private readonly listeners = new Set<Listener>();

  get(key: string): Promise<string | undefined> {
    return Promise.resolve(this.data.get(key));
  }

  store(key: string, value: string): Promise<void> {
    this.data.set(key, value);
    this.fire(key);
    return Promise.resolve();
  }

  delete(key: string): Promise<void> {
    this.data.delete(key);
    this.fire(key);
    return Promise.resolve();
  }

  onDidChange(listener: Listener): { dispose(): void } {
    this.listeners.add(listener);
    return { dispose: () => void this.listeners.delete(listener) };
  }

  /** A host's view: every operation is delayed by latencyMs; changes reach every view. */
  view(latencyMs: number): SecretStore {
    return {
      get: async (key) => {
        await sleep(latencyMs);
        return this.get(key);
      },
      store: async (key, value) => {
        await sleep(latencyMs);
        await this.store(key, value);
      },
      delete: async (key) => {
        await sleep(latencyMs);
        await this.delete(key);
      },
      onDidChange: (listener) => this.onDidChange(listener),
    };
  }

  private fire(key: string): void {
    for (const listener of [...this.listeners]) listener(key);
  }
}
