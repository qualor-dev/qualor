import { STATE_KEYS } from '../constants';
import { normalizeServerUrl } from '../server-url';

export interface Memento {
  get<T>(key: string): T | undefined;
  update(key: string, value: unknown): Thenable<void> | Promise<void>;
}

/** Workspace-named servers the user agreed to send their token to, by normalised URL. */
export class ServerConfirmations {
  constructor(private readonly memento: Memento) {}

  all(): ReadonlySet<string> {
    const stored = this.memento.get<unknown>(STATE_KEYS.confirmedServers);
    if (!Array.isArray(stored)) return new Set();
    return new Set(
      stored.filter(
        (item): item is string => typeof item === 'string' && normalizeServerUrl(item) === item,
      ),
    );
  }

  async add(serverUrl: string): Promise<void> {
    const url = normalizeServerUrl(serverUrl);
    if (url === null) return;
    const current = this.all();
    if (current.has(url)) return;
    await this.memento.update(STATE_KEYS.confirmedServers, [...current, url]);
  }
}
