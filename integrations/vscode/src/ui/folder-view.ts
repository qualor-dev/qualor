import { folderKey } from '../folders';
import type { EngineStatus, EnginesParams, QualorBinding } from '../protocol';
import { serverHost } from '../server-url';
import type { ClientGate } from './status';

/** What decides the folder in view and what overrides its binding. */
export interface FolderViewDeps {
  platform: NodeJS.Platform;
  /** The workspace folders' URIs, in order. */
  folders: () => readonly string[];
  /** The folder of the active editor, if it is in one. */
  activeFolder: () => string | undefined;
  clientState: () => 'starting' | 'running' | 'stopped' | 'unavailable';
  /** Why the LSP last stopped or cannot run (the launch command, a crash budget, E11). */
  stopReason: () => string | undefined;
  /** The trust and confirmation gates for a folder; the server host is for 'unconfirmed'. */
  folderGate: (folderUri: string) => { gate: 'untrusted' | 'unconfirmed' | null; host?: string };
}

/** What the status bar and the views show: the folder in view and what is known of it. */
export interface Shown {
  folderUri: string | undefined;
  gate: ClientGate;
  binding: QualorBinding | null;
  engines: EngineStatus[] | null;
  host?: string;
  stopReason?: string;
}

function hostOf(url: string | null | undefined): string | undefined {
  if (url === null || url === undefined) return undefined;
  try {
    return serverHost(url);
  } catch {
    return undefined;
  }
}

/** The bindings and engine states per folder, and which folder is in view. Shared by every surface. */
export class FolderView {
  private readonly bindings = new Map<string, QualorBinding>();
  private readonly engines = new Map<string, EngineStatus[]>();
  private readonly listeners = new Set<(s: Shown) => void>();
  private current: Shown = { folderUri: undefined, gate: null, binding: null, engines: null };

  constructor(private readonly deps: FolderViewDeps) {
    this.update();
  }

  setBinding(b: QualorBinding): void {
    this.bindings.set(folderKey(b.folderUri, this.deps.platform), b);
    this.update();
  }

  setEngines(p: EnginesParams): void {
    this.engines.set(folderKey(p.folderUri, this.deps.platform), p.engines);
    this.update();
  }

  /** A removed folder's state goes, so a folder added again starts without any. */
  foldersChanged(): void {
    const keep = new Set(this.deps.folders().map((uri) => folderKey(uri, this.deps.platform)));
    for (const map of [this.bindings, this.engines]) {
      for (const key of [...map.keys()]) {
        if (!keep.has(key)) map.delete(key);
      }
    }
    this.update();
  }

  /** A new LSP process, and the test API's reset: nothing is kept. */
  reset(): void {
    this.bindings.clear();
    this.engines.clear();
    this.update();
  }

  /** The folder in view: the active editor's, else the only one, else the first not local. */
  private shownFolder(): string | undefined {
    const all = this.deps.folders();
    const active = this.deps.activeFolder();
    if (active !== undefined) return active;
    if (all.length <= 1) return all[0];
    const open = all.find((uri) => {
      const state = this.bindings.get(folderKey(uri, this.deps.platform))?.state;
      return state !== undefined && state !== 'local';
    });
    return open ?? all[0];
  }

  shown(): Shown {
    return this.current;
  }

  update(): void {
    const folder = this.shownFolder();
    const key = folder === undefined ? undefined : folderKey(folder, this.deps.platform);
    const binding = key === undefined ? null : (this.bindings.get(key) ?? null);
    const state = this.deps.clientState();
    let gate: ClientGate = state === 'running' ? null : state;
    let host = hostOf(binding?.serverUrl);
    if (gate === null && folder === undefined) {
      gate = 'noFolder';
    } else if (gate === null && folder !== undefined) {
      const own = this.deps.folderGate(folder);
      gate = own.gate;
      host = own.host ?? host;
    }
    const engines =
      state === 'running' && key !== undefined ? (this.engines.get(key) ?? null) : null;
    this.current = {
      folderUri: folder,
      gate,
      binding,
      engines,
      host,
      stopReason: this.deps.stopReason(),
    };
    for (const listener of [...this.listeners]) listener(this.current);
  }

  onChange(listener: (s: Shown) => void): { dispose(): void } {
    this.listeners.add(listener);
    return {
      dispose: () => {
        this.listeners.delete(listener);
      },
    };
  }
}
