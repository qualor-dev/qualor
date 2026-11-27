import { folderKey } from '../folders';
import type { QualorBinding } from '../protocol';
import { serverHost } from '../server-url';
import { statusView, type ClientGate, type StatusView } from './status';

/** The part of vscode.StatusBarItem the status bar sets. */
export interface StatusItem {
  render(view: StatusView): void;
  show(): void;
  dispose(): void;
}

export interface StatusBarDeps {
  item: StatusItem;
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

function hostOf(url: string | null | undefined): string | undefined {
  if (url === null || url === undefined) return undefined;
  try {
    return serverHost(url);
  } catch {
    return undefined;
  }
}

/** One status bar item for the binding of the folder in view. It shows no token and no URL path. */
export class StatusBar {
  private readonly bindings = new Map<string, QualorBinding>();
  private view: StatusView = { text: '', tooltip: '', command: null };

  constructor(private readonly deps: StatusBarDeps) {
    deps.item.show();
    this.update();
  }

  setBinding(b: QualorBinding): void {
    this.bindings.set(folderKey(b.folderUri, this.deps.platform), b);
    this.update();
  }

  /** A removed folder's binding goes, so a folder added again starts without one. */
  foldersChanged(): void {
    const keep = new Set(this.deps.folders().map((uri) => folderKey(uri, this.deps.platform)));
    for (const key of [...this.bindings.keys()]) {
      if (!keep.has(key)) this.bindings.delete(key);
    }
    this.update();
  }

  /** The test API's reset: no binding is kept. */
  reset(): void {
    this.bindings.clear();
    this.update();
  }

  /** The folder in view: the active editor's, else the only one, else the first not local. */
  shownFolder(): string | undefined {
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

  current(): StatusView {
    return this.view;
  }

  update(): void {
    const folder = this.shownFolder();
    const binding =
      folder === undefined
        ? null
        : (this.bindings.get(folderKey(folder, this.deps.platform)) ?? null);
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
    this.view = statusView({
      gate,
      binding,
      stopReason: this.deps.stopReason(),
      serverHost: host,
    });
    this.deps.item.render(this.view);
  }

  dispose(): void {
    this.deps.item.dispose();
  }
}
