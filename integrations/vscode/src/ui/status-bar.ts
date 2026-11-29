import type { QualorBinding } from '../protocol';
import { FolderView, type FolderViewDeps } from './folder-view';
import { statusView, type StatusView } from './status';

/** The part of vscode.StatusBarItem the status bar sets. */
export interface StatusItem {
  render(view: StatusView): void;
  show(): void;
  dispose(): void;
}

export interface StatusBarDeps extends FolderViewDeps {
  item: StatusItem;
}

/** One status bar item for the binding of the folder in view. It shows no token and no URL path. */
export class StatusBar {
  private view: StatusView = { text: '', tooltip: '', command: null };
  private readonly subscription: { dispose(): void };

  /** `folderView` is shared with the views; without one the bar keeps its own. */
  constructor(
    private readonly deps: StatusBarDeps,
    private readonly folderView: FolderView = new FolderView(deps),
  ) {
    deps.item.show();
    this.subscription = folderView.onChange(() => {
      this.render();
    });
    this.render();
  }

  setBinding(b: QualorBinding): void {
    this.folderView.setBinding(b);
  }

  foldersChanged(): void {
    this.folderView.foldersChanged();
  }

  reset(): void {
    this.folderView.reset();
  }

  shownFolder(): string | undefined {
    return this.folderView.shown().folderUri;
  }

  current(): StatusView {
    return this.view;
  }

  update(): void {
    this.folderView.update();
  }

  private render(): void {
    const s = this.folderView.shown();
    this.view = statusView({
      gate: s.gate,
      binding: s.binding,
      stopReason: s.stopReason,
      serverHost: s.host,
    });
    this.deps.item.render(this.view);
  }

  dispose(): void {
    this.subscription.dispose();
    this.deps.item.dispose();
  }
}
