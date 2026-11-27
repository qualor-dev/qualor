import * as vscode from 'vscode';
import { pageHtml, renderMarkdown, safeHref } from './markdown';

export type PanelKind = 'rule' | 'explain';

const LINK_LABEL = "Open the rule's page";

/** One webview panel per kind, reused; no script, no forms, no command links. */
export class MarkdownPanels implements vscode.Disposable {
  private readonly panels = new Map<PanelKind, vscode.WebviewPanel>();
  private readonly html = new Map<PanelKind, string>();

  constructor(private readonly extensionUri: vscode.Uri) {}

  show(kind: PanelKind, title: string, markdown: string, link: string | null): void {
    const panel = this.panelFor(kind, title);
    const href = link === null ? null : safeHref(link);
    const html = pageHtml({
      title,
      bodyHtml: renderMarkdown(markdown),
      cspSource: panel.webview.cspSource,
      styleUri: panel.webview
        .asWebviewUri(vscode.Uri.joinPath(this.extensionUri, 'media', 'webview.css'))
        .toString(),
      link: href === null ? null : { href, label: LINK_LABEL },
    });
    this.html.set(kind, html);
    panel.title = title;
    panel.webview.html = html;
    panel.reveal(undefined, true);
  }

  /** The HTML last set for a kind, for the integration tests. */
  lastHtml(kind: PanelKind): string | null {
    return this.html.get(kind) ?? null;
  }

  dispose(): void {
    for (const panel of [...this.panels.values()]) panel.dispose();
    this.panels.clear();
  }

  private panelFor(kind: PanelKind, title: string): vscode.WebviewPanel {
    const existing = this.panels.get(kind);
    if (existing !== undefined) return existing;
    const panel = vscode.window.createWebviewPanel(
      `qualor.${kind}`,
      title,
      { viewColumn: vscode.ViewColumn.Beside, preserveFocus: true },
      {
        enableScripts: false,
        enableForms: false,
        enableCommandUris: false,
        retainContextWhenHidden: false,
        localResourceRoots: [vscode.Uri.joinPath(this.extensionUri, 'media')],
      },
    );
    panel.onDidDispose(() => {
      if (this.panels.get(kind) === panel) this.panels.delete(kind);
    });
    this.panels.set(kind, panel);
    return panel;
  }
}
