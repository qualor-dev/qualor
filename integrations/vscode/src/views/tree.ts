import * as vscode from 'vscode';
import { accessibleLabel, type Row } from './rows';

const COLORS: Record<NonNullable<Row['color']>, string> = {
  passed: 'testing.iconPassed',
  failed: 'testing.iconFailed',
  warning: 'list.warningForeground',
};

/**
 * A row as a tree item: its icon and color, its command, collapsed unless it asks otherwise. A file
 * group's path is a file name, never parsed as a URI (`#`, `?` and `%` are part of the name).
 */
export function toTreeItem(row: Row): vscode.TreeItem {
  const hasChildren = row.children !== undefined && row.children.length > 0;
  let state = vscode.TreeItemCollapsibleState.None;
  if (hasChildren) {
    state =
      row.collapsed === false
        ? vscode.TreeItemCollapsibleState.Expanded
        : vscode.TreeItemCollapsibleState.Collapsed;
  }
  const item = new vscode.TreeItem(row.label, state);
  item.id = row.id;
  item.description = row.description;
  item.tooltip = row.tooltip;
  item.accessibilityInformation = { label: accessibleLabel(row) };
  item.contextValue = row.contextValue;
  if (row.resourceUri !== undefined) {
    item.resourceUri = vscode.Uri.file(row.resourceUri);
    item.iconPath = vscode.ThemeIcon.File;
  } else {
    item.iconPath = new vscode.ThemeIcon(
      row.icon,
      row.color === undefined ? undefined : new vscode.ThemeColor(COLORS[row.color]),
    );
  }
  if (row.command !== undefined) {
    item.command = {
      command: row.command.command,
      title: row.label,
      arguments: row.command.arguments,
    };
  }
  return item;
}

/** A tree view's data: the rows are replaced whole and the view refreshes. */
export class RowsProvider implements vscode.TreeDataProvider<Row>, vscode.Disposable {
  private readonly changed = new vscode.EventEmitter<Row | undefined>();
  readonly onDidChangeTreeData = this.changed.event;
  private rows: Row[] = [];

  set(rows: Row[]): void {
    this.rows = rows;
    this.changed.fire(undefined);
  }

  current(): Row[] {
    return this.rows;
  }

  getTreeItem(row: Row): vscode.TreeItem {
    return toTreeItem(row);
  }

  getChildren(row?: Row): Row[] {
    return row === undefined ? this.rows : (row.children ?? []);
  }

  dispose(): void {
    this.changed.dispose();
  }
}
