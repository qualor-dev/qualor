/** One row of a view, before it becomes a vscode.TreeItem. */
export interface Row {
  id: string;
  label: string;
  description?: string;
  tooltip?: string;
  /** A codicon id. */
  icon: string;
  color?: 'passed' | 'failed' | 'warning';
  command?: { command: string; arguments?: unknown[] };
  contextValue?: string;
  resourceUri?: string;
  /** What a command run from the row's context menu needs (an issue, a group key). */
  data?: unknown;
  children?: Row[];
  /** Children start collapsed unless this is false. */
  collapsed?: boolean;
}
