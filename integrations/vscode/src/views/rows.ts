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
  children?: Row[];
  /** Children start collapsed unless this is false. */
  collapsed?: boolean;
}
