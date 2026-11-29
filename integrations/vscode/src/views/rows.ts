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

/**
 * What a screen reader says for the row: its label and description, then the lines of its tooltip
 * that neither says already. VS Code would otherwise read a string tooltip alone.
 */
export function accessibleLabel(row: Pick<Row, 'label' | 'description' | 'tooltip'>): string {
  const said = [row.label, row.description ?? ''].filter((part) => part !== '');
  const extra = (row.tooltip ?? '')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '' && !said.includes(line));
  return [...said, ...extra].join(', ');
}
