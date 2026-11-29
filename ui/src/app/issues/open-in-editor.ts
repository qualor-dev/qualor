/** The link the VS Code extension handles (it opens the issue's file at its line). */
export const VSCODE_OPEN_PREFIX = 'vscode://qualor.qualor-vscode/open?';

/** `vscode://qualor.qualor-vscode/open?…` for an issue: every value is URL-encoded, the line is at least 1. */
export function openInVsCodeLink(o: {
  server: string;
  projectKey: string;
  path: string;
  line: number;
  issueId: string;
}): string {
  const line = Number.isFinite(o.line) ? Math.max(1, Math.trunc(o.line)) : 1;
  const enc = encodeURIComponent;
  return `${VSCODE_OPEN_PREFIX}server=${enc(o.server)}&project=${enc(o.projectKey)}&path=${enc(o.path)}&line=${line}&issue=${enc(o.issueId)}`;
}
