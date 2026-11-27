/**
 * The manifest of the packaged extension: the workspace package's fields that a Marketplace
 * extension needs, under its own name `qualor-vscode` (the id is `qualor.qualor-vscode`; the Azure
 * DevOps extension owns `qualor.qualor`). Workspace-only fields and every dependency are dropped:
 * the bundle carries its dependencies.
 */
const WORKSPACE_ONLY = new Set(['private', 'scripts', 'devDependencies', 'dependencies']);

export function stagedManifest(pkg: Record<string, unknown>): Record<string, unknown> {
  const kept = Object.entries(pkg).filter(([key]) => !WORKSPACE_ONLY.has(key));
  return { ...Object.fromEntries(kept), name: 'qualor-vscode' };
}
