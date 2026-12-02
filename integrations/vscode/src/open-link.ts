import * as path from 'node:path';
import type * as vscode from 'vscode';
import type { BindingStore } from './bindings';
import { folderRoot } from './folder-root';
import { realInsidePath } from './real-inside';
import { normalizeServerUrl, serverOrigin } from './server-url';
import type { Prompts } from './ui/prompts';

export const BINDING_WAIT_MS = 15_000;
/** The server's project-key pattern (server/src/patterns.ts): no space, bracket or other markup. */
const PROJECT_KEY = /^[A-Za-z0-9._/:-]{1,255}$/;
const MAX_PATH = 1_024;
const MAX_LINE = 10_000_000;
const RESTRICTED =
  'This window is in Restricted Mode. Trust the workspace, then click the link again.';

export interface OpenLink {
  server: string;
  project: string;
  path: string;
  line: number;
}

const KNOWN_PARAMETER = /^(?:server|project|path|line|issue)=/;

/**
 * VS Code has already percent-decoded `Uri.query`, so the values are taken literally (a second
 * decoding would turn `+` into a space and `%41` into `A`). A `&` starts a parameter only when
 * one of our names and `=` follow it.
 */
function decodedParams(decoded: string): Map<string, string> {
  const parts: string[] = [];
  for (const piece of decoded.split('&')) {
    if (parts.length > 0 && !KNOWN_PARAMETER.test(piece)) parts[parts.length - 1] += `&${piece}`;
    else parts.push(piece);
  }
  const params = new Map<string, string>();
  for (const part of parts) {
    const at = part.indexOf('=');
    if (at < 0) continue;
    const name = part.slice(0, at);
    if (!params.has(name)) params.set(name, part.slice(at + 1));
  }
  return params;
}

function pathProblem(p: string): boolean {
  if (p === '' || p.length > MAX_PATH || p.startsWith('/')) return true;
  // C0 and C1 controls, and format characters (bidi overrides, invisible characters).
  if (/[\\:\p{Cc}\p{Cf}]/u.test(p)) return true;
  return p.split('/').some((s) => s === '' || s === '.' || s === '..');
}

/** Every value of an /open link is checked here; `issue` is accepted and not used. */
export function parseOpenLink(query: string): OpenLink | { problem: string } {
  const params = decodedParams(query);
  const server = normalizeServerUrl(params.get('server') ?? '');
  if (server === null) return { problem: 'its server is not an http(s) URL' };
  // The key is shown in a notification, which renders [label](command:…) as a link.
  const project = params.get('project') ?? '';
  if (!PROJECT_KEY.test(project)) return { problem: 'it names no project' };
  const repoPath = params.get('path') ?? '';
  if (pathProblem(repoPath)) return { problem: 'its path is not a repository path' };
  const raw = params.get('line') ?? '';
  const n = /^\d+$/.test(raw) ? Number(raw) : 1;
  const line = Math.min(Math.max(n, 1), MAX_LINE);
  return { server, project, path: repoPath, line };
}

export interface OpenLinkDeps {
  folders: readonly { uri: vscode.Uri; name: string }[];
  bindings: BindingStore;
  prompts: Prompts;
  open(uri: vscode.Uri, line: number): Promise<void>;
  exists(uri: vscode.Uri): Promise<boolean>;
  /** The extension holds a stored sign-in for this server. */
  hasSession(server: string): Promise<boolean>;
  realInside(folder: vscode.Uri, target: vscode.Uri): Promise<boolean>;
  /** The folder's root, which the LSP reads server paths from. */
  rootOf(folder: vscode.Uri): Promise<vscode.Uri>;
  /** `vscode.workspace.isTrusted`. */
  trusted(): boolean;
}

/** What the file checks of an /open link need of the vscode API (tests give the disk). */
export interface FileApi {
  /** `vscode.workspace.fs.stat`. */
  stat(uri: vscode.Uri): Thenable<{ type: number }>;
  /** `vscode.Uri.file`. */
  file(fsPath: string): vscode.Uri;
  /** `vscode.FileType.File`. */
  fileType: number;
}

/**
 * The file checks of an /open link: a file (not a directory) that stays in the folder after links
 * are resolved. A folder that is not on disk opens nothing (links cannot be checked there).
 */
export function fileDeps(api: FileApi): Pick<OpenLinkDeps, 'exists' | 'realInside' | 'rootOf'> {
  return {
    exists: async (target) => {
      try {
        // A link to a file is File | SymbolicLink; to a directory, Directory | SymbolicLink.
        return ((await api.stat(target)).type & api.fileType) !== 0;
      } catch {
        return false;
      }
    },
    realInside: (folder, target) =>
      folder.scheme === 'file' && target.scheme === 'file'
        ? realInsidePath(folder.fsPath, target.fsPath)
        : Promise.resolve(false),
    rootOf: async (folder) =>
      folder.scheme === 'file' ? api.file(await folderRoot(folder.fsPath)) : folder,
  };
}

type Folder = OpenLinkDeps['folders'][number];

function child(folder: vscode.Uri, repoPath: string): vscode.Uri {
  return folder.with({ path: path.posix.join(folder.path, repoPath) });
}

/** What to tell the user when no workspace folder is bound to the link's server and project. */
function noCandidateHint(link: OpenLink, deps: OpenLinkDeps, onServer: Folder[]): string {
  const state = (f: Folder): string | undefined => deps.bindings.get(f.uri.toString())?.state;
  const origin = serverOrigin(link.server);
  if (onServer.some((f) => state(f) === 'signedOut')) {
    return `Sign in to ${origin} (Qualor: Sign In), then click the link again.`;
  }
  // Restricted Mode ignores the workspace's server and project: the folder stays unbound.
  if (!deps.trusted() && deps.folders.some((f) => state(f) === 'local')) return RESTRICTED;
  return `Open the folder of ${link.project} from ${origin} in this window, then click the link again.`;
}

/** The candidate folders that hold the linked file, each with the file's address in it. */
async function existingFiles(
  link: OpenLink,
  deps: OpenLinkDeps,
  candidates: Folder[],
): Promise<Array<{ folder: Folder; uri: vscode.Uri }>> {
  const found: Array<{ folder: Folder; uri: vscode.Uri }> = [];
  for (const folder of candidates) {
    // The path is read from the root, as the LSP reads it; the file must still be in the folder.
    const uri = child(await deps.rootOf(folder.uri), link.path);
    if ((await deps.exists(uri)) && (await deps.realInside(folder.uri, uri))) {
      found.push({ folder, uri });
    }
  }
  return found;
}

/** Opens the file only in a workspace folder bound to the link's server and project. */
export async function handleOpenLink(link: OpenLink, deps: OpenLinkDeps): Promise<void> {
  const { folders, bindings, prompts } = deps;
  const ids = folders.map((f) => f.uri.toString());
  const deadline = Date.now() + BINDING_WAIT_MS;
  await bindings.settled(ids, BINDING_WAIT_MS);
  const onServerNow = (): Folder[] =>
    folders.filter((f) => {
      const url = bindings.get(f.uri.toString())?.serverUrl;
      return url !== null && url !== undefined && normalizeServerUrl(url) === link.server;
    });
  const candidatesOf = (list: Folder[]): Folder[] =>
    list.filter((f) => bindings.get(f.uri.toString())?.project?.key === link.project);
  const signedOut = (list: Folder[]): boolean =>
    list.length > 0 && list.every((f) => bindings.get(f.uri.toString())?.state === 'signedOut');
  let onServer = onServerNow();
  let candidates = candidatesOf(onServer);
  // The LSP says signedOut until the extension has pushed the token: wait for the next binding.
  if (candidates.length === 0 && signedOut(onServer) && (await deps.hasSession(link.server))) {
    for (let left = deadline - Date.now(); left > 0; left = deadline - Date.now()) {
      await bindings.changed(left);
      onServer = onServerNow();
      candidates = candidatesOf(onServer);
      if (candidates.length > 0 || !signedOut(onServer)) break;
    }
  }
  if (candidates.length === 0) {
    prompts.info(noCandidateHint(link, deps, onServer));
    return;
  }
  const found = await existingFiles(link, deps, candidates);
  const [first] = found;
  if (first === undefined) {
    const name = candidates[0]?.name ?? '';
    prompts.info(
      `${link.path} is not in ${name}. Check out the branch that has it, then click the link again.`,
    );
    return;
  }
  let chosen = first;
  if (found.length > 1) {
    const picked = await prompts.quickPick(
      found.map((f) => ({ label: f.folder.name, entry: f })),
      { placeHolder: `Open ${link.path} from which folder?` },
    );
    if (picked === undefined) return;
    chosen = picked.entry;
  }
  await deps.open(chosen.uri, link.line);
}
