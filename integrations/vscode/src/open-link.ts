import * as path from 'node:path';
import type * as vscode from 'vscode';
import type { BindingStore } from './bindings';
import { normalizeServerUrl, serverOrigin } from './server-url';
import type { Prompts } from './ui/prompts';

export const BINDING_WAIT_MS = 15_000;
const MAX_PROJECT = 255;
const MAX_PATH = 1_024;
const MAX_LINE = 10_000_000;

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
  // eslint-disable-next-line no-control-regex -- control characters are refused on purpose
  if (/[\\:\u0000-\u001f\u007f]/.test(p)) return true;
  return p.split('/').some((s) => s === '' || s === '.' || s === '..');
}

/** Every value of an /open link is checked here; `issue` is accepted and not used. */
export function parseOpenLink(query: string): OpenLink | { problem: string } {
  const params = decodedParams(query);
  const server = normalizeServerUrl(params.get('server') ?? '');
  if (server === null) return { problem: 'its server is not an http(s) URL' };
  const project = params.get('project') ?? '';
  if (project === '' || project.length > MAX_PROJECT) return { problem: 'it names no project' };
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
}

type Folder = OpenLinkDeps['folders'][number];

function child(folder: vscode.Uri, repoPath: string): vscode.Uri {
  return folder.with({ path: path.posix.join(folder.path, repoPath) });
}

/** Opens the file only in a workspace folder bound to the link's server and project. */
export async function handleOpenLink(link: OpenLink, deps: OpenLinkDeps): Promise<void> {
  const { folders, bindings, prompts } = deps;
  const ids = folders.map((f) => f.uri.toString());
  const deadline = Date.now() + BINDING_WAIT_MS;
  await bindings.settled(ids, BINDING_WAIT_MS);
  const origin = serverOrigin(link.server);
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
    if (onServer.some((f) => bindings.get(f.uri.toString())?.state === 'signedOut')) {
      prompts.info(`Sign in to ${origin} (Qualor: Sign In), then click the link again.`);
    } else {
      prompts.info(
        `Open the folder of ${link.project} from ${origin} in this window, then click the link again.`,
      );
    }
    return;
  }
  const found: Array<{ folder: Folder; uri: vscode.Uri }> = [];
  for (const folder of candidates) {
    const uri = child(folder.uri, link.path);
    if ((await deps.exists(uri)) && (await deps.realInside(folder.uri, uri))) {
      found.push({ folder, uri });
    }
  }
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
