import { existsSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { QualorConfig } from '@qualor/shared';
import { loadSettings } from '../config/settings';
import type { Logger } from '../log';
import type { QualorSettings } from './settings';

type Env = Readonly<Record<string, string | undefined>>;

export type FolderConfig =
  | { kind: 'ok'; config: QualorConfig; configPath: string | null }
  | { kind: 'error'; message: string };

export interface LspFolder {
  uri: string;
  path: string;
  root: string;
  /** DEFAULT_SETTINGS until `settingsReady`. */
  settings: QualorSettings;
  /**
   * False until the folder's first workspace/configuration answer, or the defaults that stand in
   * for it (the client cannot answer, the pull failed or timed out), has been applied.
   */
  settingsReady: boolean;
  config: FolderConfig;
}

export interface OpenDocument {
  uri: string;
  version: number;
  folder: LspFolder;
  relPath: string;
}

const CONFIG_NAME = 'qualor.yml';

/** file: URIs only; untitled:, vscode-notebook-cell: and the like are not files on disk. */
export function uriToPath(uri: string): string | null {
  if (!uri.startsWith('file:')) return null;
  try {
    return fileURLToPath(uri);
  } catch {
    return null;
  }
}

/** The user's home directory; '' when the system cannot tell. */
function homeDir(): string {
  try {
    return os.homedir();
  } catch {
    return '';
  }
}

/**
 * The workspace folder, or its nearest ancestor (inclusive) holding qualor.yml or .git: where
 * qualor scan runs. The walk stops below the home directory and the filesystem root, which are never
 * the root (a dotfiles ~/.git or a ~/qualor.yml would put every engines directory below home "inside
 * the workspace folder"); without a marker below them the folder itself is the root.
 */
export function resolveFolderRoot(folderPath: string, home: string = homeDir()): string {
  const isHome = (dir: string): boolean => home !== '' && path.relative(home, dir) === '';
  let dir = folderPath;
  for (;;) {
    const parent = path.dirname(dir);
    if (parent === dir || isHome(dir)) return folderPath;
    if (existsSync(path.join(dir, CONFIG_NAME)) || existsSync(path.join(dir, '.git'))) return dir;
    dir = parent;
  }
}

/** '/'-separated path of `file` below `root`, or null when it is not strictly inside it. */
export function relPathOf(root: string, file: string): string | null {
  // path.relative compares whole segments, and case-insensitively on win32.
  const rel = path.relative(root, file);
  if (rel === '' || path.isAbsolute(rel)) return null;
  const parts = rel.split(path.sep);
  if (parts[0] === '..') return null;
  return parts.join('/');
}

/** The innermost folder containing `file`. */
export function folderFor(folders: readonly LspFolder[], file: string): LspFolder | null {
  let best: LspFolder | null = null;
  for (const f of folders) {
    if (relPathOf(f.path, file) === null) continue;
    if (best === null || f.path.length > best.path.length) best = f;
  }
  return best;
}

/** The environment qualor.yml is read with: every QUALOR_* variable removed (no token, URL, config path or key). */
export function lspEnv(env: Env): Record<string, string | undefined> {
  const out: Record<string, string | undefined> = {};
  for (const [key, value] of Object.entries(env)) {
    const k = process.platform === 'win32' ? key.toUpperCase() : key;
    if (!k.startsWith('QUALOR_')) out[key] = value;
  }
  return out;
}

function signature(file: string): string {
  try {
    const st = statSync(file);
    return `${st.size}:${st.mtimeMs}`;
  } catch {
    return 'absent';
  }
}

/** One line, naming the file, never a YAML excerpt or the absolute path. */
function errorMessage(err: unknown, file: string): string {
  const raw = err instanceof Error ? err.message : String(err);
  const first = raw.split(/\r?\n/, 1)[0] ?? '';
  return first.split(file).join(CONFIG_NAME);
}

interface Entry {
  sig: string;
  config: FolderConfig;
}

export class FolderConfigCache {
  private readonly env: Record<string, string | undefined>;
  private readonly log: Logger;
  private readonly entries = new Map<string, Entry>();

  constructor(o: { env: Env; log: Logger }) {
    this.env = lspEnv(o.env);
    this.log = o.log;
  }

  /** loadSettings at root, reloaded when qualor.yml appears, disappears or changes size or mtime. */
  get(root: string): { config: FolderConfig; changed: boolean } {
    const file = path.join(root, CONFIG_NAME);
    const sig = signature(file);
    const known = this.entries.get(root);
    if (known !== undefined && known.sig === sig) return { config: known.config, changed: false };
    let config: FolderConfig;
    try {
      const s = loadSettings({ cwd: root, env: this.env, flags: {}, log: this.log });
      config = { kind: 'ok', config: s.config, configPath: s.configPath };
    } catch (err) {
      config = { kind: 'error', message: errorMessage(err, file) };
    }
    this.entries.set(root, { sig, config });
    return { config, changed: known !== undefined };
  }
}
