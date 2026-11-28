import type { QualorSettings } from '../protocol';
import { normalizeServerUrl } from '../server-url';

export interface RawSettings {
  serverUrl: {
    user: string | undefined;
    workspace: string | undefined;
    folder: string | undefined;
  };
  projectKey: string;
  caFile: string;
  localAnalysis: {
    qualor: boolean;
    quality: boolean;
    sonarjs: boolean;
    gitleaks: boolean;
    ruff: boolean;
    pmd: boolean;
    staticcheck: boolean;
    govet: boolean;
  };
  securityRulesWhileTyping: boolean;
}

export interface EffectiveServer {
  url: string | null;
  source: 'user' | 'workspace' | null;
  needsConfirmation: boolean;
  problem: string | null;
}

export interface TrustGate {
  trusted: boolean;
  confirmed: ReadonlySet<string>;
}

const INVALID_URL = 'qualor.serverUrl is not an http(s) address.';

function set(value: string | undefined): string | undefined {
  return value === undefined || value.trim() === '' ? undefined : value;
}

/**
 * Which server a folder uses. Precedence is folder, then workspace, then user; only the value in
 * effect is validated, and an invalid one gives url null and never falls back to a lower source.
 * A user value overridden by a workspace or folder value does not affect that folder.
 * A workspace or folder value (a cloned repository can set it) is
 * used only in a trusted workspace, and only after the user confirmed that server, unless it
 * names the user's own server.
 */
export function effectiveServer(raw: RawSettings['serverUrl'], gate: TrustGate): EffectiveServer {
  const user = set(raw.user);
  const fromWorkspace = gate.trusted ? (set(raw.folder) ?? set(raw.workspace)) : undefined;
  const chosen = fromWorkspace ?? user;
  if (chosen === undefined) {
    return { url: null, source: null, needsConfirmation: false, problem: null };
  }
  const url = normalizeServerUrl(chosen);
  if (url === null)
    return { url: null, source: null, needsConfirmation: false, problem: INVALID_URL };
  if (fromWorkspace === undefined) {
    return { url, source: 'user', needsConfirmation: false, problem: null };
  }
  const userUrl = user === undefined ? null : normalizeServerUrl(user);
  if (url === userUrl) return { url, source: 'user', needsConfirmation: false, problem: null };
  return { url, source: 'workspace', needsConfirmation: !gate.confirmed.has(url), problem: null };
}

function blankToNull(value: string): string | null {
  const text = value.trim();
  return text === '' ? null : text;
}

/** What the LSP is told: no server until the gates (trust, confirmation) are passed. */
export function toLspSettings(raw: RawSettings, gate: TrustGate): QualorSettings {
  const server = effectiveServer(raw.serverUrl, gate);
  return {
    serverUrl: !gate.trusted || server.needsConfirmation ? null : server.url,
    projectKey: blankToNull(raw.projectKey),
    caFile: blankToNull(raw.caFile),
    localAnalysis: { ...raw.localAnalysis },
    securityRulesWhileTyping: raw.securityRulesWhileTyping,
  };
}

export function usedServers(all: readonly QualorSettings[]): Set<string> {
  const used = new Set<string>();
  for (const settings of all) {
    if (settings.serverUrl !== null) used.add(settings.serverUrl);
  }
  return used;
}
