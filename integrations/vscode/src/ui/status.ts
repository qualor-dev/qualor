import type { QualorBinding } from '../protocol';

export interface StatusView {
  text: string;
  tooltip: string;
  command: string | null;
}

/** What overrides a binding: a client state, a folder gate, or no folder at all (a loose file). */
export type ClientGate =
  'unavailable' | 'starting' | 'stopped' | 'untrusted' | 'unconfirmed' | 'noFolder' | null;

const LIMITED = 'Connected mode is limited until the server is upgraded.';
const UNREACHABLE = 'Qualor could not reach the server.';

function analysedAt(iso: string | null): string | null {
  if (iso === null) return null;
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? null : date.toLocaleString();
}

/** The binding message of a folder whose project picker was dismissed or had no answer. */
const NO_PROJECT = /^No project on .+ is bound to this folder$/;

function connected(b: QualorBinding, host: string): StatusView {
  const label = [b.project?.key, b.branch?.name]
    .filter((part) => part !== undefined)
    .join(' \u00B7 ');
  const fallback = b.branch?.source === 'mainFallback' ? ' (showing main)' : '';
  const analysed = analysedAt(b.lastAnalysisAt);
  const lines = [
    [host, b.project?.name, b.branch?.name]
      .filter((part) => part !== undefined && part !== '')
      .join(' \u00B7 '),
    ...(analysed === null ? [] : [`Last analysis: ${analysed}`]),
    ...(b.message === null || b.message === '' ? [] : [b.message]),
  ];
  const labelled = label === '' ? '' : `: ${label}`;
  return {
    text: `$(check) Qualor${labelled}${fallback}`,
    tooltip: lines.join('\n'),
    command: 'qualor.selectProject',
  };
}

/** What the status bar item shows for the folder in view; the copy is pinned by the tests. */
export function statusView(i: {
  gate: ClientGate;
  binding: QualorBinding | null;
  /** Why the LSP last stopped or cannot run, for 'unavailable' and 'stopped'. */
  stopReason?: string;
  serverHost?: string;
}): StatusView {
  const host = i.serverHost ?? '';
  switch (i.gate) {
    case 'unavailable':
      return {
        text: '$(circle-slash) Qualor',
        tooltip: i.stopReason ?? "Qualor's analysis is not available.",
        command: 'qualor.showOutput',
      };
    case 'starting':
      return {
        text: '$(sync~spin) Qualor',
        tooltip: 'Starting Qualor\u2026',
        command: 'qualor.showOutput',
      };
    case 'stopped':
      return {
        text: '$(error) Qualor',
        tooltip: `${i.stopReason ?? "Qualor's analysis stopped."} Click to restart it.`,
        command: 'qualor.refresh',
      };
    case 'untrusted':
      return {
        text: '$(shield) Qualor: local only',
        tooltip: 'Qualor connects to your server after you trust this workspace.',
        command: 'workbench.trust.manage',
      };
    case 'unconfirmed':
      return {
        text: '$(warning) Qualor: confirm server',
        tooltip: `This workspace names the Qualor server ${host}. Click to use it.`,
        command: 'qualor.signIn',
      };
    case 'noFolder':
      return {
        text: '$(circle-outline) Qualor: local only',
        tooltip: 'Qualor checks these files locally. Open a folder to connect a Qualor server.',
        command: null,
      };
    case null:
      break;
  }
  const b = i.binding;
  if (b === null) {
    return {
      text: '$(sync~spin) Qualor',
      tooltip: 'Starting Qualor\u2026',
      command: 'qualor.showOutput',
    };
  }
  switch (b.state) {
    case 'local':
      return {
        text: '$(circle-outline) Qualor: local only',
        tooltip: 'No Qualor server is set. Click to connect one.',
        command: 'qualor.signIn',
      };
    case 'signedOut':
      return {
        text: '$(account) Qualor: sign in',
        tooltip: `Sign in to ${host} to see its issues.`,
        command: 'qualor.signIn',
      };
    case 'connected':
      return connected(b, host);
    case 'limited':
      return {
        text: '$(warning) Qualor: limited',
        tooltip: b.message ?? LIMITED,
        command: 'qualor.showOutput',
      };
    case 'error':
      return {
        text: '$(error) Qualor',
        tooltip: b.message ?? UNREACHABLE,
        // A folder with no project is one click from the picker (the LSP's 'is bound to this folder').
        command: NO_PROJECT.test(b.message ?? '') ? 'qualor.selectProject' : 'qualor.showOutput',
      };
  }
}
