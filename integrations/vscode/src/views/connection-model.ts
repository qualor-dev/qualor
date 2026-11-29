import type { QualorBinding } from '../protocol';
import type { Shown } from '../ui/folder-view';
import type { Row } from './rows';

export type ConnectionWelcome = 'signIn' | 'trust' | 'confirm' | 'noFolder' | 'unavailable';

const SEP = ' · ';

function gateRow(gate: NonNullable<QualorBinding['gate']>): Row {
  const base = { id: 'connection.gate', label: 'Quality gate' };
  switch (gate.status) {
    case 'failed':
      return {
        ...base,
        description: 'Failed',
        icon: 'error',
        color: 'failed',
        collapsed: false,
        children: gate.failed.map((text, i) => ({
          id: `connection.gate.${String(i)}`,
          label: text,
          icon: 'close',
          color: 'failed' as const,
        })),
      };
    case 'passed':
      return { ...base, description: 'Passed', icon: 'pass', color: 'passed' };
    case 'error':
      return {
        ...base,
        description: 'Error',
        tooltip: 'The quality gate could not be evaluated.',
        icon: 'warning',
        color: 'warning',
      };
    case 'none':
      return { ...base, description: 'No quality gate', icon: 'circle-outline' };
  }
}

function branchLabel(b: NonNullable<QualorBinding['branch']>): string {
  if (b.source === 'mergeRequest') return `${b.name}${SEP}merge request`;
  if (b.source === 'mainFallback') return `${b.name}${SEP}showing main`;
  return b.name;
}

function boundRows(s: Shown, b: QualorBinding, formatDate: (iso: string) => string): Row[] {
  const rows: Row[] = [
    {
      id: 'connection.server',
      label: 'Server',
      description: [s.host ?? '', b.serverVersion ?? ''].filter((p) => p !== '').join(SEP),
      icon: 'server',
    },
  ];
  if (b.project !== null) {
    rows.push({
      id: 'connection.project',
      label: 'Project',
      description: `${b.project.name} (${b.project.key})`,
      icon: 'repo',
      command: { command: 'qualor.selectProject' },
    });
  }
  if (b.branch !== null) {
    rows.push({
      id: 'connection.branch',
      label: 'Branch',
      description: branchLabel(b.branch),
      icon: 'git-branch',
    });
  }
  if (b.lastAnalysisAt !== null) {
    rows.push({
      id: 'connection.analysis',
      label: 'Last analysis',
      description: formatDate(b.lastAnalysisAt),
      icon: 'history',
    });
  }
  if (b.gate !== null) rows.push(gateRow(b.gate));
  return rows;
}

/** The Connection view's rows for the folder in view. */
export function connectionRows(s: Shown, formatDate: (iso: string) => string): Row[] {
  const b = s.binding;
  if (b === null || s.gate !== null) return [];
  const rows = b.state === 'connected' || b.state === 'limited' ? boundRows(s, b, formatDate) : [];
  const message = b.message ?? '';
  const showMessage = message !== '' && (rows.length > 0 || b.state === 'error');
  if (showMessage) {
    rows.push({
      id: 'connection.message',
      label: message,
      icon: b.state === 'error' ? 'warning' : 'info',
    });
  }
  if (b.state === 'error' && b.project === null) {
    rows.push({
      id: 'connection.output',
      label: 'Show Output',
      icon: 'output',
      command: { command: 'qualor.showOutput' },
    });
  }
  return rows;
}

/** Which welcome text the Connection view shows, or null for the rows. */
export function connectionWelcome(s: Shown): ConnectionWelcome | null {
  switch (s.gate) {
    case 'untrusted':
      return 'trust';
    case 'unconfirmed':
      return 'confirm';
    case 'noFolder':
      return 'noFolder';
    case 'unavailable':
    case 'stopped':
      return 'unavailable';
    default:
      break;
  }
  const state = s.binding?.state;
  return state === 'local' || state === 'signedOut' ? 'signIn' : null;
}
