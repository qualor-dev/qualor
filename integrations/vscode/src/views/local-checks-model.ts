import type { EngineStatus, LocalEngine } from '../protocol';
import type { ClientGate } from '../ui/status';
import type { Row } from './rows';

/** What the editor calls each local engine; equal to the CLI's table (protocol.test.ts). */
export const ENGINE_LABELS: Record<LocalEngine, string> = {
  qualor: 'Qualor security rules',
  quality: 'Qualor code quality rules',
  sonarjs: 'sonarjs (JavaScript, TypeScript)',
  gitleaks: 'Gitleaks (secrets)',
  ruff: 'Ruff (Python)',
  pmd: 'PMD (Java, on save)',
  staticcheck: 'staticcheck (Go, on save)',
  govet: 'go vet (Go, on save)',
};

function engineRow(e: EngineStatus): Row {
  const base = { id: `engine.${e.engine}`, label: ENGINE_LABELS[e.engine] };
  const open = (state: string): Row['command'] => ({
    command: 'qualor.engine.open',
    arguments: [e.engine, state],
  });
  switch (e.state) {
    case 'ran':
      return {
        ...base,
        description: [e.lastFile, e.durationMs === null ? null : `${String(e.durationMs)} ms`]
          .filter((p) => p !== null)
          .join(' · '),
        icon: 'pass',
        color: 'passed',
      };
    case 'idle':
      return {
        ...base,
        description: 'not used yet',
        tooltip: 'No file of its languages has been opened yet.',
        icon: 'circle-outline',
      };
    case 'off':
      return {
        ...base,
        description: 'off in settings',
        icon: 'circle-slash',
        command: open('off'),
      };
    case 'skipped':
      return {
        ...base,
        description: e.reason ?? '',
        tooltip: e.reason ?? undefined,
        icon: 'warning',
        color: 'warning',
        command: open('skipped'),
      };
    case 'blocked':
      return {
        ...base,
        description: e.reason ?? '',
        tooltip: e.reason ?? undefined,
        icon: 'error',
        color: 'failed',
        command: open('blocked'),
      };
  }
}

/** The Local checks view's rows, in the order the engines came. */
export function engineRows(engines: EngineStatus[] | null): Row[] {
  if (engines === null) {
    return [
      {
        id: 'engines.empty',
        label: 'Local checks start with the first file you open.',
        icon: 'info',
      },
    ];
  }
  return engines.map(engineRow);
}

/** The Local checks view's rows: what the LSP is doing while it does not run, else the engines. */
export function localCheckRows(s: { gate: ClientGate; engines: EngineStatus[] | null }): Row[] {
  if (s.gate === 'starting') {
    return [{ id: 'engines.starting', label: 'Qualor is starting…', icon: 'loading~spin' }];
  }
  if (s.gate === 'stopped' || s.gate === 'unavailable') {
    return [
      {
        id: 'engines.stopped',
        label: "Qualor's analysis is not running.",
        icon: 'circle-slash',
        command: { command: 'qualor.showOutput' },
      },
    ];
  }
  return engineRows(s.engines);
}
