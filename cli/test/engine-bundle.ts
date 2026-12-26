import type { ResolvedEngines } from '../src/check/types';

/** What engine discovery answers for a bundle that holds only `tools`. */
export function bundleWith(tools: Partial<ResolvedEngines>): ResolvedEngines {
  return {
    layout: 'vsix',
    source: '/cache/engines',
    opengrep: null,
    astGrep: null,
    gitleaks: null,
    ruff: null,
    sonarjsWorker: null,
    pmdDir: null,
    pmdBin: null,
    goRunner: null,
    staticcheck: null,
    rulesDir: null,
    node: null,
    warnings: [],
    ...tools,
  };
}
