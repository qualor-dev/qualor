import { LOCAL_ENGINES, type LocalEngine } from './analyze-file';

/** The `qualor` section the editor sends (contracts §C5). */
export interface QualorSettings {
  serverUrl: string | null;
  projectKey: string | null;
  caFile: string | null;
  localAnalysis: Record<LocalEngine, boolean>;
  securityRulesWhileTyping: boolean;
}

/**
 * Plan 1's decision (contracts §C5 and design §10, "Spike results (2026-11-27)"): one-shot OpenGrep
 * takes 3.0-6.5 s per file against the 1.5 s typing budget, so the security rules run on save.
 * Plan 5's package.json default must equal this constant.
 */
export const SECURITY_RULES_WHILE_TYPING_DEFAULT = false;

export const DEFAULT_SETTINGS: QualorSettings = {
  serverUrl: null,
  projectKey: null,
  caFile: null,
  localAnalysis: {
    qualor: true,
    quality: true,
    sonarjs: true,
    gitleaks: true,
    ruff: true,
    pmd: true,
    staticcheck: true,
    govet: true,
  },
  securityRulesWhileTyping: SECURITY_RULES_WHILE_TYPING_DEFAULT,
};

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function text(v: unknown): string | null {
  return typeof v === 'string' && v !== '' ? v : null;
}

function flag(v: unknown, fallback: boolean): boolean {
  return typeof v === 'boolean' ? v : fallback;
}

export function parseSettings(raw: unknown): QualorSettings {
  const section = isRecord(raw) ? raw : {};
  const local = isRecord(section['localAnalysis']) ? section['localAnalysis'] : {};
  return {
    serverUrl: text(section['serverUrl']),
    projectKey: text(section['projectKey']),
    caFile: text(section['caFile']),
    localAnalysis: {
      qualor: flag(local['qualor'], true),
      quality: flag(local['quality'], true),
      sonarjs: flag(local['sonarjs'], true),
      gitleaks: flag(local['gitleaks'], true),
      ruff: flag(local['ruff'], true),
      pmd: flag(local['pmd'], true),
      staticcheck: flag(local['staticcheck'], true),
      govet: flag(local['govet'], true),
    },
    securityRulesWhileTyping: flag(
      section['securityRulesWhileTyping'],
      SECURITY_RULES_WHILE_TYPING_DEFAULT,
    ),
  };
}

export function enabledEngines(s: QualorSettings): ReadonlySet<LocalEngine> {
  const out = new Set<LocalEngine>();
  for (const engine of LOCAL_ENGINES) {
    if (s.localAnalysis[engine]) out.add(engine);
  }
  return out;
}
