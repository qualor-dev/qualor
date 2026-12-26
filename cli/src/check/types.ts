import type {
  IssueKind,
  Language,
  Location,
  ReportQuality,
  RuleScope,
  Severity,
} from '@qualor/shared';

export type CheckFormat = 'text' | 'json' | 'claude-hook' | 'openhands-hook';

export interface CheckFlags {
  base?: string;
  format: CheckFormat;
  minSeverity: Severity;
  allLines: boolean;
  noGuard: boolean;
  maxRetries: number;
  timeoutSeconds?: number;
  enginesDir?: string;
  rulesDir?: string;
  node?: string;
  offline: boolean;
  config?: string;
  projectKey?: string;
  serverUrl?: string;
  tokenFile?: string;
  caFile?: string;
  requireServer: boolean;
  files: string[];
}

export interface EnginesInstallFlags {
  version?: string;
  dir?: string;
  fromFile?: string;
  caFile?: string;
}

export type HookAgent = 'claude' | 'codex' | 'copilot' | 'openhands';

export interface HookInitFlags {
  agent: HookAgent;
  dir?: string;
  base?: string;
  offline: boolean;
}

export type EngineLayout = 'vsix' | 'scanner' | 'path';

export interface ResolvedEngines {
  layout: EngineLayout;
  source: string;
  opengrep: string | null;
  astGrep: string | null;
  gitleaks: string | null;
  ruff: string | null;
  sonarjsWorker: string | null;
  pmdDir: string | null;
  pmdBin: string | null;
  goRunner: string | null;
  staticcheck: string | null;
  rulesDir: string | null;
  node: string | null;
  warnings: string[];
}

export interface CheckFinding {
  engine: string;
  ruleId: string;
  ruleKey: string;
  message: string;
  severity: Severity;
  kind: IssueKind;
  quality: ReportQuality;
  scope: RuleScope;
  fileKind: 'main' | 'test' | null;
  fileLanguage: Language | null;
  location: Location | null;
  lineHash: string;
  contextHash: string;
  fingerprint: string;
  helpUri: string | null;
  cwe: readonly number[];
  action?: string;
}

export interface CheckResult {
  root: string;
  baseRevision: string | null;
  changedFiles: number;
  truncatedCount: number;
  blocking: CheckFinding[];
  warnings: CheckFinding[];
  skipped: Array<{ engine: string; reason: string }>;
  notices: string[];
  connected: {
    enabled: boolean;
    serverUrl: string | null;
    projectKey: string | null;
    branchName: string | null;
    suppressedCount: number;
    warning: string | null;
  };
  timingsMs: Record<string, number>;
  totalMs: number;
}

export interface HookStdin {
  session_id?: string;
  cwd?: string;
  stop_hook_active?: boolean;
  /** GitHub Copilot only. */
  stop_reason?: string;
  /** GitHub Copilot only: when the agent stopped. */
  timestamp?: string;
  /** Identifies the stop: a hash of the input, which every copy of the hook gets alike. */
  stop?: string;
}

export interface LoopState {
  attempts: number;
  lastFingerprintHash: string;
  updatedAt: number;
  /** `HookStdin.stop` of the stop that wrote the state (`claude-hook` only). */
  stop?: string;
  /** Qualor let the agent stop with findings left: it stays silent until the next prompt. */
  released?: true;
}
