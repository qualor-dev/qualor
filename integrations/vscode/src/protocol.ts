/** The LSP contract between the extension and `qualor lsp` (contracts C5, C6, C8). */

// C8 method names.
export const SET_TOKEN = 'qualor/setToken';
export const REFRESH = 'qualor/refresh';
export const RULE_DESCRIPTION = 'qualor/ruleDescription';
export const TRANSITION = 'qualor/transition';
export const AI = 'qualor/ai';
export const BRANCH_ISSUES = 'qualor/branchIssues';
export const TOKEN_EXPIRED = 'qualor/tokenExpired';
export const BINDING = 'qualor/binding';
export const SELECT_PROJECT = 'qualor/selectProject';
export const ENGINES = 'qualor/engines';

/** C5. */
export interface InitializationOptions {
  clientName: string;
  clientVersion: string;
  uriScheme: string;
}

/** C5. */
export interface QualorSettings {
  serverUrl: string | null;
  projectKey: string | null;
  caFile: string | null;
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

/** C6. */
export interface QualorDiagnosticData {
  ruleKey: string;
  engine: string;
  origin: 'local' | 'server' | 'both';
  issueId?: string;
  stale?: boolean;
  folderUri: string;
}

/** C7: the second argument of `qualor.suggestFix`, the document and the diagnostic's start line (0-based). */
export interface CodeActionAt {
  uri: string;
  line: number;
}

/** C8, client to server. `accessToken: null` clears. */
export interface SetTokenParams {
  serverUrl: string;
  accessToken: string | null;
  kind: 'oauth' | 'pat';
}

export interface RuleDescriptionParams {
  folderUri: string;
  ruleKey: string;
}
export interface RuleDescriptionResult {
  title: string;
  markdown: string | null;
  helpUri: string | null;
}

export interface TransitionParams {
  folderUri: string;
  issueId: string;
  status: 'false_positive' | 'wont_fix';
  comment: string;
}

/** Derived: C8 spells the failure shape out twice, for transition and ai; it is one type here. */
export type FailureResult = { ok: false; status: number; code: string | null; title: string };
export type TransitionResult = { ok: true } | FailureResult;

/** A fix the server proposes: replace lines startLine..endLine (1-based, inclusive) with replacement. */
export interface AiFix {
  startLine: number;
  endLine: number;
  original: string[];
  replacement: string[];
}

export type AiParams = { folderUri: string; issueId: string; feature: 'explain' | 'fix' };
export type AiExplainResult = { ok: true; markdown: string };
export type AiFixResult = { ok: true; explanation: string; fix: AiFix | null };
export type AiResult = AiExplainResult | AiFixResult | FailureResult;

/** C8, server to client. */
export interface TokenExpiredParams {
  serverUrl: string;
}

export interface QualorBinding {
  folderUri: string;
  state: 'local' | 'signedOut' | 'connected' | 'limited' | 'error';
  serverUrl: string | null;
  serverVersion: string | null;
  project: { id: string; key: string; name: string } | null;
  branch: { id: string; name: string; source: 'branch' | 'mergeRequest' | 'mainFallback' } | null;
  lastAnalysisAt: string | null;
  aiAvailable: boolean;
  /** The bound branch's quality gate; `failed` is the failed conditions, one line each. Null when unknown. */
  gate: { status: 'passed' | 'failed' | 'error' | 'none'; failed: string[] } | null;
  message: string | null;
}

export interface SelectProjectParams {
  folderUri: string;
  candidates: Array<{ id: string; key: string; name: string }>;
}
export interface SelectProjectResult {
  projectId: string | null;
}

type Severity = 'blocker' | 'high' | 'medium' | 'low' | 'info';

/** The open issues of the bound branch: the groups (`group: null`), or one group's issues. */
export interface BranchIssuesParams {
  folderUri: string;
  groupBy: 'file' | 'severity';
  newCodeOnly: boolean;
  /** Null: the groups; else a path (groupBy file) or a severity. */
  group: string | null;
}
export interface BranchIssue {
  id: string;
  ruleKey: string;
  engine: string;
  severity: Severity;
  message: string;
  path: string;
  startLine: number | null;
  startColumn: number | null;
  endLine: number | null;
  endColumn: number | null;
  /** The file inside the folder, when it exists there; else null. */
  uri: string | null;
}
export type BranchIssuesResult =
  | {
      ok: true;
      kind: 'groups';
      branchId: string;
      total: number;
      groups: Array<{ key: string; count: number }>;
      rest: number;
    }
  | { ok: true; kind: 'issues'; branchId: string; issues: BranchIssue[]; truncated: boolean }
  | FailureResult;

export type LocalEngine =
  'qualor' | 'quality' | 'sonarjs' | 'gitleaks' | 'ruff' | 'pmd' | 'staticcheck' | 'govet';

/** C8 `qualor/engines`: the state of one local engine in one folder. */
export interface EngineStatus {
  engine: LocalEngine;
  state: 'idle' | 'ran' | 'skipped' | 'off' | 'blocked';
  /** skipped and blocked. */
  reason: string | null;
  /** ran: the folder-relative path of the last file it checked. */
  lastFile: string | null;
  /** ran. */
  durationMs: number | null;
  /** ISO 8601 of the last change. */
  at: string | null;
}

/** Server to client; one entry per local engine, in the order of `localAnalysis`. */
export interface EnginesParams {
  folderUri: string;
  engines: EngineStatus[];
}
