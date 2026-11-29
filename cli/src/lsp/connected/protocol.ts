/** The `qualor/*` messages between the extension and `qualor lsp` (contract C8). */

/** Client to server. `accessToken: null` clears. */
export interface SetTokenParams {
  serverUrl: string;
  accessToken: string | null;
  kind: 'oauth' | 'pat';
}

/** Server to client. */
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

export type Failure = { ok: false; status: number; code: string | null; title: string };
export type TransitionResult = { ok: true } | Failure;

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
export type AiResult = AiExplainResult | AiFixResult | Failure;
