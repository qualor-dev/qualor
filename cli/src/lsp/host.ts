import type { CancellationToken, CodeAction, Connection, Diagnostic } from 'vscode-languageserver';
import type { AnalyzeFileResult } from './analyze-file';
import { localDiagnostics, type QualorDiagnosticData } from './diagnostics';
import type { LspFolder, OpenDocument } from './folders';
import type { LspLog } from './log';

/** Contracts C5 initializationOptions. */
export interface LspClientInfo {
  clientName: string;
  clientVersion: string;
  uriScheme: string;
}

export interface DiagnosticsInput {
  folder: LspFolder;
  document: OpenDocument;
  text: string;
  /** null: not analysed locally (out of scope, engines off, qualor.yml invalid, no result yet). */
  local: AnalyzeFileResult | null;
}

/** What the server offers an extension (connected mode, plan 4). */
export interface LspHost {
  readonly connection: Connection;
  /**
   * Every line masked. `addSecrets` for texts the engines found (the newest MAX_LOG_SECRETS are
   * kept); `addPinnedSecrets` for access tokens, which are never evicted.
   */
  readonly log: LspLog;
  readonly client: LspClientInfo | null;
  folders(): readonly LspFolder[];
  documents(): readonly OpenDocument[];
  /** Coalesced workspace/diagnostic/refresh. */
  refreshDiagnostics(): void;
}

/** The seam plan 4 implements. */
export interface LspExtension {
  /**
   * Once, after `initialized` and before the first settings pull is answered. Until
   * `foldersChanged` reports a folder with `settingsReady: true`, `host.folders()` holds it with
   * `settingsReady: false` and the default settings, not the client's.
   */
  attach(host: LspHost): void;
  /** Merge, profile, verdicts. */
  diagnostics(input: DiagnosticsInput, token: CancellationToken): Promise<Diagnostic[]>;
  /** markFalsePositive, markWontFix, explain, suggestFix; `at` is the diagnostic's document and line. */
  codeActions(data: QualorDiagnosticData, at: { uri: string; line: number }): CodeAction[];
  /**
   * Added, removed, settings or qualor.yml changed. A folder with `settingsReady: false` (one added
   * while its first settings pull is open) holds the defaults; once its settings are applied it is
   * reported again with `settingsReady: true`.
   */
  foldersChanged(folders: readonly LspFolder[]): void;
  dispose(): Promise<void>;
}

export const LOCAL_ONLY: LspExtension = {
  attach() {},
  diagnostics: (input) => Promise.resolve(input.local === null ? [] : localDiagnostics(input)),
  codeActions: () => [],
  foldersChanged() {},
  dispose: () => Promise.resolve(),
};
