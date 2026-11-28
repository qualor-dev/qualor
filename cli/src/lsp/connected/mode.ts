import type { CodeAction, Diagnostic } from 'vscode-languageserver';
import { z } from 'zod';
import { VERSION } from '../../index';
import { releaseLine } from '../../server/version';
import { localDiagnostics, type QualorDiagnosticData } from '../diagnostics';
import type { LspFolder } from '../folders';
import type { DiagnosticsInput } from '../host';
import { httpConnectedApi, type ConnectedApi } from './api';
import { gitProbe, type GitProbe } from './git';
import { SERVER_WAIT_MS, TOKEN_WAIT_MS } from './limits';
import type {
  AiParams,
  AiResult,
  QualorBinding,
  RuleDescriptionParams,
  RuleDescriptionResult,
  SetTokenParams,
  TransitionParams,
  TransitionResult,
} from './protocol';
import { RuleDescriptions } from './requests';
import {
  FolderSession,
  inputsOf,
  localBinding,
  notConnected,
  type ConnectedPort,
  type SessionDeps,
} from './session';
import { normalizeServerUrl, TokenStore } from './tokens';

export type { ConnectedPort } from './session';

export interface ConnectedOptions {
  /** The API of one server; by default the HTTP client with this mode's tokens. */
  api?: (serverUrl: string, ca: string | undefined) => ConnectedApi;
  /** Task 12 passes `gitProbe(io.env)`. */
  git?: GitProbe;
  now?: () => number;
  /** How long a pull waits for server data (`SERVER_WAIT_MS`). */
  serverWaitMs?: number;
  /** How long a 401 waits for a new token (`TOKEN_WAIT_MS`). */
  tokenWaitMs?: number;
  /** This CLI's version (tests): the tier and the scanner notice compare with it. */
  ownVersion?: string;
}

/** Malformed request params; Task 12 answers ErrorCodes.InvalidParams. The message never holds a value. */
export class InvalidParamsError extends Error {
  override name = 'InvalidParamsError';
}

const folderUri = z.string().min(1).max(8_192);
const setTokenSchema = z.object({
  serverUrl: z.string().max(2_048),
  accessToken: z.string().max(16_384).nullable(),
  kind: z.enum(['oauth', 'pat']),
});
const ruleDescriptionSchema = z.object({ folderUri, ruleKey: z.string().min(1).max(1_024) });
const transitionSchema = z.object({
  folderUri,
  issueId: z.uuid(),
  status: z.enum(['false_positive', 'wont_fix']),
  comment: z.string().max(2_000),
});
const aiSchema = z.object({ folderUri, issueId: z.uuid(), feature: z.literal('explain') });

function parse<T>(schema: z.ZodType<T>, raw: unknown, method: string): T {
  const parsed = schema.safeParse(raw);
  if (!parsed.success) throw new InvalidParamsError(`invalid params for ${method}`);
  return parsed.data;
}

/**
 * Connected mode of `qualor lsp` (plan 0.18-4): one FolderSession per workspace folder, the
 * tokens the extension pushes (`qualor/setToken`, in memory only), `qualor/refresh`,
 * `qualor/selectProject`, `qualor/binding` and `qualor/tokenExpired`. It starts no timer: the
 * extension sends `qualor/refresh` (§C8).
 */
export class ConnectedMode {
  private readonly sessions = new Map<string, FolderSession>();
  /** Sessions of removed folders whose requests are still settling. */
  private readonly retired = new Set<FolderSession>();
  private readonly tokens = new TokenStore();
  private readonly descriptions: RuleDescriptions;
  /** `${folderUri}|${release line}` of every scanner notice shown in this process. */
  private readonly notices = new Set<string>();
  private readonly deps: SessionDeps;
  private readonly stopListening: () => void;
  private closing: Promise<void> | null = null;

  constructor(
    private readonly port: ConnectedPort,
    o: ConnectedOptions = {},
  ) {
    const tokenWaitMs = o.tokenWaitMs ?? TOKEN_WAIT_MS;
    const ownVersion = o.ownVersion ?? VERSION;
    this.descriptions = new RuleDescriptions((line) => {
      port.log.debug(line);
    });
    this.deps = {
      port,
      tokens: this.tokens,
      apiFor:
        o.api ??
        ((serverUrl, ca) =>
          httpConnectedApi({
            serverUrl,
            tokens: this.tokens,
            ...(ca !== undefined && { ca }),
            tokenWaitMs,
            onExpired: (url, token) => {
              this.expired(url, token);
            },
          })),
      git: o.git ?? gitProbe(process.env),
      now: o.now ?? (() => Date.now()),
      serverWaitMs: o.serverWaitMs ?? SERVER_WAIT_MS,
      ownVersion,
      scannerNotice: (uri, scanner) => {
        this.scannerNotice(uri, scanner, ownVersion);
      },
      noteHelpUri: (ruleKey, helpUri) => {
        this.descriptions.noteHelpUri(ruleKey, helpUri);
      },
    };
    this.stopListening = this.tokens.onChange((serverUrl) => {
      for (const s of this.sessions.values()) if (s.serverUrl === serverUrl) s.tokenChanged();
    });
  }

  /**
   * LspExtension.foldersChanged and the first call after attach: one session per LspFolder.uri,
   * for folders whose settings are ready (no binding before them). A folder whose server URL,
   * project key, CA file or qualor.yml key changed rebinds; new folders bind; removed ones go.
   */
  foldersChanged(folders: readonly LspFolder[]): void {
    if (this.closing !== null) return;
    const listed = new Set(folders.map((f) => f.uri));
    for (const [uri, s] of this.sessions) {
      if (listed.has(uri)) continue;
      this.sessions.delete(uri);
      s.dispose();
      this.retired.add(s);
      void s.settled().then(() => this.retired.delete(s));
    }
    for (const f of folders) {
      if (!f.settingsReady) continue;
      const inputs = inputsOf(f);
      const known = this.sessions.get(f.uri);
      if (known === undefined) {
        const s = new FolderSession(f.uri, inputs, this.deps);
        this.sessions.set(f.uri, s);
        void s.bind('start');
      } else if (!known.update(inputs)) {
        known.retryIfDue();
      }
    }
  }

  /**
   * Aborts every request in flight, ends the waits for a token, an AI poll or a project picker
   * (a late answer is ignored), and resolves once the work in flight has settled.
   */
  dispose(): Promise<void> {
    if (this.closing === null) {
      const all = [...this.sessions.values(), ...this.retired];
      this.sessions.clear();
      for (const s of all) s.dispose();
      this.stopListening();
      this.tokens.dispose();
      this.closing = Promise.all(all.map((s) => s.settled())).then(() => undefined);
    }
    return this.closing;
  }

  /** Resolves once no bind, branch check or request of any folder is in flight. */
  async idle(): Promise<void> {
    for (;;) {
      const busy = [...this.sessions.values(), ...this.retired].filter((s) => s.busy());
      if (busy.length === 0) return;
      await Promise.all(busy.map((s) => s.settled()));
    }
  }

  /**
   * `qualor/setToken`. The token is registered with the log before anything else, even in params
   * that are refused; invalid params are ignored and logged without it.
   */
  setToken(p: SetTokenParams): void {
    const raw: unknown = p;
    const token =
      typeof raw === 'object' && raw !== null && 'accessToken' in raw ? raw.accessToken : null;
    if (typeof token === 'string' && token !== '') this.port.log.addPinnedSecrets([token]);
    if (this.closing !== null) return;
    const parsed = setTokenSchema.safeParse(raw);
    if (!parsed.success) {
      this.port.log.warn('ignored a qualor/setToken with invalid params');
      return;
    }
    if (normalizeServerUrl(parsed.data.serverUrl) === null) {
      this.port.log.warn('ignored a qualor/setToken for a server URL that is not http(s)');
      return;
    }
    this.tokens.set(parsed.data);
  }

  /** `qualor/refresh`: every folder resolves its version, project, branch and AI again. */
  refresh(): void {
    for (const s of this.sessions.values()) void s.bind('refresh');
  }

  /** LspExtension.diagnostics: merged with the server's issues while bound, else localDiagnostics(input). */
  diagnostics(input: DiagnosticsInput, signal: AbortSignal): Promise<Diagnostic[]> {
    const s = this.sessions.get(input.folder.uri);
    return s === undefined
      ? Promise.resolve(localDiagnostics(input))
      : s.diagnostics(input, signal);
  }

  /** serverActions(data, binding.aiAvailable) for a bound folder. */
  codeActions(data: QualorDiagnosticData): CodeAction[] {
    return this.sessions.get(data.folderUri)?.codeActions(data) ?? [];
  }

  async ruleDescription(p: RuleDescriptionParams): Promise<RuleDescriptionResult> {
    const params = parse(ruleDescriptionSchema, p, 'qualor/ruleDescription');
    const s = this.sessions.get(params.folderUri);
    return s === undefined
      ? this.descriptions.describe(null, null, params.ruleKey)
      : s.ruleDescription(params.ruleKey, this.descriptions);
  }

  /** Invalid params throw InvalidParamsError; a success hides the issue at once and refreshes. */
  async transition(p: TransitionParams): Promise<TransitionResult> {
    const params = parse(transitionSchema, p, 'qualor/transition');
    const s = this.sessions.get(params.folderUri);
    return s === undefined ? notConnected() : s.transition(params);
  }

  /** Rejects with an AbortError when `signal` aborts or the mode is disposed. */
  async ai(p: AiParams, signal: AbortSignal): Promise<AiResult> {
    const params = parse(aiSchema, p, 'qualor/ai');
    const s = this.sessions.get(params.folderUri);
    return s === undefined ? notConnected() : s.ai(params, signal);
  }

  binding(folderUri: string): QualorBinding {
    return this.sessions.get(folderUri)?.binding() ?? localBinding(folderUri);
  }

  /** The token store's `expired()` decides: one qualor/tokenExpired per token, with the extension's own URL. */
  private expired(serverUrl: string, token: string): void {
    if (this.closing !== null || !this.tokens.expired(serverUrl, token)) return;
    const entry = this.tokens.get(serverUrl);
    if (entry !== null) this.port.notify('qualor/tokenExpired', { serverUrl: entry.serverUrl });
  }

  /** Once per folder and release line in this process, when the CI's scanner is another line. */
  private scannerNotice(folder: string, scanner: string, own: string): void {
    const theirs = releaseLine(scanner);
    const ours = releaseLine(own);
    if (theirs === null || ours === null || theirs === ours) return;
    const key = `${folder}|${theirs}`;
    if (this.notices.has(key)) return;
    this.notices.add(key);
    this.port.showMessage(
      3,
      `Your CI analysed this branch with Qualor ${theirs}; the editor runs ${ours}'s rules`,
    );
  }
}
