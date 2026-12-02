import { accessSync, constants } from 'node:fs';
import path from 'node:path';
import { conditionText, splitSourceLines } from '@qualor/shared';
import type { CodeAction, Diagnostic } from 'vscode-languageserver';
import { z } from 'zod';
import { isInside } from '../../analyzers/binary';
import { abortError, readCaFile, UnreachableError } from '../../server/http';
import { lineIndex, localDiagnostics, type QualorDiagnosticData } from '../diagnostics';
import type { LspFolder } from '../folders';
import type { DiagnosticsInput } from '../host';
import type { LspLog } from '../log';
import {
  ApiError,
  untilAborted,
  type ConnectedApi,
  type ProjectProfile,
  type ProjectRef,
  type ServerIssue,
} from './api';
import {
  caFileMessage,
  noProjectMessage,
  resolveBinding,
  whyUnreachable,
  type ResolvedBinding,
} from './binding';
import { BackoffGate, IssueCache, ProfileCache } from './caches';
import { serverActions, shownToDiagnostic, type CodeActionAt } from './diagnostic';
import type { GitProbe } from './git';
import { BRANCH_CHECK_MS, PROFILE_MAX_AGE_MS } from './limits';
import { mergeFile } from './merge';
import { localProfileRows, type ProfileView } from './profile';
import type {
  BranchIssuesParams,
  BranchIssuesResult,
  AiParams,
  AiResult,
  Failure,
  QualorBinding,
  RuleDescriptionResult,
  SelectProjectParams,
  SelectProjectResult,
  TokenExpiredParams,
  TransitionParams,
  TransitionResult,
} from './protocol';
import { branchIssues } from './branch-issues';
import { aiAnswer, failure, transition, type RuleDescriptions } from './requests';
import { normalizeServerUrl, type TokenStore } from './tokens';
import { probeServer } from './version';

/** The AI actions: offered for any issue of the bound server, triage only for one this binding showed. */
const AI_COMMANDS: ReadonlySet<string> = new Set(['qualor.explain', 'qualor.suggestFix']);

/** What ConnectedMode needs from plan 3's LspHost; Task 12 builds it from host.connection, host.log and host.refreshDiagnostics. */
export interface ConnectedPort {
  notify(
    method: 'qualor/binding' | 'qualor/tokenExpired',
    params: QualorBinding | TokenExpiredParams,
  ): void;
  /** `signal` aborts with the bind that asked: the client's pick is closed (Task 12). */
  selectProject(p: SelectProjectParams, signal: AbortSignal): Promise<SelectProjectResult>;
  showMessage(type: 1 | 2 | 3 | 4, text: string): void;
  /** LspHost.refreshDiagnostics (coalesced). */
  refreshDiagnostics(): void;
  /** LspHost.log: every line masked; access tokens go to `addPinnedSecrets` (F12). */
  log: Pick<LspLog, 'error' | 'warn' | 'info' | 'debug' | 'addPinnedSecrets'>;
}

/** What every session of one ConnectedMode shares. */
export interface SessionDeps {
  port: ConnectedPort;
  tokens: TokenStore;
  /** The API of one server, for the normalized URL a token was set for. */
  apiFor: (serverUrl: string, ca: string | undefined) => ConnectedApi;
  git: GitProbe;
  now: () => number;
  serverWaitMs: number;
  ownVersion: string;
  /** The branch shown was analysed by this scanner version (the mode shows the notice once). */
  scannerNotice: (folderUri: string, scannerVersion: string) => void;
  /** RuleDescriptions.noteHelpUri, for the local findings of every pull. */
  noteHelpUri: (ruleKey: string, helpUri: string | null) => void;
}

/**
 * A value copy of what a binding depends on (F3): plan 3 changes its LspFolder objects in place,
 * so a session compares copies, never the folder it was given.
 */
export interface FolderInputs {
  /** The workspace folder on disk; `root` is the repository root above or at it. */
  path: string;
  root: string;
  /** qualor.serverUrl is set, usable or not. */
  serverSet: boolean;
  /** normalizeServerUrl of qualor.serverUrl; null when unset or unusable. */
  serverUrl: string | null;
  projectKey: string | null;
  caFile: string | null;
  /** project.key of qualor.yml. */
  configKey: string | null;
}

export function inputsOf(f: LspFolder): FolderInputs {
  const raw = f.settings.serverUrl?.trim() ?? '';
  return {
    path: f.path,
    root: f.root,
    serverSet: raw !== '',
    serverUrl: raw === '' ? null : normalizeServerUrl(raw),
    projectKey: f.settings.projectKey,
    caFile: f.settings.caFile,
    configKey: f.config.kind === 'ok' ? (f.config.config.project.key ?? null) : null,
  };
}

function sameInputs(a: FolderInputs, b: FolderInputs): boolean {
  return (
    a.path === b.path &&
    a.root === b.root &&
    a.serverSet === b.serverSet &&
    a.serverUrl === b.serverUrl &&
    a.projectKey === b.projectKey &&
    a.caFile === b.caFile &&
    a.configKey === b.configKey
  );
}

export function localBinding(folderUri: string): QualorBinding {
  return {
    folderUri,
    state: 'local',
    serverUrl: null,
    serverVersion: null,
    project: null,
    branch: null,
    lastAnalysisAt: null,
    aiAvailable: false,
    gate: null,
    message: null,
  };
}

/** Analyses whose failed conditions are kept. */
const GATE_MEMO_MAX = 20;
const CA_OUTSIDE = 'qualor.caFile must be an absolute path outside the workspace folder';
/** Not in the copy table: the URL itself is not shown, since user info in it may be a password. */
const INVALID_URL = 'qualor.serverUrl must be an http(s) URL without user info, query or fragment';
const notSignedIn = (origin: string) => `Not signed in to ${origin}`;
const refused = (origin: string) =>
  `${origin} refused the token; servers before 0.18 accept only a personal access token`;
const limited = (version: string, origin: string) =>
  `Qualor ${version} on ${origin}: connected mode is limited until the server is upgraded to 0.18`;
const tooOld = (version: string, origin: string) =>
  `Qualor ${version} on ${origin} is too old for the editor (0.16 or later is needed); local analysis still runs`;
const unreachable = (origin: string, why: string) =>
  `Cannot reach ${origin} (${why}); local analysis still runs`;
const notVisible = (key: string, origin: string) =>
  `Project ${key} is not visible to you on ${origin}`;
/** Not in the copy table: a 0.18 server answered 403 to the project list (a scope, a token type). */
const noProjectList = (origin: string) =>
  `${origin} does not allow this token to read its projects`;

/** The short reason of an HTTP answer that is no binding (F22). */
function whyFailed(err: ApiError): string {
  if (err.status >= 300 && err.status < 400)
    return `redirected with HTTP ${err.status}, not followed`;
  if (err.code === 'TOO_MANY_PAGES') return 'too many pages';
  if (err.status === 0 || err.code === 'INVALID_RESPONSE')
    return 'an answer the editor cannot read';
  return `HTTP ${err.status}`;
}

const isAbort = (err: unknown): boolean => err instanceof Error && err.name === 'AbortError';

const keyOf = (s: string | null): string | null =>
  s === null || s.trim() === '' ? null : s.trim();

/** The answer to qualor/selectProject; anything else counts as no answer. */
const selectAnswerSchema = z.object({ projectId: z.string().nullable() });

/** What a request answers for a folder without server data. */
export const notConnected = (): Failure =>
  failure(new ApiError(401, 'NOT_SIGNED_IN', 'not signed in to this server', null), '');

/** A triage of an issue this binding never showed (for example one of the previous branch). */
const notOnBranch = (): Failure => ({
  ok: false,
  status: 0,
  code: 'NOT_ON_BRANCH',
  title: 'This issue is not on the branch this folder is bound to',
});

/**
 * `api` with `signal` on every call (a caller's own signal is not taken: requests.ts and binding.ts
 * pass none); `seen` sees each failure before the caller does.
 */
function scoped(
  api: ConnectedApi,
  signal: AbortSignal,
  seen: (err: unknown) => void = () => undefined,
): ConnectedApi {
  const watch = <T>(p: Promise<T>): Promise<T> =>
    p.catch((err: unknown) => {
      seen(err);
      throw err;
    });
  return {
    version: () => watch(api.version(signal)),
    projectByKey: (key) => watch(api.projectByKey(key, signal)),
    projectsByRepository: (remote) => watch(api.projectsByRepository(remote, signal)),
    project: (id) => watch(api.project(id, signal)),
    projects: (limit) => watch(api.projects(limit, signal)),
    branchesByName: (projectId, name) => watch(api.branchesByName(projectId, name, signal)),
    branches: (projectId) => watch(api.branches(projectId, signal)),
    analysisGate: (analysisId) => watch(api.analysisGate(analysisId, signal)),
    projectProfiles: (projectId) => watch(api.projectProfiles(projectId, signal)),
    profileRows: (profileId, q) => watch(api.profileRows(profileId, q, signal)),
    organizationAi: (orgId) => watch(api.organizationAi(orgId, signal)),
    issues: (branchId, paths) => watch(api.issues(branchId, paths, signal)),
    issueSummary: (branchId, newCodeOnly) => watch(api.issueSummary(branchId, newCodeOnly, signal)),
    issuePage: (branchId, filter, newCodeOnly) =>
      watch(api.issuePage(branchId, filter, newCodeOnly, signal)),
    rule: (key, orgId) => watch(api.rule(key, orgId, signal)),
    transition: (issueId, to, comment) => watch(api.transition(issueId, to, comment, signal)),
    aiExplain: (issueId) => watch(api.aiExplain(issueId, signal)),
    aiFix: (issueId) => watch(api.aiFix(issueId, signal)),
    aiRequest: (id) => watch(api.aiRequest(id, signal)),
  };
}

/** The server data of a binding. */
type Tier = 'full' | 'limited';
/** What a bind knows when it adopts a binding: a Bound without the caches and bookkeeping. */
type Adoption = Omit<Bound, 'key' | 'issues' | 'profiles' | 'profilesAt' | 'published'>;

interface Bound {
  api: ConnectedApi;
  origin: string;
  tier: Tier;
  version: string;
  resolved: ResolvedBinding;
  /** The branch's quality gate as the binding shows it; null when the server sent no status. */
  gate: QualorBinding['gate'];
  /** The branch and its last analysis: a new one brings new caches. */
  key: string;
  issues: IssueCache | null;
  profiles: ProfileCache | null;
  /** When the profile list was read: past PROFILE_MAX_AGE_MS the next bind renews the cache. */
  profilesAt: number;
  /**
   * The ids of the issues this binding has published as diagnostics. A triage action is offered and
   * accepted only for these, so a diagnostic of another branch that the editor still holds cannot
   * change that branch's issue. Carried over with the issue snapshot, empty otherwise.
   */
  published: Set<string>;
}

/** The most ids kept per binding. */
const MAX_PUBLISHED = 50_000;

const analysisKey = (r: ResolvedBinding): string =>
  r.branch === null
    ? `${r.project.id}:none`
    : `${r.project.id}:${r.branch.id}:${r.source}:${r.branch.lastAnalysisId ?? ''}`;

export type BindReason = 'start' | 'inputs' | 'token' | 'refresh' | 'retry' | 'branch' | 'lost';
/** Triggers that wait for the backoff of a failed bind. */
const GATED: ReadonlySet<BindReason> = new Set<BindReason>(['refresh', 'retry', 'branch']);

/**
 * One workspace folder's connection to its server: which server, token, project, branch and AI;
 * its issue and profile caches; the merge into diagnostics; its server actions and requests.
 *
 * One bind runs at a time. A trigger during a bind is held until it ends: a new folder, new inputs,
 * a token change or a lost project bind once more at once; a refresh or a branch change only when
 * the backoff allows it and the bind did not just ask the user for the project; a retry is dropped
 * (the bind it waited for has just run). Nothing here starts a timer (contracts §C8: the extension
 * sends qualor/refresh): after a failure that may pass, the next trigger once `BACKOFF_MS[n]` has
 * passed binds again. Every request carries the session's signal, which new inputs and `dispose`
 * abort.
 */
export class FolderSession {
  private inputs: FolderInputs;
  private bound: Bound | null = null;
  private current: QualorBinding;
  /** The JSON of the last binding sent; none sent counts as changed (F11). */
  private sent: string | null = null;
  private sentState: QualorBinding['state'] | null = null;
  private generation = 0;
  private controller = new AbortController();
  private running: Promise<void> | null = null;
  /** The triggers that came while a bind ran. */
  private readonly pending = new Set<BindReason>();
  /** The bind running asked qualor/selectProject. */
  private asked = false;
  private gate: BackoffGate;
  /** The last bind failed on its way to the server: the next trigger after the backoff retries. */
  private retry = false;
  /** The token the server refused: not sent again. */
  private refused: string | null = null;
  /** New caches at the next bind, same analysis or not (a new CA file; a token after a failure). */
  private renew = false;
  /** The failed conditions of the analyses read, by analysis id: at most GATE_MEMO_MAX, oldest out. */
  private readonly gateMemo = new Map<string, string[]>();
  /**
   * The analysis whose GET /issues answered 404 last, until a read of it answers (M-2): its first
   * 404 rebinds at once, one more counts as a failed bind, so the rebind waits for the backoff.
   */
  private lostKey: string | null = null;
  private client: { ca: string | undefined; api: ConnectedApi } | null = null;
  private branchCheckedAt = 0;
  private branchCheck = false;
  private readonly work = new Set<Promise<unknown>>();
  private disposed = false;

  constructor(
    readonly uri: string,
    inputs: FolderInputs,
    private readonly deps: SessionDeps,
  ) {
    this.inputs = inputs;
    this.gate = new BackoffGate(deps.now);
    this.current = localBinding(uri);
  }

  /** The normalized server URL of the folder's settings, null when unset or unusable. */
  get serverUrl(): string | null {
    return this.inputs.serverUrl;
  }

  binding(): QualorBinding {
    return this.current;
  }

  /** New inputs: false when they equal the current ones; else the server data goes and a bind starts. */
  update(inputs: FolderInputs): boolean {
    if (sameInputs(this.inputs, inputs)) return false;
    this.inputs = inputs;
    this.restart();
    this.gate = new BackoffGate(this.deps.now);
    this.retry = false;
    this.refused = null;
    this.lostKey = null;
    this.client = null;
    if (this.drop()) this.deps.port.refreshDiagnostics();
    void this.bind('inputs');
    return true;
  }

  /**
   * A token was set or cleared for this folder's server. A cleared one drops the server data at
   * once, a bind still on its way included (M5). A new one (the refused one again included, M3)
   * binds; the caches are renewed only when one of them failed, so an hourly OAuth rotation keeps
   * the issues already read (M4).
   */
  tokenChanged(): void {
    if (this.disposed) return;
    this.gate = new BackoffGate(this.deps.now);
    this.retry = false;
    this.refused = null;
    this.lostKey = null;
    const b = this.bound;
    if (b !== null && (b.issues?.failed() === true || b.profiles?.failed() === true)) {
      this.renew = true;
    }
    const url = this.inputs.serverUrl;
    if (url !== null && this.deps.tokens.get(url) === null) {
      this.restart();
      this.finish(this.state('signedOut', notSignedIn(new URL(url).origin)));
      return;
    }
    void this.bind('token');
  }

  /** A trigger without a reason of its own: binds only after a failed bind, once the backoff passed. */
  retryIfDue(): void {
    if (this.retry) void this.bind('retry');
  }

  bind(reason: BindReason): Promise<void> {
    if (this.disposed || (GATED.has(reason) && !this.gate.open())) return Promise.resolve();
    if (this.running !== null) {
      this.pending.add(reason);
      return this.running;
    }
    const run = this.loop().finally(() => {
      this.running = null;
    });
    this.running = run;
    return this.track(run);
  }

  async diagnostics(input: DiagnosticsInput, signal: AbortSignal): Promise<Diagnostic[]> {
    for (const f of input.local?.findings ?? []) this.deps.noteHelpUri(f.ruleKey, f.helpUri);
    if (this.disposed) return localDiagnostics(input);
    this.retryIfDue();
    const b = this.bound;
    if (b === null) return localDiagnostics(input);
    this.checkBranch();
    const { relPath } = input.document;
    const wait = this.deps.serverWaitMs;
    const [issues, profiles] = await Promise.all([
      b.issues === null ? Promise.resolve([]) : b.issues.get(relPath, wait),
      b.profiles === null
        ? Promise.resolve(null)
        : b.profiles.lookup(input.local?.file?.language ?? null, wait),
    ]);
    if (signal.aborted) throw abortError(signal);
    // The data went while this pull waited (a 404, a sign-out, new inputs): local findings only.
    if (this.bound === null) return localDiagnostics(input);
    const shown = mergeFile({
      relPath,
      lines: splitSourceLines(input.text),
      result: input.local,
      issues: issues ?? null,
      profiles,
      tier: b.tier,
      analysisDate: b.resolved.branch?.lastAnalyzedAt ?? null,
    });
    const ctx = {
      index: lineIndex(input.text),
      documentUri: input.document.uri,
      folderUri: input.folder.uri,
      root: input.folder.root,
      relPath,
    };
    const out = shown.map((s) => shownToDiagnostic(s, ctx));
    for (const d of out) {
      const id = (d.data as { issueId?: unknown } | undefined)?.issueId;
      if (typeof id === 'string' && b.published.size < MAX_PUBLISHED) b.published.add(id);
    }
    return out;
  }

  codeActions(data: QualorDiagnosticData, at: CodeActionAt): CodeAction[] {
    const b = this.bound;
    if (b === null) return [];
    const ai = {
      explain: this.current.aiAvailable,
      // Like explain, only while the binding is live (an error binding offers no AI).
      fix:
        b.resolved.aiFix &&
        (this.current.state === 'connected' || this.current.state === 'limited'),
    };
    const actions = serverActions(data, ai, at);
    // Triage only for an issue this binding showed; the AI actions stay as they were.
    return data.issueId !== undefined && b.published.has(data.issueId)
      ? actions
      : actions.filter((a) => AI_COMMANDS.has(a.command?.command ?? ''));
  }

  async transition(p: TransitionParams): Promise<TransitionResult> {
    const b = this.disposed ? null : this.bound;
    if (b === null) return notConnected();
    if (!b.published.has(p.issueId)) return notOnBranch();
    const result = await this.track(transition(scoped(b.api, this.controller.signal), p, b.origin));
    if (result.ok) {
      this.bound?.issues?.setStatus(p.issueId, p.status);
      this.deps.port.refreshDiagnostics();
    }
    return result;
  }

  /**
   * The bound branch's open issues. The ids join the published set, so a triage of one is accepted.
   * Rejects with an AbortError when `signal` or the session aborts.
   */
  async branchIssues(p: BranchIssuesParams, signal: AbortSignal): Promise<BranchIssuesResult> {
    const b = this.disposed ? null : this.bound;
    const branch = b?.resolved.branch ?? null;
    if (b === null || branch === null) return notConnected();
    const both = AbortSignal.any([signal, this.controller.signal]);
    const result = await this.track(
      branchIssues(scoped(b.api, both), p, {
        branchId: branch.id,
        origin: b.origin,
        folderPath: this.inputs.path,
        root: this.inputs.root,
        signal: both,
      }),
    );
    // A rebind of the same branch while the page was on its way (every window focus) is no
    // reason to forget it: the ids join the binding in place now.
    const now = this.bound;
    if (result.ok && result.kind === 'issues' && now?.resolved.branch?.id === branch.id) {
      for (const i of result.issues) {
        if (now.published.size < MAX_PUBLISHED) now.published.add(i.id);
      }
    }
    return result;
  }

  /** Rejects with an AbortError when `signal` or the session aborts. */
  ai(p: AiParams, signal: AbortSignal): Promise<AiResult> {
    const b = this.disposed ? null : this.bound;
    if (b === null) return Promise.resolve(notConnected());
    const both = AbortSignal.any([signal, this.controller.signal]);
    return this.track(
      aiAnswer(scoped(b.api, both), p.issueId, p.feature, both, {
        origin: b.origin,
        now: this.deps.now,
      }),
    );
  }

  ruleDescription(ruleKey: string, descriptions: RuleDescriptions): Promise<RuleDescriptionResult> {
    const b = this.disposed ? null : this.bound;
    return this.track(
      descriptions.describe(
        b === null ? null : scoped(b.api, this.controller.signal),
        b?.resolved.project.organizationId ?? null,
        ruleKey,
      ),
    );
  }

  /** True while a bind, a branch check or a request is in flight. */
  busy(): boolean {
    return this.work.size > 0;
  }

  /** Resolves once nothing is in flight. */
  async settled(): Promise<void> {
    while (this.work.size > 0) await Promise.allSettled([...this.work]);
  }

  /** Aborts every request in flight and drops the caches; nothing is sent after it. */
  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.controller.abort();
    this.drop();
  }

  private async loop(): Promise<void> {
    do {
      this.pending.clear();
      this.asked = false;
      try {
        await this.bindOnce();
      } catch (err) {
        // bindOnce maps every server failure; this is the port or a defect, logged once per bind.
        const why = err instanceof Error ? `${err.name}: ${err.message}` : 'unknown error';
        this.deps.port.log.error(`binding ${this.uri} failed (${why})`);
      }
    } while (!this.disposed && this.rerun());
  }

  /** Whether the triggers held during the bind that just ended bind once more now. */
  private rerun(): boolean {
    const held = [...this.pending];
    if (held.some((r) => !GATED.has(r))) return true;
    const waits = held.some((r) => r === 'refresh' || r === 'branch');
    return waits && this.gate.open() && !this.asked;
  }

  /** Ends the requests of the current inputs: a bind still on its way finds itself stale. */
  private restart(): void {
    this.generation += 1;
    this.controller.abort();
    this.controller = new AbortController();
  }

  private async bindOnce(): Promise<void> {
    const generation = this.generation;
    const stale = () => this.disposed || generation !== this.generation;
    const inputs = this.inputs;
    const target = this.bindTarget(inputs);
    if (target === null) return;
    const { serverUrl, origin } = target;

    const api = this.clientFor(serverUrl, target.ca);
    const signal = this.controller.signal;
    const gate = this.gate;
    const started = gate.begin();
    let sawUnreachable = false;
    const bindApi = scoped(api, signal, (err) => {
      if (err instanceof UnreachableError) sawUnreachable = true;
    });
    let version: string | null = null;
    let tier: Tier | null = null;
    const answered = () => {
      gate.succeed(started);
      this.retry = false;
    };
    try {
      const probe = await probeServer(bindApi, this.deps.ownVersion);
      if (stale()) return;
      version = probe.version;
      if (probe.tier === 'unsupported') {
        answered();
        return this.finish(this.state('error', tooOld(probe.version, origin), probe.version));
      }
      tier = probe.tier;
      const outcome = await resolveBinding({
        api: bindApi,
        tier,
        origin,
        root: inputs.root,
        git: this.deps.git,
        projectKeySetting: inputs.projectKey,
        configKey: inputs.configKey ?? undefined,
        pick: (candidates) => this.pick(candidates, signal),
        debug: (line) => {
          this.deps.port.log.debug(line);
        },
      });
      if (stale()) return;
      if (!outcome.ok) {
        // resolveBinding words an unreachable server itself; it may pass (a backoff, data kept).
        if (!outcome.notVisible && sawUnreachable) {
          return this.transient(gate, started, outcome.message, version);
        }
        answered();
        return this.finish(this.state('error', outcome.message, version));
      }
      const r = outcome.binding;
      const reuse = this.reusable(r, tier);
      const profiles = reuse?.fresh === true ? null : await this.profileList(bindApi, r);
      if (stale()) return;
      this.answeredUnlessLost(r, answered);
      const branchGate = await this.readGate(bindApi, r);
      if (stale()) return;
      this.refused = null;
      this.adopt(
        { api, origin, tier, version: probe.version, resolved: r, gate: branchGate },
        reuse,
        profiles,
      );
    } catch (err) {
      if (stale() || isAbort(err)) return;
      this.bindFailed(err, { gate, started, origin, version, tier, answered });
    }
  }

  /** The server, its origin and CA file when the folder can bind at all; else the state is set. */
  private bindTarget(
    inputs: FolderInputs,
  ): { serverUrl: string; origin: string; ca: string | undefined } | null {
    const { serverUrl } = inputs;
    if (!inputs.serverSet) return this.finishWith(localBinding(this.uri));
    if (serverUrl === null) return this.finishWith(this.state('error', INVALID_URL));
    const origin = new URL(serverUrl).origin;
    const ca = this.readCa(inputs);
    if (ca.error !== null) return this.finishWith(this.state('error', ca.error));
    const entry = this.deps.tokens.get(serverUrl);
    if (entry === null) return this.finishWith(this.state('signedOut', notSignedIn(origin)));
    if (entry.token === this.refused) {
      return this.finishWith(this.state('signedOut', refused(origin)));
    }
    return { serverUrl, origin, ca: ca.pem };
  }

  private finishWith(binding: QualorBinding): null {
    this.finish(binding);
    return null;
  }

  /** The analysis that answered 404 found again is not a recovery yet: the backoff goes on. */
  private answeredUnlessLost(r: ResolvedBinding, answered: () => void): void {
    if (analysisKey(r) === this.lostKey) this.retry = false;
    else answered();
  }

  private bindFailed(
    err: unknown,
    o: {
      gate: BackoffGate;
      started: number;
      origin: string;
      version: string | null;
      /** Null until the version probe answered. */
      tier: Tier | null;
      answered: () => void;
    },
  ): void {
    const { origin, version } = o;
    if (err instanceof ApiError && [401, 403, 404].includes(err.status)) {
      o.answered();
      return this.finish(this.refusal(err, o.tier, origin, version));
    }
    let why = 'an answer the editor cannot read';
    if (err instanceof ApiError) why = whyFailed(err);
    else if (err instanceof UnreachableError) why = whyUnreachable(err);
    else
      this.deps.port.log.debug(
        `binding ${this.uri} failed (${err instanceof Error ? err.name : 'error'})`,
      );
    this.transient(o.gate, o.started, unreachable(origin, why), version);
  }

  /** The state for a 401, 403 or 404 on the way to the binding. */
  private refusal(
    err: ApiError,
    tier: Tier | null,
    origin: string,
    version: string | null,
  ): QualorBinding {
    if (err.status === 401 && err.code === 'NOT_SIGNED_IN') {
      return this.state('signedOut', notSignedIn(origin), version);
    }
    if (err.status === 401) {
      // The extension had its chance to send a new token (qualor/tokenExpired) and sent none.
      const { serverUrl } = this.inputs;
      this.refused = serverUrl === null ? null : (this.deps.tokens.get(serverUrl)?.token ?? null);
      return this.state('signedOut', refused(origin), version);
    }
    // Servers before 0.18 refuse any token but a personal one (M1); on 0.18 a 403 is a scope.
    if (err.status === 403 && tier === 'limited') {
      return this.state('error', refused(origin), version);
    }
    const key =
      keyOf(this.inputs.projectKey) ??
      keyOf(this.inputs.configKey) ??
      this.bound?.resolved.project.key ??
      null;
    if (key === null) {
      return this.state(
        'error',
        err.status === 403 ? noProjectList(origin) : noProjectMessage(origin),
        version,
      );
    }
    return this.state('error', notVisible(key, origin), version);
  }

  /** The caches of the current data, when the analysis is the same (and whether its profile list is fresh). */
  private reusable(r: ResolvedBinding, tier: Tier): { fresh: boolean } | null {
    const b = this.bound;
    if (b === null || this.renew || b.tier !== tier || b.key !== analysisKey(r)) return null;
    return { fresh: this.deps.now() - b.profilesAt < PROFILE_MAX_AGE_MS };
  }

  /** The project's profiles, or null when they cannot be read (no profile filtering then). */
  private async profileList(
    api: ConnectedApi,
    r: ResolvedBinding,
  ): Promise<ProjectProfile[] | null> {
    try {
      return await api.projectProfiles(r.project.id);
    } catch (err) {
      if (isAbort(err)) throw err;
      const status = err instanceof ApiError ? err.status : 0;
      this.deps.port.log.debug(
        `GET /api/v0/projects/${r.project.id}/quality-profiles failed (${status})`,
      );
      return null;
    }
  }

  /**
   * The branch's gate: its status, and when it failed the failed conditions of its last analysis
   * (read once per analysis). An analysis that cannot be read leaves the status alone.
   */
  private async readGate(api: ConnectedApi, r: ResolvedBinding): Promise<QualorBinding['gate']> {
    const status = r.branch?.gateStatus ?? null;
    if (status === null) return null;
    const id = r.branch?.lastAnalysisId ?? null;
    if (status !== 'failed' || id === null) return { status, failed: [] };
    const known = this.gateMemo.get(id);
    if (known !== undefined) return { status, failed: known };
    try {
      const result = await api.analysisGate(id);
      if (result === null) return { status, failed: [] };
      const failed = result.conditions.filter((c) => c.status === 'failed').map(conditionText);
      this.gateMemo.set(id, failed);
      if (this.gateMemo.size > GATE_MEMO_MAX) {
        this.gateMemo.delete(this.gateMemo.keys().next().value as string);
      }
      return { status, failed };
    } catch (err) {
      if (isAbort(err)) throw err;
      const code = err instanceof ApiError ? err.status : 0;
      this.deps.port.log.debug(`GET /api/v0/analyses/${id} failed (${code})`);
      return { status, failed: [] };
    }
  }

  /** A bind that reached its project and branch: caches kept or new, the binding sent. */
  private adopt(
    o: Adoption,
    reuse: { fresh: boolean } | null,
    profiles: ProjectProfile[] | null,
  ): void {
    const prev = this.bound;
    const { resolved: r } = o;
    const branch = r.branch;
    // A new cache for the same project shows the data of the one it replaces until its own loads
    // land (M-4), so the first pull after a new analysis or a renewal keeps verdicts and profile.
    // Profiles are per project; issues belong to a branch and to the way it was reached (its own
    // analysis or the main-branch fallback), so a switch of either starts the issues from nothing.
    const same = prev !== null && prev.resolved.project.id === r.project.id;
    const sameIssues =
      same &&
      branch !== null &&
      prev.resolved.branch?.id === branch.id &&
      prev.resolved.source === r.source;
    const issues = this.issuesFor(o, reuse, prev, sameIssues);
    const { cache: profileCache, at: profilesAt } = this.profilesFor(
      o,
      reuse,
      prev,
      profiles,
      same,
    );
    if (prev !== null && prev.issues !== issues) prev.issues?.dispose();
    if (prev !== null && prev.profiles !== profileCache) prev.profiles?.dispose();
    this.renew = false;
    const published = new Set(sameIssues || reuse !== null ? prev?.published : undefined);
    this.bound = {
      ...o,
      key: analysisKey(r),
      issues,
      profiles: profileCache,
      profilesAt,
      published,
    };
    this.branchCheckedAt = this.deps.now();
    this.publish({
      folderUri: this.uri,
      state: o.tier === 'full' ? 'connected' : 'limited',
      serverUrl: this.inputs.serverUrl,
      serverVersion: o.version,
      project: { id: r.project.id, key: r.project.key, name: r.project.name },
      branch: branch === null ? null : { id: branch.id, name: branch.name, source: r.source },
      lastAnalysisAt: branch?.lastAnalyzedAt ?? null,
      aiAvailable: r.aiAvailable,
      gate: o.gate,
      // On a limited server both lines count: what is limited, and which branch is shown (M8).
      message:
        o.tier === 'limited'
          ? [limited(o.version, o.origin), r.message].filter((m) => m !== null).join('. ')
          : r.message,
    });
    if (branch?.lastScannerVersion) this.deps.scannerNotice(this.uri, branch.lastScannerVersion);
    if (reuse === null) this.deps.port.refreshDiagnostics();
  }

  /** The issue cache of a new binding: the old one when reused, else a new one (or none). */
  private issuesFor(
    o: Adoption,
    reuse: { fresh: boolean } | null,
    prev: Bound | null,
    sameIssues: boolean,
  ): IssueCache | null {
    if (reuse !== null && prev !== null) return prev.issues;
    const branch = o.resolved.branch;
    if (branch === null) return null;
    return this.issueCache(
      o.api,
      branch.id,
      analysisKey(o.resolved),
      sameIssues ? prev?.issues?.snapshot() : undefined,
    );
  }

  /** The profile cache of a new binding and when its list was read (0: none read). */
  private profilesFor(
    o: Adoption,
    reuse: { fresh: boolean } | null,
    prev: Bound | null,
    profiles: ProjectProfile[] | null,
    same: boolean,
  ): { cache: ProfileCache | null; at: number } {
    // Profiles that could not be read again keep the rows already loaded.
    if (reuse !== null && prev !== null && (reuse.fresh || profiles === null)) {
      return { cache: prev.profiles, at: prev.profilesAt };
    }
    if (profiles === null) return { cache: null, at: 0 };
    const views = same ? prev?.profiles?.views() : undefined;
    return { cache: this.profileCache(o.api, profiles, views), at: this.deps.now() };
  }

  /** A failure that may pass: no request before the backoff ends; the last good data stays. */
  private transient(
    gate: BackoffGate,
    started: number,
    message: string,
    version: string | null,
  ): void {
    gate.fail(started);
    this.retry = true;
    const kept = this.bound;
    const branch = kept?.resolved.branch ?? null;
    this.publish({
      ...this.state('error', message, version ?? kept?.version ?? null),
      project:
        kept === null
          ? null
          : {
              id: kept.resolved.project.id,
              key: kept.resolved.project.key,
              name: kept.resolved.project.name,
            },
      branch:
        kept === null || branch === null
          ? null
          : { id: branch.id, name: branch.name, source: kept.resolved.source },
      lastAnalysisAt: branch?.lastAnalyzedAt ?? null,
      gate: kept?.gate ?? null,
    });
  }

  /** Ends a bind without server data. */
  private finish(binding: QualorBinding): void {
    const had = this.drop();
    this.publish(binding);
    if (had) this.deps.port.refreshDiagnostics();
  }

  private drop(): boolean {
    const b = this.bound;
    if (b === null) return false;
    b.issues?.dispose();
    b.profiles?.dispose();
    this.bound = null;
    return true;
  }

  private state(
    state: QualorBinding['state'],
    message: string | null,
    serverVersion: string | null = null,
  ): QualorBinding {
    return {
      ...localBinding(this.uri),
      state,
      serverUrl: this.inputs.serverUrl,
      serverVersion,
      message,
    };
  }

  private publish(b: QualorBinding): void {
    if (this.disposed) return;
    this.current = b;
    const text = JSON.stringify(b);
    if (text === this.sent) return;
    this.sent = text;
    this.deps.port.notify('qualor/binding', b);
    if (this.sentState !== b.state) {
      this.sentState = b.state;
      const why = b.message === null ? '' : ` (${b.message})`;
      this.deps.port.log.info(`connected mode for ${this.uri}: ${b.state}${why}`);
    }
  }

  /** A CA file that is relative, inside the folder or unreadable is an error (the token rule). */
  private readCa(i: FolderInputs): { pem: string | undefined; error: string | null } {
    const file = i.caFile;
    if (file === null) return { pem: undefined, error: null };
    if (!path.isAbsolute(file) || isInside(i.root, file))
      return { pem: undefined, error: CA_OUTSIDE };
    try {
      accessSync(file, constants.R_OK);
      return { pem: readCaFile(file, file), error: null };
    } catch (err) {
      return { pem: undefined, error: caFileMessage(file, err) };
    }
  }

  private clientFor(serverUrl: string, ca: string | undefined): ConnectedApi {
    if (this.client === null || this.client.ca !== ca) {
      // Caches read through the API they were made with: a new CA file gets new ones.
      if (this.client !== null) this.renew = true;
      this.client = { ca, api: this.deps.apiFor(serverUrl, ca) };
    }
    return this.client.api;
  }

  private pick(candidates: ProjectRef[], signal: AbortSignal): Promise<string | null> {
    const params: SelectProjectParams = {
      folderUri: this.uri,
      candidates: candidates.map((c) => ({ id: c.id, key: c.key, name: c.name })),
    };
    const read = (r: unknown): string | null => {
      const parsed = selectAnswerSchema.safeParse(r);
      return parsed.success ? parsed.data.projectId : null;
    };
    this.asked = true;
    const ask = async (): Promise<string | null> => {
      try {
        return read(await this.deps.port.selectProject(params, signal));
      } catch {
        this.deps.port.log.debug('qualor/selectProject failed');
        return null;
      }
    };
    // A late answer (after an abort) is ignored.
    return untilAborted(ask(), signal);
  }

  private issueCache(
    api: ConnectedApi,
    branchId: string,
    key: string,
    previous: ReadonlyMap<string, readonly ServerIssue[]> | undefined,
  ): IssueCache {
    const cache: IssueCache = new IssueCache({
      ...(previous !== undefined && { previous }),
      load: async (paths, signal) => {
        const items = await api.issues(branchId, paths, signal);
        this.issuesRead(key);
        return items;
      },
      onLoaded: () => {
        this.deps.port.refreshDiagnostics();
      },
      onError: () => {
        this.lost(cache);
      },
      now: this.deps.now,
      debug: (line) => {
        this.deps.port.log.debug(line);
      },
    });
    return cache;
  }

  private profileCache(
    api: ConnectedApi,
    profiles: ProjectProfile[],
    previous: ReadonlyMap<string, ProfileView> | undefined,
  ): ProfileCache {
    return new ProfileCache({
      ...(previous !== undefined && { previous }),
      profiles,
      rows: (profileId, language, signal) => localProfileRows(api, profileId, language, signal),
      onLoaded: () => {
        this.deps.port.refreshDiagnostics();
      },
      now: this.deps.now,
      warn: (line) => {
        this.deps.port.log.warn(line);
      },
      debug: (line) => {
        this.deps.port.log.debug(line);
      },
    });
  }

  /**
   * GET /issues answered 404: the project is gone for this user (Review Focus 4). The server data
   * goes, a bind still on its way is dropped, and the rebind asks for the project again, so no
   * request names the old branch until a bind succeeds. The rebind runs at once the first time;
   * when it finds the same analysis and that answers 404 again, it counts as a failed bind and
   * the next one waits for the backoff, up the ladder, until a read of it answers.
   */
  private lost(cache: IssueCache): void {
    const b = this.bound;
    if (this.disposed || b === null || b.issues !== cache) return;
    const again = this.lostKey === b.key;
    this.lostKey = b.key;
    this.restart();
    this.finish(this.state('error', notVisible(b.resolved.project.key, b.origin), b.version));
    if (again) {
      // Found by a bind and then 404 again (a proxy that does not route /issues): a failed bind.
      this.gate.fail(this.gate.begin());
      this.retry = true;
      return;
    }
    void this.bind('lost');
  }

  /** A read of the analysis' issues answered: if it was lost, it has recovered (M-2). */
  private issuesRead(key: string): void {
    if (this.lostKey !== key) return;
    this.lostKey = null;
    this.gate.succeed(this.gate.begin());
  }

  /** At most every BRANCH_CHECK_MS, in the background: a new local branch rebinds the folder. */
  private checkBranch(): void {
    const now = this.deps.now();
    if (this.branchCheck || now - this.branchCheckedAt < BRANCH_CHECK_MS) return;
    this.branchCheck = true;
    this.branchCheckedAt = now;
    const generation = this.generation;
    const check = this.deps.git
      .branch(this.inputs.root)
      .then(
        (branch) => {
          const b = this.bound;
          if (this.disposed || generation !== this.generation || b === null) return;
          if (branch !== b.resolved.localBranch) void this.bind('branch');
        },
        () => undefined,
      )
      .finally(() => {
        this.branchCheck = false;
      });
    this.track(check);
  }

  private track<T>(p: Promise<T>): Promise<T> {
    this.work.add(p);
    const done = () => {
      this.work.delete(p);
    };
    p.then(done, done);
    return p;
  }
}
