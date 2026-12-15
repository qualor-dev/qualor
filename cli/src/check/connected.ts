import path from 'node:path';
import { governingLanguage, matchFindings, type Language, type Trackable } from '@qualor/shared';
import type { Settings } from '../config/settings';
import { CliError, EXIT } from '../errors';
import { VERSION } from '../index';
import {
  ApiError,
  httpConnectedApi,
  type ConnectedApi,
  type GuardVerdict,
  type ProfileRow,
  type ProjectProfile,
  type ServerIssue,
} from '../lsp/connected/api';
import { resolveBinding } from '../lsp/connected/binding';
import { gitProbe, type GitProbe } from '../lsp/connected/git';
import { MAX_PATHS_PER_CALL } from '../lsp/connected/limits';
import { localProfileRows, ruleSetting, type ProfileView } from '../lsp/connected/profile';
import { normalizeServerUrl, TokenStore } from '../lsp/connected/tokens';
import { probeServer } from '../lsp/connected/version';
import { abortError, readCaFile, UnreachableError } from '../server/http';
import type { CheckFinding } from './types';

export const HOOK_CONNECTED_TIMEOUT_MS = 5_000;

const URL_SOURCE_MESSAGE =
  'server.url comes only from qualor.yml, which the repository controls, so the token is not sent there; ' +
  'set QUALOR_URL or pass --server-url';

const CA_SOURCE_MESSAGE =
  'server.caFile comes only from qualor.yml, which the repository controls, so it is ignored; ' +
  'set QUALOR_CA_FILE or pass --ca-file';

const PROJECT_TOKEN_MESSAGE =
  'project tokens (qlr_prj_*) cannot be used for qualor check connected mode; ' +
  'use a personal access token (qlr_pat_*) or organization token (qlr_org_*)';

const TOKEN_CHARS = /^[\x21-\x7e]+$/;

export interface ConnectedFilterResult {
  connected: boolean;
  serverUrl: string | null;
  projectKey: string | null;
  branchName: string | null;
  findings: CheckFinding[];
  suppressedCount: number;
  warning: string | null;
  authFailed?: boolean;
}

export interface ApplyConnectedModeOptions {
  root: string;
  cwd?: string;
  settings: Settings;
  findings: readonly CheckFinding[];
  changedPaths: readonly string[];
  languages: readonly Language[];
  hookMode: boolean;
  requireServer: boolean;
  ca?: string[];
  env: Readonly<Record<string, string | undefined>>;
  signal?: AbortSignal;
  apiFactory?: (url: string, tokens: TokenStore, ca?: string[]) => ConnectedApi;
  git?: GitProbe;
}

function nonEmpty(value: string | null | undefined): string | undefined {
  return value === null || value === undefined || value.trim() === '' ? undefined : value.trim();
}

function disconnected(
  o: ApplyConnectedModeOptions,
  warning: string | null,
  extra: {
    serverUrl?: string | null;
    projectKey?: string | null;
    branchName?: string | null;
    authFailed?: boolean;
  } = {},
): ConnectedFilterResult {
  return {
    connected: false,
    serverUrl: extra.serverUrl ?? null,
    projectKey: extra.projectKey ?? nonEmpty(o.settings.config.project.key) ?? null,
    branchName: extra.branchName ?? null,
    findings: [...o.findings],
    suppressedCount: 0,
    warning,
    ...(extra.authFailed === true && { authFailed: true }),
  };
}

function resolveTrustedCa(o: ApplyConnectedModeOptions): {
  ca: string[] | undefined;
  caWarning: string | null;
  abortedResult?: ConnectedFilterResult;
} {
  if (o.settings.caFileSource === 'file') {
    const hasFile = nonEmpty(o.settings.config.server.caFile) !== undefined;
    return { ca: o.ca, caWarning: hasFile ? CA_SOURCE_MESSAGE : null };
  }
  if (o.ca !== undefined) return { ca: o.ca, caWarning: null };
  const fromFlagOrEnv = o.settings.caFileSource === 'flag' || o.settings.caFileSource === 'env';
  const caFile = fromFlagOrEnv ? nonEmpty(o.settings.config.server.caFile) : undefined;
  if (caFile === undefined) return { ca: undefined, caWarning: null };
  try {
    const pem = readCaFile(path.resolve(o.cwd ?? o.root, caFile), caFile);
    return { ca: [pem], caWarning: null };
  } catch (err) {
    if (!o.hookMode) throw err;
    const msg = err instanceof Error ? err.message : String(err);
    return { ca: undefined, caWarning: null, abortedResult: disconnected(o, msg) };
  }
}

function scopedApi(api: ConnectedApi, signal: AbortSignal): ConnectedApi {
  return {
    version: (s) => api.version(s ?? signal),
    projectByKey: (key, s) => api.projectByKey(key, s ?? signal),
    projectsByRepository: (remote, s) => api.projectsByRepository(remote, s ?? signal),
    project: (id, s) => api.project(id, s ?? signal),
    projects: (limit, s) => api.projects(limit, s ?? signal),
    branchesByName: (projectId, name, s) => api.branchesByName(projectId, name, s ?? signal),
    branches: (projectId, s) => api.branches(projectId, s ?? signal),
    analysisGate: (analysisId, s) => api.analysisGate(analysisId, s ?? signal),
    projectProfiles: (projectId, s) => api.projectProfiles(projectId, s ?? signal),
    profileRows: (profileId, q, s) => api.profileRows(profileId, q, s ?? signal),
    organizationAi: (orgId, s) => api.organizationAi(orgId, s ?? signal),
    issues: (branchId, paths, s) => api.issues(branchId, paths, s ?? signal),
    ...(api.guardVerdicts !== undefined && {
      guardVerdicts: (branchId, s) => {
        const fn = api.guardVerdicts;
        return fn ? fn(branchId, s ?? signal) : Promise.resolve([]);
      },
    }),
    issueSummary: (branchId, newCodeOnly, s) =>
      api.issueSummary(branchId, newCodeOnly, s ?? signal),
    issuePage: (branchId, filter, newCodeOnly, s) =>
      api.issuePage(branchId, filter, newCodeOnly, s ?? signal),
    rule: (key, orgId, s) => api.rule(key, orgId, s ?? signal),
    transition: (issueId, to, comment, s) => api.transition(issueId, to, comment, s ?? signal),
    aiExplain: (issueId, s) => api.aiExplain(issueId, s ?? signal),
    aiFix: (issueId, s) => api.aiFix(issueId, s ?? signal),
    aiRequest: (id, s) => api.aiRequest(id, s ?? signal),
  };
}

function normalizedEngine(engine: string): string {
  return engine === 'quality' ? 'qualor' : engine;
}

async function loadProfileViews(
  api: ConnectedApi,
  projectId: string,
  languages: readonly Language[],
  findings: readonly CheckFinding[],
  signal: AbortSignal,
): Promise<ReadonlyMap<string, ProfileView>> {
  const projectProfiles = await api.projectProfiles(projectId, signal);
  const wanted = new Set<string>(['*', ...languages]);
  for (const f of findings) {
    wanted.add(governingLanguage(normalizedEngine(f.engine), f.fileLanguage));
  }
  const activeProfiles = projectProfiles.filter(
    (p): p is ProjectProfile & { profile: NonNullable<ProjectProfile['profile']> } =>
      p.profile !== null && wanted.has(p.language),
  );
  const views = new Map<string, ProfileView>();
  await Promise.all(
    activeProfiles.map(async (p) => {
      const [localRows, guardRows] = await Promise.all([
        localProfileRows(api, p.profile.id, p.language, signal),
        p.language === '*' ? api.profileRows(p.profile.id, 'guard:', signal) : Promise.resolve([]),
      ]);
      const rows = new Map<string, ProfileRow>();
      for (const r of [...localRows, ...guardRows]) rows.set(r.ruleKey, r);
      views.set(p.language, { unknownRules: p.profile.unknownRules, rows });
    }),
  );
  return views;
}

function matchesFileScope(
  scope: 'main' | 'test' | 'all',
  fileKind: 'main' | 'test' | null,
): boolean {
  return fileKind === null || scope === 'all' || scope === fileKind;
}

function applyProfiles(
  findings: readonly CheckFinding[],
  views: ReadonlyMap<string, ProfileView>,
): CheckFinding[] {
  const out: CheckFinding[] = [];
  for (const f of findings) {
    const lang = governingLanguage(normalizedEngine(f.engine), f.fileLanguage);
    const view = views.get(lang) ?? null;
    if (view === null) {
      if (matchesFileScope(f.scope, f.fileKind)) out.push(f);
      continue;
    }
    const setting = ruleSetting(view, f.ruleKey);
    if (!setting.active) continue;
    const effectiveScope = setting.scope ?? f.scope;
    if (!matchesFileScope(effectiveScope, f.fileKind)) {
      continue;
    }
    const severity = setting.severityOverride ?? f.severity;
    out.push(severity === f.severity ? f : { ...f, severity });
  }
  return out;
}

function chunkPaths(paths: readonly string[], size: number): string[][] {
  const out: string[][] = [];
  for (let i = 0; i < paths.length; i += size) out.push(paths.slice(i, i + size));
  return out;
}

function isHashableServerIssue(issue: ServerIssue): issue is ServerIssue & {
  lineHash: string;
  contextHash: string;
  startLine: number;
} {
  return (
    issue.lineHash !== null &&
    issue.lineHash !== '' &&
    issue.contextHash !== null &&
    issue.contextHash !== '' &&
    issue.startLine !== null
  );
}

function partitionServerIssues(serverIssues: readonly ServerIssue[]): {
  hashedIssues: ServerIssue[];
  trackableCandidates: Trackable[];
  hashlessIssues: ServerIssue[];
} {
  const hashedIssues: ServerIssue[] = [];
  const trackableCandidates: Trackable[] = [];
  const hashlessIssues: ServerIssue[] = [];
  for (const issue of serverIssues) {
    if (!isHashableServerIssue(issue)) {
      hashlessIssues.push(issue);
      continue;
    }
    hashedIssues.push(issue);
    trackableCandidates.push({
      ruleKey: issue.ruleKey,
      path: issue.path,
      lineHash: issue.lineHash,
      contextHash: issue.contextHash,
      line: issue.startLine,
      column: issue.startColumn,
      message: issue.message,
      closed: issue.status !== 'open',
    });
  }
  return { hashedIssues, trackableCandidates, hashlessIssues };
}

function matchHashlessFindings(
  findings: readonly CheckFinding[],
  hashlessIssues: readonly ServerIssue[],
  matched: Map<number, ServerIssue>,
): void {
  const taken = new Set<ServerIssue>();
  const ordered = [
    ...hashlessIssues.filter((i) => i.status === 'open'),
    ...hashlessIssues.filter((i) => i.status !== 'open'),
  ];
  for (let origIdx = 0; origIdx < findings.length; origIdx++) {
    if (matched.has(origIdx)) continue;
    const f = findings[origIdx];
    const loc = f?.location ?? null;
    if (f === undefined || loc === null || f.engine === 'guard') continue;
    const hit = ordered.find(
      (i) =>
        !taken.has(i) &&
        i.path === loc.path &&
        i.ruleKey === f.ruleKey &&
        i.startLine === loc.startLine,
    );
    if (hit !== undefined) {
      matched.set(origIdx, hit);
      taken.add(hit);
    }
  }
}

function matchLocatedFindings(
  findings: readonly CheckFinding[],
  serverIssues: readonly ServerIssue[],
): Set<number> {
  const hashedFindingIndices: number[] = [];
  const trackableFindings: Trackable[] = [];
  findings.forEach((f, idx) => {
    if (f.location === null || f.lineHash === '' || f.contextHash === '') return;
    hashedFindingIndices.push(idx);
    trackableFindings.push({
      ruleKey: f.ruleKey,
      path: f.location.path,
      lineHash: f.lineHash,
      contextHash: f.contextHash,
      line: f.location.startLine,
      column: f.location.startColumn ?? null,
      message: f.message,
      closed: false,
    });
  });

  const { hashedIssues, trackableCandidates, hashlessIssues } = partitionServerIssues(serverIssues);
  const matched = new Map<number, ServerIssue>();
  if (trackableFindings.length > 0 && trackableCandidates.length > 0) {
    for (const [fi, ci] of matchFindings(trackableFindings, trackableCandidates)) {
      const origIdx = hashedFindingIndices[fi];
      const issue = hashedIssues[ci];
      if (origIdx !== undefined && issue !== undefined) matched.set(origIdx, issue);
    }
  }
  matchHashlessFindings(findings, hashlessIssues, matched);

  const suppressed = new Set<number>();
  for (const [origIdx, issue] of matched) {
    if (issue.status === 'false_positive' || issue.status === 'wont_fix') suppressed.add(origIdx);
  }
  return suppressed;
}

function matchUnlocatedGuardVerdicts(
  findings: readonly CheckFinding[],
  verdicts: readonly GuardVerdict[],
  suppressed: Set<number>,
): void {
  const usedIds = new Set<string>();
  const ordered = [
    ...verdicts.filter((v) => v.path === null),
    ...verdicts.filter((v) => v.path !== null),
  ];
  findings.forEach((f, idx) => {
    if (f.location !== null || f.engine !== 'guard') return;
    if (f.lineHash === '' || f.contextHash === '') return;
    const hit = ordered.find(
      (v) =>
        !usedIds.has(v.id) &&
        v.ruleKey === f.ruleKey &&
        v.lineHash !== null &&
        v.contextHash !== null &&
        v.lineHash === f.lineHash &&
        v.contextHash === f.contextHash,
    );
    if (hit !== undefined) {
      usedIds.add(hit.id);
      suppressed.add(idx);
    }
  });
}

async function suppressByVerdicts(
  api: ConnectedApi,
  branchId: string,
  findings: readonly CheckFinding[],
  signal: AbortSignal,
): Promise<{ findings: CheckFinding[]; suppressedCount: number }> {
  const locatedPaths = [
    ...new Set(findings.flatMap((f) => (f.location !== null ? [f.location.path] : []))),
  ];
  const hasUnlocatedGuard = findings.some((f) => f.location === null && f.engine === 'guard');

  const [serverIssues, guardVerdicts] = await Promise.all([
    locatedPaths.length === 0
      ? Promise.resolve([] as ServerIssue[])
      : Promise.all(
          chunkPaths(locatedPaths, MAX_PATHS_PER_CALL).map((batch) =>
            api.issues(branchId, batch, signal),
          ),
        ).then((pages) => pages.flat()),
    hasUnlocatedGuard && api.guardVerdicts !== undefined
      ? api.guardVerdicts(branchId, signal)
      : Promise.resolve([] as GuardVerdict[]),
  ]);

  const suppressed = matchLocatedFindings(findings, serverIssues);
  if (hasUnlocatedGuard && guardVerdicts.length > 0) {
    matchUnlocatedGuardVerdicts(findings, guardVerdicts, suppressed);
  }
  return {
    findings: findings.filter((_, idx) => !suppressed.has(idx)),
    suppressedCount: suppressed.size,
  };
}

function withCaWarning(caWarning: string | null, msg: string): string {
  return caWarning === null ? msg : `${caWarning}; ${msg}`;
}

function formatFailureMessage(err: unknown, origin: string): string {
  if (err instanceof UnreachableError) return err.message;
  if (err instanceof ApiError) {
    return `Server error from ${origin} (${err.message}); local analysis still runs`;
  }
  return err instanceof Error ? err.message : String(err);
}

function handleFailure(
  err: unknown,
  o: ApplyConnectedModeOptions,
  serverUrl: string,
  origin: string,
  hookTimedOut: boolean,
  caWarning: string | null,
): ConnectedFilterResult {
  if (o.signal?.aborted === true) throw err instanceof Error ? err : abortError(o.signal);
  const withCa = (msg: string) => withCaWarning(caWarning, msg);
  if (hookTimedOut) {
    return disconnected(
      o,
      withCa(`Qualor server ${origin} timed out after 5 s; local analysis still runs`),
      { serverUrl },
    );
  }
  if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
    const msg =
      err.status === 401
        ? `Authentication failed for ${origin} (${err.title})`
        : `Access denied by ${origin} (${err.title})`;
    if (o.requireServer && !o.hookMode) throw new CliError(EXIT.AUTH, withCa(msg));
    return disconnected(o, withCa(msg), { serverUrl, authFailed: true });
  }
  const msg = formatFailureMessage(err, origin);
  if (o.requireServer && !o.hookMode) throw new CliError(EXIT.SERVER, withCa(msg));
  return disconnected(o, withCa(msg), { serverUrl });
}

type ConnectedConfig =
  | {
      ok: true;
      normalizedUrl: string;
      token: string;
      ca: string[] | undefined;
      caWarning: string | null;
    }
  | { ok: false; result: ConnectedFilterResult };

function failOrDisconnect(
  o: ApplyConnectedModeOptions,
  code: (typeof EXIT)[keyof typeof EXIT],
  msg: string,
  extra?: { serverUrl?: string; authFailed?: boolean },
): ConnectedFilterResult {
  if (o.requireServer && !o.hookMode) throw new CliError(code, msg);
  return disconnected(o, msg, extra);
}

function validateConnectedConfig(o: ApplyConnectedModeOptions): ConnectedConfig {
  const rawUrl = nonEmpty(o.settings.config.server.url);
  const token = nonEmpty(o.settings.token);
  if (rawUrl === undefined || token === undefined) {
    if (o.requireServer && !o.hookMode) {
      throw new CliError(
        EXIT.USAGE,
        'a server URL (--server-url or QUALOR_URL) and a token (QUALOR_TOKEN or --token-file) are required',
      );
    }
    return { ok: false, result: disconnected(o, null) };
  }
  if (o.settings.serverUrlSource === 'file') {
    return { ok: false, result: failOrDisconnect(o, EXIT.USAGE, URL_SOURCE_MESSAGE) };
  }
  if (token.startsWith('qlr_prj_')) {
    return {
      ok: false,
      result: failOrDisconnect(o, EXIT.AUTH, PROJECT_TOKEN_MESSAGE, { authFailed: true }),
    };
  }
  if (!TOKEN_CHARS.test(token)) {
    const msg = 'the token contains spaces or characters that cannot be sent in an HTTP header';
    if (!o.hookMode) throw new CliError(EXIT.USAGE, msg);
    return { ok: false, result: disconnected(o, msg, { authFailed: true }) };
  }
  const normalizedUrl = normalizeServerUrl(rawUrl);
  if (normalizedUrl === null) {
    const msg =
      'server.url must be a valid http or https URL without user info, query, or fragment';
    if (!o.hookMode) throw new CliError(EXIT.USAGE, msg);
    return { ok: false, result: disconnected(o, msg) };
  }
  const { ca, caWarning, abortedResult } = resolveTrustedCa(o);
  if (abortedResult !== undefined) return { ok: false, result: abortedResult };
  if (o.signal?.aborted === true) throw abortError(o.signal);
  return { ok: true, normalizedUrl, token, ca, caWarning };
}

function buildConnectedApi(
  o: ApplyConnectedModeOptions,
  normalizedUrl: string,
  tokens: TokenStore,
  ca: string[] | undefined,
  signal: AbortSignal,
): ConnectedApi {
  const rawApi = o.apiFactory
    ? o.apiFactory(normalizedUrl, tokens, ca)
    : httpConnectedApi({
        serverUrl: normalizedUrl,
        tokens,
        ...(ca !== undefined && ca.length > 0 && { ca: ca.join('\n') }),
        onExpired: () => undefined,
        tokenWaitMs: 0,
        requestTimeoutMs: o.hookMode
          ? HOOK_CONNECTED_TIMEOUT_MS
          : o.settings.config.server.timeoutSeconds * 1000,
      });
  return scopedApi(rawApi, signal);
}

async function runConnectedFiltering(
  o: ApplyConnectedModeOptions,
  api: ConnectedApi,
  normalizedUrl: string,
  origin: string,
  caWarning: string | null,
  signal: AbortSignal,
): Promise<ConnectedFilterResult> {
  const probe = await probeServer(api, VERSION);
  if (probe.tier === 'unsupported') {
    const msg = withCaWarning(
      caWarning,
      `Qualor ${probe.version} on ${origin} is too old for connected mode (0.16 or later is needed); local analysis still runs`,
    );
    return failOrDisconnect(o, EXIT.SERVER, msg, { serverUrl: normalizedUrl });
  }

  const git = o.git ?? gitProbe(o.env);
  const outcome = await resolveBinding({
    api,
    tier: probe.tier,
    origin,
    root: o.root,
    git,
    projectKeySetting: nonEmpty(o.settings.config.project.key) ?? null,
    configKey: undefined,
    pick: async () => null,
  });
  if (!outcome.ok) {
    return failOrDisconnect(o, EXIT.SERVER, withCaWarning(caWarning, outcome.message), {
      serverUrl: normalizedUrl,
    });
  }

  const { project, branch } = outcome.binding;
  const views =
    o.findings.length === 0
      ? new Map<string, ProfileView>()
      : await loadProfileViews(api, project.id, o.languages, o.findings, signal);
  const afterProfile = applyProfiles(o.findings, views);

  const { findings: finalFindings, suppressedCount } =
    branch === null || afterProfile.length === 0
      ? { findings: afterProfile, suppressedCount: 0 }
      : await suppressByVerdicts(api, branch.id, afterProfile, signal);

  const branchMessage = branch === null ? (nonEmpty(outcome.binding.message) ?? null) : null;
  const warning = branchMessage === null ? caWarning : withCaWarning(caWarning, branchMessage);

  return {
    connected: true,
    serverUrl: normalizedUrl,
    projectKey: project.key,
    branchName: branch?.name ?? null,
    findings: finalFindings,
    suppressedCount,
    warning,
  };
}

export async function applyConnectedMode(
  o: ApplyConnectedModeOptions,
): Promise<ConnectedFilterResult> {
  const cfg = validateConnectedConfig(o);
  if (!cfg.ok) return cfg.result;
  const { normalizedUrl, token, ca, caWarning } = cfg;

  const origin = new URL(normalizedUrl).origin;
  const tokens = new TokenStore();
  tokens.set({ serverUrl: normalizedUrl, accessToken: token, kind: 'pat' });

  const requestController = new AbortController();
  let hookTimedOut = false;
  const hookTimer = o.hookMode
    ? setTimeout(() => {
        hookTimedOut = true;
        requestController.abort();
      }, HOOK_CONNECTED_TIMEOUT_MS)
    : null;
  hookTimer?.unref?.();

  const signal =
    o.signal === undefined
      ? requestController.signal
      : AbortSignal.any([o.signal, requestController.signal]);

  try {
    const api = buildConnectedApi(o, normalizedUrl, tokens, ca, signal);
    return await runConnectedFiltering(o, api, normalizedUrl, origin, caWarning, signal);
  } catch (err) {
    return handleFailure(err, o, normalizedUrl, origin, hookTimedOut, caWarning);
  } finally {
    if (hookTimer !== null) clearTimeout(hookTimer);
    requestController.abort();
    tokens.dispose();
  }
}
