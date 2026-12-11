import {
  FIX_BOUNDS,
  type GateResult,
  QUALITIES,
  RULE_SCOPES,
  SEVERITIES,
  type Quality,
  type RuleScope,
  type Severity,
} from '@qualor/shared';
import { z } from 'zod';
import {
  abortError,
  clean,
  parseProblem,
  pathSegment,
  request,
  retryAfterMs,
  type HttpResponse,
  type RequestOptions,
  type ServerEndpoint,
} from '../../server/http';
import {
  ISSUE_PAGE_LIMIT,
  MAX_ISSUE_PAGES,
  MAX_PATHS_PER_CALL,
  MAX_RESPONSE_BYTES,
  REQUEST_TIMEOUT_MS,
  TOKEN_WAIT_MS,
} from './limits';
import type { TokenStore } from './tokens';

export interface ProjectRef {
  id: string;
  key: string;
  name: string;
  organizationId: string;
}
export interface ProjectInfo extends ProjectRef {
  mainBranchName: string;
  permissions: readonly string[];
}
export interface BranchInfo {
  id: string;
  kind: 'branch' | 'merge_request';
  name: string;
  isMain: boolean;
  mrSourceBranch: string | null;
  lastAnalysisId: string | null;
  lastAnalyzedAt: string | null;
  /** Null on a 0.16-0.17 server, which does not send it. */
  lastScannerVersion: string | null;
  /** Null when the branch has no gate result yet, or a server that does not send it. */
  gateStatus: 'passed' | 'failed' | 'error' | 'none' | null;
}
export interface ProjectProfile {
  language: string;
  profile: { id: string; unknownRules: 'activate' | 'ignore' } | null;
}
export interface ProfileRow {
  ruleKey: string;
  active: boolean;
  severityOverride: Severity | null;
  scope: RuleScope;
}
export interface ServerIssue {
  id: string;
  ruleKey: string;
  engine: string;
  cwe: readonly number[];
  /** The issue's quality (its rule's at ingestion); absent from a server that does not send it. */
  quality?: Quality;
  severity: Severity;
  status: 'open' | 'false_positive' | 'wont_fix';
  message: string;
  path: string;
  startLine: number | null;
  startColumn: number | null;
  endLine: number | null;
  endColumn: number | null;
  fingerprint: string | null;
  lineHash: string | null;
  contextHash: string | null;
}
export interface GuardVerdict {
  id: string;
  ruleKey: string;
  status: 'false_positive' | 'wont_fix';
  path: string | null;
  startLine: number | null;
  lineHash: string | null;
  contextHash: string | null;
  fingerprint: string | null;
}
export interface RuleInfo {
  key: string;
  name: string;
  descriptionMd: string | null;
  helpUri: string | null;
}
/** The server's fix answer (server/src/llm/dto.ts), checked against FIX_BOUNDS. */
export type FixAnswer =
  | {
      kind: 'fix';
      status: 'fixed';
      startLine: number;
      endLine: number;
      original: string[];
      replacement: string[];
      explanation: string;
    }
  | { kind: 'fix'; status: 'not_applicable'; explanation: string };
export interface AiRequestView {
  id: string;
  status: 'queued' | 'running' | 'succeeded' | 'failed';
  error: { code: string } | null;
  result:
    { kind: 'explain'; summary: string; explanation: string; howToFix: string } | FixAnswer | null;
}

function apiErrorMessage(status: number, code: string | null, title: string): string {
  const codeText = code === null ? '' : ` ${code}`;
  return `${status}${codeText}: ${title}`;
}

/** A non-2xx answer (a redirect included), or no token to send (`status` 401, `NOT_SIGNED_IN`). */
export class ApiError extends Error {
  override name = 'ApiError';
  constructor(
    readonly status: number,
    readonly code: string | null,
    /** The problem's title, cleaned for display. */
    readonly title: string,
    readonly retryAfterMs: number | null,
    /** The problem's detail, cleaned like the title. */
    readonly detail: string | null = null,
  ) {
    super(apiErrorMessage(status, code, title));
  }
}

/**
 * Every method takes an optional `signal`: an abort rejects it with an `AbortError` at once, its
 * request in flight and a wait for a new token included.
 */
export interface ConnectedApi {
  version(signal?: AbortSignal): Promise<string>;
  projectByKey(key: string, signal?: AbortSignal): Promise<ProjectRef | null>;
  projectsByRepository(remote: string, signal?: AbortSignal): Promise<ProjectRef[]>;
  project(id: string, signal?: AbortSignal): Promise<ProjectInfo>;
  projects(limit: number, signal?: AbortSignal): Promise<ProjectRef[]>;
  branchesByName(projectId: string, name: string, signal?: AbortSignal): Promise<BranchInfo[]>;
  branches(projectId: string, signal?: AbortSignal): Promise<BranchInfo[]>;
  /** The gate result of an analysis; null when it has none or one this client cannot read. */
  analysisGate(analysisId: string, signal?: AbortSignal): Promise<GateResult | null>;
  projectProfiles(projectId: string, signal?: AbortSignal): Promise<ProjectProfile[]>;
  /**
   * The rows of the default scope that a chain sets or that change the rule's own scope, of the
   * rules whose key or name holds `q` (the route's filter: case-insensitive, since 0.16).
   */
  profileRows(profileId: string, q: string, signal?: AbortSignal): Promise<ProfileRow[]>;
  organizationAi(
    orgId: string,
    signal?: AbortSignal,
  ): Promise<{ enabled: boolean; explain: boolean; fix: boolean }>;
  issues(branchId: string, paths: readonly string[], signal?: AbortSignal): Promise<ServerIssue[]>;
  /** Closed `guard` issues (`false_positive` / `wont_fix`), including unlocated (`path: null`) rows. */
  guardVerdicts?(branchId: string, signal?: AbortSignal): Promise<GuardVerdict[]>;
  /** The open issues of a branch counted by file (the top 100) and by severity; one request. */
  issueSummary(
    branchId: string,
    newCodeOnly: boolean,
    signal?: AbortSignal,
  ): Promise<{
    paths: Array<{ key: string; count: number }>;
    severities: Array<{ key: Severity; count: number }>;
  }>;
  /**
   * One page (500) of the open issues of a branch, sorted by path: those under a path (a prefix
   * on the server: the caller keeps the exact ones) or of a severity. `truncated`: more follow.
   */
  issuePage(
    branchId: string,
    filter: { path: string } | { severity: Severity },
    newCodeOnly: boolean,
    signal?: AbortSignal,
  ): Promise<{ issues: ServerIssue[]; truncated: boolean }>;
  rule(key: string, orgId: string, signal?: AbortSignal): Promise<RuleInfo | null>;
  transition(
    issueId: string,
    to: 'false_positive' | 'wont_fix',
    comment: string,
    signal?: AbortSignal,
  ): Promise<void>;
  aiExplain(
    issueId: string,
    signal?: AbortSignal,
  ): Promise<{ request: AiRequestView; retryAfterMs: number | null }>;
  aiFix(
    issueId: string,
    signal?: AbortSignal,
  ): Promise<{ request: AiRequestView; retryAfterMs: number | null }>;
  aiRequest(
    id: string,
    signal?: AbortSignal,
  ): Promise<{ request: AiRequestView; retryAfterMs: number | null }>;
}

const API = 'api/v0';
const PROBLEM_CODE = /^[A-Z][A-Z0-9_]{0,63}$/;
const ISSUE_STATUSES = ['open', 'false_positive', 'wont_fix'] as const;

const projectRefSchema = z.looseObject({
  id: z.string(),
  key: z.string(),
  name: z.string(),
  organizationId: z.string(),
});
const projectSchema = projectRefSchema.extend({
  mainBranchName: z.string(),
  permissions: z.array(z.string()),
});
const GATE_STATUSES = ['passed', 'failed', 'error', 'none'] as const;
const gateResultSchema: z.ZodType<GateResult> = z.object({
  status: z.enum(GATE_STATUSES),
  gate: z.object({ id: z.string(), name: z.string() }).nullable(),
  conditions: z.array(
    z.object({
      metric: z.string(),
      operator: z.enum(['gt', 'lt']),
      threshold: z.number(),
      value: z.number().nullable(),
      status: z.enum(['passed', 'failed', 'no_value']),
    }),
  ),
  ignoredConditions: z.array(
    z.object({ metric: z.string(), reason: z.enum(['overall_on_branch', 'small_changeset']) }),
  ),
  warnings: z.array(z.string()),
});
const analysisSchema = z.looseObject({ gateResult: z.unknown() });
const branchSchema = z.looseObject({
  id: z.string(),
  kind: z.enum(['branch', 'merge_request']),
  name: z.string(),
  isMain: z.boolean(),
  mrSourceBranch: z.string().nullable(),
  lastAnalysisId: z.string().nullable(),
  lastAnalyzedAt: z.string().nullable(),
  lastScannerVersion: z.string().nullable().optional(),
  gateStatus: z.enum(GATE_STATUSES).nullable().optional(),
});
const profileSchema = z.looseObject({
  language: z.string(),
  profile: z
    .looseObject({ id: z.string(), unknownRules: z.enum(['activate', 'ignore']) })
    .nullable(),
});
const profileRowSchema = z.looseObject({
  rule: z.looseObject({ key: z.string() }),
  active: z.boolean(),
  severityOverride: z.enum(SEVERITIES).nullable(),
  scope: z.enum(RULE_SCOPES),
  source: z.enum(['profile', 'inherited', 'default']),
});
const issueSchema = z.looseObject({
  id: z.string(),
  rule: z.looseObject({
    key: z.string(),
    engine: z.string(),
    cwe: z.array(z.number()).optional(),
  }),
  quality: z.enum(QUALITIES).optional(),
  severity: z.enum(SEVERITIES),
  status: z.string(),
  message: z.string(),
  path: z.string().nullable(),
  startLine: z.number().nullable(),
  startColumn: z.number().nullable(),
  endLine: z.number().nullable(),
  endColumn: z.number().nullable(),
  fingerprint: z.string().nullable().optional(),
  lineHash: z.string().nullable().optional(),
  contextHash: z.string().nullable().optional(),
});
const ruleSchema = z.looseObject({
  key: z.string(),
  name: z.string(),
  descriptionMd: z.string().nullable(),
  helpUri: z.string().nullable(),
});
const orgAiSchema = z.looseObject({
  enabled: z.boolean(),
  features: z.looseObject({ explain: z.boolean(), fix: z.boolean().optional() }),
});
const explainResultSchema = z.looseObject({
  kind: z.literal('explain'),
  summary: z.string(),
  explanation: z.string(),
  howToFix: z.string(),
});
const fixLine = z.string().max(FIX_BOUNDS.maxLineChars);
/** A line of the snippet, split on \r?\n: no \n, and a lone trailing \r may stay (locateFix drops it). */
const originalLine = fixLine.refine((line) => !line.includes('\n'));
/** A line the editor inserts: no line break, as the server's checkFix refuses one. */
const replacementLine = fixLine.refine((line) => !/[\r\n]/.test(line));
const fixExplanation = z.string().max(4_000);
const fixResultSchema = z.union([
  z
    .looseObject({
      kind: z.literal('fix'),
      status: z.literal('fixed'),
      startLine: z.int().min(1),
      endLine: z.int(),
      original: z.array(originalLine).max(FIX_BOUNDS.maxRangeLines),
      replacement: z.array(replacementLine).max(FIX_BOUNDS.maxReplacementLines),
      explanation: fixExplanation,
    })
    .refine((r) => r.endLine >= r.startLine && r.endLine - r.startLine + 1 === r.original.length),
  z.looseObject({
    kind: z.literal('fix'),
    status: z.literal('not_applicable'),
    explanation: fixExplanation,
  }),
]);
const aiRequestSchema = z.looseObject({
  id: z.string(),
  status: z.enum(['queued', 'running', 'succeeded', 'failed']),
  error: z.looseObject({ code: z.string() }).nullable(),
  result: z.unknown(),
});
const pageOf = <T extends z.ZodType>(item: T) =>
  z.looseObject({ items: z.array(item), nextCursor: z.string().nullable().optional() });
const facetSchema = z.array(z.looseObject({ value: z.string(), count: z.number() }));
const summarySchema = z.looseObject({
  facets: z.looseObject({ path: facetSchema, severity: facetSchema }),
});
const issuePageSchema = pageOf(issueSchema);
/** An issue the editor can place: it has a path and a status it knows; else null. */
function toServerIssue(i: z.infer<typeof issueSchema>): ServerIssue | null {
  const status = ISSUE_STATUSES.find((s) => s === i.status);
  if (status === undefined || i.path === null) return null;
  return {
    id: i.id,
    ruleKey: i.rule.key,
    engine: i.rule.engine,
    cwe: i.rule.cwe ?? [],
    ...(i.quality === undefined ? {} : { quality: i.quality }),
    severity: i.severity,
    status,
    message: i.message,
    path: i.path,
    startLine: i.startLine,
    startColumn: i.startColumn,
    endLine: i.endLine,
    endColumn: i.endColumn,
    fingerprint: i.fingerprint ?? null,
    lineHash: i.lineHash ?? null,
    contextHash: i.contextHash ?? null,
  };
}
/** A closed `guard` verdict, located or unlocated (`path: null`). */
function toGuardVerdict(i: z.infer<typeof issueSchema>): GuardVerdict | null {
  if ((i.status !== 'false_positive' && i.status !== 'wont_fix') || i.rule.engine !== 'guard') {
    return null;
  }
  return {
    id: i.id,
    ruleKey: i.rule.key,
    status: i.status,
    path: i.path,
    startLine: i.startLine,
    lineHash: i.lineHash ?? null,
    contextHash: i.contextHash ?? null,
    fingerprint: i.fingerprint ?? null,
  };
}
const versionSchema = z.looseObject({ version: z.string() });

function problemError(res: HttpResponse): ApiError {
  const p = parseProblem(res.body);
  const code = p?.code !== undefined && PROBLEM_CODE.test(p.code) ? p.code : null;
  const title = p?.title === undefined ? '' : clean(p.title);
  const detail = p?.detail === undefined ? '' : clean(p.detail);
  return new ApiError(
    res.status,
    code,
    title === '' ? `HTTP ${res.status}` : title,
    retryAfterMs(res.headers, 1_000, 600_000),
    detail === '' ? null : detail,
  );
}

function badAnswer(res: HttpResponse, what: string): ApiError {
  return new ApiError(res.status, 'INVALID_RESPONSE', `the server sent an invalid ${what}`, null);
}

function aiResult(raw: unknown): AiRequestView['result'] {
  const explained = explainResultSchema.safeParse(raw);
  if (explained.success) {
    const { summary, explanation, howToFix } = explained.data;
    return { kind: 'explain', summary, explanation, howToFix };
  }
  const fixed = fixResultSchema.safeParse(raw);
  if (!fixed.success) return null;
  const f = fixed.data;
  if (f.status === 'not_applicable') {
    return { kind: 'fix', status: 'not_applicable', explanation: f.explanation };
  }
  return {
    kind: 'fix',
    status: 'fixed',
    startLine: f.startLine,
    endLine: f.endLine,
    original: f.original,
    replacement: f.replacement,
    explanation: f.explanation,
  };
}

function aiView(raw: z.infer<typeof aiRequestSchema>): AiRequestView {
  return {
    id: raw.id,
    status: raw.status,
    error: raw.error === null ? null : { code: raw.error.code },
    result: aiResult(raw.result),
  };
}

function parse<T>(res: HttpResponse, schema: z.ZodType<T>, what: string): T {
  let json: unknown;
  try {
    json = JSON.parse(res.body) as unknown;
  } catch {
    throw badAnswer(res, what);
  }
  const parsed = schema.safeParse(json);
  if (!parsed.success) throw badAnswer(res, what);
  return parsed.data;
}

const toRef = (p: z.infer<typeof projectRefSchema>): ProjectRef => ({
  id: p.id,
  key: p.key,
  name: p.name,
  organizationId: p.organizationId,
});
const toBranch = (b: z.infer<typeof branchSchema>): BranchInfo => ({
  id: b.id,
  kind: b.kind,
  name: b.name,
  isMain: b.isMain,
  mrSourceBranch: b.mrSourceBranch,
  lastAnalysisId: b.lastAnalysisId,
  lastAnalyzedAt: b.lastAnalyzedAt,
  lastScannerVersion: b.lastScannerVersion ?? null,
  gateStatus: b.gateStatus ?? null,
});
const projectPath = (id: string) => `${API}/projects/${pathSegment(id)}`;

/** `p`, or an AbortError as soon as `signal` aborts (`p` is left to settle on its own). */
export function untilAborted<T>(p: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (signal === undefined) return p;
  if (signal.aborted) return Promise.reject(abortError(signal));
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      reject(abortError(signal));
    };
    signal.addEventListener('abort', onAbort, { once: true });
    p.then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (err: unknown) => {
        signal.removeEventListener('abort', onAbort);
        reject(err instanceof Error ? err : new Error(String(err)));
      },
    );
  });
}

export interface HttpApiOptions {
  serverUrl: string;
  tokens: TokenStore;
  ca?: string;
  onExpired: (serverUrl: string, token: string) => void;
  tokenWaitMs?: number;
  timeoutMs?: number;
  requestTimeoutMs?: number;
}

/**
 * The API of one Qualor server for the editor. Every request goes to `serverUrl` with the token
 * the store holds for exactly that URL; a redirect is an error, never followed. A 401 reports the
 * token expired, waits for a new one (`tokenWaitMs`) and retries once.
 */
export function httpConnectedApi(o: HttpApiOptions): ConnectedApi {
  const { serverUrl, tokens } = o;
  const send = (token: string, req: RequestOptions, signal: AbortSignal | undefined) =>
    request(
      {
        url: serverUrl,
        token,
        timeoutMs: o.requestTimeoutMs ?? o.timeoutMs ?? REQUEST_TIMEOUT_MS,
        ca: o.ca,
        keepAlive: true,
      } satisfies ServerEndpoint,
      { ...req, maxResponseBytes: MAX_RESPONSE_BYTES, ...(signal !== undefined && { signal }) },
    );

  /** The final answer; an ApiError unless it is a 2xx or its status is in `tolerate`. */
  async function call(
    req: RequestOptions,
    signal: AbortSignal | undefined,
    tolerate: readonly number[] = [],
  ): Promise<HttpResponse> {
    if (signal?.aborted === true) throw abortError(signal);
    const first = tokens.get(serverUrl);
    if (first === null) {
      throw new ApiError(401, 'NOT_SIGNED_IN', 'not signed in to this server', null);
    }
    let res = await send(first.token, req, signal);
    if (res.status === 401) {
      o.onExpired(serverUrl, first.token);
      const next = await untilAborted(
        tokens.next(serverUrl, first.token, o.tokenWaitMs ?? TOKEN_WAIT_MS),
        signal,
      );
      if (next === null) throw problemError(res);
      res = await send(next, req, signal);
    }
    if ((res.status >= 200 && res.status < 300) || tolerate.includes(res.status)) return res;
    throw problemError(res);
  }

  async function get<T>(
    path: string,
    schema: z.ZodType<T>,
    what: string,
    signal: AbortSignal | undefined,
    query?: RequestOptions['query'],
  ): Promise<T> {
    const res = await call({ method: 'GET', path, ...(query !== undefined && { query }) }, signal);
    return parse(res, schema, what);
  }

  /** Every page of a list, `ISSUE_PAGE_LIMIT` items at a time, at most `MAX_ISSUE_PAGES` pages (more is an ApiError). */
  async function allPages<T>(
    path: string,
    query: Record<string, string | readonly string[]>,
    item: z.ZodType<T>,
    what: string,
    signal: AbortSignal | undefined,
  ): Promise<T[]> {
    const out: T[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < MAX_ISSUE_PAGES; page += 1) {
      const body = await get(path, pageOf(item), what, signal, {
        ...query,
        limit: String(ISSUE_PAGE_LIMIT),
        ...(cursor !== undefined && { cursor }),
      });
      out.push(...body.items);
      if (body.nextCursor === null || body.nextCursor === undefined) return out;
      cursor = body.nextCursor;
    }
    // A prefix of a list would read as the whole list (no analysis yet, a smaller profile).
    throw new ApiError(
      0,
      'TOO_MANY_PAGES',
      'The server returned more pages than the editor reads',
      null,
    );
  }

  const aiAnswer = (res: HttpResponse) => ({
    request: aiView(parse(res, aiRequestSchema, 'AI request')),
    retryAfterMs: retryAfterMs(res.headers, 1_000, 10_000),
  });

  return {
    async version(signal) {
      return (await get(`${API}/system/version`, versionSchema, 'version', signal)).version;
    },
    async projectByKey(key, signal) {
      const res = await call(
        { method: 'GET', path: `${API}/projects/by-key`, query: { key } },
        signal,
        [404],
      );
      return res.status === 404 ? null : toRef(parse(res, projectRefSchema, 'project'));
    },
    async projectsByRepository(remote, signal) {
      const body = await get(
        `${API}/projects/by-repository`,
        z.looseObject({ items: z.array(projectRefSchema) }),
        'project list',
        signal,
        { remote },
      );
      return body.items.map(toRef);
    },
    async project(id, signal) {
      const p = await get(projectPath(id), projectSchema, 'project', signal);
      return { ...toRef(p), mainBranchName: p.mainBranchName, permissions: p.permissions };
    },
    async projects(limit, signal) {
      const body = await get(`${API}/projects`, pageOf(projectRefSchema), 'project list', signal, {
        limit: String(limit),
      });
      return body.items.map(toRef);
    },
    async branchesByName(projectId, name, signal) {
      const items = await allPages(
        `${projectPath(projectId)}/branches`,
        { name },
        branchSchema,
        'branch list',
        signal,
      );
      return items.map(toBranch);
    },
    async branches(projectId, signal) {
      const items = await allPages(
        `${projectPath(projectId)}/branches`,
        {},
        branchSchema,
        'branch list',
        signal,
      );
      return items.map(toBranch);
    },
    async analysisGate(analysisId, signal) {
      const body = await get(
        `${API}/analyses/${pathSegment(analysisId)}`,
        analysisSchema,
        'analysis',
        signal,
      );
      const gate = gateResultSchema.safeParse(body.gateResult);
      return gate.success ? gate.data : null;
    },
    async projectProfiles(projectId, signal) {
      const list = await get(
        `${projectPath(projectId)}/quality-profiles`,
        z.array(profileSchema),
        'profile list',
        signal,
      );
      return list.map((p) => ({
        language: p.language,
        profile:
          p.profile === null ? null : { id: p.profile.id, unknownRules: p.profile.unknownRules },
      }));
    },
    async profileRows(profileId, q, signal) {
      const rows = await allPages(
        `${API}/quality-profiles/${pathSegment(profileId)}/rules`,
        { scope: 'default', q },
        profileRowSchema,
        'profile rules',
        signal,
      );
      // The server applies a rule's own report scope from rows nobody set (rules/stage.ts), so a
      // default row that changes the scope still counts.
      return rows
        .filter((r) => r.source !== 'default' || r.scope !== 'all')
        .map((r) => ({
          ruleKey: r.rule.key,
          active: r.active,
          severityOverride: r.severityOverride,
          scope: r.scope,
        }));
    },
    async organizationAi(orgId, signal) {
      const ai = await get(
        `${API}/organizations/${pathSegment(orgId)}/ai`,
        orgAiSchema,
        'AI settings',
        signal,
      );
      return {
        enabled: ai.enabled,
        explain: ai.enabled && ai.features.explain,
        fix: ai.enabled && ai.features.fix === true,
      };
    },
    async issues(branchId, paths, signal) {
      if (paths.length > MAX_PATHS_PER_CALL) {
        throw new RangeError(`at most ${MAX_PATHS_PER_CALL} paths per call`);
      }
      if (paths.length === 0) return [];
      const wanted = new Set(paths);
      const items = await allPages(
        `${API}/issues`,
        { branchId, status: ISSUE_STATUSES, path: paths },
        issueSchema,
        'issue list',
        signal,
      );
      const out: ServerIssue[] = [];
      for (const i of items) {
        // `path` is a prefix filter on the server: `src/a.tsx` comes back for `src/a.ts`.
        if (i.path === null || !wanted.has(i.path)) continue;
        const mapped = toServerIssue(i);
        if (mapped !== null) out.push(mapped);
      }
      return out;
    },
    async guardVerdicts(branchId, signal) {
      const items = await allPages(
        `${API}/issues`,
        { branchId, engine: 'guard', status: ['false_positive', 'wont_fix'] },
        issueSchema,
        'guard verdicts',
        signal,
      );
      const out: GuardVerdict[] = [];
      for (const i of items) {
        const mapped = toGuardVerdict(i);
        if (mapped !== null) out.push(mapped);
      }
      return out;
    },
    async issueSummary(branchId, newCodeOnly, signal) {
      const body = await get(`${API}/issues`, summarySchema, 'issue summary', signal, {
        branchId,
        status: 'open',
        limit: '1',
        facets: 'path,severity',
        ...(newCodeOnly && { inNewCode: 'true' }),
      });
      const severities: Array<{ key: Severity; count: number }> = [];
      for (const f of body.facets.severity) {
        const key = SEVERITIES.find((v) => v === f.value);
        if (key !== undefined) severities.push({ key, count: f.count });
      }
      return {
        paths: body.facets.path.map((f) => ({ key: f.value, count: f.count })),
        severities,
      };
    },
    async issuePage(branchId, filter, newCodeOnly, signal) {
      const body = await get(`${API}/issues`, issuePageSchema, 'issue list', signal, {
        branchId,
        status: 'open',
        limit: String(ISSUE_PAGE_LIMIT),
        sort: 'path',
        ...filter,
        ...(newCodeOnly && { inNewCode: 'true' }),
      });
      const issues: ServerIssue[] = [];
      for (const i of body.items) {
        const mapped = i.path === null ? null : toServerIssue(i);
        if (mapped !== null) issues.push(mapped);
      }
      return { issues, truncated: body.nextCursor !== null && body.nextCursor !== undefined };
    },
    async rule(key, orgId, signal) {
      const res = await call(
        {
          method: 'GET',
          path: `${API}/rules/${pathSegment(key)}`,
          query: { organizationId: orgId },
        },
        signal,
        [404],
      );
      if (res.status === 404) return null;
      const r = parse(res, ruleSchema, 'rule');
      return { key: r.key, name: r.name, descriptionMd: r.descriptionMd, helpUri: r.helpUri };
    },
    async transition(issueId, to, comment, signal) {
      await call(
        {
          method: 'POST',
          path: `${API}/issues/${pathSegment(issueId)}/transition`,
          json: { to, comment },
        },
        signal,
      );
    },
    async aiExplain(issueId, signal) {
      return aiAnswer(
        await call(
          {
            method: 'POST',
            path: `${API}/issues/${pathSegment(issueId)}/ai/explain`,
            json: { refresh: false },
          },
          signal,
        ),
      );
    },
    async aiFix(issueId, signal) {
      return aiAnswer(
        await call(
          {
            method: 'POST',
            path: `${API}/issues/${pathSegment(issueId)}/ai/fix`,
            json: { refresh: false },
          },
          signal,
        ),
      );
    },
    async aiRequest(id, signal) {
      return aiAnswer(
        await call({ method: 'GET', path: `${API}/ai-requests/${pathSegment(id)}` }, signal),
      );
    },
  };
}
