import type { ServerResponse } from 'node:http';
import type {
  AiRequestView,
  FixAnswer,
  BranchInfo,
  ConnectedApi,
  ProfileRow,
  ProjectInfo,
  ProjectProfile,
  ProjectRef,
  RuleInfo,
  ServerIssue,
} from '../src/lsp/connected/api';
import { json, type Recorded, type useTestServers } from './http';

/** `gateStatus` is absent (sent as null) unless set. */
export type FakeBranch = Omit<BranchInfo, 'gateStatus'> & {
  projectId: string;
  gateStatus?: BranchInfo['gateStatus'];
};
/** `inNewCode` is false when absent. */
export type FakeIssue = ServerIssue & { branchId: string; inNewCode?: boolean };
/** `source` as the server's profile rows carry it: only `profile` and `inherited` rows are set by a chain. */
export type FakeProfileRow = ProfileRow & { source: 'profile' | 'inherited' | 'default' };
/** `feature` is `explain` when absent. */
export type FakeAiRequest = AiRequestView & { issueId: string; feature?: 'explain' | 'fix' };

export interface FakeQualorState {
  version: string;
  /** A 0.16-0.17 server: no hashes, no `rule.cwe`, no `lastScannerVersion`, no by-repository route. */
  legacy: boolean;
  projects: ProjectInfo[];
  branches: FakeBranch[];
  issues: FakeIssue[];
  /** By project id. */
  projectProfiles: Record<string, ProjectProfile[]>;
  /** `gateResult` of an analysis, by analysis id; an unknown id is a 404, `undefined` a null result. */
  gateResults: Record<string, unknown>;
  /** By profile id. */
  profileRows: Record<string, FakeProfileRow[]>;
  /** By organization id. */
  ai: Record<string, { enabled: boolean; explain: boolean; fix?: boolean }>;
  /** By rule key; an unknown key is a 404. */
  rules: Record<string, RuleInfo>;
  /** By request id. A POST adds a queued one; each poll advances it queued, running, succeeded. */
  aiRequests: Record<string, FakeAiRequest>;
  /** The result a fix request ends with. */
  fixResult: FixAnswer;
  /** By the remote exactly as the client sends it. */
  repositories: Record<string, ProjectRef[]>;
  /** Items per page (the server's maximum is 500), to force paging. */
  pageSize: number;
  /** Answers 302 with `Location: to` for the route. */
  redirect: { route: keyof ConnectedApi; to: string } | null;
  /** The Retry-After values (seconds) of the next polls that find a request waiting; then `2`. */
  aiRetryAfter: string[];
  /** False: every project-scoped route answers 404, as for a project the caller cannot see. */
  visible: boolean;
}

export interface FakeQualor {
  url: string;
  /** The only bearer accepted; assign it to model a refreshed token. */
  token: string;
  requests: Recorded[];
  state: FakeQualorState;
  /** The next `count` requests to `route` answer this problem (route names: the ConnectedApi method names). */
  fail(
    route: keyof ConnectedApi,
    status: number,
    code: string,
    o?: { count?: number; headers?: Record<string, string>; title?: string; detail?: string },
  ): void;
  /** Every request to `route` waits this long for its answer, a `fail` failure included. */
  delay(route: keyof ConnectedApi, ms: number): void;
}

interface Failure {
  status: number;
  code: string;
  count: number;
  headers: Record<string, string>;
  title: string;
  detail: string | undefined;
}

const PROJECT_ROUTES: readonly (keyof ConnectedApi)[] = [
  'projectByKey',
  'project',
  'branches',
  'branchesByName',
  'projectProfiles',
  'issues',
  'rule',
  'transition',
  'aiExplain',
  'aiFix',
  'aiRequest',
];

/** The test token for `fake.token`, assembled at run time like the other tests' tokens. */
export const FAKE_TOKEN = ['qlr_pat_', 'f'.repeat(32)].join('');

function routeOf(method: string, parts: readonly string[], url: URL): keyof ConnectedApi | null {
  const [a, b, c, d] = parts;
  if (method === 'GET') {
    if (a === 'system' && b === 'version' && c === undefined) return 'version';
    if (a === 'projects') {
      if (b === undefined) return 'projects';
      if (b === 'by-key' && c === undefined) return 'projectByKey';
      if (b === 'by-repository' && c === undefined) return 'projectsByRepository';
      if (c === undefined) return 'project';
      if (c === 'quality-profiles' && d === undefined) return 'projectProfiles';
      if (c === 'branches' && d === undefined) {
        return url.searchParams.has('name') ? 'branchesByName' : 'branches';
      }
    }
    if (a === 'quality-profiles' && c === 'rules' && d === undefined) return 'profileRows';
    if (a === 'organizations' && c === 'ai' && d === undefined) return 'organizationAi';
    if (a === 'analyses' && b !== undefined && c === undefined) return 'analysisGate';
    if (a === 'issues' && b === undefined) return 'issues';
    if (a === 'rules' && c === undefined && b !== undefined) return 'rule';
    if (a === 'ai-requests' && c === undefined && b !== undefined) return 'aiRequest';
  }
  if (method === 'POST' && a === 'issues' && b !== undefined) {
    if (c === 'transition' && d === undefined) return 'transition';
    if (c === 'ai' && d === 'explain') return 'aiExplain';
    if (c === 'ai' && d === 'fix') return 'aiFix';
  }
  return null;
}

function problemDoc(
  res: ServerResponse,
  status: number,
  code: string,
  o: { title?: string; detail?: string; headers?: Record<string, string> } = {},
): void {
  json(
    res,
    status,
    {
      type: `urn:qualor:problem:${code.toLowerCase()}`,
      title: o.title ?? code,
      status,
      code,
      ...(o.detail !== undefined && { detail: o.detail }),
    },
    { connection: 'close', ...o.headers },
  );
}

/**
 * A Qualor server in memory, with the routes the editor's connected mode calls and the shapes the
 * real server sends (`server/src/routes`). It answers 401 to any bearer but `token`.
 */
export async function startFakeQualor(
  serve: ReturnType<typeof useTestServers>,
  state: Partial<FakeQualorState> = {},
): Promise<FakeQualor> {
  const full: FakeQualorState = {
    version: '0.18.6',
    legacy: false,
    projects: [],
    branches: [],
    issues: [],
    projectProfiles: {},
    profileRows: {},
    gateResults: {},
    ai: {},
    rules: {},
    aiRequests: {},
    fixResult: {
      kind: 'fix',
      status: 'fixed',
      startLine: 1,
      endLine: 1,
      original: ['const a = eval(x);'],
      replacement: ['const a = JSON.parse(x);'],
      explanation: 'Parse the text instead of running it',
    },
    repositories: {},
    pageSize: 500,
    redirect: null,
    visible: true,
    aiRetryAfter: [],
    ...state,
  };
  const failures = new Map<string, Failure[]>();
  const delays = new Map<string, number>();
  let aiCount = 0;

  /** One page of `all`; the cursor is the offset of the next item. */
  const page = <T, U>(all: readonly T[], url: URL, map: (item: T) => U) => {
    const asked = Number(url.searchParams.get('limit') ?? '50');
    const size = Math.max(1, Math.min(asked, full.pageSize));
    const from = Number(url.searchParams.get('cursor') ?? '0');
    const items = all.slice(from, from + size).map(map);
    const nextCursor = from + size < all.length ? String(from + size) : null;
    return { items, nextCursor };
  };

  const branchDto = (b: FakeBranch) => ({
    id: b.id,
    projectId: b.projectId,
    kind: b.kind,
    name: b.name,
    isMain: b.isMain,
    mrSourceBranch: b.mrSourceBranch,
    mrTargetBranch: null,
    mrTitle: null,
    mrUrl: null,
    lastAnalysisId: b.lastAnalysisId,
    lastAnalyzedAt: b.lastAnalyzedAt,
    ...(!full.legacy && { lastScannerVersion: b.lastScannerVersion }),
    gateStatus: b.gateStatus ?? null,
    measures: {},
  });
  const issueDto = (i: FakeIssue) => ({
    id: i.id,
    branchId: i.branchId,
    rule: {
      key: i.ruleKey,
      name: i.ruleKey,
      engine: i.engine,
      ...(!full.legacy && { cwe: i.cwe }),
    },
    ...(!full.legacy && {
      fingerprint: i.fingerprint,
      lineHash: i.lineHash,
      contextHash: i.contextHash,
    }),
    severity: i.severity,
    status: i.status,
    message: i.message,
    path: i.path,
    startLine: i.startLine,
    startColumn: i.startColumn,
    endLine: i.endLine,
    endColumn: i.endColumn,
  });
  const projectDto = (p: ProjectInfo) => ({
    id: p.id,
    organizationId: p.organizationId,
    key: p.key,
    name: p.name,
    mainBranchName: p.mainBranchName,
    permissions: p.permissions,
  });
  const aiDto = (r: FakeAiRequest) => ({
    id: r.id,
    issueId: r.issueId,
    feature: r.feature ?? 'explain',
    status: r.status,
    error: r.error === null ? null : { code: r.error.code, detail: null },
    result: r.result,
  });

  function answer(
    res: ServerResponse,
    recorded: Recorded,
    route: keyof ConnectedApi,
    parts: readonly string[],
    url: URL,
  ): void {
    const notFound = () => problemDoc(res, 404, 'NOT_FOUND');
    if (!full.visible && PROJECT_ROUTES.includes(route)) return notFound();
    const q = url.searchParams;
    switch (route) {
      case 'version':
        return json(res, 200, { version: full.version });
      case 'projectByKey': {
        const p = full.projects.find((x) => x.key === q.get('key'));
        return p === undefined ? notFound() : json(res, 200, projectDto(p));
      }
      case 'projectsByRepository': {
        if (full.legacy) return notFound();
        return json(res, 200, { items: full.repositories[q.get('remote') ?? ''] ?? [] });
      }
      case 'project': {
        const p = full.projects.find((x) => x.id === parts[1]);
        return p === undefined ? notFound() : json(res, 200, projectDto(p));
      }
      case 'projects':
        return json(res, 200, page(full.projects, url, projectDto));
      case 'branches':
      case 'branchesByName': {
        const name = q.get('name');
        const all = full.branches.filter(
          (b) =>
            b.projectId === parts[1] &&
            (name === null || (b.kind === 'branch' ? b.name === name : b.mrSourceBranch === name)),
        );
        return json(res, 200, page(all, url, branchDto));
      }
      case 'projectProfiles':
        return json(
          res,
          200,
          (full.projectProfiles[parts[1] ?? ''] ?? []).map((p) => ({ ...p, source: 'project' })),
        );
      case 'profileRows': {
        // `q` as the real route reads it (rules.ts `ruleSearch`): a case-insensitive substring of
        // the rule key or name; the fake's rule name is its key.
        const search = q.get('q')?.toLowerCase();
        const rows = (full.profileRows[parts[1] ?? ''] ?? []).filter(
          (r) => search === undefined || r.ruleKey.toLowerCase().includes(search),
        );
        return json(
          res,
          200,
          page(rows, url, (r) => ({
            rule: { key: r.ruleKey, name: r.ruleKey, scope: r.scope },
            active: r.active,
            severityOverride: r.severityOverride,
            scope: r.scope,
            scopeOverride: null,
            source: r.source,
          })),
        );
      }
      case 'organizationAi': {
        const ai = full.ai[parts[1] ?? ''] ?? { enabled: false, explain: false };
        return json(res, 200, {
          enabled: ai.enabled,
          features: {
            explain: ai.explain,
            triage: false,
            ...(ai.fix !== undefined && { fix: ai.fix }),
          },
        });
      }
      case 'analysisGate': {
        const id = decodeURIComponent(parts[1] ?? '');
        if (!Object.hasOwn(full.gateResults, id)) return notFound();
        return json(res, 200, { id, gateResult: full.gateResults[id] ?? null });
      }
      case 'issues': {
        const statuses = q.getAll('status');
        const wanted = statuses.length === 0 ? ['open'] : statuses;
        const paths = q.getAll('path');
        // The server filters `path` by prefix; the client must drop the extra items itself.
        const all = full.issues.filter(
          (i) =>
            i.branchId === q.get('branchId') &&
            wanted.includes(i.status) &&
            (paths.length === 0 || paths.some((p) => i.path.startsWith(p))),
        );
        // As the route: `severity`, `inNewCode` and `sort=path`; `facets` count the filtered set (a
        // legacy server refuses them with a 422).
        const severity = q.get('severity');
        let shown = all.filter(
          (i) =>
            (severity === null || i.severity === severity) &&
            (q.get('inNewCode') !== 'true' || i.inNewCode === true),
        );
        if (q.get('sort') === 'path') {
          shown = [...shown].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
        }
        const facets = q.get('facets');
        if (facets !== null && full.legacy) return problemDoc(res, 422, 'VALIDATION_FAILED');
        const count = (by: (i: FakeIssue) => string) => {
          const counts = new Map<string, number>();
          for (const i of shown) counts.set(by(i), (counts.get(by(i)) ?? 0) + 1);
          return [...counts].map(([value, n]) => ({ value, count: n })).slice(0, 100);
        };
        return json(res, 200, {
          ...page(shown, url, issueDto),
          ...(facets !== null && {
            facets: {
              ...(facets.includes('path') && { path: count((i) => i.path) }),
              ...(facets.includes('severity') && { severity: count((i) => i.severity) }),
            },
          }),
        });
      }
      case 'rule': {
        const rule = full.rules[decodeURIComponent(parts[1] ?? '')];
        return rule === undefined ? notFound() : json(res, 200, rule);
      }
      case 'transition': {
        const issue = full.issues.find((i) => i.id === parts[1]);
        if (issue === undefined) return notFound();
        let body: unknown;
        try {
          body = JSON.parse(recorded.body.toString('utf8'));
        } catch {
          body = null;
        }
        const to = (body as { to?: unknown } | null)?.to;
        const comment = (body as { comment?: unknown } | null)?.comment;
        if ((to !== 'false_positive' && to !== 'wont_fix') || typeof comment !== 'string') {
          return problemDoc(res, 422, 'VALIDATION_FAILED');
        }
        issue.status = to;
        return json(res, 200, issueDto(issue));
      }
      case 'aiExplain':
      case 'aiFix': {
        const feature = route === 'aiFix' ? 'fix' : 'explain';
        const issueId = parts[1] ?? '';
        if (!full.issues.some((i) => i.id === issueId)) return notFound();
        const cached = Object.values(full.aiRequests).find(
          (r) =>
            r.issueId === issueId &&
            (r.feature ?? 'explain') === feature &&
            r.status === 'succeeded',
        );
        if (cached !== undefined) return json(res, 200, aiDto(cached));
        // As the real route: the request already in flight for this issue and feature.
        const inFlight = Object.values(full.aiRequests).find(
          (r) =>
            r.issueId === issueId &&
            (r.feature ?? 'explain') === feature &&
            (r.status === 'queued' || r.status === 'running'),
        );
        if (inFlight !== undefined) return json(res, 202, aiDto(inFlight));
        aiCount += 1;
        const created: FakeAiRequest = {
          id: `ai-request-${aiCount}`,
          issueId,
          feature,
          status: 'queued',
          error: null,
          result: null,
        };
        full.aiRequests[created.id] = created;
        // As the real server: 202, and no Retry-After (server/src/routes/ai.ts).
        return json(res, 202, aiDto(created));
      }
      case 'aiRequest': {
        const r = full.aiRequests[parts[1] ?? ''];
        if (r === undefined) return notFound();
        const shown = aiDto(r);
        const waiting = r.status === 'queued' || r.status === 'running';
        if (r.status === 'queued') r.status = 'running';
        else if (r.status === 'running') {
          r.status = 'succeeded';
          r.result =
            r.feature === 'fix'
              ? full.fixResult
              : {
                  kind: 'explain',
                  summary: 'A summary',
                  explanation: 'An explanation',
                  howToFix: 'A fix',
                };
        }
        return json(
          res,
          200,
          shown,
          waiting ? { 'retry-after': full.aiRetryAfter.shift() ?? '2' } : {},
        );
      }
    }
  }

  const server = await serve((req, res, recorded) => {
    const url = new URL(req.url ?? '/', 'http://fake.invalid');
    const prefix = '/api/v0/';
    const authorized = req.headers.authorization === `Bearer ${fake.token}`;
    if (!authorized) return problemDoc(res, 401, 'UNAUTHENTICATED');
    if (!url.pathname.startsWith(prefix)) return problemDoc(res, 404, 'NOT_FOUND');
    const parts = url.pathname
      .slice(prefix.length)
      .split('/')
      .filter((s) => s !== '');
    const route = routeOf(req.method ?? '', parts, url);
    if (route === null) return problemDoc(res, 404, 'NOT_FOUND');
    if (full.redirect?.route === route) {
      res.writeHead(302, { location: full.redirect.to, 'content-length': '0' });
      res.end();
      return;
    }
    // The failure is chosen on arrival; the delay holds a failure back as it holds an answer.
    const queue = failures.get(route);
    const next = queue?.[0];
    if (next !== undefined) {
      next.count -= 1;
      if (next.count <= 0) queue?.shift();
    }
    const respond = () => {
      if (next === undefined) return answer(res, recorded, route, parts, url);
      problemDoc(res, next.status, next.code, {
        title: next.title,
        detail: next.detail,
        headers: next.headers,
      });
    };
    const wait = delays.get(route);
    if (wait === undefined) return respond();
    setTimeout(respond, wait);
  });

  const fake: FakeQualor = {
    url: server.url,
    token: FAKE_TOKEN,
    requests: server.requests,
    state: full,
    fail(route, status, code, o = {}) {
      const list = failures.get(route) ?? [];
      list.push({
        status,
        code,
        count: o.count ?? 1,
        headers: o.headers ?? {},
        title: o.title ?? code,
        detail: o.detail,
      });
      failures.set(route, list);
    },
    delay(route, ms) {
      delays.set(route, ms);
    },
  };
  return fake;
}
