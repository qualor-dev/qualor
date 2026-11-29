import { UnreachableError } from '../../server/http';
import {
  ApiError,
  type BranchInfo,
  type ConnectedApi,
  type ProjectInfo,
  type ProjectRef,
} from './api';
import type { GitProbe } from './git';
import { remoteForLookup } from './git';
import { PICKER_LIMIT } from './limits';

export type BranchSource = 'branch' | 'mergeRequest' | 'mainFallback';

export interface ResolvedBinding {
  project: ProjectInfo;
  /** Null when the project's main branch has no analysis yet. */
  branch: BranchInfo | null;
  source: BranchSource;
  localBranch: string | null;
  aiAvailable: boolean;
  /** The organisation's AI has `fix` on and the caller may use AI; not part of the wire binding. */
  aiFix: boolean;
  /** The tooltip copy for a fallback or an empty project; null when the branch is the local one. */
  message: string | null;
}

export type BindingOutcome =
  { ok: true; binding: ResolvedBinding } | { ok: false; message: string; notVisible: boolean };

export interface ResolveInput {
  api: ConnectedApi;
  tier: 'full' | 'limited';
  origin: string;
  root: string;
  git: GitProbe;
  /** `qualor.projectKey`. */
  projectKeySetting: string | null;
  /** `project.key` of qualor.yml. */
  configKey: string | undefined;
  /** `qualor/selectProject`; an answer that is not among the candidates counts as null. */
  pick: (candidates: ProjectRef[]) => Promise<string | null>;
  /** One line for a failure that does not fail the binding (method, path, status only). */
  debug?: (line: string) => void;
}

const notVisible = (key: string, origin: string): BindingOutcome => ({
  ok: false,
  message: `Project ${key} is not visible to you on ${origin}`,
  notVisible: true,
});

/** The error code or short reason of a failed request, without the CLI's own "cannot reach" prefix. */
export function whyUnreachable(err: Error): string {
  const text = err.message.replace(/^cannot reach \S+ \([^)]*\):\s*/i, '').trim();
  return (text === '' ? 'no answer' : text).slice(0, 120);
}

/** `binding.message` for an unreadable or non-PEM `qualor.caFile`. */
export function caFileMessage(file: string, err: unknown): string {
  const code =
    typeof err === 'object' && err !== null && 'code' in err && typeof err.code === 'string'
      ? err.code
      : 'INVALID_PEM';
  return `qualor.caFile ${file} cannot be used (${code})`;
}

const keyOf = (s: string | null | undefined): string | null =>
  s === null || s === undefined || s.trim() === '' ? null : s.trim();

async function findProject(i: ResolveInput): Promise<{ id: string } | BindingOutcome> {
  const key = keyOf(i.projectKeySetting) ?? keyOf(i.configKey);
  if (key !== null) {
    const ref = await i.api.projectByKey(key);
    return ref === null ? notVisible(key, i.origin) : { id: ref.id };
  }
  let candidates: ProjectRef[] = [];
  if (i.tier === 'full') {
    const remote = await i.git.remote(i.root);
    const lookup = remote === null ? null : remoteForLookup(remote);
    if (lookup !== null) {
      candidates = await i.api.projectsByRepository(lookup);
      if (candidates.length === 1 && candidates[0] !== undefined) return { id: candidates[0].id };
    }
  }
  if (candidates.length === 0) candidates = await i.api.projects(PICKER_LIMIT);
  const answer = await i.pick(candidates);
  const chosen = candidates.find((c) => c.id === answer);
  if (chosen === undefined) {
    return {
      ok: false,
      message: noProjectMessage(i.origin),
      notVisible: false,
    };
  }
  return { id: chosen.id };
}

/** The binding message of a folder with no project; the editor's status item reads it as such. */
export const noProjectMessage = (origin: string): string =>
  `No project on ${origin} is bound to this folder`;

const analysed = (b: BranchInfo) => b.lastAnalysisId !== null;
const newest = (rows: BranchInfo[]): BranchInfo | undefined =>
  rows.reduce<BranchInfo | undefined>(
    (best, b) =>
      best === undefined || (b.lastAnalyzedAt ?? '') > (best.lastAnalyzedAt ?? '') ? b : best,
    undefined,
  );

async function aiFor(
  i: ResolveInput,
  project: ProjectInfo,
): Promise<{ explain: boolean; fix: boolean }> {
  const off = { explain: false, fix: false };
  if (!project.permissions.includes('ai.use')) return off;
  try {
    const ai = await i.api.organizationAi(project.organizationId);
    return { explain: ai.enabled && ai.explain, fix: ai.enabled && ai.fix };
  } catch (err) {
    const status = err instanceof ApiError ? err.status : 0;
    i.debug?.(`GET /api/v0/organizations/${project.organizationId}/ai failed (${status})`);
    return off;
  }
}

async function resolve(i: ResolveInput): Promise<BindingOutcome> {
  const found = await findProject(i);
  if (!('id' in found)) return found;
  let project: ProjectInfo;
  try {
    project = await i.api.project(found.id);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      return notVisible(keyOf(i.projectKeySetting) ?? keyOf(i.configKey) ?? found.id, i.origin);
    }
    throw err;
  }
  const localBranch = await i.git.branch(i.root);
  const main = project.mainBranchName;
  const ai = await aiFor(i, project);
  const done = (
    branch: BranchInfo | null,
    source: BranchSource,
    message: string | null,
  ): BindingOutcome => ({
    ok: true,
    binding: {
      project,
      branch,
      source,
      localBranch,
      aiAvailable: ai.explain,
      aiFix: ai.fix,
      message,
    },
  });

  // A limited server has no name filter: its one list of every branch serves both lookups.
  let all: BranchInfo[] | undefined;
  const named = async (name: string): Promise<BranchInfo[]> => {
    if (i.tier === 'full') return i.api.branchesByName(project.id, name);
    all ??= await i.api.branches(project.id);
    return all;
  };

  if (localBranch !== null) {
    const rows = (await named(localBranch)).filter(analysed);
    const own = rows.find((b) => b.kind === 'branch' && b.name === localBranch);
    if (own !== undefined) return done(own, 'branch', null);
    const mr = newest(
      rows.filter((b) => b.kind === 'merge_request' && b.mrSourceBranch === localBranch),
    );
    if (mr !== undefined) return done(mr, 'mergeRequest', null);
  }

  const mainRows = (await named(main)).filter(analysed);
  const mainBranch = mainRows.find((b) => b.kind === 'branch' && b.name === main);
  if (mainBranch === undefined) {
    return done(null, 'mainFallback', `No analysis of ${project.key} on ${i.origin} yet`);
  }
  return done(
    mainBranch,
    'mainFallback',
    localBranch === null
      ? `No branch is checked out: showing ${main}`
      : `No analysis of ${localBranch} yet: showing ${main}`,
  );
}

/** Which project, which branch and whether AI is available, for one workspace folder. */
export async function resolveBinding(i: ResolveInput): Promise<BindingOutcome> {
  try {
    return await resolve(i);
  } catch (err) {
    if (err instanceof UnreachableError) {
      return {
        ok: false,
        message: `Cannot reach ${i.origin} (${whyUnreachable(err)}); local analysis still runs`,
        notVisible: false,
      };
    }
    throw err;
  }
}
