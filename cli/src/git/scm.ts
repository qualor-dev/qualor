import { normalizeRepoPath, type LineRange, type Report, type ReportFile } from '@qualor/shared';
import type { Settings } from '../config/settings';
import type { CiInfo, CiMergeRequest } from '../config/ci';
import { CliError, EXIT } from '../errors';
import type { Logger } from '../log';
import { BASELINE_WARNING_MESSAGES, type NewCodeBaselineClient } from '../server/baseline-client';
import { clean } from '../server/http';
import { withAutoCreate, type EnsureProjectOutcome } from '../server/project-ensure';
import type { Warnings } from '../warnings';
import {
  DEFAULT_DEEPEN_STEPS,
  mergeBaseBaseline,
  REVISION,
  serverBaselineCommit,
  type Baseline,
  type BaselineContext,
  type FetchPolicy,
} from './baseline';
import { parseBinaryPaths, parseNameStatusZ, parseUnifiedDiff } from './diff';
import { gitText, type Git } from './git';

export type NewLines = NonNullable<ReportFile['newLines']>;

export interface ScmFlags {
  branch?: string;
  mr?: string;
  mrTarget?: string;
  tag?: string;
}

export interface ScmResolution {
  scm: Report['scm'];
  /** undefined when the baseline is not `ok` (newLines omitted, report-format §6, ruling C5). */
  newLines(path: string): NewLines | undefined;
}

export interface ResolveScmOptions {
  git: Git;
  settings: Settings;
  flags: ScmFlags;
  baselineClient: NewCodeBaselineClient | null;
  ensureProject?: (mainBranchName: string) => Promise<EnsureProjectOutcome>;
  warnings: Warnings;
  log: Logger;
  deepenSteps?: readonly number[];
}

export interface DiffResult {
  renames: { from: string; to: string }[];
  /**
   * `undefined` for a path git reports as a binary diff (report-format §6 has no line-level
   * shape for that): a modified binary file's content cannot be split into changed lines, so
   * omitting `newLines` is the honest answer, unlike `[]` ("unchanged") which would hide a real
   * change from new-code gating. An *added* binary file is still `'all'`, from the `added` set
   * below, since "the whole file is new" needs no line numbers.
   */
  newLines(path: string): NewLines | undefined;
}

function repoPath(p: string): string | null {
  try {
    return normalizeRepoPath(p);
  } catch {
    return null;
  }
}

/** Ruling C15: the working tree against the baseline, rename-aware, relative to the scan root. */
export async function diffAgainst(git: Git, baseline: string): Promise<DiffResult> {
  const statuses = parseNameStatusZ(
    await gitText(git, [
      'diff',
      '--name-status',
      '-z',
      '-M',
      '--relative',
      '--no-ext-diff',
      baseline,
      '--',
    ]),
  );
  // --inter-hunk-context=0 and --no-textconv are belt and braces alongside GIT_OPTIONS'
  // `-c diff.interHunkContext=0` and parseUnifiedDiff's body-walk: they stop a merged hunk or a
  // .gitattributes textconv driver from ever reaching the parser in the first place.
  const patchText = await gitText(git, [
    'diff',
    '-U0',
    '--no-color',
    '--no-ext-diff',
    '--no-textconv',
    '--inter-hunk-context=0',
    '-M',
    '--relative',
    '--src-prefix=a/',
    '--dst-prefix=b/',
    baseline,
    '--',
  ]);
  const patch = parseUnifiedDiff(patchText);
  const binary = new Set(
    [...parseBinaryPaths(patchText)].map(repoPath).filter((p): p is string => p !== null),
  );
  const tracked = new Set(
    (await gitText(git, ['ls-files', '-z']))
      .split('\u0000')
      .map(repoPath)
      .filter((p): p is string => p !== null),
  );
  const added = new Set<string>();
  const renames: { from: string; to: string }[] = [];
  for (const entry of statuses) {
    const to = repoPath(entry.path);
    if (to === null) continue;
    if (entry.status === 'A' || entry.status === 'C') added.add(to);
    if (entry.status === 'R' && entry.from !== undefined) {
      const from = repoPath(entry.from);
      if (from !== null) renames.push({ from, to });
    }
  }
  const ranges = new Map<string, LineRange[]>();
  for (const [p, r] of patch) {
    const normalized = repoPath(p);
    if (normalized !== null) ranges.set(normalized, r);
  }
  return {
    renames,
    newLines: (p) => {
      if (added.has(p) || !tracked.has(p)) return 'all';
      if (binary.has(p)) return undefined;
      return ranges.get(p) ?? [];
    },
  };
}

async function currentBranch(git: Git): Promise<string | null> {
  const r = await git(['symbolic-ref', '--short', '-q', 'HEAD']);
  const name = r.stdout.trim();
  return r.code === 0 && name !== '' ? name : null;
}

async function originHead(git: Git): Promise<string | null> {
  const r = await git(['symbolic-ref', '--short', '-q', 'refs/remotes/origin/HEAD']);
  const name = r.stdout.trim();
  return r.code === 0 && name.startsWith('origin/') ? name.slice('origin/'.length) : null;
}

function normalizedVersion(settings: Settings): string | undefined {
  const version = settings.config.project.version;
  return version === undefined || version === '' ? undefined : version;
}

function addBaselineWarnings(
  warnings: Warnings,
  codes: readonly (keyof typeof BASELINE_WARNING_MESSAGES)[],
): void {
  // report-format §4: the server's warnings reach the report, and so the gate result.
  for (const code of codes) {
    warnings.add(code, BASELINE_WARNING_MESSAGES[code]);
  }
}

function mergeBaseAgainstTarget(
  o: ResolveScmOptions,
  targetBranch: string,
  policy: FetchPolicy,
  ctx: BaselineContext,
): Promise<Baseline> {
  return mergeBaseBaseline(
    o.git,
    o.settings.config.newCode.referenceBranch ?? targetBranch,
    policy,
    ctx,
  );
}

function unavailableEndpointBaseline(warnings: Warnings): Baseline {
  warnings.add(
    'BASELINE_ENDPOINT_UNAVAILABLE',
    'the server does not provide GET /api/v0/projects/new-code-baseline yet; new code is unavailable',
  );
  return { revision: null, kind: 'server_baseline', status: 'unavailable' };
}

async function mainBranchBaseline(
  o: ResolveScmOptions,
  branch: string,
  policy: FetchPolicy,
  ctx: BaselineContext,
): Promise<Baseline> {
  const projectKey = o.settings.config.project.key;
  const client = o.baselineClient;
  if (client === null) {
    o.warnings.add(
      'BASELINE_SERVER_NOT_CONFIGURED',
      'no server is configured, so the main-branch new-code baseline is unknown',
    );
    return { revision: null, kind: 'server_baseline', status: 'unavailable' };
  }
  if (projectKey === undefined || projectKey === '') {
    o.warnings.add(
      'BASELINE_PROJECT_KEY_MISSING',
      'project.key is not set, so the main-branch new-code baseline cannot be requested',
    );
    return { revision: null, kind: 'server_baseline', status: 'unavailable' };
  }
  // Ruling U8: the version this scan reports, for a `previous_version` new-code definition.
  const version = normalizedVersion(o.settings);
  const ensureProject = o.ensureProject;
  const answer = await withAutoCreate(
    () =>
      client.fetchBaseline({
        projectKey,
        branch,
        ...(version === undefined ? {} : { version }),
      }),
    ensureProject ? () => ensureProject(branch) : undefined,
  );
  if (answer === 'unsupported' || answer === 'branch_required') {
    return unavailableEndpointBaseline(o.warnings);
  }
  addBaselineWarnings(o.warnings, answer.warnings);
  return serverBaselineCommit(o.git, answer.revision, policy, ctx);
}

/**
 * How a scan fetches what its clone lacks (`scm.autoFetch`, then `--deepen` steps before
 * `--unshallow`): the new-code baseline's policy, and the AI review snapshot's (6I-2).
 */
export function fetchPolicy(
  settings: Settings,
  deepenSteps: readonly number[] = DEFAULT_DEEPEN_STEPS,
): FetchPolicy {
  return { autoFetch: settings.config.scm.autoFetch, deepenSteps };
}

/**
 * The tag a scan records as a version: `--tag`, else the CI tag pipeline's tag unless `--branch`
 * or `--mr` named another ref. Null: a branch or merge request scan.
 */
export function scanTag(flags: ScmFlags, ci: { tag: string | null }): string | null {
  const explicitRef = flags.branch !== undefined || flags.mr !== undefined;
  return flags.tag ?? (explicitRef ? null : ci.tag);
}

/** HEAD's commit; the scan root must be inside a git work tree with at least one commit. */
async function headCommit(git: Git, root: string): Promise<string> {
  const inside = await git(['rev-parse', '--is-inside-work-tree']);
  if (inside.code !== 0 || inside.stdout.trim() !== 'true') {
    // git's stderr carries the real reason (e.g. "detected dubious ownership" and the
    // `git config --global --add safe.directory ...` remedy), which is otherwise invisible.
    const detail = inside.stderr.trim();
    throw new CliError(
      EXIT.USAGE,
      `${root} is not inside a git work tree; qualor scan needs git history` +
        (detail === '' ? '' : `: ${detail}`),
    );
  }
  const head = await git(['rev-parse', '--verify', '--quiet', 'HEAD^{commit}']);
  const headSha = head.stdout.trim();
  if (head.code !== 0 || !REVISION.test(headSha)) {
    throw new CliError(EXIT.USAGE, 'the repository has no commits yet');
  }
  return headSha;
}

/** The scanned revision: CI's commit SHA when it is a git revision, else HEAD (with a warning). */
function scanRevision(headSha: string, ciRevision: string | null, warnings: Warnings): string {
  if (ciRevision === null) return headSha;
  if (REVISION.test(ciRevision)) return ciRevision;
  warnings.add('CI_REVISION_INVALID', 'the CI commit SHA is not a git revision; HEAD was used');
  return headSha;
}

/** The merge request scanned: `--mr` with `--mr-target`, else CI's; none for a tag scan. */
function scanMergeRequest(
  tag: string | null,
  flags: ScmFlags,
  ci: CiInfo,
): Pick<CiMergeRequest, 'id' | 'targetBranch'> | null {
  if (tag !== null) return null;
  if (flags.mr !== undefined && flags.mrTarget !== undefined) {
    return { id: flags.mr, targetBranch: flags.mrTarget };
  }
  return ci.mergeRequest;
}

/** The refs a scan names, which choose its new-code baseline. */
interface ScanRefs {
  tag: string | null;
  mergeRequest: { targetBranch: string } | null;
  branch: string | null;
  localMainBranch: string;
}

/** The baseline from the local main branch alone: the merge base, or the main branch's own. */
async function localBranchScan(
  o: ResolveScmOptions,
  refs: { branch: string; localMainBranch: string },
  policy: FetchPolicy,
  ctx: BaselineContext,
): Promise<{ mainBranch: string; baseline: Baseline }> {
  const { branch, localMainBranch } = refs;
  return {
    mainBranch: localMainBranch,
    baseline:
      branch !== localMainBranch
        ? await mergeBaseAgainstTarget(o, localMainBranch, policy, ctx)
        : await mainBranchBaseline(o, branch, policy, ctx),
  };
}

/** A warning when the main branch the server names is not the one the CI reports. */
function warnMainBranchMismatch(
  o: ResolveScmOptions,
  projectKey: string,
  mainBranch: string,
): void {
  const ciMain = o.settings.ci.mainBranch;
  if (ciMain === null || ciMain === mainBranch) return;
  const safeMain = clean(mainBranch);
  const safeCiMain = clean(ciMain);
  o.log.warn(
    `project ${projectKey} main branch on server is "${safeMain}", while CI reports "${safeCiMain}"; using "${safeMain}"`,
  );
}

/**
 * Branch scan baseline and effective main branch: when `scm.mainBranch` is unset and a server
 * client is configured with `project.key`, ask the server first (without `branch`) so the server's
 * configured main branch wins over `localMainBranch`.
 */
async function resolveBranchScan(
  o: ResolveScmOptions,
  refs: { branch: string; localMainBranch: string },
  policy: FetchPolicy,
  ctx: BaselineContext,
): Promise<{ mainBranch: string; baseline: Baseline }> {
  const { branch, localMainBranch } = refs;
  const projectKey = o.settings.config.project.key;
  const client = o.baselineClient;
  if (
    o.settings.config.scm.mainBranch !== null ||
    client === null ||
    projectKey === undefined ||
    projectKey === ''
  ) {
    return localBranchScan(o, refs, policy, ctx);
  }
  // Ruling U8: the version this scan reports, for a `previous_version` new-code definition.
  const version = normalizedVersion(o.settings);
  const ensureProject = o.ensureProject;
  const answer = await withAutoCreate(
    () =>
      client.fetchBaseline({
        projectKey,
        ...(version === undefined ? {} : { version }),
      }),
    ensureProject ? () => ensureProject(localMainBranch) : undefined,
  );
  if (answer === 'unsupported' && branch === localMainBranch) {
    return { mainBranch: localMainBranch, baseline: unavailableEndpointBaseline(o.warnings) };
  }
  if (answer === 'unsupported') return localBranchScan(o, refs, policy, ctx);
  if (answer === 'branch_required') {
    o.log.debug('the server requires branch on new-code-baseline; using local main branch');
    return localBranchScan(o, refs, policy, ctx);
  }
  const serverMain = answer.mainBranchName === '' ? undefined : answer.mainBranchName;
  const mainBranch = serverMain ?? localMainBranch;
  if (serverMain !== undefined) warnMainBranchMismatch(o, projectKey, mainBranch);
  if (branch === mainBranch) {
    addBaselineWarnings(o.warnings, answer.warnings);
    return {
      mainBranch,
      baseline: await serverBaselineCommit(o.git, answer.revision, policy, ctx),
    };
  }
  return {
    mainBranch,
    baseline: await mergeBaseAgainstTarget(o, mainBranch, policy, ctx),
  };
}

/**
 * The new-code baseline: none for a tag scan or a detached HEAD; the merge base with the target
 * of a merge request, or with the reference (else main) branch of another branch; the server's
 * on the main branch.
 */
async function chooseBaseline(
  o: ResolveScmOptions,
  refs: ScanRefs,
  policy: FetchPolicy,
  ctx: BaselineContext,
): Promise<{ mainBranch: string; baseline: Baseline }> {
  const { git, warnings } = o;
  const { tag, mergeRequest, branch, localMainBranch } = refs;
  if (tag !== null) {
    return {
      mainBranch: localMainBranch,
      baseline: { revision: null, kind: 'none', status: 'unavailable' },
    };
  }
  if (mergeRequest !== null) {
    return {
      mainBranch: localMainBranch,
      baseline: await mergeBaseBaseline(git, mergeRequest.targetBranch, policy, ctx),
    };
  }
  if (branch === null) {
    warnings.add(
      'BASELINE_DETACHED_HEAD',
      'HEAD is detached and no --branch was given; new code is unavailable',
    );
    return {
      mainBranch: localMainBranch,
      baseline: { revision: null, kind: 'none', status: 'unavailable' },
    };
  }
  return resolveBranchScan(o, { branch, localMainBranch }, policy, ctx);
}

/** `scm.gitlab` (scm.md §3): only in GitLab CI, and only with at least one well-formed value. */
function gitlabContext(ci: CiInfo): { gitlab?: NonNullable<CiInfo['gitlab']> } {
  return ci.gitlab === null || Object.keys(ci.gitlab).length === 0 ? {} : { gitlab: ci.gitlab };
}

export async function resolveScm(o: ResolveScmOptions): Promise<ScmResolution> {
  const { git, settings, flags, warnings, log } = o;
  const headSha = await headCommit(git, settings.root);
  const revision = scanRevision(headSha, settings.ci.revision, warnings);
  // A tag scan (`--tag`, or a CI tag pipeline when --branch/--mr were not given) is a version:
  // no branch, no merge request, no baseline.
  const tag = scanTag(flags, settings.ci);
  const branch =
    tag !== null ? null : (flags.branch ?? settings.ci.branch ?? (await currentBranch(git)));
  const localMainBranch =
    settings.config.scm.mainBranch ?? settings.ci.mainBranch ?? (await originHead(git)) ?? 'main';
  const mr = scanMergeRequest(tag, flags, settings.ci);
  // Field by field: what CI says of the merge request beyond these (its title and description,
  // for the AI review's snapshot) never reaches the report.
  const mergeRequest =
    mr === null
      ? null
      : { id: mr.id, targetBranch: mr.targetBranch, sourceBranch: branch ?? 'HEAD' };
  const policy = fetchPolicy(settings, o.deepenSteps);
  const ctx: BaselineContext = { log, warnings };
  const { mainBranch, baseline } = await chooseBaseline(
    o,
    { tag, mergeRequest, branch, localMainBranch },
    policy,
    ctx,
  );

  const diff =
    baseline.status === 'ok' && baseline.revision !== null
      ? await diffAgainst(git, baseline.revision)
      : null;
  return {
    scm: {
      provider: settings.ci.provider,
      revision,
      branch,
      tag,
      mainBranch,
      mergeRequest,
      baseline,
      renames: diff?.renames ?? [],
      ...gitlabContext(settings.ci),
      // github.md §3: only in GitHub Actions, and only with at least one well-formed value.
      ...githubContext(settings.ci, mergeRequest !== null, headSha),
      // The Azure Pipelines ids, and whether HEAD is the pull request's head.
      ...azureContext(settings.ci, mergeRequest !== null, headSha),
      // Forgejo Actions: the run id, and whether HEAD is the pull request's head.
      ...forgejoContext(settings.ci, mergeRequest !== null, headSha),
    },
    newLines: (p) => diff?.newLines(p),
  };
}

/**
 * `scm.github`: the CI ids, plus `checkout` for a pull request whose head the event names
 * (`head` when HEAD is that commit, `other` for GitHub's merge commit or anything else).
 */
function githubContext(
  ci: CiInfo,
  isPullRequest: boolean,
  headSha: string,
): { github?: NonNullable<Report['scm']['github']> } {
  if (ci.provider !== 'github' || ci.github === null) return {}; // provider-guard: scm.github exists only for GitHub Actions
  const github: NonNullable<Report['scm']['github']> = {
    ...ci.github,
    ...(isPullRequest && ci.pullRequestHead !== null
      ? { checkout: ci.pullRequestHead === headSha ? ('head' as const) : ('other' as const) }
      : {}),
  };
  return Object.keys(github).length === 0 ? {} : { github };
}

/**
 * `scm.forgejo`: the run id, plus `checkout` for a pull request whose head the event names (`head`
 * when HEAD is that commit, `other` for Forgejo's merge commit or anything else).
 */
function forgejoContext(
  ci: CiInfo,
  isPullRequest: boolean,
  headSha: string,
): { forgejo?: NonNullable<Report['scm']['forgejo']> } {
  if (ci.provider !== 'forgejo' || ci.forgejo === null) return {}; // provider-guard: scm.forgejo exists only for Forgejo Actions
  const forgejo: NonNullable<Report['scm']['forgejo']> = {
    ...ci.forgejo,
    ...(isPullRequest && ci.pullRequestHead !== null
      ? { checkout: ci.pullRequestHead === headSha ? ('head' as const) : ('other' as const) }
      : {}),
  };
  return Object.keys(forgejo).length === 0 ? {} : { forgejo };
}

/**
 * The head of an Azure pull request build whose `SYSTEM_PULLREQUEST_SOURCECOMMITID` is missing
 * (Azure DevOps Server 2022 may not set it): the second parent of the merge commit Azure checks
 * out. `ci` unchanged when the head is named, the build is not a pull request, or the commit has
 * no second parent in the clone.
 */
export async function azureHead(git: Git, ci: CiInfo): Promise<CiInfo> {
  const mergeCommit = ci.azure?.mergeCommit;
  if (ci.provider !== 'azure' || ci.mergeRequest === null) return ci; // provider-guard: the merge commit is Azure Pipelines' own
  if (ci.pullRequestHead !== null || mergeCommit === undefined) return ci;
  const r = await git(['rev-parse', '--verify', '--quiet', `${mergeCommit}^2^{commit}`]);
  const head = r.stdout.trim();
  if (r.code !== 0 || !REVISION.test(head)) return ci;
  return {
    ...ci,
    revision: head,
    pullRequestHead: head,
    mergeRequest: { ...ci.mergeRequest, headSha: head },
  };
}

/**
 * `scm.azure`: the CI ids, plus `checkout` for a pull request whose head is known (`head` when
 * HEAD is that commit, `other` for Azure's merge commit or anything else).
 */
export function azureContext(
  ci: CiInfo,
  isPullRequest: boolean,
  headSha: string,
): { azure?: NonNullable<Report['scm']['azure']> } {
  if (ci.provider !== 'azure' || ci.azure === null) return {}; // provider-guard: scm.azure exists only for Azure Pipelines
  const { projectId, repositoryId, buildId } = ci.azure; // not mergeCommit: it stays in the CLI
  const azure: NonNullable<Report['scm']['azure']> = {
    ...(projectId === undefined ? {} : { projectId }),
    ...(repositoryId === undefined ? {} : { repositoryId }),
    ...(buildId === undefined ? {} : { buildId }),
    ...(isPullRequest && ci.pullRequestHead !== null
      ? { checkout: ci.pullRequestHead === headSha ? ('head' as const) : ('other' as const) }
      : {}),
  };
  return Object.keys(azure).length === 0 ? {} : { azure };
}
