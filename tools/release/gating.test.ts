import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { PLAIN_HTTP, signImageArgs } from './cosign';
import { PUBLISH_OPTIONS, REKOR_FOR_REAL_RELEASES, REQUIRED_SECRETS } from './publish';
import { compareCodeUnits } from '../../packages/shared/src/rules/dedupe';

interface Step {
  uses?: string;
  shell?: string;
  run?: string;
  env?: Record<string, string>;
  with?: Record<string, unknown>;
}
interface Job {
  if?: string;
  'runs-on'?: string;
  needs?: string | string[];
  environment?: string | { name: string };
  permissions?: Record<string, string>;
  env?: Record<string, string>;
  'timeout-minutes'?: number;
  steps: Step[];
}
interface Workflow {
  on: Record<
    string,
    { inputs?: Record<string, { required?: boolean; type?: string; default?: unknown }> }
  >;
  permissions?: Record<string, string>;
  jobs: Record<string, Job>;
}

const read = (f: string): string => readFileSync(f, 'utf8');
const release = parse(read('.github/workflows/release.yml')) as Workflow;
const WORKFLOWS = readdirSync('.github/workflows').filter((f) => /\.ya?ml$/.test(f));
/** Anything that publishes, logs in to a registry or signs for real. */
const PUBLISHING = new RegExp(
  [
    /docker\s+(login|push)/,
    /helm\s+(push|registry\s+login)/,
    /buildx[^\n]*(--push|type=registry|push=true)/,
    /imagetools\s+create/,
    /cosign\s+(sign|attest|upload|attach|copy)/,
    /gh\s+release/,
    /(npm|pnpm|yarn)\s+publish/,
    /release:publish/,
    /release:extensions/,
    /VsixPublisher(?:\.exe)?\s+publish/,
    /skopeo/,
    /crane\s+(push|copy|cp|tag)/,
    /oras\s+(push|login|attach|cp|copy|tag)/,
  ]
    .map((part) => part.source)
    .join('|'),
);
const PINNED = /^[\w.-]+\/[\w.-]+@[0-9a-f]{40}$/;
/** release.md §11: the exact condition of the publish job, compared as a whole. */
const PUBLISH_IF =
  "github.event_name == 'workflow_dispatch' && inputs.publish && github.ref_type == 'tag' && " +
  "github.ref_name == format('v{0}', inputs.version) && " +
  "inputs.confirm == format('publish v{0}', inputs.version)";
/** Any reference to a secret or to the job token, in any spelling. */
const SECRET_REF = /\bsecrets\s*[.[]|\btoJSON\(\s*secrets\s*\)|\bgithub\.token\b/;
/**
 * The one exception outside the publish step (release.md §11): ci.yml's `review` job uploads the
 * analysis to our own server with a project analysis token, which can only upload reports of that
 * project. Only its `qualor scan --no-wait` step, and only `secrets.QUALOR_TOKEN`.
 */
function isAnalysisUpload(file: string, job: string, step: object & { run?: string }): boolean {
  if (file !== 'ci.yml' || job !== 'review' || step.run !== 'qualor scan --no-wait') return false;
  return !SECRET_REF.test(JSON.stringify(step).replaceAll('${{ secrets.QUALOR_TOKEN }}', ''));
}
/** The only actions a workflow may use: checkout, setup, cache and artifacts; none publishes. */
const ALLOWED_ACTIONS = [
  'actions/checkout',
  'pnpm/action-setup',
  'actions/setup-node',
  'oven-sh/setup-bun',
  'actions/setup-java',
  'actions/setup-dotnet',
  // 0.18: Go for the editor smoke's staticcheck and go vet cases.
  'actions/setup-go',
  'actions/cache',
  'actions/upload-artifact',
  'actions/download-artifact',
  // Plan 9A: PHP for PHPStan in the test, fixtures and cli-binary jobs.
  'shivammathur/setup-php',
];
/** Actions release.yml's publish job may use besides those; none today (publish.ts does it all). */
const PUBLISH_JOB_ACTIONS: string[] = [];
/** Actions release.yml's Windows signing jobs may use besides those: the OIDC sign-in to Azure (D9). */
const SIGN_JOB_ACTIONS = ['azure/login'];
/** azure/login v3.1.0 (global constraints): the only action that gets an OIDC token. */
const AZURE_LOGIN = 'azure/login@a641126d1b8aa4d1fa005f4f92df94a3a4c4c906';
/** The release's signed Windows programs (D9): uploaded once, checked and published as uploaded. */
const SIGNED_PROGRAMS = 'signed-programs';
/** The signed Visual Studio VSIX built in package-vs (Decision 3A). */
const SIGNED_VS = 'signed-vs';
/** sign-windows / package-vs step right after azure/login: the Artifact Signing token into az's cache. */
const WARM_TOKEN =
  'az account get-access-token --resource https://codesigning.azure.net --output none';
/** sign-windows / package-vs last step: removes az's cached token from the runner once signing is done. */
const CLEAR_TOKEN = { if: 'always()', run: 'az account clear' };
/** The extensions job's one publishing step (release.md §11): the version as an env value only. */
const EXTENSIONS_STEP = {
  run: 'pnpm release:extensions --version "$VERSION"',
  env: { VERSION: '${{ inputs.version }}' },
};
/** The extensions-vs job's one publishing step (Decision 3A): runs bash on windows-2025 so "$VERSION" expands cleanly. */
const EXTENSIONS_VS_STEP = {
  shell: 'bash',
  run: 'pnpm release:extensions:vs --version "$VERSION"',
  env: { VERSION: '${{ inputs.version }}' },
};
/**
 * The Azure CLI or its token cache, in any shell spelling: `$(az …)`, `` `az …` ``, `x;az …`,
 * `~/.azure/…` and a moved cache (`AZURE_CONFIG_DIR`). Only sign-windows's WARM_TOKEN step and its
 * one CLEAR_TOKEN step may match: anything else could print the token or put it in the workflow's environment.
 */
const AZURE_CLI = /(?:^|[^\w.-])az\s|(?:^|[^\w-])\.azure(?:[/\\\s]|$)|\bAZURE_CONFIG_DIR\b/m;
/** Every key and string value of a workflow fragment (a step, a job without its steps, …). */
const texts = (v: unknown): string[] => {
  if (typeof v === 'string') return [v];
  if (typeof v !== 'object' || v === null) return [];
  return Object.entries(v).flatMap(([k, x]) => [k, ...texts(x)]);
};
/** Actions that publish, log in or release; refused everywhere but PUBLISH_JOB_ACTIONS. */
const PUBLISHING_ACTION =
  /^(?:docker\/(?:login|build-push|setup-buildx|metadata)-action|softprops\/action-gh-release|ncipollo\/release-action|actions\/(?:create-release|upload-release-asset|github-script)|sigstore\/cosign-installer|goreleaser\/|helm\/chart-releaser-action|JS-DevTools\/npm-publish|pypa\/gh-action-pypi-publish|aws-actions\/amazon-ecr-login|azure\/docker-login|google-github-actions\/)/;
const actionName = (uses: string): string => uses.replace(/@.*$/, '');
const workflowFiles = (): [string, Workflow][] =>
  WORKFLOWS.map((f) => [f, parse(read(`.github/workflows/${f}`)) as Workflow]);
const needsOf = (job: Job | undefined): string[] =>
  job?.needs === undefined ? [] : [job.needs].flat();
const environmentOf = (job: Job): string | undefined =>
  typeof job.environment === 'object' ? job.environment.name : job.environment;
/** Whether a `permissions:` value grants an OIDC token (`write-all` does too). */
const holdsIdToken = (permissions: unknown): boolean =>
  permissions === 'write-all' ||
  (typeof permissions === 'object' && permissions !== null && 'id-token' in permissions);
/** The index of the first step that runs `cmd` exactly or with arguments; -1 when none does. */
const stepAt = (job: Job | undefined, cmd: string): number =>
  (job?.steps ?? []).findIndex((s) => s.run === cmd || (s.run ?? '').startsWith(`${cmd} `));
const usesAt = (job: Job | undefined, action: string): number[] =>
  (job?.steps ?? []).flatMap((s, i) =>
    s.uses !== undefined && actionName(s.uses) === action ? [i] : [],
  );
/** The `path:` lines of an artifact step. */
const artifactPaths = (step: Step | undefined): string[] =>
  String(step?.with?.['path'] ?? '')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l !== '');
/** A step as the tests compare it whole: the action without its pin, a `path:` as its lines. */
function stepShape(step: Step): Record<string, unknown> {
  const { uses, ...rest } = step;
  const shape: Record<string, unknown> =
    uses === undefined ? { ...rest } : { uses: actionName(uses), ...rest };
  if (typeof step.with?.['path'] === 'string') {
    shape['with'] = { ...step.with, path: artifactPaths(step) };
  }
  return shape;
}

describe('the publish gate (release.md §11, §15 item 7)', () => {
  it('starts release.yml only by hand: workflow_dispatch and nothing else', () => {
    expect(Object.keys(release.on)).toEqual(['workflow_dispatch']);
    const inputs = release.on['workflow_dispatch']?.inputs ?? {};
    expect(inputs['version']).toMatchObject({ required: true, type: 'string' });
    expect(inputs['publish']).toMatchObject({ type: 'boolean', default: false });
    expect(inputs['confirm']).toMatchObject({ type: 'string', default: '' });
    expect(release.permissions).toEqual({ contents: 'read' });
  });

  it('publishes only from the gated jobs', () => {
    expect(Object.keys(release.jobs)).toEqual([
      'dry-run-vs',
      'dry-run',
      'sign-windows',
      'package-vs',
      'check-windows',
      'publish',
      'extensions',
      'extensions-vs',
    ]);
    // dry-run-vs: Windows dry run, no environment, no secrets, no OIDC.
    const dvs = release.jobs['dry-run-vs'];
    expect(dvs?.['runs-on']).toBe('windows-2025');
    expect(dvs?.if).toBe('${{ !inputs.publish }}');
    expect(dvs?.environment).toBeUndefined();
    expect(dvs?.permissions).toBeUndefined();
    expect(needsOf(dvs)).toEqual([]);
    // sign-windows: Artifact Signing over OIDC in its own environment (no reviewers, tags v* only).
    const s = release.jobs['sign-windows'];
    expect(s?.['runs-on']).toBe('ubuntu-24.04');
    expect(s?.environment).toBe('windows-signing');
    expect(s?.if?.replace(/\s+/g, ' ').trim()).toBe(PUBLISH_IF);
    expect(s?.permissions).toEqual({ contents: 'read', 'id-token': 'write' });
    expect(needsOf(s)).toEqual([]);
    // package-vs: Windows VSIX build & Artifact Signing over OIDC in windows-signing.
    const pvs = release.jobs['package-vs'];
    expect(pvs?.['runs-on']).toBe('windows-2025');
    expect(pvs?.environment).toBe('windows-signing');
    expect(pvs?.if?.replace(/\s+/g, ' ').trim()).toBe(PUBLISH_IF);
    expect(pvs?.permissions).toEqual({ contents: 'read', 'id-token': 'write' });
    expect(needsOf(pvs)).toEqual(['sign-windows']);
    // check-windows: the signed programs & Visual Studio VSIX on Windows, no environment/secrets.
    const c = release.jobs['check-windows'];
    expect(c?.['runs-on']).toBe('windows-2025');
    expect(needsOf(c)).toEqual(['sign-windows', 'package-vs']);
    expect(c?.if?.replace(/\s+/g, ' ').trim()).toBe(PUBLISH_IF);
    expect(c).not.toHaveProperty('environment');
    expect(c).not.toHaveProperty('permissions');
    const p = release.jobs['publish'];
    expect(p?.environment).toBe('release');
    // One build of the images per run: dry-run (after dry-run-vs) runs only without publish, and
    // publish runs deploy:sources and release:dry-run before release:publish after check-windows.
    expect(needsOf(p)).toEqual(['check-windows']);
    expect(release.jobs['dry-run']?.if).toBe('${{ !inputs.publish }}');
    expect(needsOf(release.jobs['dry-run'])).toEqual(['dry-run-vs']);
    const order = (p?.steps ?? []).map((s) => s.run ?? '');
    const at = (cmd: string): number => order.findIndex((r) => r.startsWith(cmd));
    expect(at('pnpm deploy:sources')).toBeGreaterThan(-1);
    expect(at('pnpm deploy:sources')).toBeLessThan(at('pnpm release:dry-run'));
    expect(at('pnpm release:dry-run')).toBeLessThan(at('pnpm release:publish'));
    // Publish job runs strict release:dry-run without --allow-dry-run-vs-manifest.
    const pubDryRun = order.find((r) => r.startsWith('pnpm release:dry-run')) ?? '';
    expect(pubDryRun).not.toContain('--allow-dry-run-vs-manifest');
    // The whole condition, exactly: nothing added (no "||", no "|| true") and nothing dropped.
    expect(p?.if?.replace(/\s+/g, ' ').trim()).toBe(PUBLISH_IF);
    expect(p?.permissions).toEqual({ contents: 'write' });
    // Only sign-windows, package-vs, extensions and extensions-vs get an OIDC token.
    const tokens: string[] = [];
    for (const [f, wf] of workflowFiles()) {
      if (holdsIdToken(wf.permissions)) tokens.push(`${f}: top level`);
      for (const [name, job] of Object.entries(wf.jobs)) {
        if (holdsIdToken(job.permissions)) tokens.push(`${f}: ${name}`);
      }
    }
    expect(tokens).toEqual([
      'release.yml: sign-windows',
      'release.yml: package-vs',
      'release.yml: extensions',
      'release.yml: extensions-vs',
    ]);
    expect(holdsIdToken('write-all')).toBe(true);
    expect(holdsIdToken({ contents: 'read' })).toBe(false);
    const steps = p?.steps.map((s) => s.run ?? '') ?? [];
    expect(steps.filter((s) => PUBLISHING.test(s))).toEqual(['pnpm release:publish']);
    const publishStep = p?.steps.find((s) => s.run === 'pnpm release:publish');
    expect(Object.keys(publishStep?.env ?? {}).sort(compareCodeUnits)).toEqual(
      ['GH_TOKEN', 'QUALOR_RELEASE_CONFIRM', ...REQUIRED_SECRETS].sort(compareCodeUnits),
    );
    expect(publishStep?.env?.['QUALOR_RELEASE_CONFIRM']).toBe('${{ inputs.confirm }}');
    expect(publishStep?.env?.['GH_TOKEN']).toBe('${{ github.token }}');
    for (const s of REQUIRED_SECRETS) expect(publishStep?.env?.[s]).toBe(`\${{ secrets.${s} }}`);
    // The dry run has no environment and no permission beyond the workflow's read.
    expect(release.jobs['dry-run']?.environment).toBeUndefined();
    expect(release.jobs['dry-run']?.permissions).toBeUndefined();
  });

  it('signs in to Azure only to sign the Windows programs', () => {
    const s = release.jobs['sign-windows'];
    const steps = s?.steps ?? [];
    const logins = usesAt(s, 'azure/login');
    expect(logins).toHaveLength(1);
    const login = steps[logins[0] ?? -1];
    expect(login?.uses).toBe(AZURE_LOGIN);
    expect(read('.github/workflows/release.yml')).toContain(`uses: ${AZURE_LOGIN} # v3.1.0`);
    // The whole job, step by step: nothing may print the token, put it in an environment, cache
    // ~/.azure or run between the login and the signing runs. No step and not the job has an env.
    expect(Object.keys(s ?? {}).sort(compareCodeUnits)).toEqual(
      ['environment', 'if', 'permissions', 'runs-on', 'steps', 'timeout-minutes'].sort(
        compareCodeUnits,
      ),
    );
    expect(steps.map(stepShape)).toEqual([
      { uses: 'actions/checkout', with: { 'fetch-depth': 0, 'persist-credentials': false } },
      { uses: 'pnpm/action-setup' },
      { uses: 'actions/setup-node', with: { 'node-version': 22, cache: 'pnpm' } },
      { uses: 'oven-sh/setup-bun', with: { 'bun-version': '1.3.13' } },
      { run: 'pnpm install --frozen-lockfile' },
      { run: 'pnpm vscode:build' },
      // Variables of the environment windows-signing, not secrets: neither is a credential. No
      // subscription: the app's only role is on the certificate profile, and the Artifact
      // Signing token needs none.
      {
        uses: 'azure/login',
        with: {
          'client-id': '${{ vars.QUALOR_WINDOWS_SIGNING_CLIENT_ID }}',
          'tenant-id': '${{ vars.QUALOR_WINDOWS_SIGNING_TENANT_ID }}',
          'allow-no-subscriptions': true,
        },
      },
      // GitHub's OIDC assertion lives about 5 minutes and az cannot renew it: directly after the
      // login, the Artifact Signing token goes into az's cache (about 60-90 minutes), where
      // azAccessToken() finds it before each jsign run. It prints nothing.
      { run: WARM_TOKEN },
      { run: 'pnpm vscode:package --targets all --sign artifact-signing' },
      { run: 'pnpm release:windows-cli --sign artifact-signing' },
      { run: 'pnpm vs:runtime' },
      {
        uses: 'actions/upload-artifact',
        with: {
          name: SIGNED_PROGRAMS,
          path: [
            '.tmp/vscode/out/*.vsix',
            '.tmp/windows-cli/',
            '.tmp/vs/out/qualor-vs-runtime-*.zip',
            '.tmp/vs/out/runtime-manifest.json',
          ],
          'retention-days': 1,
        },
      },
      // After the signing runs and the upload, even when they failed.
      CLEAR_TOKEN,
    ]);
    // package-vs signs the Visual Studio VSIX on Windows with Artifact Signing over OIDC.
    const pvs = release.jobs['package-vs'];
    const pvsSteps = pvs?.steps ?? [];
    expect(usesAt(pvs, 'azure/login')).toHaveLength(1);
    expect(pvsSteps[usesAt(pvs, 'azure/login')[0] ?? -1]?.uses).toBe(AZURE_LOGIN);
    expect(Object.keys(pvs ?? {}).sort(compareCodeUnits)).toEqual(
      ['environment', 'if', 'needs', 'permissions', 'runs-on', 'steps', 'timeout-minutes'].sort(
        compareCodeUnits,
      ),
    );
    expect(pvsSteps.map(stepShape)).toEqual([
      { uses: 'actions/checkout', with: { 'fetch-depth': 0, 'persist-credentials': false } },
      { uses: 'pnpm/action-setup' },
      { uses: 'actions/setup-node', with: { 'node-version': 22, cache: 'pnpm' } },
      { uses: 'actions/setup-dotnet', with: { 'dotnet-version': '10.0.x' } },
      { run: 'pnpm install --frozen-lockfile' },
      { run: 'pnpm cli:build-node' },
      { uses: 'actions/download-artifact', with: { name: SIGNED_PROGRAMS, path: ['.tmp'] } },
      { run: 'pnpm vs:test' },
      {
        uses: 'azure/login',
        with: {
          'client-id': '${{ vars.QUALOR_WINDOWS_SIGNING_CLIENT_ID }}',
          'tenant-id': '${{ vars.QUALOR_WINDOWS_SIGNING_TENANT_ID }}',
          'allow-no-subscriptions': true,
        },
      },
      { run: WARM_TOKEN },
      { run: 'pnpm vs:package --sign artifact-signing' },
      { run: 'pnpm vs:verify --strict-signing' },
      {
        uses: 'actions/upload-artifact',
        with: {
          name: SIGNED_VS,
          path: ['.tmp/vs/out/qualor-vs-*.vsix'],
          'retention-days': 1,
        },
      },
      CLEAR_TOKEN,
    ]);
    expect(pvs?.['timeout-minutes']).toBeGreaterThan(0);
    expect(pvs?.['timeout-minutes']).toBeLessThanOrEqual(90);
    // The whole job ends within the cached token's life.
    expect(s?.['timeout-minutes']).toBeGreaterThan(0);
    expect(s?.['timeout-minutes']).toBeLessThanOrEqual(90);
    // No secret in either signing job: the OIDC token comes from the environment's federated credential.
    const { steps: all, ...rest } = s ?? { steps: [] };
    expect(SECRET_REF.test(JSON.stringify(rest))).toBe(false);
    for (const step of all) expect(SECRET_REF.test(JSON.stringify(step)), step.run).toBe(false);
    const { steps: pvsAll, ...pvsRest } = pvs ?? { steps: [] };
    expect(SECRET_REF.test(JSON.stringify(pvsRest))).toBe(false);
    for (const step of pvsAll) expect(SECRET_REF.test(JSON.stringify(step)), step.run).toBe(false);
    // azure/login, the Azure CLI and its token cache appear nowhere else, in any workflow: only
    // sign-windows's and package-vs's WARM_TOKEN and CLEAR_TOKEN steps may match AZURE_CLI.
    const elsewhere: string[] = [];
    for (const [f, wf] of workflowFiles()) {
      const { jobs, ...top } = wf;
      if (texts(top).some((t) => AZURE_CLI.test(t))) elsewhere.push(`${f}: top level`);
      for (const [name, job] of Object.entries(jobs)) {
        const signing = f === 'release.yml' && (name === 'sign-windows' || name === 'package-vs');
        if (!signing && usesAt(job, 'azure/login').length > 0) elsewhere.push(`${f}: ${name}`);
        const { steps: jobSteps, ...jobRest } = job;
        if (texts(jobRest).some((t) => AZURE_CLI.test(t))) elsewhere.push(`${f}: ${name}: job`);
        for (const step of jobSteps) {
          const warm = signing && step.run === WARM_TOKEN && Object.keys(step).length === 1;
          const clear = signing && JSON.stringify(step) === JSON.stringify(CLEAR_TOKEN);
          if (!warm && !clear && texts(step).some((t) => AZURE_CLI.test(t))) {
            elsewhere.push(`${f}: ${name}: ${step.run ?? step.uses ?? ''}`);
          }
        }
      }
    }
    expect(elsewhere).toEqual([]);
  });

  it('recognises the Azure CLI and its token cache in any shell spelling', () => {
    for (const sample of [
      WARM_TOKEN,
      'T=$(az account get-access-token -o tsv) >> $GITHUB_ENV',
      'echo "T=$(az account get-access-token --query accessToken -o tsv)" >> "$GITHUB_ENV"',
      'echo `az account get-access-token`',
      'x;az account show',
      'true && az login',
      'line one\naz account get-access-token',
      'cat ~/.azure/msal_token_cache.json',
      'tar cf t.tar .azure/',
      '~/.azure',
      'C:\\Users\\runner\\.azure\\msal_token_cache.json',
      'AZURE_CONFIG_DIR',
    ]) {
      expect(AZURE_CLI.test(sample), sample).toBe(true);
    }
    for (const sample of [
      'baz x',
      'pnpm vscode:package',
      'pnpm vscode:package --targets all --sign artifact-signing',
      'https://codesigning.azure.net',
      'eus.codesigning.azure.net',
      'my-az run',
      'a.az b',
      'azure/login',
    ]) {
      expect(AZURE_CLI.test(sample), sample).toBe(false);
    }
  });

  it('checks the signed programs and Visual Studio VSIX on Windows before anything is published', () => {
    const c = release.jobs['check-windows'];
    const downloads = usesAt(c, 'actions/download-artifact');
    expect(downloads).toHaveLength(2);
    expect(c?.steps[downloads[0] ?? -1]?.with).toEqual({ name: SIGNED_PROGRAMS, path: '.tmp' });
    expect(c?.steps[downloads[1] ?? -1]?.with).toEqual({ name: SIGNED_VS, path: '.tmp/vs/out' });
    // Without --throwaway: every program and the Visual Studio VSIX must carry Artifact Signing's subject and a timestamp.
    const check = 'pnpm vscode:windows-check --vsix-dir .tmp/vscode/out --cli-dir .tmp/windows-cli';
    const vsCheck = 'pnpm vs:verify --strict-signing';
    const checks = (c?.steps ?? []).flatMap((s, i) => (s.run === check ? [i] : []));
    const vsChecks = (c?.steps ?? []).flatMap((s, i) => (s.run === vsCheck ? [i] : []));
    expect(checks).toHaveLength(1);
    expect(vsChecks).toHaveLength(1);
    expect(downloads[1]).toBeLessThan(checks[0] ?? -1);
    expect(downloads[1]).toBeLessThan(vsChecks[0] ?? -1);
    expect(stepAt(c, 'pnpm install')).toBeLessThan(checks[0] ?? -1);
    expect(stepAt(c, 'pnpm install')).toBeLessThan(vsChecks[0] ?? -1);
    // The publish job releases exactly the bytes check-windows checked: the same artifacts, and it
    // builds neither VS Code, Windows CLI, VS runtime, nor VS VSIX itself.
    const p = release.jobs['publish'];
    const publishDownloads = usesAt(p, 'actions/download-artifact');
    expect(publishDownloads).toHaveLength(2);
    expect(p?.steps[publishDownloads[0] ?? -1]?.with).toEqual({
      name: SIGNED_PROGRAMS,
      path: '.tmp',
    });
    expect(p?.steps[publishDownloads[1] ?? -1]?.with).toEqual({
      name: SIGNED_VS,
      path: '.tmp/vs/out',
    });
    expect(publishDownloads[1]).toBeLessThan(stepAt(p, 'pnpm release:dry-run'));
    for (const cmd of [
      'pnpm vscode:build',
      'pnpm vscode:package',
      'pnpm release:windows-cli',
      'pnpm vs:runtime',
      'pnpm vs:package',
    ]) {
      expect(stepAt(p, cmd), cmd).toBe(-1);
    }
    // Only sign-windows uploads signed-programs; only package-vs uploads signed-vs; package-vs, check-windows and publish download signed-programs; check-windows and publish download signed-vs.
    const uploads: string[] = [];
    const downloadsOf: string[] = [];
    const vsUploads: string[] = [];
    const vsDownloads: string[] = [];
    for (const [name, job] of Object.entries(release.jobs)) {
      for (const step of job.steps) {
        const artifact = step.with?.['name'];
        const action = actionName(step.uses ?? '');
        if (artifact === SIGNED_PROGRAMS) {
          if (action === 'actions/upload-artifact') uploads.push(name);
          else if (action === 'actions/download-artifact') downloadsOf.push(name);
          else uploads.push(`${name}: ${step.uses ?? step.run ?? ''}`);
        } else if (artifact === SIGNED_VS) {
          if (action === 'actions/upload-artifact') vsUploads.push(name);
          else if (action === 'actions/download-artifact') vsDownloads.push(name);
          else vsUploads.push(`${name}: ${step.uses ?? step.run ?? ''}`);
        }
      }
    }
    expect(uploads).toEqual(['sign-windows']);
    expect(downloadsOf).toEqual(['package-vs', 'check-windows', 'publish']);
    expect(vsUploads).toEqual(['package-vs']);
    expect(vsDownloads).toEqual(['check-windows', 'publish']);
  });

  it('publishes the extensions to the Marketplace and Open VSX after publish, over OIDC, with no secret', () => {
    const e = release.jobs['extensions'];
    // The whole job, key by key and step by step: nothing else runs while it holds an OIDC token.
    expect(Object.keys(e ?? {}).sort(compareCodeUnits)).toEqual(
      ['environment', 'if', 'needs', 'permissions', 'runs-on', 'steps', 'timeout-minutes'].sort(
        compareCodeUnits,
      ),
    );
    // Only after publish made the GitHub release public, from which it downloads the files.
    expect(needsOf(e)).toEqual(['publish']);
    expect(e?.if?.replace(/\s+/g, ' ').trim()).toBe(PUBLISH_IF);
    // The trusted publishers of the Marketplace and Open VSX may name this environment (no
    // reviewers, tags v* only).
    expect(e?.environment).toBe('marketplace');
    expect(e?.['runs-on']).toBe('ubuntu-24.04');
    // Three uploads to two registries, and tfx waiting for the Marketplace's validation.
    expect(e?.['timeout-minutes']).toBe(45);
    expect(e?.permissions).toEqual({ contents: 'read', 'id-token': 'write' });
    expect((e?.steps ?? []).map(stepShape)).toEqual([
      { uses: 'actions/checkout', with: { 'fetch-depth': 0, 'persist-credentials': false } },
      { uses: 'pnpm/action-setup' },
      { uses: 'actions/setup-node', with: { 'node-version': 22, cache: 'pnpm' } },
      { run: 'pnpm install --frozen-lockfile' },
      EXTENSIONS_STEP,
    ]);
    // The same pinned actions as the publish job.
    const publishPins = (release.jobs['publish']?.steps ?? []).map((s) => s.uses);
    for (const s of e?.steps ?? []) {
      if (s.uses !== undefined) expect(publishPins, s.uses).toContain(s.uses);
    }
    // No secret and no job token anywhere in the job: the OIDC token is its only credential.
    expect(SECRET_REF.test(JSON.stringify(e))).toBe(false);
    const runs = (e?.steps ?? []).map((s) => s.run ?? '');
    expect(runs.filter((r) => PUBLISHING.test(r))).toEqual([EXTENSIONS_STEP.run]);
    // No other job of any workflow runs release:extensions.
    const elsewhere: string[] = [];
    for (const [f, wf] of workflowFiles()) {
      for (const [name, job] of Object.entries(wf.jobs)) {
        if (f === 'release.yml' && name === 'extensions') continue;
        if (job.steps.some((s) => /\brelease:extensions(?!:vs)\b/.test(JSON.stringify(s)))) {
          elsewhere.push(`${f}: ${name}`);
        }
      }
    }
    expect(elsewhere).toEqual([]);
    // The script checks the gate before it asks a registry, downloads or runs anything.
    const scripts = (JSON.parse(read('package.json')) as { scripts: Record<string, string> })
      .scripts;
    expect(scripts['release:extensions']).toBe('tsx tools/release/extensions.ts');
    const source = read('tools/release/extensions.ts');
    const body = source.slice(source.indexOf('export async function releaseExtensions('));
    const gate = body.indexOf('extensionsGateProblems(');
    expect(gate).toBeGreaterThan(-1);
    for (const call of [
      'marketplaceVscodePlan(',
      'openVsxPlan(',
      'azurePlan(',
      'verifiedOrRefused(',
      'publishVscode(',
      'publishOpenVsx(',
      'publishAzure(',
    ]) {
      expect(body.indexOf(call), call).toBeGreaterThan(gate);
    }
    // Every file is verified before the first publish.
    expect(body.indexOf('verifiedOrRefused(')).toBeLessThan(body.indexOf('publishVscode('));
  });

  it('publishes the Visual Studio extension in extensions-vs on windows-2025 over OIDC after cosign verification, with zero PAT or secrets', () => {
    const evs = release.jobs['extensions-vs'];
    expect(Object.keys(evs ?? {}).sort(compareCodeUnits)).toEqual(
      ['environment', 'if', 'needs', 'permissions', 'runs-on', 'steps', 'timeout-minutes'].sort(
        compareCodeUnits,
      ),
    );
    expect(needsOf(evs)).toEqual(['publish']);
    expect(evs?.if?.replace(/\s+/g, ' ').trim()).toBe(PUBLISH_IF);
    expect(evs?.environment).toBe('marketplace');
    expect(evs?.['runs-on']).toBe('windows-2025');
    expect(evs?.permissions).toEqual({ contents: 'read', 'id-token': 'write' });
    expect((evs?.steps ?? []).map(stepShape)).toEqual([
      { uses: 'actions/checkout', with: { 'fetch-depth': 0, 'persist-credentials': false } },
      { uses: 'pnpm/action-setup' },
      { uses: 'actions/setup-node', with: { 'node-version': 22, cache: 'pnpm' } },
      { run: 'pnpm install --frozen-lockfile' },
      EXTENSIONS_VS_STEP,
    ]);
    expect(SECRET_REF.test(JSON.stringify(evs))).toBe(false);
    const runs = (evs?.steps ?? []).map((s) => s.run ?? '');
    expect(runs.filter((r) => PUBLISHING.test(r))).toEqual([EXTENSIONS_VS_STEP.run]);
    const elsewhere: string[] = [];
    for (const [f, wf] of workflowFiles()) {
      for (const [name, job] of Object.entries(wf.jobs)) {
        if (f === 'release.yml' && name === 'extensions-vs') continue;
        if (job.steps.some((s) => JSON.stringify(s).includes('release:extensions:vs'))) {
          elsewhere.push(`${f}: ${name}`);
        }
      }
    }
    expect(elsewhere).toEqual([]);
    // No windows-2025 step may expand POSIX $VAR without shell: bash (pwsh treats "$VERSION" as empty).
    for (const [jobName, job] of Object.entries(release.jobs)) {
      if (job['runs-on'] !== 'windows-2025') continue;
      for (const step of job.steps) {
        if (!step.run) continue;
        if (/\$[A-Za-z_][A-Za-z0-9_]*/.test(step.run) && step.shell !== 'bash') {
          expect(step.shell, `${jobName}: ${step.run}`).toBe('bash');
        }
      }
    }
    const scripts = (JSON.parse(read('package.json')) as { scripts: Record<string, string> })
      .scripts;
    expect(scripts['release:extensions:vs']).toBe('tsx tools/vs/publish.ts');
    const source = read('tools/vs/publish.ts');
    const body = source.slice(source.indexOf('export async function publishVsExtension('));
    const gate = body.indexOf('vsPublishGateProblems(');
    expect(gate).toBeGreaterThan(-1);
    expect(body.indexOf('verifyCosignAndVsix(')).toBeGreaterThan(gate);
    expect(body.indexOf('invokeVsixPublisher(')).toBeGreaterThan(
      body.indexOf('verifyCosignAndVsix('),
    );
    expect(source).not.toContain('personalAccessToken');
  });

  it('builds the VS Code VSIX files, Windows CLI, and Visual Studio runtime before the dry run, and checks VS on Windows in dry-run-vs', () => {
    const dvs = release.jobs['dry-run-vs'];
    const dvsRuns = (dvs?.steps ?? []).map((s) => s.run ?? '');
    expect(dvsRuns).toContain('pnpm cli:build-node');
    expect(dvsRuns).toContain('pnpm vs:test');
    expect(dvsRuns).toContain('pnpm vs:package --sign throwaway --dry-run-manifest');
    expect(dvsRuns).toContain(
      'pnpm vs:verify --throwaway .tmp/vs/out/throwaway-signing.cer --allow-no-runtime-zip',
    );
    expect(dvs?.steps.filter((s) => (s.run ?? '').includes('artifact-signing'))).toEqual([]);
    expect(usesAt(dvs, 'azure/login')).toEqual([]);

    const d = release.jobs['dry-run'];
    const steps = d?.steps ?? [];
    const containerd = steps.findIndex((s) => (s.run ?? '').includes('containerd-snapshotter'));
    expect(containerd).toBeGreaterThan(-1);
    const at = (cmd: string): number => steps.findIndex((s) => s.run === cmd);
    const build = at('pnpm vscode:build');
    const pack = at('pnpm vscode:package --targets all');
    const cli = at('pnpm release:windows-cli');
    const vsRuntime = at('pnpm vs:runtime');
    const dry = stepAt(d, 'pnpm release:dry-run');
    expect(containerd).toBeLessThan(build);
    expect(build).toBeLessThan(pack);
    expect(pack).toBeLessThan(vsRuntime);
    expect(vsRuntime).toBeLessThan(dry);
    expect(containerd).toBeLessThan(cli);
    expect(cli).toBeLessThan(dry);
    // A throwaway certificate: the dry run signs nothing for real and needs no Azure sign-in.
    for (const i of [build, pack, cli, vsRuntime])
      expect(steps[i]?.env, steps[i]?.run).toBeUndefined();
    expect(steps.filter((s) => (s.run ?? '').includes('--sign'))).toEqual([]);
    expect(usesAt(d, 'azure/login')).toEqual([]);
  });

  it('builds the Azure DevOps extension in the dry-run and publish jobs, before the dry run that checks it (Azure sub-plan 9)', () => {
    for (const name of ['dry-run', 'publish']) {
      const job = release.jobs[name] ?? { steps: [] };
      const runs = job.steps.map((s) => s.run ?? '');
      const at = (cmd: string): number =>
        runs.findIndex((r) => r === cmd || r.startsWith(`${cmd} `));
      // Once per job: the dry run adds that VSIX to the release, the publish job uploads it.
      expect(
        runs.filter((r) => r === 'pnpm extension:package'),
        name,
      ).toHaveLength(1);
      expect(at('pnpm install'), name).toBeLessThan(at('pnpm extension:package'));
      expect(at('pnpm extension:package'), name).toBeLessThan(at('pnpm release:dry-run'));
      expect(job.steps.find((s) => s.run === 'pnpm extension:package')?.env, name).toBeUndefined();
    }
    const p = release.jobs['publish']?.steps.map((s) => s.run ?? '') ?? [];
    expect(p.indexOf('pnpm extension:package')).toBeLessThan(p.indexOf('pnpm release:publish'));
    // The script packs with tfx and publishes nothing: the extensions job publishes the VSIX from
    // the GitHub release (release:extensions).
    const scripts = (JSON.parse(read('package.json')) as { scripts: Record<string, string> })
      .scripts;
    expect(scripts['extension:package']).toBe(
      'pnpm --filter @qualor/azure-devops-extension build && pnpm --filter @qualor/azure-devops-extension package',
    );
    expect(read('integrations/azure-devops/extension/scripts/package.ts')).toMatch(
      /'extension',\s*'create'/,
    );
  });

  it('runs each release.yml job on its designated OS runner', () => {
    const windowsJobs = new Set(['dry-run-vs', 'package-vs', 'check-windows', 'extensions-vs']);
    for (const [name, job] of Object.entries(release.jobs)) {
      expect(job['runs-on'], name).toBe(windowsJobs.has(name) ? 'windows-2025' : 'ubuntu-24.04');
    }
  });

  it('checks out every tag, so releasedVersions() sees the released versions', () => {
    for (const [name, job] of Object.entries(release.jobs)) {
      const checkout = job.steps.find((s) => s.uses?.startsWith('actions/checkout@'));
      expect(checkout?.with?.['fetch-depth'], name).toBe(0);
    }
  });

  it('references secrets and the job token only in the publish step, in any spelling', () => {
    const found: string[] = [];
    for (const [f, wf] of workflowFiles()) {
      const { jobs, ...top } = wf;
      if (SECRET_REF.test(JSON.stringify(top))) found.push(`${f}: top level`);
      for (const [name, job] of Object.entries(jobs)) {
        const { steps, ...rest } = job;
        if (SECRET_REF.test(JSON.stringify(rest))) found.push(`${f}: ${name}`);
        for (const s of steps) {
          const allowed =
            (f === 'release.yml' && name === 'publish' && s.run === 'pnpm release:publish') ||
            isAnalysisUpload(f, name, s);
          if (!allowed && SECRET_REF.test(JSON.stringify(s))) {
            found.push(`${f}: ${name}: ${s.run ?? s.uses ?? ''}`);
          }
        }
      }
    }
    expect(found).toEqual([]);
    for (const sample of [
      '${{ secrets.X }}',
      "${{ secrets['X'] }}",
      '${{ secrets [ "X" ] }}',
      '${{ toJSON(secrets) }}',
      '${{ github.token }}',
    ]) {
      expect(SECRET_REF.test(sample), sample).toBe(true);
    }
    expect(SECRET_REF.test('the compose stack with secrets generated for this run')).toBe(false);
  });

  it('lets the review upload hold only the analysis token, in that one step', () => {
    const upload = {
      run: 'qualor scan --no-wait',
      env: { QUALOR_URL: '${{ vars.QUALOR_URL }}', QUALOR_TOKEN: '${{ secrets.QUALOR_TOKEN }}' },
    };
    expect(isAnalysisUpload('ci.yml', 'review', upload)).toBe(true);
    // Another secret beside it, the job token, another step, job or file: refused.
    const withMore = { ...upload, env: { ...upload.env, X: '${{ secrets.OTHER }}' } };
    expect(isAnalysisUpload('ci.yml', 'review', withMore)).toBe(false);
    const withToken = { ...upload, env: { ...upload.env, T: '${{ github.token }}' } };
    expect(isAnalysisUpload('ci.yml', 'review', withToken)).toBe(false);
    expect(isAnalysisUpload('ci.yml', 'review', { ...upload, run: 'qualor scan' })).toBe(false);
    expect(isAnalysisUpload('ci.yml', 'dogfood', upload)).toBe(false);
    expect(isAnalysisUpload('nightly.yml', 'review', upload)).toBe(false);
  });

  it('never interpolates an expression into a script, nor into a github-script script', () => {
    const stepScripts = (s: Step): string[] => {
      const script = typeof s.with?.['script'] === 'string' ? s.with['script'] : '';
      return [s.run ?? '', script].filter((t) => t.includes('${{'));
    };
    const scriptProblems = (wf: Workflow): string[] =>
      Object.values(wf.jobs).flatMap((job) => job.steps.flatMap(stepScripts));
    for (const [f, wf] of workflowFiles()) expect(scriptProblems(wf), f).toEqual([]);
    // The check reaches actions/github-script's `script:` input.
    const sample = {
      on: {},
      jobs: {
        j: {
          steps: [
            {
              uses: 'actions/github-script@0000000000000000000000000000000000000000',
              with: { script: 'core.info("${{ github.event.issue.title }}")' },
            },
          ],
        },
      },
    } as unknown as Workflow;
    expect(scriptProblems(sample)).toHaveLength(1);
  });

  it('checks out without persisting the job token, in every workflow', () => {
    for (const [f, wf] of workflowFiles()) {
      for (const [name, job] of Object.entries(wf.jobs)) {
        for (const s of job.steps.filter((x) => x.uses?.startsWith('actions/checkout@'))) {
          expect(s.with?.['persist-credentials'], `${f}: ${name}`).toBe(false);
        }
      }
    }
    expect(read('.github/workflows/ci.yml')).toContain('persist-credentials: false');
  });

  it('uses only non-publishing actions; a publishing action is refused', () => {
    const found: string[] = [];
    for (const [f, wf] of workflowFiles()) {
      for (const [name, job] of Object.entries(wf.jobs)) {
        const allowed = [
          ...ALLOWED_ACTIONS,
          ...(f === 'release.yml' && name === 'publish' ? PUBLISH_JOB_ACTIONS : []),
          ...(f === 'release.yml' && (name === 'sign-windows' || name === 'package-vs')
            ? SIGN_JOB_ACTIONS
            : []),
        ];
        for (const s of job.steps) {
          if (s.uses !== undefined && !allowed.includes(actionName(s.uses))) {
            found.push(`${f}: ${name}: ${s.uses}`);
          }
        }
      }
    }
    expect(found).toEqual([]);
    for (const a of ALLOWED_ACTIONS) expect(a).not.toMatch(PUBLISHING_ACTION);
    for (const a of [
      'docker/login-action',
      'docker/build-push-action',
      'softprops/action-gh-release',
      'ncipollo/release-action',
      'actions/create-release',
      'actions/upload-release-asset',
      'sigstore/cosign-installer',
      'goreleaser/goreleaser-action',
      'JS-DevTools/npm-publish',
    ]) {
      expect(a, a).toMatch(PUBLISHING_ACTION);
      expect(ALLOWED_ACTIONS, a).not.toContain(a);
    }
    for (const a of PUBLISH_JOB_ACTIONS) expect(a).not.toMatch(PUBLISHING_ACTION);
    for (const a of SIGN_JOB_ACTIONS) expect(a).not.toMatch(PUBLISHING_ACTION);
  });

  it('gives "release" to publish, "windows-signing" to sign-windows and package-vs, "marketplace" to extensions and extensions-vs, and no other environment', () => {
    const found: string[] = [];
    for (const [f, wf] of workflowFiles()) {
      for (const [name, job] of Object.entries(wf.jobs)) {
        if (job.environment !== undefined) found.push(`${f}: ${name}: ${environmentOf(job)}`);
      }
    }
    expect(found).toEqual([
      'release.yml: sign-windows: windows-signing',
      'release.yml: package-vs: windows-signing',
      'release.yml: publish: release',
      'release.yml: extensions: marketplace',
      'release.yml: extensions-vs: marketplace',
    ]);
  });

  it('publishes nowhere else: no other workflow, no other release.yml job, no GitLab job', () => {
    for (const f of WORKFLOWS.filter((w) => w !== 'release.yml')) {
      expect(read(`.github/workflows/${f}`), f).not.toMatch(PUBLISHING);
    }
    for (const name of ['dry-run-vs', 'dry-run', 'sign-windows', 'package-vs', 'check-windows']) {
      const steps = release.jobs[name]?.steps ?? [];
      expect(steps.length, name).toBeGreaterThan(0);
      for (const s of steps) expect(s.run ?? '', name).not.toMatch(PUBLISHING);
    }
    expect(read('.gitlab-ci.yml')).not.toMatch(PUBLISHING);
  });

  it('pins every action of every workflow to a commit SHA', () => {
    for (const f of WORKFLOWS) {
      const wf = parse(read(`.github/workflows/${f}`)) as Workflow;
      for (const job of Object.values(wf.jobs)) {
        for (const s of job.steps) {
          if (s.uses !== undefined) expect(s.uses, `${f}: ${s.uses}`).toMatch(PINNED);
        }
      }
    }
  });

  it('tracks no private key, and keeps .tmp/ out of git', () => {
    const files = spawnSync('git', ['ls-files'], { encoding: 'utf8' }).stdout.split('\n');
    expect(files.filter((f) => /(^|\/)cosign\.key$|\.key$/.test(f))).toEqual([]);
    const marker = (kind: string) => ['ENCRYPTED', kind, 'PRIVATE', 'KEY'].join(' ');
    const grep = spawnSync(
      'git',
      ['grep', '-l', '-e', marker('SIGSTORE'), '-e', marker('COSIGN'), '--', '.', ':!docs'],
      { encoding: 'utf8' },
    );
    expect(grep.stdout.trim()).toBe('');
    expect(read('.gitignore').split(/\r?\n/)).toContain('.tmp/');
  });

  it('has release:publish go through the gate first', () => {
    const scripts = (JSON.parse(read('package.json')) as { scripts: Record<string, string> })
      .scripts;
    expect(scripts['release:publish']).toBe('tsx tools/release/publish.ts');
    const source = read('tools/release/publish.ts');
    const body = source.slice(source.indexOf('export async function publish('));
    expect(body.indexOf('publishGateProblems(')).toBeGreaterThan(-1);
    expect(body.indexOf('publishGateProblems(')).toBeLessThan(body.indexOf('exec('));
    expect(body.indexOf('publishGateProblems(')).toBeLessThan(body.indexOf('releasedVersions('));
  });
});

/**
 * Ruling R-REGOPTS: the registry options have no defaults, and the only modules that push, log in
 * to a registry or upload a signature are registry.ts (the dry run's loopback registry) and
 * publish.ts (the gated release).
 */
describe('registry options and uploads (ruling R-REGOPTS)', () => {
  it('has no default registry options: every call site says offline and plainHttp', () => {
    const cosign = read('tools/release/cosign.ts');
    expect(cosign).toMatch(/^\s+offline: boolean;$/m);
    expect(cosign).toMatch(/^\s+plainHttp: boolean;$/m);
    expect(cosign).not.toMatch(/RegistryOptions\s*=/);
    expect(cosign).not.toMatch(/offline\?|plainHttp\?|=== false|!== false/);
    const ref = `qualor/server@sha256:${'a'.repeat(64)}`;
    // @ts-expect-error R-REGOPTS: the options are required.
    expect(() => signImageArgs('/k', ref)).toThrow();
    // @ts-expect-error R-REGOPTS: plainHttp is required too.
    expect(signImageArgs('/k', ref, { offline: true })).toBeDefined();
  });

  it('never gives release:publish a plain-HTTP or insecure-registry flag', () => {
    expect(PUBLISH_OPTIONS).toEqual({ offline: !REKOR_FOR_REAL_RELEASES, plainHttp: false });
    const args = signImageArgs('/k', `qualor/server@sha256:${'a'.repeat(64)}`, PUBLISH_OPTIONS);
    for (const flag of PLAIN_HTTP) expect(args).not.toContain(flag);
    const source = read('tools/release/publish.ts');
    for (const bad of [
      'PLAIN_HTTP',
      'DRY_RUN_OPTIONS',
      'plainHttp: true',
      '--plain-http',
      '--allow-insecure-registry',
      '--allow-http-registry',
      'insecure',
    ]) {
      expect(source, bad).not.toContain(bad);
    }
  });

  it('keeps Rekor off for real releases until that is decided', () => {
    expect(REKOR_FOR_REAL_RELEASES).toBe(false);
    expect(PUBLISH_OPTIONS.offline).toBe(true);
  });

  /** Every way a tracked file could push, log in or upload (shell text and argv arrays). */
  /** A quote of any kind: a template literal can hold an argument too. */
  const Q = '[`\'"]';
  type UploadRule = [string, RegExp, ((file: string, text: string) => boolean)?];
  /**
   * Files where `{ offline: ... }` can control Cosign's Rekor transparency-log upload:
   * anything under `tools/release/` or any file referencing Cosign signing helpers / options.
   */
  const COSIGN_REF =
    /\b(?:signBlobArgs|signImageArgs|attestArgs|verifyImageArgs|verifyAttestationArgs|RegistryOptions|REKOR_FOR_REAL_RELEASES)\b|\/release\/cosign\b/;
  const isRekorScope = (file: string, text: string): boolean =>
    file.startsWith('tools/release/') || COSIGN_REF.test(text);
  const matchesUpload = ([, pattern, appliesTo]: UploadRule, file: string, text: string): boolean =>
    (!appliesTo || appliesTo(file, text)) && pattern.test(text);
  const UPLOADS: UploadRule[] = [
    ['docker push', /\bdocker\s+(?:image\s+)?push\b/],
    ['docker login', /\bdocker\s+login\b/],
    ['helm push', /\bhelm\s+push\b/],
    ['helm registry login', /\bhelm\s+registry\s+login\b/],
    ['buildx --push', /--push(?![\w-])/],
    ['buildx registry output', /\btype=registry\b|\bpush=true\b/],
    ['imagetools create', /\bimagetools\b/],
    ['gh release', /\bgh\s+release\b/],
    ['npm publish', /\b(?:npm|pnpm|yarn)\s+(?:--?[\w-]+(?:[ =][^\s-]\S*)?\s+)*publish\b/],
    ['skopeo', /\bskopeo\b/],
    ['crane', /\bcrane\s+(?:push|copy|cp|tag|append|mutate|delete|auth|rebase|flatten|index)\b/],
    ['oras', /\boras\s+(?:push|login|attach|cp|copy|tag|manifest|blob|repo)\b/],
    ['cosign upload', /\bcosign\s+(?:sign|attest|upload|attach|copy)\b(?!-)/],
    // The Visual Studio Marketplace and Open VSX (release.md §11): only release:extensions
    // (extensions.ts) publishes, from the GitHub release; everywhere else tfx and vsce only pack,
    // and ovsx runs nowhere else. Sharing, installing, unpublishing, logging in and creating a
    // namespace: nowhere.
    [
      'tfx extension publish',
      new RegExp(`\\btfx\\s+extension\\s+publish\\b|${Q}extension${Q},\\s*${Q}publish${Q}`),
    ],
    [
      'tfx extension share, install or unpublish',
      new RegExp(
        `\\btfx\\s+extension\\s+(?:share|unshare|install|unpublish)\\b|${Q}extension${Q},\\s*${Q}(?:share|unshare|install|unpublish)${Q}`,
      ),
    ],
    ['vsce publish', new RegExp(`\\bvsce\\s+publish\\b|${Q}vsce${Q},\\s*\\[\\s*${Q}publish${Q}`)],
    [
      'vsce unpublish or login',
      new RegExp(
        `\\bvsce\\s+(?:unpublish|login|logout|delete-publisher)\\b|${Q}vsce${Q},\\s*\\[\\s*${Q}(?:unpublish|login|logout|delete-publisher)${Q}`,
      ),
    ],
    ['ovsx publish', new RegExp(`\\bovsx\\s+publish\\b|${Q}ovsx${Q},\\s*\\[\\s*${Q}publish${Q}`)],
    [
      'ovsx unpublish, login or create-namespace',
      new RegExp(
        `\\bovsx\\s+(?:unpublish|login|logout|create-namespace|verify-pat)\\b|${Q}ovsx${Q},\\s*\\[\\s*${Q}(?:unpublish|login|logout|create-namespace|verify-pat)${Q}`,
      ),
    ],
    [
      'VsixPublisher publish',
      new RegExp(`\\bVsixPublisher(?:\\.exe)?\\s+publish\\b|vsixPublisherArgs\\(`),
    ],
    [
      'VsixPublisher delete or PAT',
      new RegExp(
        `\\bVsixPublisher(?:\\.exe)?\\s+(?:deletePublisher|deleteExtension)\\b|-personalAccessToken\\b`,
      ),
    ],
    // A publish argv after a resolved tool path: [vsce, 'publish', …], [ovsx, 'publish', …].
    ['a publish argv', /\[\s*[\w.]+,\s*[`'"](?:publish|unpublish|login)[`'"]/],
    [
      'a push or login argv',
      new RegExp(
        `${Q}(?:docker|helm)${Q},\\s*\\[\\s*(?:${Q}(?:image|registry)${Q},\\s*)?${Q}(?:push|login)${Q}`,
      ),
    ],
    [
      'a release or publish argv',
      new RegExp(
        `${Q}(?:gh|npm|pnpm|yarn|skopeo|crane|oras)${Q},\\s*\\[\\s*${Q}(?:release|publish|push|copy|cp|login|attach)${Q}`,
      ),
    ],
    [
      'a cosign upload argv',
      new RegExp(`${Q}cosign${Q},\\s*\\[\\s*${Q}(?:sign|attest|upload|attach|copy)${Q}`),
    ],
    ['a cosign upload builder', /(?<!function\s)\b(?:signImageArgs|attestArgs)\(/],
    // Only the literal `offline: true` keeps Rekor off; any other value or a shorthand may not.
    // Scoped to release tools and Cosign callers so unrelated CLI `--offline` flags do not trip it.
    [
      'a Rekor upload',
      /(?:^|[{,])\s*offline:\s*(?!true\b|boolean\b)[^\s,}]|\{[^{}\n]*\boffline\s*[,}]/m,
      isRekorScope,
    ],
  ];
  /** The two modules that may upload. */
  const UPLOADERS = ['tools/release/registry.ts', 'tools/release/publish.ts'];
  /**
   * Tests that only build or assert argument lists, with fake executors: each is exempt only
   * from the patterns it needs, and none may import a real executor (run, runTool, spawn).
   * gating.test.ts holds a sample of every pattern.
   */
  const ARGV_ONLY_TESTS: Record<string, string[]> = {
    'tools/release/cosign.test.ts': ['a cosign upload builder', 'a Rekor upload'],
    'tools/release/registry.test.ts': ['a cosign upload builder', 'docker push'],
    'tools/release/publish.test.ts': [],
    'tools/release/extensions.test.ts': ['vsce publish', 'tfx extension publish', 'ovsx publish'],
    'tools/vs/vs.test.ts': ['VsixPublisher publish'],
    'tools/release/gating.test.ts': UPLOADS.map(([what]) => what),
  };
  /**
   * The modules that publish extensions (release.md §11): extensions.ts (`vsce publish --oidc`,
   * `tfx extension publish`, `ovsx publish`) and tools/vs/publish.ts (`VsixPublisher.exe publish -oidc`).
   */
  const EXTENSION_PUBLISHERS: Record<string, string[]> = {
    'tools/release/extensions.ts': ['vsce publish', 'tfx extension publish', 'ovsx publish'],
    'tools/vs/publish.ts': ['VsixPublisher publish'],
  };
  /** Refused in every file but gating.test.ts, the publishers included. */
  const NEVER_EXEMPT = [
    'tfx extension share, install or unpublish',
    'vsce unpublish or login',
    'ovsx unpublish, login or create-namespace',
    'VsixPublisher delete or PAT',
    'a publish argv',
  ];
  const patternOf = (what: string): RegExp => {
    const found = UPLOADS.find(([w]) => w === what);
    if (found === undefined) throw new Error(`no upload pattern ${what}`);
    return found[1];
  };
  const SCANNED = new RegExp(
    [/\.(?:[cm]?[jt]sx?|sh|bash|py|ya?ml|json|toml)$/, /(?:^|\/)Dockerfile[^/]*$/]
      .map((part) => part.source)
      .join('|'),
  );

  /** Comments may name the commands; code may not. */
  function code(file: string, text: string): string {
    if (/\.[cm]?[jt]sx?$/.test(file)) {
      return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
    }
    if (file.endsWith('.json')) return text;
    return text.replace(/(^|\s)#.*$/gm, '$1');
  }

  it('pushes, logs in and uploads only in registry.ts and publish.ts, and publishes extensions only in extensions.ts', () => {
    const files = spawnSync('git', ['ls-files'], { encoding: 'utf8' })
      .stdout.split('\n')
      .filter((f) => SCANNED.test(f) && !f.startsWith('docs/') && f !== 'pnpm-lock.yaml')
      .filter((f) => existsSync(f));
    expect(files).toContain('tools/release/dry-run.ts');
    expect(files).toContain('tools/release/extensions.ts');
    const found: string[] = [];
    for (const f of files) {
      if (UPLOADERS.includes(f)) continue;
      const exempt = ARGV_ONLY_TESTS[f] ?? EXTENSION_PUBLISHERS[f] ?? [];
      const text = code(f, read(f));
      for (const rule of UPLOADS) {
        const [what] = rule;
        if (!exempt.includes(what) && matchesUpload(rule, f, text)) found.push(`${f}: ${what}`);
      }
    }
    expect(found).toEqual([]);
    // The exempt tests run nothing: no real executor is imported.
    for (const f of Object.keys(ARGV_ONLY_TESTS)) {
      const text = read(f);
      expect(text, f).not.toMatch(/import\s*\{[^}]*\b(?:run|runTool|spawn|exec|execFile)\b[^}]*\}/);
      if (f !== 'tools/release/gating.test.ts') {
        expect(text, f).not.toMatch(/node:child_process/);
      }
    }
    // The two uploaders really are where the uploads are.
    const uploader0Text = code(UPLOADERS[0]!, read(UPLOADERS[0]!));
    const uploader1Text = code(UPLOADERS[1]!, read(UPLOADERS[1]!));
    expect(UPLOADS.some((rule) => matchesUpload(rule, UPLOADERS[0]!, uploader0Text))).toBe(true);
    expect(UPLOADS.some((rule) => matchesUpload(rule, UPLOADERS[1]!, uploader1Text))).toBe(true);
  });

  it('lets extensions.ts publish with vsce, ovsx and tfx, and nothing unpublish anywhere', () => {
    // The extension publisher really publishes with all three tools.
    const text = code('tools/release/extensions.ts', read('tools/release/extensions.ts'));
    const exempt = EXTENSION_PUBLISHERS['tools/release/extensions.ts'] ?? [];
    expect(exempt).toEqual(['vsce publish', 'tfx extension publish', 'ovsx publish']);
    for (const what of exempt) expect(patternOf(what).test(text), what).toBe(true);
    expect(Object.keys(EXTENSION_PUBLISHERS)).toEqual([
      'tools/release/extensions.ts',
      'tools/vs/publish.ts',
    ]);
    const vsText = code('tools/vs/publish.ts', read('tools/vs/publish.ts'));
    expect(patternOf('VsixPublisher publish').test(vsText)).toBe(true);
    // Unpublishing, sharing, logging in, a namespace: no module and no test but this one is exempt.
    for (const what of NEVER_EXEMPT) expect(patternOf(what), what).toBeInstanceOf(RegExp);
    const others = Object.entries({ ...ARGV_ONLY_TESTS, ...EXTENSION_PUBLISHERS }).filter(
      ([f]) => f !== 'tools/release/gating.test.ts',
    );
    for (const [f, whats] of others) {
      expect(
        whats.filter((w) => NEVER_EXEMPT.includes(w)),
        f,
      ).toEqual([]);
    }
  });

  it('catches every form of an upload the scan is meant to catch', () => {
    for (const sample of [
      'docker push qualor/server:0.1.0',
      'docker image push x',
      'docker login -u me',
      'helm push chart.tgz oci://x',
      'helm registry login x',
      'docker buildx build --push .',
      'docker buildx imagetools create -t x y',
      'cosign sign --key k x',
      'cosign attest --key k x',
      'cosign upload blob x',
      "run('docker', ['push', ref])",
      "run('docker', ['login', '-u', u])",
      "runTool('helm', [\n 'push', chart])",
      "runTool('helm', ['registry', 'login', host])",
      "runTool('cosign', ['sign', ref])",
      "runTool('cosign', signImageArgs(k, ref, o))",
      'signBlobArgs(k, f, b, { offline: false })',
      'signBlobArgs(k, f, b, { offline: REKOR })',
      'signBlobArgs(k, f, b, { offline })',
      'signBlobArgs(k, f, b, { plainHttp: false, offline })',
      'gh release create v1 a.tgz',
      "run('gh', ['release', 'upload', tag, f])",
      'run(`gh`, [`release`, `create`])',
      'run(`docker`, [`push`, ref])',
      'npm publish --access public',
      'pnpm --filter @qualor/cli publish',
      'yarn publish',
      "run('npm', ['publish'])",
      'docker buildx build --output type=registry .',
      'docker buildx build -o type=image,push=true .',
      'skopeo copy docker://a docker://b',
      'crane push x.tar ref',
      'oras push ref f',
      "run('oras', ['push', ref])",
      'tfx extension publish --vsix qualor.qualor-1.0.0.vsix',
      "spawnSync(node, [tfx, 'extension', 'publish', '--vsix', file])",
      "spawnSync(node, [tfx, 'extension', 'share', '--share-with', org])",
      'vsce publish --packagePath a.vsix',
      'npx @vscode/vsce publish',
      'ovsx publish -t linux-x64 a.vsix',
      "spawnSync(node, [vsce, 'publish', '--packagePath', f])",
      "invoke(d, 'vsce', ['publish', '--oidc', '--packagePath', f])",
      "invoke(d, 'tfx', [\n 'extension',\n 'publish', '--vsix', f])",
      'tfx extension share --share-with org',
      'tfx extension install --vsix a.vsix',
      'vsce unpublish qualor.qualor-vscode',
      "run('vsce', ['login', 'qualor'])",
      'npx ovsx create-namespace qualor',
      "run('ovsx', ['publish', f])",
      "spawnSync(node, [ovsx, 'publish', f])",
      "invoke(d, 'ovsx', [\n 'publish', file, '--target', kind, '--trusted-publishing'])",
      "run('ovsx', ['unpublish', 'qualor.qualor-vscode'])",
      'ovsx login qualor',
      'tfx extension unpublish --extension-id qualor',
      'VsixPublisher.exe publish -payload a.vsix -publishManifest m.json -oidc',
      'VsixPublisher.exe publish -payload a.vsix -personalAccessToken secret',
    ]) {
      expect(
        UPLOADS.some((rule) => matchesUpload(rule, 'src/example.ts', sample)),
        sample,
      ).toBe(true);
    }
    // The publishers' exemptions are narrow: unpublishing, sharing, installing, logging in and
    // creating a namespace match patterns of their own, which nothing is exempt from.
    const published = EXTENSION_PUBLISHERS['tools/release/extensions.ts'] ?? [];
    for (const [what, sample] of [
      ['ovsx unpublish, login or create-namespace', 'npx ovsx create-namespace qualor'],
      ['ovsx unpublish, login or create-namespace', "run('ovsx', ['unpublish', 'qualor.x'])"],
      ['ovsx unpublish, login or create-namespace', 'ovsx login qualor'],
      ['vsce unpublish or login', 'vsce unpublish qualor.qualor-vscode'],
      ['vsce unpublish or login', "run('vsce', ['login', 'qualor'])"],
      ['tfx extension share, install or unpublish', 'tfx extension unpublish --extension-id q'],
      ['tfx extension share, install or unpublish', 'tfx extension share --share-with org'],
    ] as const) {
      expect(patternOf(what).test(sample), `${what}: ${sample}`).toBe(true);
      for (const p of published) expect(patternOf(p).test(sample), `${p}: ${sample}`).toBe(false);
    }
    for (const sample of [
      'cosign sign-blob --key k f',
      'cosign verify --key k x',
      'git push',
      "github.event_name == 'push'",
      'export function signImageArgs(key: string)',
      'signBlobArgs(k, f, b, { offline: true })',
      '  offline: boolean;',
      'pnpm release:publish',
      'pnpm install --frozen-lockfile',
      'a crane of paper',
      "[tfx, 'extension', 'create', '--root', stage]",
      'pnpm extension:package',
      "spawnSync(node, [vsce, 'package', '--target', t])",
      "invoke(d, 'vsce', ['package', '--target', t])",
      'pnpm vscode:package',
      'pnpm release:extensions --version 1.0.0',
      "toolScript('ovsx')",
    ]) {
      expect(
        UPLOADS.some((rule) => matchesUpload(rule, 'tools/release/example.ts', sample)),
        sample,
      ).toBe(false);
    }
    // `a Rekor upload` ignores unrelated `offline` flags outside release/Cosign modules,
    // while still catching `offline` in `tools/release/` or any file referencing Cosign options.
    const rekorRule = UPLOADS.find(([what]) => what === 'a Rekor upload')!;
    expect(matchesUpload(rekorRule, 'cli/src/args.ts', 'const opts = { offline: false };')).toBe(
      false,
    );
    expect(matchesUpload(rekorRule, 'cli/src/check/run.ts', 'return { offline };')).toBe(false);
    expect(
      matchesUpload(rekorRule, 'cli/src/other.ts', 'signBlobArgs(k, f, b, { offline: false })'),
    ).toBe(true);
    expect(
      matchesUpload(
        rekorRule,
        'cli/src/other.ts',
        'const opts: RegistryOptions = { offline: false };',
      ),
    ).toBe(true);
    expect(
      matchesUpload(rekorRule, 'tools/release/helper.ts', 'const opts = { offline: false };'),
    ).toBe(true);
    expect(
      matchesUpload(rekorRule, 'tools/release/helper.ts', 'const opts = { offline: true };'),
    ).toBe(false);
  });
});

describe('the macOS programs on real Macs (nightly.yml)', () => {
  const nightly = parse(read('.github/workflows/nightly.yml')) as Workflow;
  const build = nightly.jobs['macos-build'];
  const check = nightly.jobs['macos-check'] as Job & {
    strategy: { 'fail-fast': boolean; matrix: { include: { runner: string; target: string }[] } };
  };

  it('builds them on Linux as the release does, and checks both on their own kind of Mac', () => {
    expect(build?.['runs-on']).toBe('ubuntu-24.04');
    expect(build?.steps.some((s) => s.run === 'pnpm release:mac-cli')).toBe(true);
    expect(artifactPaths(build?.steps.at(-1))).toEqual(['.tmp/mac-cli/cli/']);
    expect(needsOf(check)).toEqual(['macos-build']);
    expect(check['runs-on']).toBe('${{ matrix.runner }}');
    // An architecture that fails must not hide the other one's result.
    expect(check.strategy['fail-fast']).toBe(false);
    expect(check.strategy.matrix.include).toEqual([
      { runner: 'macos-26', target: 'darwin-arm64' },
      { runner: 'macos-26-intel', target: 'darwin-x64' },
    ]);
    const runs = check.steps.flatMap((s) => (s.run === undefined ? [] : [s.run]));
    expect(runs).toEqual([
      'chmod +x programs/*',
      'node cli/scripts/outside-scan.ts programs/qualor-*-"$TARGET"',
    ]);
    expect(check.steps.at(-1)?.env).toEqual({ TARGET: '${{ matrix.target }}' });
  });
});
