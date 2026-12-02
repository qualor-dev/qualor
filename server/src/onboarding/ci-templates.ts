// The CI files Qualor proposes for a repository. Pure strings: no file reads at run time.
// Keep in step with templates/qualor.yml, integrations/github/*.yml and docs/guide/{github,gitlab}.md.

/** Pinned like the repository's own templates (integrations/github/qualor.yml). */
const CHECKOUT = 'actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0';
/** The cache actions, pinned by commit like the checkout (actions/cache v5.1.0). */
const CACHE_RESTORE = 'actions/cache/restore@caa296126883cff596d87d8935842f9db880ef25 # v5.1.0';
const CACHE_SAVE = 'actions/cache/save@caa296126883cff596d87d8935842f9db880ef25 # v5.1.0';
/**
 * GHES takes the cache actions by tag, like its checkout: without GitHub Connect it resolves only
 * the actions it ships, and no github.com commit.
 */
const GHES_CACHE_RESTORE = 'actions/cache/restore@v4';
const GHES_CACHE_SAVE = 'actions/cache/save@v4';
/** Set in the scanner step's shell: in a container job `${{ github.workspace }}` can be the host's path. */
const TRIVY_CACHE_ENV = 'QUALOR_TRIVY_CACHE_DIR="$GITHUB_WORKSPACE/.qualor/trivy"';
/** Where the scanner keeps the vulnerability database archive inside the checkout. */
const TRIVY_CACHE_PATH = '.qualor/trivy';
const FORK_GUARD =
  "github.event_name == 'push' || github.event.pull_request.head.repo.full_name == github.repository";
const REF = '${{ github.event.pull_request.head.sha || github.sha }}';
const TOKEN = '${{ secrets.QUALOR_TOKEN }}';

const GITLAB_REPORT_FLAGS =
  '--gitlab-code-quality gl-code-quality-report.json --gitlab-sast gl-sast-report.json --gitlab-dependency-scanning gl-dependency-scanning-report.json';

export const COMPONENT_PATH = 'gitlab.com/qualor/qualor/qualor';

/** A YAML scalar: plain when that is safe, else single-quoted. */
export function yamlScalar(value: string): string {
  // Plain only when it starts with a letter (never a number) and is no boolean/null word in
  // YAML 1.2 core or 1.1 (GitLab parses 1.1: yes/no/on/off/y/n).
  const special = /^(true|false|yes|no|on|off|y|n|null)$/i;
  return /^[A-Za-z][A-Za-z0-9_./@:+-]*$/.test(value) && !value.endsWith(':') && !special.test(value)
    ? value
    : `'${value.replace(/'/g, "''")}'`;
}

/**
 * The scanner's `--project-key` flag for a key, as one shell word (a key has no space or shell
 * character, PROJECT_KEY_PATTERN). A key that starts with a dash is joined with `=`, so the scanner
 * reads it as the flag's value rather than another flag.
 */
export function projectKeyArg(key: string): string {
  return key.startsWith('-') ? `--project-key=${key}` : `--project-key ${key}`;
}

export interface ComponentOptions {
  minor: string;
  stage: string | null;
  csharp: boolean;
  /** The project's key: the component passes it to the scan as `args`. */
  projectKey: string;
}

/** The `include` list entry for the GitLab CI/CD component, with its first line at `indent` spaces. */
export function gitlabIncludeEntry(o: ComponentOptions, indent: number): string {
  const pad = ' '.repeat(indent);
  const lines = [
    `${pad}- component: ${COMPONENT_PATH}@${o.minor}`,
    `${pad}  inputs:`,
    `${pad}    image-tag: '${o.minor}'`,
    `${pad}    args: ${yamlScalar(projectKeyArg(o.projectKey))}`,
  ];
  if (o.stage !== null) lines.push(`${pad}    stage: ${yamlScalar(o.stage)}`);
  if (o.csharp) {
    lines.push(`${pad}    image: qualor/scanner-dotnet`);
    lines.push(`${pad}    dotnet: true`);
    lines.push(`${pad}    build-command: dotnet build --no-incremental`);
  }
  return lines.join('\n') + '\n';
}

export function gitlabIncludeSnippet(o: ComponentOptions): string {
  return `include:\n${gitlabIncludeEntry(o, 2)}`;
}

export interface JobOptions {
  version: string;
  stage: string | null;
  csharp: boolean;
  projectKey: string;
}

/** The report flags, one per line, as the plain job's folded script lists them. */
function reportFlagLines(): string[] {
  return GITLAB_REPORT_FLAGS.split(' --').map(
    (flag, i) => '      ' + (i === 0 ? flag : '--' + flag),
  );
}

/** The plain `qualor:` job for self-managed GitLab (the guide's "Without the component"). */
export function gitlabPlainJob(o: JobOptions): string {
  const image = o.csharp ? 'qualor/scanner-dotnet' : 'qualor/scanner';
  const key = `      ${projectKeyArg(o.projectKey)}`;
  const script = o.csharp
    ? [
        '    - qualor dotnet begin',
        '    - dotnet build --no-incremental',
        '    - >-',
        '      qualor dotnet end',
        key,
        ...reportFlagLines(),
      ]
    : ['    - >-', '      qualor scan', key, ...reportFlagLines()];
  const lines = [
    'qualor:',
    `  stage: ${yamlScalar(o.stage ?? 'test')}`,
    `  image: { name: ${image}:${o.version}, entrypoint: [''] }`,
    '  variables:',
    "    GIT_DEPTH: '0'",
    '    QUALOR_TRIVY_CACHE_DIR: $CI_PROJECT_DIR/.qualor/trivy',
    // The scanner's vulnerability database archive, kept between pipelines.
    '  cache:',
    '    key: qualor-trivy-db',
    '    paths: [.qualor/trivy/]',
    '    when: always',
    '  script:',
    ...script,
  ];
  if (o.csharp) lines.push('  after_script:', '    - qualor dotnet abort');
  lines.push(
    '  interruptible: true',
    '  artifacts:',
    '    when: always',
    '    reports:',
    '      codequality: gl-code-quality-report.json',
    '      sast: gl-sast-report.json',
    '      dependency_scanning: gl-dependency-scanning-report.json',
    '  rules:',
    '    - if: $CI_PIPELINE_SOURCE == "merge_request_event"',
    '    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH',
    // A tag pipeline records a version (docs/guide/releases.md).
    '    - if: $CI_COMMIT_TAG',
  );
  return lines.join('\n') + '\n';
}

export interface WorkflowOptions {
  /** `github.com` / GHE.com: the Action; `self-hosted` (GHES): a container job. */
  host: 'cloud' | 'self-hosted';
  csharp: boolean;
  serverUrl: string;
  projectKey: string;
  version: string;
  minor: string;
  defaultBranch: string;
}

function header(o: WorkflowOptions): string[] {
  return [
    'name: qualor',
    'on:',
    '  pull_request:',
    '  push:',
    `    branches: [${yamlScalar(o.defaultBranch)}]`,
    // A tag push records a version (docs/guide/releases.md).
    "    tags: ['**']",
    'permissions:',
    '  contents: read',
    'jobs:',
    '  qualor:',
    '    # Pull requests from forks get no secrets, so they are skipped.',
    `    if: ${FORK_GUARD}`,
    `    runs-on: ${o.host === 'self-hosted' ? '[self-hosted, linux]' : 'ubuntu-latest'}`,
  ];
}

const checkoutStep = (o: WorkflowOptions): string[] => [
  `      - uses: ${o.host === 'self-hosted' ? 'actions/checkout@v4' : CHECKOUT}`,
  '        with:',
  '          fetch-depth: 0',
  '          persist-credentials: false',
  `          ref: ${REF}`,
];

/** Restores the scanner's vulnerability database archive before the scan. */
const cacheRestoreStep = (o: WorkflowOptions): string[] => [
  `      - uses: ${o.host === 'self-hosted' ? GHES_CACHE_RESTORE : CACHE_RESTORE}`,
  '        with:',
  `          path: ${TRIVY_CACHE_PATH}`,
  '          key: qualor-trivy-db-${{ github.run_id }}',
  '          restore-keys: qualor-trivy-db-',
];

/** Saves it again when the scan fetched a new one (server.json changes with the database). */
const cacheSaveStep = (o: WorkflowOptions): string[] => [
  "      - if: always() && hashFiles('.qualor/trivy/server.json') != ''",
  `        uses: ${o.host === 'self-hosted' ? GHES_CACHE_SAVE : CACHE_SAVE}`,
  '        with:',
  `          path: ${TRIVY_CACHE_PATH}`,
  "          key: qualor-trivy-db-${{ hashFiles('.qualor/trivy/server.json') }}",
];

/**
 * The workflow file `.github/workflows/qualor.yml`. The server address and the project key are
 * written literally.
 */
export function githubWorkflow(o: WorkflowOptions): string {
  const url = yamlScalar(o.serverUrl);
  const key = yamlScalar(o.projectKey);
  const container = (image: string) => [
    '    container:',
    `      image: ${image}:${o.version}`,
    '      options: --user 1001',
  ];
  let lines: string[];
  if (o.csharp) {
    lines = [
      ...header(o),
      ...container('qualor/scanner-dotnet'),
      '    steps:',
      ...checkoutStep(o),
      ...cacheRestoreStep(o),
      '      - run: qualor dotnet begin',
      "      # Check this build command: use the repository's own build (restore, feeds, configuration)",
      '      # and keep --no-incremental, so every project is compiled and writes its analysis log.',
      '      - run: dotnet build --no-incremental',
      "      # The token is in this step only: the build runs the repository's code and must not see it.",
      `      - run: ${TRIVY_CACHE_ENV} qualor dotnet end`,
      '        env:',
      `          QUALOR_URL: ${url}`,
      `          QUALOR_PROJECT_KEY: ${key}`,
      `          QUALOR_TOKEN: ${TOKEN}`,
      ...cacheSaveStep(o),
      '      - if: failure() || cancelled()',
      '        run: qualor dotnet abort',
    ];
  } else if (o.host === 'cloud') {
    lines = [
      ...header(o),
      '    steps:',
      ...checkoutStep(o),
      ...cacheRestoreStep(o),
      // The action runs as the scanner image's user, not the runner's: the cache directory must be writable.
      '      - name: Make the vulnerability database cache writable',
      '        run: mkdir -p .qualor/trivy && chmod 0777 .qualor/trivy',
      '      # Install dependencies (JS/TS, Go) or build (Java) here, before the scan.',
      `      - uses: qualor-dev/scan-action@v${o.minor}`,
      '        with:',
      `          server-url: ${url}`,
      `          project-key: ${key}`,
      `          token: ${TOKEN}`,
      ...cacheSaveStep(o),
    ];
  } else {
    lines = [
      ...header(o),
      ...container('qualor/scanner'),
      '    steps:',
      ...checkoutStep(o),
      ...cacheRestoreStep(o),
      '      # Install dependencies (JS/TS, Go) or build (Java) here, before the scan.',
      `      - run: ${TRIVY_CACHE_ENV} qualor scan`,
      '        env:',
      `          QUALOR_URL: ${url}`,
      `          QUALOR_PROJECT_KEY: ${key}`,
      `          QUALOR_TOKEN: ${TOKEN}`,
      ...cacheSaveStep(o),
    ];
  }
  return lines.join('\n') + '\n';
}

/** The `steps:` of integrations/azure-devops/qualor-docker.yml; a test keeps them equal. */
const AZURE_STEPS: string[] = [
  'steps:',
  '  - checkout: self',
  '    fetchDepth: 0',
  '    persistCredentials: false',
  '',
  '  # If the project needs its dependencies installed before the scan (npm ci, pip install, ...),',
  '  # add that step here.',
  '',
  '  - script: |',
  '      set -euo pipefail',
  "      # The pull request head, not Azure's merge commit.",
  '      git() { command git -c core.hooksPath=/dev/null -c core.fsmonitor=false "$@"; }',
  '      full() { printf %s "$1" | tr A-F a-f | grep -E \'^([0-9a-f]{40}|[0-9a-f]{64})$\' || true; }',
  '      if [ "${BUILD_REASON:-}" = PullRequest ]; then',
  '        named=$(full "${SYSTEM_PULLREQUEST_SOURCECOMMITID:-}")',
  '        merge=$(full "${BUILD_SOURCEVERSION:-}")',
  '        if [ -n "$named" ]; then wanted="$named^{commit}"; else wanted="${merge:-HEAD}^2^{commit}"; fi',
  '        err=$(mktemp)',
  '        trap \'rm -f "$err"\' EXIT',
  '        status=0',
  '        head=$(git rev-parse --verify --quiet "$wanted" 2>"$err") || status=$?',
  '        if [ "$status" -eq 1 ]; then',
  '          echo "The pull request head is not in the clone. Set fetchDepth: 0 on the checkout step." >&2',
  '          exit 1',
  '        elif [ "$status" -ne 0 ]; then',
  '          echo "Could not read the pull request head from the clone: $(head -n 1 "$err")" >&2',
  '          exit 1',
  '        fi',
  '        [ "$(git rev-parse HEAD)" = "$head" ] || git checkout --detach "$head"',
  '      fi',
  '      mkdir -p "$(Agent.TempDirectory)/qualor-home"',
  '    displayName: Check out the pull request head',
  '',
  '  - script: |',
  '      set -euo pipefail',
  '      docker run --rm --user "$(id -u):$(id -g)" \\',
  '        -v "$(Build.SourcesDirectory):/src" -w /src \\',
  '        -v "$(Agent.TempDirectory)/qualor-home:/qualor-home" -e HOME=/qualor-home \\',
  '        -e QUALOR_TRIVY_CACHE_DIR=/src/.qualor/trivy \\',
  '        -e GIT_CONFIG_GLOBAL=/dev/null -e PYTHONNOUSERSITE=1 \\',
  '        -e TF_BUILD -e BUILD_REPOSITORY_PROVIDER -e BUILD_REASON \\',
  '        -e BUILD_SOURCEBRANCH -e BUILD_SOURCEVERSION -e BUILD_BUILDID \\',
  '        -e BUILD_REPOSITORY_ID -e BUILD_REPOSITORY_NAME -e SYSTEM_TEAMPROJECT \\',
  '        -e SYSTEM_TEAMPROJECTID -e SYSTEM_COLLECTIONURI -e SYSTEM_PULLREQUEST_PULLREQUESTID \\',
  '        -e SYSTEM_PULLREQUEST_SOURCEBRANCH -e SYSTEM_PULLREQUEST_TARGETBRANCH \\',
  '        -e SYSTEM_PULLREQUEST_SOURCECOMMITID \\',
  '        -e QUALOR_URL -e QUALOR_TOKEN -e QUALOR_PROJECT_KEY \\',
  '        $(QUALOR_SCANNER_IMAGE) scan',
  '    displayName: Qualor scan',
  '    env:',
  '      QUALOR_TOKEN: $(QUALOR_TOKEN)',
];

/** The `steps:` of integrations/azure-devops/qualor-dotnet-docker.yml; a test keeps them equal. */
const AZURE_DOTNET_STEPS: string[] = [
  'steps:',
  '  - checkout: self',
  '    fetchDepth: 0',
  '    persistCredentials: false',
  '',
  '  # If the project needs its dependencies installed before the scan (npm ci, pip install, ...),',
  '  # add that step here.',
  '',
  '  - script: |',
  '      set -euo pipefail',
  "      # The pull request head, not Azure's merge commit.",
  '      git() { command git -c core.hooksPath=/dev/null -c core.fsmonitor=false "$@"; }',
  '      full() { printf %s "$1" | tr A-F a-f | grep -E \'^([0-9a-f]{40}|[0-9a-f]{64})$\' || true; }',
  '      if [ "${BUILD_REASON:-}" = PullRequest ]; then',
  '        named=$(full "${SYSTEM_PULLREQUEST_SOURCECOMMITID:-}")',
  '        merge=$(full "${BUILD_SOURCEVERSION:-}")',
  '        if [ -n "$named" ]; then wanted="$named^{commit}"; else wanted="${merge:-HEAD}^2^{commit}"; fi',
  '        err=$(mktemp)',
  '        trap \'rm -f "$err"\' EXIT',
  '        status=0',
  '        head=$(git rev-parse --verify --quiet "$wanted" 2>"$err") || status=$?',
  '        if [ "$status" -eq 1 ]; then',
  '          echo "The pull request head is not in the clone. Set fetchDepth: 0 on the checkout step." >&2',
  '          exit 1',
  '        elif [ "$status" -ne 0 ]; then',
  '          echo "Could not read the pull request head from the clone: $(head -n 1 "$err")" >&2',
  '          exit 1',
  '        fi',
  '        [ "$(git rev-parse HEAD)" = "$head" ] || git checkout --detach "$head"',
  '      fi',
  '      mkdir -p "$(Agent.TempDirectory)/qualor-home"',
  '    displayName: Check out the pull request head',
  '',
  '  - script: |',
  '      set -euo pipefail',
  '      docker run --rm --user "$(id -u):$(id -g)" \\',
  '        -v "$(Build.SourcesDirectory):/src" -w /src \\',
  '        -v "$(Agent.TempDirectory)/qualor-home:/qualor-home" -e HOME=/qualor-home \\',
  '        -e QUALOR_TRIVY_CACHE_DIR=/src/.qualor/trivy \\',
  '        -e TF_BUILD -e BUILD_REPOSITORY_PROVIDER -e BUILD_REASON \\',
  '        -e BUILD_SOURCEBRANCH -e BUILD_SOURCEVERSION -e BUILD_BUILDID \\',
  '        -e BUILD_REPOSITORY_ID -e BUILD_REPOSITORY_NAME -e SYSTEM_TEAMPROJECT \\',
  '        -e SYSTEM_TEAMPROJECTID -e SYSTEM_COLLECTIONURI -e SYSTEM_PULLREQUEST_PULLREQUESTID \\',
  '        -e SYSTEM_PULLREQUEST_SOURCEBRANCH -e SYSTEM_PULLREQUEST_TARGETBRANCH \\',
  '        -e SYSTEM_PULLREQUEST_SOURCECOMMITID \\',
  '        $(QUALOR_SCANNER_IMAGE) dotnet begin',
  '    displayName: Qualor begin',
  '',
  '  - script: |',
  '      set -euo pipefail',
  '      docker run --rm --user "$(id -u):$(id -g)" \\',
  '        -v "$(Build.SourcesDirectory):/src" \\',
  '        --mount type=bind,source=$(Build.SourcesDirectory)/.git,target=/src/.git,readonly -w /src \\',
  '        -v "$(Agent.TempDirectory)/qualor-home:/qualor-home" -e HOME=/qualor-home \\',
  '        -e TF_BUILD -e BUILD_REPOSITORY_PROVIDER -e BUILD_REASON \\',
  '        -e BUILD_SOURCEBRANCH -e BUILD_SOURCEVERSION -e BUILD_BUILDID \\',
  '        -e BUILD_REPOSITORY_ID -e BUILD_REPOSITORY_NAME -e SYSTEM_TEAMPROJECT \\',
  '        -e SYSTEM_TEAMPROJECTID -e SYSTEM_COLLECTIONURI -e SYSTEM_PULLREQUEST_PULLREQUESTID \\',
  '        -e SYSTEM_PULLREQUEST_SOURCEBRANCH -e SYSTEM_PULLREQUEST_TARGETBRANCH \\',
  '        -e SYSTEM_PULLREQUEST_SOURCECOMMITID \\',
  '        --entrypoint sh $(QUALOR_SCANNER_IMAGE) -c "dotnet build --no-incremental"',
  '    displayName: Build',
  '',
  '  - script: |',
  '      set -euo pipefail',
  '      docker run --rm --user "$(id -u):$(id -g)" \\',
  '        -v "$(Build.SourcesDirectory):/src" -w /src \\',
  '        -v "$(Agent.TempDirectory)/qualor-home:/qualor-home" -e HOME=/qualor-home \\',
  '        -e QUALOR_TRIVY_CACHE_DIR=/src/.qualor/trivy \\',
  '        -e GIT_CONFIG_GLOBAL=/dev/null -e PYTHONNOUSERSITE=1 \\',
  '        -e TF_BUILD -e BUILD_REPOSITORY_PROVIDER -e BUILD_REASON \\',
  '        -e BUILD_SOURCEBRANCH -e BUILD_SOURCEVERSION -e BUILD_BUILDID \\',
  '        -e BUILD_REPOSITORY_ID -e BUILD_REPOSITORY_NAME -e SYSTEM_TEAMPROJECT \\',
  '        -e SYSTEM_TEAMPROJECTID -e SYSTEM_COLLECTIONURI -e SYSTEM_PULLREQUEST_PULLREQUESTID \\',
  '        -e SYSTEM_PULLREQUEST_SOURCEBRANCH -e SYSTEM_PULLREQUEST_TARGETBRANCH \\',
  '        -e SYSTEM_PULLREQUEST_SOURCECOMMITID \\',
  '        -e QUALOR_URL -e QUALOR_TOKEN -e QUALOR_PROJECT_KEY \\',
  '        $(QUALOR_SCANNER_IMAGE) dotnet end',
  '    displayName: Qualor end',
  '    env:',
  '      QUALOR_TOKEN: $(QUALOR_TOKEN)',
  '',
  '  - script: |',
  '      set -euo pipefail',
  '      docker run --rm --user "$(id -u):$(id -g)" \\',
  '        -v "$(Build.SourcesDirectory):/src" -w /src \\',
  '        -v "$(Agent.TempDirectory)/qualor-home:/qualor-home" -e HOME=/qualor-home \\',
  '        -e QUALOR_TRIVY_CACHE_DIR=/src/.qualor/trivy \\',
  '        -e GIT_CONFIG_GLOBAL=/dev/null -e PYTHONNOUSERSITE=1 \\',
  '        -e TF_BUILD -e BUILD_REPOSITORY_PROVIDER -e BUILD_REASON \\',
  '        -e BUILD_SOURCEBRANCH -e BUILD_SOURCEVERSION -e BUILD_BUILDID \\',
  '        -e BUILD_REPOSITORY_ID -e BUILD_REPOSITORY_NAME -e SYSTEM_TEAMPROJECT \\',
  '        -e SYSTEM_TEAMPROJECTID -e SYSTEM_COLLECTIONURI -e SYSTEM_PULLREQUEST_PULLREQUESTID \\',
  '        -e SYSTEM_PULLREQUEST_SOURCEBRANCH -e SYSTEM_PULLREQUEST_TARGETBRANCH \\',
  '        -e SYSTEM_PULLREQUEST_SOURCECOMMITID \\',
  '        $(QUALOR_SCANNER_IMAGE) dotnet abort',
  '    displayName: Qualor abort',
  '    condition: or(failed(), canceled())',
];

export type AzurePool = { vmImage: 'ubuntu-latest' } | { name: string };

export interface AzurePipelineOptions {
  projectKey: string;
  version: string;
  pool: AzurePool;
  csharp: boolean;
  /**
   * The file of a snippet (ci-setup.ts `azureSnippet`): the person creates the pipeline, its
   * variable, its secret and the policy, so the header asks for them instead of naming Qualor.
   */
  snippet?: boolean;
}

/** Who made the pipeline and adds its policy: Qualor (the file it writes), or the person. */
const AZURE_HEAD: Record<'written' | 'snippet', string[]> = {
  written: [
    '# Qualor in Azure Pipelines. The pipeline, its QUALOR_URL variable and its QUALOR_TOKEN secret',
    '# were created by Qualor.',
    '# The job needs a Linux agent with Docker.',
    '# Azure Repos ignores `pr:`. Pull requests run through the Build validation branch policy that',
    '# Qualor adds to the default branch after the first analysis of that branch.',
  ],
  snippet: [
    '# Qualor in Azure Pipelines. Create a pipeline from this file, with a QUALOR_URL variable and a',
    '# QUALOR_TOKEN secret: the steps are at the end.',
    '# The job needs a Linux agent with Docker.',
    '# Azure Repos ignores `pr:`. Pull requests run through a Build validation branch policy of the',
    '# default branch, added after the first analysis of that branch.',
  ],
};

/**
 * The pipeline file Qualor writes for Azure Repos: the docker form of
 * integrations/azure-devops/qualor-docker.yml (qualor-dotnet-docker.yml for C#). QUALOR_URL and
 * the secret QUALOR_TOKEN are variables of the pipeline definition, not written here.
 */
export function azurePipeline(o: AzurePipelineOptions): string {
  const image = o.csharp ? 'qualor/scanner-dotnet' : 'qualor/scanner';
  const pool =
    'vmImage' in o.pool ? `vmImage: ${o.pool.vmImage}` : `name: ${yamlScalar(o.pool.name)}`;
  const head = [
    ...AZURE_HEAD[o.snippet === true ? 'snippet' : 'written'],
    "# The checkout fetches the full history (the new-code baseline) and does not leave the build's",
    '# token in .git/config, where the analysed code could read it.',
    "# The pipeline also runs on tags. There the scan records a version: the release's dependency",
    '# list, with no analyzer and no quality gate.',
    ...(o.csharp
      ? [
          '# Four steps: begin, the build, end, and abort when a step fails. Replace the build command with',
          "# the project's own. The token is in the end step's environment only: the build runs the",
          "# repository's code (MSBuild targets, source generators), so it gets no QUALOR_ variable and sees",
          '# .git read-only.',
        ]
      : []),
    '# Its documentation: https://qualor.dev/docs/azure-devops',
    "# The image tag is fixed: nothing floats. QUALOR_TOKEN reaches docker through the step's",
    '# environment (-e QUALOR_TOKEN) and is never written into a script.',
    'trigger:',
    '  branches:',
    "    include: ['*']",
    '  tags:',
    "    include: ['*']",
    '',
    'pool:',
    `  ${pool}`,
    '',
    'variables:',
    `  QUALOR_SCANNER_IMAGE: ${image}:${o.version}`,
    `  QUALOR_PROJECT_KEY: ${yamlScalar(o.projectKey)}`,
    '',
  ];
  return [...head, ...(o.csharp ? AZURE_DOTNET_STEPS : AZURE_STEPS)].join('\n') + '\n';
}
