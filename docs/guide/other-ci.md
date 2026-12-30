# Other CI systems and local scans

Run the scanner on Jenkins, Bitbucket Pipelines, TeamCity, Buildkite or your own machine. The
scanner reads GitLab CI, GitHub Actions, Forgejo Actions and Azure Pipelines variables by itself
(Forgejo Actions: see [Forgejo](./forgejo.md); Azure Pipelines:
see [Azure DevOps](./azure-devops.md#run-the-scanner-in-azure-pipelines)). Everywhere else it reads
the revision and the branch from git, and you pass the rest. Azure Pipelines building a repository
that is not in Azure Repos (GitHub, Bitbucket and others) is not detected and works like the other
CI systems on this page.

## What every job needs

1. The `qualor/scanner` image, which has every analyzer, or the `qualor` binary
   ([Without Docker](#without-docker)).
2. The repository checked out with **full history**, at the root of the working directory.
3. `QUALOR_URL` and `QUALOR_TOKEN` in the environment, with the token from the CI's secret store.
   Repository code that runs in the same CI job outside the scanner (build steps) can read the job's
   variables: give the job a project token, not an organisation token.
4. The project key, because no CI project path is detected: `QUALOR_PROJECT_KEY`, `--project-key`
   or `project.key` in `qualor.yml`.
5. For a pull request or merge request: `--mr <id> --mr-target <target branch>`. Without them the
   scan is a branch analysis, compared with the project's main branch.
6. For a release tag: `--tag <tag>`. The scan then records a [version](./releases.md) of the
   release.

```sh
qualor scan --project-key acme/payments-api \
  --branch "$BRANCH_NAME" \
  --mr "$PR_ID" --mr-target "$PR_TARGET_BRANCH"     # only for pull requests
```

## Jenkins (declarative pipeline)

```groovy
pipeline {
  agent { docker { image 'qualor/scanner:0.20'; args '--entrypoint=' } }
  environment {
    QUALOR_URL   = 'https://qualor.example.com'
    QUALOR_TOKEN = credentials('qualor-token')           // a "Secret text" credential
    QUALOR_PROJECT_KEY = 'acme/payments-api'
  }
  stages {
    stage('Qualor') {
      steps {
        sh 'git fetch --unshallow || true'
        sh '''
          if [ -n "$CHANGE_ID" ]; then
            qualor scan --branch "$CHANGE_BRANCH" --mr "$CHANGE_ID" --mr-target "$CHANGE_TARGET"
          else
            qualor scan --branch "$BRANCH_NAME"
          fi
        '''
      }
    }
  }
}
```

## Bitbucket Pipelines

Set `QUALOR_URL` and `QUALOR_TOKEN` as secured repository variables.

```yaml
image: qualor/scanner:0.20
clone:
  depth: full
pipelines:
  pull-requests:
    '**':
      - step:
          name: Qualor
          script:
            - qualor scan --project-key acme/payments-api --branch "$BITBUCKET_BRANCH"
              --mr "$BITBUCKET_PR_ID" --mr-target "$BITBUCKET_PR_DESTINATION_BRANCH"
  branches:
    main:
      - step:
          name: Qualor
          script:
            - qualor scan --project-key acme/payments-api --branch main
```

## Without Docker

Where a job cannot run containers, use the `qualor` binary from the
[GitHub release](https://github.com/qualor-dev/qualor/releases). It needs git, and
the runtimes in the table below for some languages. On the first scan it downloads the analyzers
itself ([how it finds them](./cli.md#outside-the-scanner-image)). Install it outside the checkout:

```sh
version=<version>
base=https://github.com/qualor-dev/qualor/releases/download/v$version
curl -fsSL --remote-name-all "$base/qualor-$version-linux-x64" "$base/SHA256SUMS" "$base/SHA256SUMS.bundle"
curl -fsSLO https://qualor.dev/cosign.pub
cosign verify-blob --key cosign.pub --insecure-ignore-tlog=true --bundle SHA256SUMS.bundle SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
install -D -m 755 "qualor-$version-linux-x64" ~/.local/bin/qualor
```

Then run `~/.local/bin/qualor scan` at the root of the checkout, with the variables and options of
[every job](#what-every-job-needs). The files for macOS and Windows are in
[Install the CLI](./agent-hooks.md#1-install-the-qualor-cli).

| Runs without the image | Needs on the machine |
| --- | --- |
| Gitleaks (secrets) | – |
| Qualor's security rules and code quality rules | – |
| Ruff (Python) | – |
| OpenGrep with [your own rule files](./languages-and-analyzers.md#sast-patterns-opengrep-semgrep) | – |
| sonarjs (JavaScript, TypeScript) | Node.js 18.18 or later on `PATH` |
| ESLint | Node.js, and the project's dependencies installed |
| PMD (Java) | Java 17 or later: `JAVA_HOME`, or `java` on `PATH` |
| staticcheck, go vet (Go) | Go 1.26 or later and Node.js on `PATH` |

These are not in the bundle: Trivy (dependencies, licences, infrastructure as code), SpotBugs, gosec,
detekt, SwiftLint, PHPStan, RuboCop, cppcheck, stylelint and HTMLHint. The scan skips them unless you
install them yourself. The C# analyzers run in [your own build](./languages-and-analyzers.md#c). Use
the image when you need any of these.

The bundle is a download of about 120 MB and takes about 400 MB on disk. An agent that starts empty
downloads it in every job, so keep the directory between jobs with your CI's cache:
`~/.cache/qualor/engines` on Linux
([other systems](./agent-hooks.md#first-run-engine-download-and-cosign-verification)). It must stay
outside the checkout.

A runner without internet access:

- Behind a proxy, set `HTTPS_PROXY`. If the proxy has its own certificate, set `QUALOR_CA_FILE` too.
- With no access at all, [install the bundle from a file](./agent-hooks.md#offline-and-air-gapped-setup)
  once, and set `QUALOR_OFFLINE=1`.

## The vulnerability database cache

The scanner takes the vulnerability database from your Qualor server and keeps the download in
`QUALOR_TRIVY_CACHE_DIR`, by default `~/.cache/qualor/trivy`
([how it chooses and checks it](./languages-and-analyzers.md#the-vulnerability-database)).
A job on a fresh machine downloads about 131 MiB each time. Persist one directory with your CI's
cache and point the variable at it:

```sh
export QUALOR_TRIVY_CACHE_DIR="$WORKSPACE/.qualor/trivy"   # any directory the cache keeps
```

The directory may be inside the checkout: [the scanner checks each archive first](./languages-and-analyzers.md#the-vulnerability-database).
Without a cache, the scan still works and downloads the database.

## C and C++

The `qualor/scanner` image runs cppcheck only. clang-tidy needs your build's compile database and
headers, so run `qualor scan` in the job that built the project, with the `qualor` binary from the
release page and your clang-tidy on `PATH`. See
[C and C++](./languages-and-analyzers.md#c-and-c-cppcheck-clang-tidy).

## Fix merge requests

The job that runs [`qualor fix`](./cli.md#qualor-fix) opens merge requests that bump vulnerable
dependencies ([Fix merge requests](./fix-merge-requests.md)). Azure Pipelines has
[its own files](./fix-merge-requests.md#azure-pipelines). It differs from the scan job:

- It runs in the main branch's checkout, with the branch checked out by name. A detached HEAD or a
  tag exits 2.
- It runs in an image that has your package managers and is glibc-based (Debian, Ubuntu, RHEL; not
  Alpine). The scanner image has npm, Yarn classic and Go.
- It needs the `qualor` binary, copied out of the scanner image.
- It runs on a daily schedule, so a request is served within a day.

```sh
id=$(docker create qualor/scanner:0.20)
docker cp "$id:/usr/local/bin/qualor" ./qualor-bin
docker rm "$id"
./qualor-bin fix --project-key acme/payments-api      # QUALOR_URL and QUALOR_TOKEN in the environment
```

The package managers see the job's environment, without Qualor's and the CI's own credentials
([Registry credentials](./fix-merge-requests.md#registry-credentials)). Use a job without deploy
credentials.

## A local scan

```sh
docker run --rm -v "$PWD":/src -w /src \
  -e QUALOR_URL -e QUALOR_TOKEN -e QUALOR_PROJECT_KEY \
  qualor/scanner:0.20 scan
```

Started through the image's entrypoint, the scanner keeps `QUALOR_TOKEN` out of the environment of
the analyzers it runs.

Without a server, `--dry-run --output report.json.gz` writes the report to a file and uploads
nothing:

```sh
docker run --rm -v "$PWD":/src -w /src qualor/scanner:0.20 scan --dry-run --output report.json.gz --project-key local/test
```

When a scan behaves unexpectedly, run `qualor validate` first. It prints the resolved
configuration, with every default filled in and the token redacted.

## Exit codes

The job fails when the scanner exits with a non-zero code, and code `1` means the gate failed. The
full table is in the [CLI reference](./cli.md#exit-codes).

Qualor does not comment on Bitbucket or Gerrit reviews. There, the job's exit code carries the
verdict.
