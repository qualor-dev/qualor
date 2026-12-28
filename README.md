# Qualor

**Stop paying for lines of code.**

Qualor is a self-hosted SonarQube alternative for GitHub, GitLab and Azure DevOps.
Community checks branches and pull requests, tracks coverage and applies quality gates to new
code. It's free for commercial use, with no limit on projects, developers or lines of code.

[Get started free](https://qualor.dev/docs/quick-start?utm_source=github&utm_medium=referral&utm_campaign=readme) ·
[Live demo](https://review.qualor.dev) ·
[Compare with SonarQube](https://qualor.dev/sonarqube-alternative?utm_source=github&utm_medium=referral&utm_campaign=readme) ·
[Plans and pricing](https://qualor.dev/enterprise?utm_source=github&utm_medium=referral&utm_campaign=readme#pricing)

**Already on SonarQube?**
[Preview your import](https://qualor.dev/docs/migrate-from-sonarqube?utm_source=github&utm_medium=referral&utm_campaign=readme) ·
[Compare your renewal quote](https://qualor.dev/sonarqube-alternative?utm_source=github&utm_medium=referral&utm_campaign=readme#calculator)

[![Qualor project overview showing a failed quality gate, new-code measures, coverage and issue trends](docs/screenshots/overview.png)](https://review.qualor.dev)

## Quick start

You need Docker with Compose v2, `curl` and `openssl`. In an empty directory:

```sh
curl -fsSLO https://raw.githubusercontent.com/qualor-dev/qualor/main/deploy/server/compose.yml
umask 077
cat > .env <<EOF
QUALOR_VERSION=0.20
QUALOR_SECRET_KEY=$(openssl rand -hex 32)
QUALOR_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 16)
EOF
docker compose up -d
docker compose ps          # wait until the server is "healthy"
```

Open <http://127.0.0.1:8080>, sign in as `admin` with the password from `.env`, and change it.
Then [create a project and run your first scan](docs/guide/quick-start.md).
The [server container](deploy/server/compose.yml) includes PostgreSQL. For TLS, backups,
upgrades and Kubernetes, see [Install the server](docs/guide/install-server.md).

## Migrating from SonarQube

Keep your SonarQube job in CI and try Qualor on one repository. Follow the
[migration guide](docs/guide/migrate-from-sonarqube.md) to configure the CLI, then preview the import:

```sh
qualor import sonarqube --url https://sonar.example.com --dry-run
```

The preview shows which gates, profiles and rules map without changing either server.
The free import only reads from SonarQube Server or Cloud. Bring the supported settings into
Qualor and compare both tools on the same pull request. After your first scan, you can import
the **False positive**, **Won't fix** and **Accepted** statuses for matching issues on the main
branch. Analysis history stays in SonarQube.

## Editions

**Community** is free for commercial use. The core is MIT-licensed and Qualor's own rules are
source-available. Users, projects and lines of code are unlimited on every plan.

- **Business:** use company sign-in (SSO), audit changes, set a dependency licence policy, get
  vulnerability alerts and export SBOMs and VEX for customers.
- **Enterprise:** everything in Business, plus SCIM, SIEM streaming, multiple identity providers,
  portfolio and compliance reports, automatic fix suggestions and priority support.

Both are priced per production instance, never by seat or line of code. See
[plans and pricing](https://qualor.dev/enterprise?utm_source=github&utm_medium=referral&utm_campaign=readme#pricing).

The paid features in `enterprise/` use the source-available Qualor Enterprise Licence.
[Add a key and restart](docs/guide/enterprise.md) to try either plan free for 30 days on your
existing server. When the trial ends, Community keeps running with your data.

[See sample reports and SBOM](https://qualor.dev/enterprise?utm_source=github&utm_medium=referral&utm_campaign=readme#samples) ·
[Try Business](https://qualor.dev/trial?plan=business&utm_source=github&utm_medium=referral&utm_campaign=readme) ·
[Try Enterprise](https://qualor.dev/trial?plan=enterprise&utm_source=github&utm_medium=referral&utm_campaign=readme) ·
[Request a quote](https://qualor.dev/enterprise?topic=sales&utm_source=github&utm_medium=referral&utm_campaign=readme#contact)

## What you get

[Documentation](https://qualor.dev/docs?utm_source=github&utm_medium=referral&utm_campaign=readme) ·
[Docker Hub](https://hub.docker.com/u/qualor) ·
[GitLab CI/CD component](https://gitlab.com/qualor/qualor) ·
[GitHub Action](https://github.com/qualor-dev/scan-action) ·
[Azure Pipelines](docs/guide/azure-devops.md) ·
[VS Code](https://marketplace.visualstudio.com/items?itemName=Qualor.qualor-vscode) ·
[Visual Studio](https://marketplace.visualstudio.com/items?itemName=qualor.qualor-vs)

<details>
<summary>See a pull request review, issues, dependencies and gate settings</summary>

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="https://github.com/qualor-dev/invoices-demo/pull/2#discussion_r4400363157"><img src="docs/screenshots/invoice-review.png" alt="Qualor suggests including the last page of invoices in the CSV export"></a>
      <br><sub><b>AI review</b> on a GitHub pull request</sub>
    </td>
    <td width="50%" valign="top">
      <img src="docs/screenshots/issue-ai-review.png" alt="The same AI finding in Qualor: the flagged code, the review's explanation and its suggested change, marked as never counting in the quality gate">
      <br><sub><b>The finding in Qualor</b>, beside the analyzers' issues</sub>
    </td>
  </tr>
  <tr>
    <td valign="top">
      <img src="docs/screenshots/vulnerabilities-by-version.png" alt="A project's Vulnerabilities tab by version: the main branch, an uploaded container image SBOM and three released versions, each with its Critical, High and Medium counts, and the exploited vulnerabilities in v2.1.0 and v2.2.0">
      <br><sub><b>Vulnerabilities</b> of each branch and released version</sub>
    </td>
    <td valign="top">
      <img src="docs/screenshots/vulnerabilities-by-vulnerability.png" alt="The same tab by vulnerability: Log4Shell and Spring4Shell first, as Critical and exploited, each with its fixed versions, exploit probability, the versions it is in and a Change status button">
      <br><sub><b>By vulnerability</b>, exploited ones first, with fixed versions</sub>
    </td>
  </tr>
  <tr>
    <td valign="top">
      <img src="docs/screenshots/issues.png" alt="A project's issues: filters by severity and status with counts, the severity distribution, and each issue with its rule, file and line">
      <br><sub><b>Issues</b>, filtered by severity, status, quality and rule</sub>
    </td>
    <td valign="top">
      <img src="docs/screenshots/gate.png" alt="A quality gate's conditions, each edited in its row, and the form to add one">
      <br><sub><b>A quality gate</b> and its conditions</sub>
    </td>
  </tr>
</table>

</details>

The live demo is Qualor analysing its own code. Click **Explore the demo** on the sign-in page: no
account needed.

| Part                                                       | What it does                                                                                                                                                                                                                                       | Edition                                                                     |
| ---------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| [Code quality and security](#code-quality-and-security)    | open-source analyzers and Qualor's own security rules, a quality gate on new code, coverage and duplication, merge request comments                                                                                                                | Community                                                                   |
| [AI code review](#ai-review)                               | reviews of merge requests on your own model, with suggested changes; an AI assistant, an MCP server, and [coding agent hooks](docs/guide/agent-hooks.md)                                                                                           | Community; automatic fix suggestions: Enterprise                            |
| [Task check and test protection](docs/guide/task-check.md) | each merge request checked against its linked task, with the code and the test for every requirement; [test protection](docs/guide/test-protection.md) fails a change that switches off tests, silences findings or narrows the analysis           | Community                                                                   |
| [Dependency vulnerabilities](#dependency-vulnerabilities)  | main, chosen branches and releases re-checked against a fresh vulnerability database, with no new scan; merge requests that bump a vulnerable dependency; triage with VEX reasons; [known malicious packages](docs/guide/new-packages.md) reported | Community; exploited vulnerabilities, alerts, SBOM and VEX export: Business |
| [VS Code and Visual Studio](#in-your-editor)               | issues found while you type, and your server's issues, quality gate and AI assistant in the editor                                                                                                                                                 | Community                                                                   |

See [editions and prices](#editions).

## Scan in CI

Set `QUALOR_URL` and `QUALOR_TOKEN` (masked) as CI variables. The scanner image is
`qualor/scanner:<tag>`, for example `0.20` or `0.20.1`.

**GitLab**, with the CI/CD component:

```yaml
include:
  - component: gitlab.com/qualor/qualor/qualor@<version>
    inputs: { image-tag: <tag> }
```

The job runs in merge request pipelines, on the default branch and on tags. On a tag it records a
[version](docs/guide/releases.md) of the release. It also writes GitLab's Code Quality report, which
works on every tier, and the SAST and Dependency Scanning reports, which GitLab shows on GitLab
Ultimate only. A self-managed GitLab needs its own copy of the component. See
[GitLab](docs/guide/gitlab.md).

**GitHub Actions**, with the Qualor Action:

```yaml
- uses: actions/checkout@v5
  with:
    fetch-depth: 0
    persist-credentials: false
    ref: '${{ github.event.pull_request.head.sha || github.sha }}'
- uses: qualor-dev/scan-action@v0.20
  with:
    server-url: '${{ vars.QUALOR_URL }}'
    token: '${{ secrets.QUALOR_TOKEN }}'
```

See [GitHub](docs/guide/github.md) for the whole workflow and the GitHub App that posts check runs
and review comments.

**Azure Pipelines**: copy
[`integrations/azure-devops/qualor-docker.yml`](integrations/azure-devops/qualor-docker.yml) to
`azure-pipelines.yml`. It runs the scanner image with `docker run` and needs no extension. With the
Qualor extension installed, the `Qualor@0` task does the same:

```yaml
- checkout: self
  fetchDepth: 0
  persistCredentials: false
- task: Qualor@0
  inputs: { imageTag: <your server's release line> }
  env:
    QUALOR_TOKEN: $(QUALOR_TOKEN)
```

See [Azure DevOps](docs/guide/azure-devops.md) for the connection, the pull request policy and the
full pipelines.

**Other CI systems** run the scanner image with `qualor scan`: see
[Other CI systems](docs/guide/other-ci.md).

Run the scan from the repository root, in a full clone. An optional `qualor.yml` there configures
it; see the [configuration reference](docs/guide/configuration.md).

## Code quality and security

- **A quality gate on new code.** Issues, coverage, duplication and complexity are tracked across
  commits. The gate judges only what a change adds, and a failed gate fails the CI job.
- **The analyzers you already know**, pinned in one scanner image (see [Languages](#languages)).
- **Qualor's own security rules** for JavaScript, TypeScript, Python, Java, Go and C#. They follow
  request and DOM data into SQL, NoSQL, shell commands, code, templates, dynamic imports, file
  paths, redirects and outgoing requests, and report misconfigured TLS, XXE, JWTs and weak ciphers.
- **Merge request comments** on GitLab, GitHub and Azure DevOps: a summary, a thread on each new
  issue, and a commit status, check run or pull request status.
- **Jira and Azure Boards.** One click, or a rule for new vulnerabilities, turns a code issue or a
  vulnerability into a Jira issue or an Azure Boards work item. Qualor shows its status, and
  comments when the finding is fixed. See [Jira](docs/guide/jira.md) and
  [Azure Boards](docs/guide/azure-devops.md#azure-boards).
- **SonarQube import**: quality gates, profiles and issue statuses
  ([Migrating from SonarQube](#migrating-from-sonarqube)).

See [Quality gates, profiles and issues](docs/guide/quality-gates.md).

### Languages

| Language               | Analyzers                                                                                    |
| ---------------------- | -------------------------------------------------------------------------------------------- |
| JavaScript, TypeScript | ESLint, SonarQube-compatible rules (eslint-plugin-sonarjs), Qualor security rules            |
| Java                   | PMD, SpotBugs with FindSecBugs, Qualor security rules                                        |
| Kotlin                 | detekt                                                                                       |
| Swift                  | SwiftLint                                                                                    |
| C#                     | Roslyn, Roslynator, SonarQube-compatible rules (SonarAnalyzer.CSharp), Qualor security rules |
| Python                 | Ruff, Qualor security rules                                                                  |
| PHP                    | PHPStan                                                                                      |
| Ruby                   | RuboCop                                                                                      |
| Go                     | staticcheck, go vet, gosec, Qualor security rules                                            |
| C, C++                 | cppcheck; clang-tidy when your job has it                                                    |
| CSS, HTML              | stylelint, HTMLHint                                                                          |
| Infrastructure as code | Trivy: Terraform, CloudFormation, Kubernetes, Helm, Dockerfiles, Azure ARM                   |
| Every language         | OpenGrep, Gitleaks for secrets, Trivy for dependencies, any SARIF file                       |

Some analyzers need the project prepared first: installed `node_modules` for ESLint, compiled
classes for SpotBugs, downloaded Go modules. C# runs inside your own build with the
`qualor/scanner-dotnet` image. See [Languages and analyzers](docs/guide/languages-and-analyzers.md).

## In your editor

[Qualor for VS Code](https://marketplace.visualstudio.com/items?itemName=Qualor.qualor-vscode)
finds issues while you type, before they reach a merge request. Qualor's code quality rules,
Gitleaks, Ruff and sonarjs check each change; Qualor's security rules, PMD and staticcheck check
each file you open or save. Sign in to your server, and the open issues of your branch, its quality
gate and the AI assistant come with you. It works without a server too, and in VSCodium, Cursor and
Windsurf.

<p align="center">
  <img src="docs/screenshots/vscode.png" width="100%" alt="Qualor in VS Code, signed in to a Qualor server: the Qualor view with the server, project and branch, the failed quality gate with 4 issues on new code, and the branch's four issues; the TypeScript file with those issues underlined and the hover of Qualor's map(parseInt) rule; the Problems panel with a leaked GitHub token, request data reaching a shell command, identical if and else branches and the parseInt finding">
</p>

Install it from the
[Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=Qualor.qualor-vscode),
or run `code --install-extension qualor.qualor-vscode`. VSCodium, Cursor and Windsurf install it from
[Open VSX](https://open-vsx.org/extension/qualor/qualor-vscode). See [VS Code](docs/guide/vscode.md).

[Qualor for Visual Studio](https://marketplace.visualstudio.com/items?itemName=qualor.qualor-vs)
brings the same local checks, branch issues, quality gate and AI assistant to Visual Studio 2022
and 2026 on Windows x64. Install it from the
[Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=qualor.qualor-vs) or
under **Extensions → Manage Extensions**. See [Visual Studio](docs/guide/visual-studio.md).

## AI review

**50 invoices. Zero exported rows. One incorrect comparison.** In a demo pull request,
[Qualor caught a CSV export that skipped the last page](https://github.com/qualor-dev/invoices-demo/pull/2#discussion_r4400363157)
but kept the total. [Read the follow-up with the developer](https://github.com/qualor-dev/invoices-demo/pull/2#discussion_r4400390335).

A model reviews GitLab merge requests, GitHub pull requests and Azure DevOps pull requests on the
projects you choose. It reads the change and any file of the repository it needs, and it is told
what the analyzers already found.

- It comments in threads on the changed lines and suggests changes for a person to review and apply.
- It answers replies in its threads. A `qualor review` comment asks for a review.
- After a push, only new changes get new findings, and fixed findings close.
- AI findings never count in the quality gate. The model never approves and never commits.

Use any OpenAI-compatible endpoint, OpenAI's Responses API or the Anthropic Messages API, hosted
with your key or running locally. Secrets are masked before anything is sent, and with a local
model nothing leaves your network. See [AI review](docs/guide/ai-review.md).

The same model powers the [AI assistant](docs/guide/ai-assistant.md): it explains an issue,
suggests triage or suggests a fix, on a person's click. The [MCP server](docs/guide/mcp.md) lets
agents such as Claude Code and Cursor read the gate and the issues.

### Coding agent hooks

`qualor check` checks uncommitted changes locally with Qualor's security and code quality rules,
`sonarjs`, Ruff, PMD, staticcheck, go vet, Gitleaks and
[test protection](docs/guide/test-protection.md). It works without a server, or connects to your
server to apply quality profiles and skip triaged findings.

Stop hooks for **Claude Code**, **Codex**, **GitHub Copilot** and **OpenHands** block an agent turn
when new blocking issues or weakened tests appear, with built-in retry and stall protection.

- For yourself: install the plugin. In Claude Code, run `/plugin marketplace add qualor-dev/qualor`
  and `/plugin install qualor@qualor`. Codex and Copilot CLI take the same plugin.
- For everyone in a repository: run `qualor hook init --agent claude|codex|copilot|openhands` and
  commit the file.

[Coding agent hooks](docs/guide/agent-hooks.md) has the setup for each agent.

## Dependency vulnerabilities

Qualor keeps the dependency list of the main branch, chosen branches and released versions. The
server keeps its own copy of the Trivy vulnerability database up to date and re-checks those lists
against it. A vulnerability published after your last scan shows up without a new scan.

- **Releases.** A scan on a tag records a [version](docs/guide/releases.md) with its dependency
  list. By default the newest version of each of the last 5 major.minor lines is tracked.
- **The Vulnerabilities tab** shows each branch and version with its Critical, High and Medium
  counts and what is new, or one row per vulnerability with its fixed version.
- **Fix merge requests.** Qualor opens a merge request or pull request that bumps a vulnerable
  dependency to the smallest version that fixes it, with the lockfile regenerated by your package
  manager, for npm, pnpm, Yarn, Go, Maven, uv and Poetry. See
  [Fix merge requests](docs/guide/fix-merge-requests.md).
- **Triage once.** **Change status** marks a vulnerability Not affected, with one of the five VEX
  reasons, or Affected, won't fix. The decision covers every branch and version of the project, and
  the matching Trivy issues.
- **SBOM upload.** A CycloneDX or SPDX file, such as an image's SBOM with its OS packages,
  becomes a tracked version. Upload it with `qualor upload-sbom`, the API or the UI. See
  [SBOM upload](docs/guide/sbom-upload.md).
- **Where used.** **Packages** finds every project, branch and version that holds a package, by name
  or purl. See [Where used](docs/guide/dependency-vulnerabilities.md#where-used).
- **Offline too.** The database comes from the official source, your mirror or an uploaded file.
  Scanners take it from the server.
- **Licences.** The **Dependencies** tab lists every package with its licences.

Business adds exploited vulnerabilities (CISA KEV) and exploit probability (FIRST EPSS), alerts by
email, webhook, Slack and Teams, SBOM and VEX export, and a licence policy that fails the gate. See
[Dependency vulnerabilities](docs/guide/dependency-vulnerabilities.md),
[The vulnerability database](docs/guide/vulnerability-database.md) and
[Dependency licences](docs/guide/dependency-licenses.md).

## Documentation

The guide is in [docs/guide/](docs/guide/README.md), on [qualor.dev/docs](https://qualor.dev/docs),
and under **Docs** on every Qualor server. It also has [ready-made prompts](docs/guide/ai-prompts.md)
that let an AI agent roll Qualor out for you.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, commands and the DCO sign-off every commit needs.
Report vulnerabilities privately to security@qualor.dev, never in a public issue: see
[SECURITY.md](SECURITY.md).

## Trademarks

SonarQube and SonarCloud are trademarks of SonarSource SA. Qualor is an independent project and is
not affiliated with, sponsored or endorsed by SonarSource. Their names are used only to describe
compatibility and to compare features.
