# Qualor documentation

Qualor is a self-hosted quality server for code people and AI agents write. It runs in your CI and
checks every merge request: the quality gate on new code, security rules, dependency
vulnerabilities and AI review. Task check shows which requirements of the linked task the change
implements and tests. Test protection fails a change that weakens its own checks. Qualor comments
on GitLab merge requests, GitHub pull requests and Azure DevOps pull requests. There is no
lines-of-code licence.

| Part | What it does | Read |
|---|---|---|
| Code quality and security | Runs open-source analyzers you already know, such as ESLint, PMD, SpotBugs, Ruff, staticcheck and Gitleaks, plus Qualor's own security rules and any tool that writes SARIF. Trivy checks infrastructure as code: Terraform, CloudFormation, Kubernetes, Helm, Dockerfiles and Azure ARM. Tracks their issues across commits, measures coverage, duplication and complexity, and applies a quality gate to **new code**. Test protection fails a change that switches off tests, silences findings or narrows the analysis | [Languages and analyzers](./languages-and-analyzers.md), [Quality gates, profiles and issues](./quality-gates.md), [Test protection](./test-protection.md) |
| AI code review | A model of your choice, hosted or local, reviews merge and pull requests in threads with suggested changes. Task check shows which requirements of the linked task a change implements and tests. The AI assistant explains an issue or suggests a fix, the MCP server lets coding agents read the gate and the issues, and stop hooks check an agent's changes locally before it finishes | [AI review](./ai-review.md), [Task check](./task-check.md), [AI assistant](./ai-assistant.md), [MCP server for AI agents](./mcp.md), [Coding agent hooks](./agent-hooks.md) |
| Dependency vulnerability tracking | Keeps the dependency list of the main branch, chosen branches and released versions. The server re-checks them against its own copy of the vulnerability database, without a new scan. Each vulnerability is triaged once, with a VEX reason. Uploaded SBOMs, such as an image's, are tracked the same way. Known malicious packages are reported, and, if you switch it on, packages that no public registry knows. **Packages** shows where a package is used. Qualor opens merge and pull requests that bump a vulnerable dependency. Vulnerabilities and code issues become Jira issues or Azure Boards work items. | [Dependency vulnerabilities](./dependency-vulnerabilities.md), [SBOM upload](./sbom-upload.md), [Malicious and new packages](./new-packages.md), [The vulnerability database](./vulnerability-database.md), [Releases and versions](./releases.md), [Dependency licences](./dependency-licenses.md), [Fix merge requests](./fix-merge-requests.md), [Jira](./jira.md), [Azure Boards](./azure-devops.md#azure-boards) |

AI review is off by default in every edition, and its findings never count in the quality gate.
Task check is off by default too, and it never counts in the gate. Test protection is on by default and fails the gate until a person accepts the change.
[Enterprise](./enterprise.md) lists what each edition adds.

This guide is in [`docs/guide/`](https://github.com/qualor-dev/qualor/tree/main/docs/guide) of the
repository and on [qualor.dev/docs](https://qualor.dev/docs). Every Qualor server also carries the
guide of its own release, under **Docs** in the top bar (`/docs`, for signed-in users).

## Pages

1. [Quick start](./quick-start.md): a server, a project and a first scan in about 15 minutes.
2. [Install the server](./install-server.md): Docker Compose or Helm, TLS, backups, upgrades and
   server settings.
3. [Users, projects and tokens](./users-projects-tokens.md): organisations, roles, projects and the
   tokens CI uses.
4. [GitLab](./gitlab.md): the CI/CD component, merge request comments and replies.
5. [GitHub](./github.md): the Actions workflow and the GitHub App for check runs and comments.
6. [Azure DevOps](./azure-devops.md): connect Services or Server, set up CI, get pull request
   comments and AI review, and create Azure Boards work items from findings.
7. [Forgejo](./forgejo.md): connect a Forgejo server, get a commit status, a summary
   comment and comments on changed lines, and scan from Forgejo Actions.
8. [Other CI systems and local scans](./other-ci.md): Jenkins, Bitbucket, any other CI, or a
   laptop.
9. [VS Code](./vscode.md): your server's issues in the editor, and checks as you type and save.
10. [Visual Studio](./visual-studio.md): your server's issues in Visual Studio, and checks as you
    type and save.
11. [Languages and analyzers](./languages-and-analyzers.md): what runs for each language, plus
    secrets, dependencies, SARIF files and coverage.
12. [Dependency licences](./dependency-licenses.md): each project's dependencies and their licences,
    and a licence policy (Business and Enterprise).
13. [Releases and versions](./releases.md): a version for each release tag, with its dependencies,
    and which versions are tracked.
14. [Dependency vulnerabilities](./dependency-vulnerabilities.md): the Vulnerabilities tab, what is
    new, and triage with reasons.
15. [SBOM upload](./sbom-upload.md): CycloneDX and SPDX files, such as an image's SBOM, as tracked
    versions.
16. [The vulnerability database](./vulnerability-database.md): the server's copy of Trivy's
    database, its source, states and re-checks.
17. [Malicious and new packages](./new-packages.md): dependencies that are known malware, that no
    registry knows, or that are a few days old.
18. [Configuration reference](./configuration.md): `qualor.yml` and environment variables.
19. [Quality gates, profiles and issues](./quality-gates.md): metrics, new code, gates, profiles and
    issue statuses.
20. [Test protection](./test-protection.md): a merge request that switches off tests, adds
    suppressions or narrows the analysis fails the gate until a person accepts it.
21. [Architecture rules](./architecture-rules.md): the layers of your project, and an issue for each
    import that crosses a boundary between them.
22. [AI assistant](./ai-assistant.md): explain an issue, suggest triage or a fix, with your own
    model.
23. [AI review](./ai-review.md): a model reviews merge requests and answers replies.
24. [Task check](./task-check.md): which requirements of the linked task a merge request implements
    and tests.
25. [Email](./email.md): the SMTP server, account emails, notifications and alerts.
26. [CLI reference](./cli.md): commands, options and exit codes.
27. [Migrating from SonarQube](./migrate-from-sonarqube.md): `qualor import sonarqube`.
28. [Migrating from Dependency-Track](./migrate-from-dependency-track.md): move SBOM uploads to
    `qualor upload-sbom`.
29. [Webhooks and REST API](./webhooks-and-api.md): events, signatures and the main endpoints.
30. [Enterprise](./enterprise.md): what a licence key adds, and how to apply it.
31. [Roles and the audit log](./roles-and-audit.md): roles, project access and the audit log.
32. [Single sign-on and SCIM](./sso-and-scim.md): OIDC, SAML, group mapping and SCIM.
33. [Compliance reports](./compliance-reports.md): OWASP Top 10, CWE Top 25, OWASP ASVS and PCI DSS
    reports.
34. [Portfolio reports](./portfolio.md): every project's quality and trends in one view.
35. [Troubleshooting](./troubleshooting.md): common errors and their fixes.
36. [AI prompts](./ai-prompts.md): prompts that let an AI agent roll Qualor out.
37. [Telemetry](./telemetry.md): what the server sends, and how to turn it off.
38. [The support bundle](./support-bundle.md): one zip of diagnostics, without secrets, for a
    support request.
39. [MCP server for AI agents](./mcp.md): Claude Code, Cursor and other agents read the gate and
    the issues.
40. [Coding agent hooks](./agent-hooks.md): local checks and stop hooks for Claude Code, Codex,
    GitHub Copilot and OpenHands (`qualor check`).
41. [Slack and Microsoft Teams](./chat-notifications.md): gate failures and a weekly security
    digest in a channel.
42. [Jira](./jira.md): create Jira issues from findings, with their status and fix comments.
43. [Fix merge requests](./fix-merge-requests.md): Qualor opens a merge request that bumps a
    vulnerable dependency, with the lockfile regenerated by your package manager.

## How Qualor works

```text
 CI job (qualor/scanner image)                         Qualor server (+ PostgreSQL)
 ┌──────────────────────────────────┐   gzip report    ┌────────────────────────────────┐
 │ qualor scan                      │ ───────────────▶ │ tracks issues across commits   │
 │  • runs the analyzers → SARIF    │                  │ classifies new vs. old code    │
 │  • lists the dependencies        │                  │ re-checks the dependency lists │
 │  • metrics, duplication, coverage│ ◀─────────────── │ evaluates the quality gate     │
 │  • git diff against the baseline │   gate verdict   │ comments on the MR / PR        │
 └──────────────────────────────────┘   (exit code)    └────────────────────────────────┘
```

- The **scanner**, the `qualor` CLI in the `qualor/scanner` image, runs in your CI job. It runs the
  analyzers, lists the dependencies, computes metrics and works out which lines are new against the
  baseline. It uploads one compressed report and waits for the gate verdict. It exits with code 1
  when the gate fails, which fails the pipeline. On a tag it records a [version](./releases.md) of
  the release instead.
- The **server**, the `qualor/server` image, stores the history in its own PostgreSQL or an external
  one. It applies your quality profiles and gates, serves the web UI and the REST API, sends
  webhooks, and comments on merge requests and pull requests. It keeps its own copy of the
  vulnerability database and re-checks the tracked dependency lists against it
  ([The vulnerability database](./vulnerability-database.md)).

## Where to get it

The images are on Docker Hub: [`qualor/server`](https://hub.docker.com/r/qualor/server),
[`qualor/scanner`](https://hub.docker.com/r/qualor/scanner) and
[`qualor/scanner-dotnet`](https://hub.docker.com/r/qualor/scanner-dotnet). The GitLab CI/CD
component is [`gitlab.com/qualor/qualor`](https://gitlab.com/qualor/qualor), and the GitHub Action
is [`qualor-dev/scan-action`](https://github.com/qualor-dev/scan-action). The Azure Pipelines
extension is [Qualor](https://marketplace.visualstudio.com/items?itemName=Qualor.qualor) in the
Visual Studio Marketplace; for Azure DevOps Server, its VSIX file is attached to the
[GitHub release](https://github.com/qualor-dev/qualor/releases)
([Pick a pipeline](./azure-devops.md#pick-a-pipeline)). You need nothing else from the repository
to run Qualor.

SonarQube and SonarCloud are trademarks of SonarSource SA. Qualor is an independent project. It is
not affiliated with, sponsored by or endorsed by SonarSource. The names are used only to describe
compatibility and to compare features.
