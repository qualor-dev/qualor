# Changelog

All notable changes to Qualor are listed here, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Forgejo as a source code host (`forgejo` SCM connection with a personal access token): a
  `qualor/<project key>` commit status, one summary comment kept up to date, review comments on
  changed lines and a note in the thread of an issue that is fixed or comes back. The scanner
  detects Forgejo Actions before GitHub Actions and adds a `scm.forgejo` block to the report.
  Migration `0044`.
  Webhooks, replies, AI review threads, fix pull requests and CI setup are not part of this first
  step. See [Forgejo](docs/guide/forgejo.md).
- `qualor scan` works outside the scanner image without setup. When an analyzer that applies to your
  files is not installed, the scan takes it from Qualor's engine bundle: an installed one, or one
  signed download. That covers Gitleaks, Qualor's own rules, sonarjs, Ruff, PMD, staticcheck and go
  vet ([Without Docker](docs/guide/other-ci.md#without-docker)). A tool on `PATH` still wins, and the
  image downloads nothing. If you already scan with the `qualor` binary:
  - A fresh agent downloads about 120 MB. Cache the directory between jobs, or turn the download off
    with `--offline` or `QUALOR_OFFLINE=1`. A bundle that is already installed is still used.
  - Analyzers that were skipped before now run, so new findings may appear.
- Architecture rules. Name the layers of your project in `qualor.yml` and which layers each may
  depend on. An import that crosses a boundary is an issue on its line, for JavaScript, TypeScript,
  Python, Java, C# and Go. Coding agents get it from `qualor check`, and test protection reports a
  merge request that loosens the rules ([Architecture rules](docs/guide/architecture-rules.md)).
  Needs a scanner 0.22 or later.
- The **Code** tab shows which committed files the last scan left out, and why: a built-in exclude,
  a pattern in `qualor.yml`, `.gitignore`, a hidden file, a symbolic link or a submodule. The scan
  log gives the number of files by reason. API: `GET /api/v0/branches/{id}/not-scanned`. Needs a
  scanner 0.21 or later.
- Coding agent hooks for Codex and GitHub Copilot.
  `qualor hook init --agent codex|copilot` adds the Stop hook to a repository, and the Claude Code
  plugin now also installs in Codex and Copilot CLI
  ([Coding agent hooks](docs/guide/agent-hooks.md)).
- Telemetry counts the use of the editor extensions, **Add repositories**, fix merge requests, Jira,
  organisation tokens and vulnerability decisions, in numbers only. The editor extensions no longer
  count as MCP clients ([Telemetry](docs/guide/telemetry.md)).
- Known malicious packages are reported. The server compares every dependency with the OpenSSF list,
  as a Blocker issue in the merge request and as a critical entry on the **Vulnerabilities** tab, in
  every edition ([Malicious and new packages](docs/guide/new-packages.md)). When you upgrade:
  - The server downloads the lists of the registries your projects use from
    `osv-vulnerabilities.storage.googleapis.com`: about 226 MB once for npm, then only changes. No
    package name is sent. A mirror and an upload work too; if you use a mirror of the Trivy database,
    fill in **Malicious packages URL** as well. The switch is in
    **Settings → Vulnerability database**.
  - Behind a firewall or with Helm `egress` rules, allow that host.
  - With nginx, change `location = /api/v0/system/vulnerability-db/file` to
    `location /api/v0/system/vulnerability-db/file` to upload a list. The Helm chart does it for you.
- Qualor can report direct dependencies that the public registry does not know, or has had for less
  than 30 days, with "Did you mean …?" for a slip in a well-known name. It is off by default, because it
  sends the names to Google's `api.deps.dev`; private names can be excluded
  ([New packages](docs/guide/new-packages.md#new-packages)).
- The engine names `malicious-packages` and `new-packages` are reserved. An imported SARIF report whose
  tool has one of them now shows as `ext-malicious-packages` or `ext-new-packages`.

### Changed

- The dependency inventory no longer lists your own folders: the members of an npm, Cargo or uv
  workspace, and `file:` dependencies in an npm lockfile. Licence issues about them close with the
  next scan.
- `qualor check` in hook formats logs from `warn` on unless `QUALOR_LOG_LEVEL` is set, so analyzer
  timings no longer reach the agent's output.

### Fixed

- Secrets in committed hidden files, such as `.env` and `.github/`, are reported. Gitleaks found
  them, but the scan dropped them with a warning. No other analyzer reads these files, and the issue
  shows only the name of the secret. A repository with such a secret gets a new issue after the
  upgrade; `sources.exclude` leaves a file out
  ([Secrets](docs/guide/languages-and-analyzers.md#secrets-gitleaks)).
- The macOS programs have a correct code signature. The old one was wrong, and macOS 27 on Apple
  silicon stops such a program at launch.
- `sonarjs`, staticcheck, go vet and gosec work when Qualor's engines are reached through a symbolic
  link, such as a linked cache or home directory. Outside the scanner image they failed there with
  `produced no SARIF output`.
- Two Qualor hooks on one stop, such as the Claude Code plugin and `.claude/settings.json`, no longer
  defeat `--max-retries`: hooks with the same flags count as one, and once Qualor has stopped blocking
  it stays that way until your next prompt.
- `qualor check` notices, such as the one after the retry limit, are now visible in Copilot CLI.
- `qualor check` and `qualor engines install` give up after 15 seconds, not two minutes, when a
  firewall drops the connection to GitHub. An install that was cancelled or killed no longer holds up
  the next one for two minutes.
- `qualor/scanner`, `qualor/server` and the VS Code extension use semver 7.8.6 (was 7.8.5 and
  7.6.3) and 6.3.2 (was 6.3.1), which fix GHSA-rfgr-cjwv-66j6: a crafted `engines.node` in the
  `package.json` of a scanned repository could hold the `sonarjs` engine until its timeout.
- `qualor/scanner` uses postcss-selector-parser 7.2.1 (was 7.1.6), which fixes GHSA-67xj-gfww-g738: a
  crafted CSS selector in a scanned repository could hold `stylelint` until its timeout.
- Development dependencies: vite 8.3.7 (was 8.3.3), which fixes GHSA-p4f5-76q4-ffq7, parse5 8.1.1
  (was 8.0.1), which fixes CVE-2026-133245, and domutils 4.1.2 (was 4.0.2), which fixes
  GHSA-42h4-gpjh-8xhf and GHSA-67qx-9g9r-35qr. Qualor ships none of them.

## [0.20.1] - 2026-12-15

### Fixed

- Qualor for Visual Studio: switched VSIX manifest `<Tags>` to semicolon-separated tags so Visual
  Studio Marketplace accepts the package (`VsixPub0023`), and added a build-time verifier guard in
  `tools/vs/verify.ts`.
- Code quality and security hardening: cleared all open Qualor self-scan findings across the CLI,
  server, tooling, and Visual Studio extension (cognitive complexity refactors, linear-time regex
  rewrites eliminating ReDoS hotspots, and `RandomNumberGenerator` retry jitter in `TokenPusher`).
- Development dependencies: removed unused `@microsoft/eslint-formatter-sarif` and pinned `css-what`
  (`8.1.0`), `glob` (`14.0.6`), and `diff` (`8.0.3` for Mocha) in `pnpm-lock.yaml` to close all open
  Dependabot alerts.

## [0.20.0] - 2026-12-15

Qualor 0.20 adds `qualor check` with Stop hooks for Claude Code and OpenHands, a Dependency-Track drop-in `/api/v1/bom` SBOM API, Qualor for Visual Studio, and organisation access tokens (`qlr_org_`). It also brings automatic SCIM adoption for existing SSO accounts, the `qualor-rules` 2026.12.2 C# security maintenance pack, and the December 2026 refresh moving `qualor/server` to Debian 13 distroless alongside updated base images and analyzers.

### Added

- Dependency-Track drop-in BOM API (`POST /api/v1/bom` multipart, `PUT /api/v1/bom` JSON with
  base64 `bom`, and `GET /api/v1/bom/token/:uuid`): existing JSON SBOM upload steps
  (`DependencyTrack/gh-upload-sbom`, Dependency-Track Maven and Gradle upload plugins, `curl`, and
  upload-only `dtrack-audit` runs) work across all editions once pointed at `$QUALOR_URL` with a
  Qualor token, provided `projectName` is a valid Qualor project key (or `project` is a Qualor
  project UUID). Accepts `X-Api-Key` (scoped to `/api/v1/bom*` only) or `Authorization: Bearer`,
  ingests CycloneDX 1.2–1.7 JSON and SPDX 2.2–2.3 JSON synchronously, and supports `autoCreate`
  project creation with organisation (`qlr_org_`) or personal (`qlr_pat_`) tokens
  ([Migrating from Dependency-Track](docs/guide/migrate-from-dependency-track.md),
  [SBOM upload](docs/guide/sbom-upload.md#dependency-track-drop-in-api)).
- `qualor check`: fast local security, code quality, secret, and test-protection checks on
  uncommitted changes (`text`, `json`, `claude-hook`, and `openhands-hook` formats), with
  changed-line filtering, retry and stall loop protection, fail-open hook error handling, and
  optional connected mode for server quality profiles and triaged issues
  ([Coding agent hooks](docs/guide/agent-hooks.md)).
- `qualor engines install`: downloads and verifies (`SHA256SUMS` Cosign signature and SHA-256)
  or installs from `--from-file` the local analyzer engines and rules pack into the user cache
  ([CLI reference](docs/guide/cli.md#qualor-engines-install)).
- `qualor hook init`: idempotent Stop hook setup for Claude Code (`.claude/settings.json`) and
  OpenHands (`.openhands/hooks.json`) ([CLI reference](docs/guide/cli.md#qualor-hook-init)).
- Claude Code marketplace and plugin manifests (`.claude-plugin/marketplace.json`,
  `integrations/claude-plugin/`) plus OpenHands hook config (`integrations/openhands/hooks.json`).
- Qualor for Visual Studio: extension for Visual Studio 2022 and Visual Studio 2026 (64-bit) on
  Windows, showing server issues, live local checks, quality gate status, rule descriptions, issue
  actions, and AI fix diffs, with a signed `.vsix` and verified runtime archive
  ([Visual Studio](docs/guide/visual-studio.md)).
- Organization access tokens (`qlr_org_`): organisation-scoped tokens for CI and automation with
  explicit `read`, `projects:create`, and `analysis:write` scopes, managed in **Settings →
  Organization tokens** and `/api/v0/organizations/:id/tokens`
  ([Organization tokens](docs/guide/users-projects-tokens.md#organization-tokens)).
- **Inherited access** on **Project → Access** and `GET /api/v0/projects/:id/inherited-access`:
  paginated read-only view of active instance admins and organisation members who inherit access to
  a project ([Managing members](docs/guide/roles-and-audit.md#managing-members)).

### Changed

- Base images and pinned analyzers refreshed for December 2026: `qualor/server` moved from Debian 12
  distroless (EOL upstream) to `gcr.io/distroless/cc-debian13` with `node:22.24.0-trixie` and
  PostgreSQL 18.7; `qualor/scanner` updated to `node:22.24.0-bookworm-slim` (with `apt-get upgrade`
  for current Debian 12 security fixes), Go 1.27.5 with `staticcheck` 2026.2.2 (for Go 1.27.2+
  export data compatibility), Eclipse Temurin 17.0.21.1+2, Trivy 0.77.0 with the 2026-12-15
  vulnerability database and `trivy-checks` 2.3.1, PMD 7.30.0 (removing `jline`'s builtins/telnet
  CVEs), .NET SDKs 8.0.428 and 10.0.405, `github.com/klauspost/compress` 1.21.0 in Gitleaks, and
  `golang.org/x/net` 0.65.0 in `gosec`. Debian source manifests regenerated and `.trivyignore` /
  `deploy/scanner/.trivyignore.yaml` audited through 2027-03-31.
- Qualor's own security rules (`qualor-rules` 2026.12.2, was 2026.12.1): C# security maintenance
  release updating 26 C# rules and Qualor's Roslyn taint engine. Hardens path-traversal segment and
  containment guards (`.`, `..`, Windows volume separators, `OrdinalIgnoreCase`, `is false`/OR
  guards, request-chosen prefixes), scopes `Uri` membership guards, follows local-variable lambdas,
  detects decode-of-encode XSS (including `JavaScriptEncoder`), catches branched shell names and
  `Process.StandardInput` shell command injection, `DataTable`/`DataView` filter injection,
  `Request.Host` SSRF, `XmlUrlResolver` initializers, and HTTP-request-chosen types in
  `XmlSerializer`/`DataContractSerializer`, binds TLS validation callback receivers to real .NET
  types, widens standalone C# test-project exclusions (`Tests/`, `UnitTests/`, `IntegrationTests/`,
  `Test/`), and speeds up the shared C# source block across all 14 request-taint carriers.
- Enterprise: SCIM user creation (`POST /Users`) adopts existing non-SCIM accounts on the same
  single sign-on connection automatically, matching by sign-in username claim or verified email
  even when **Link to an existing account with the same verified email** is off. Existing history,
  roles, and sign-in links stay intact, while instance admins and deactivated accounts are never
  adopted automatically
  ([People who signed in before SCIM](docs/guide/sso-and-scim.md#scim-with-entra-id-and-okta)).

### Fixed

- Test protection mistook a file whose whole text was one of the words it used internally
  (`binary`, `missing`, `too_large`, `not_utf8`, `skipped`, `unreadable`) for a file it could not
  read or did not find. A suppression added to such a file went unreported, a test file got a
  false "binary" warning, and such a `qualor.yml`, ignore file or analyzer configuration was not
  compared or was taken for a missing one.
- Test protection took `configFile: default` for `configFile: qualor-default`. A configuration
  file named `default` is now read and compared like any other.

## [0.19.0] - 2026-12-08

Qualor 0.19: the quality server for AI coding agents. Task check shows which requirements of the linked task a merge request implements and tests, and test protection fails a change that switches off tests, silences findings or narrows the analysis. Both are free in every edition.

### Added

- Qualor's own security rules (`qualor-rules` 2026.12.1): 59 new security rules across JavaScript,
  TypeScript, Python, Java, Go and C# (128 security rules total: 94 issues and 34 hotspots, plus
  278 code quality rules). New issue rules cover JWT signature verification bypass, broken ciphers
  and ECB mode (JS/TS, Python, C#), zip slip (JS/TS, C#), XXE (JS/TS), unsafe deserialization and
  YAML schemas (JS/TS, Python, Java Jackson/SnakeYAML), NoSQL injection (Python, Java, Go, C#),
  LDAP injection (JS/TS, Python, Go), XPath injection (JS/TS), dynamic imports and unsafe
  reflection (JS/TS, Python, Java, C#), code injection (Java, C#), template injection (C#) and
  browser DOM XSS (`qualor:js/dom-xss`). New security hotspots cover weak hashes, non-cryptographic
  randomness, cookies without `Secure`/`HttpOnly`, permissive CORS with credentials, disabled
  CSRF, debug mode, log injection and Razor raw HTML (`qualor:csharp/razor-raw-html`).
- Six new frameworks in Qualor's security rules: NestJS, Koa and browser DOM (JS/TS), Spring
  WebFlux (Java), Fiber v2/v3 (Go) and classic ASP.NET (`System.Web`, MVC 5, Web API 2 in both
  OpenGrep and Qualor's Roslyn C# engine), alongside targeted coverage extensions (Mako and
  `compile_expression`, Python `regex` and Django `__regex`, Java BouncyCastle, zipfs, JEXL,
  dom4j/JDOM and LDAP DNs, Go `gorilla/sessions` and `gin-contrib/sessions`).
- SonarQube import maps 14 more commercial taint rules to the new `qualor-rules` 2026.12.1 issue
  rules (`javasecurity:S5147`, `S6173`, plus `S5334` also targeting `qualor:java/code-injection`;
  `jssecurity`/`tssecurity:S2078`, `S2091`, `S5335`, `S5696`, `S6096`; `pythonsecurity:S2078`,
  `S5147`; `roslyn.sonaranalyzer.security.cs:S5147`, `S5334`, `S6096`, `S6173`, `S7044`), and
  all remaining curated rule mappings are reviewed.
- Test protection: on a merge request scan, the scanner reports switched-off tests, added or moved
  suppressions and a narrowed analysis as issues of the new built-in engine `guard`. A suppression
  is a comment, annotation, attribute or marker that hides findings or takes lines out of coverage.
  A suppression kept on a line the change edits is reported too. Tests are read in JavaScript,
  TypeScript, Python, Java, Kotlin, C# and Go; suppressions and analysis changes count in every
  language. A person accepts these issues in Qualor: `qualor_transition_issue` refuses them, and
  the AI assistant suggests no fix for them. The merge request comment and the merge request's page
  list them under "Tests in this change". The `*` quality profile switches each rule off
  ([Test protection](docs/guide/test-protection.md)).
- Task check: Qualor reads the task linked to a merge request (a GitHub or GitLab issue, an Azure
  Boards work item, a Jira issue) and shows which of its requirements the change implements and
  tests, in the merge request's comment, on its page in Qualor and through the MCP tool
  `qualor_task_check`. An AI reads the task; Qualor measures that each named test exists and that
  the cited lines are covered. Off by default: an organisation admin switches it on in Settings →
  AI ([Task check](docs/guide/task-check.md)).

### Changed

- The images pin `qualor-rules` 2026.12.1 (was 2026.12.0).
- Qualor for VS Code is on [Open VSX](https://open-vsx.org/extension/qualor/qualor-vscode) too, for
  VSCodium, Cursor and Windsurf ([Install](docs/guide/vscode.md#install)).
- The "Prompt for an AI agent" block of the summary comment now follows the AI review section and
  also lists Task check's open requirements ([AI review](docs/guide/ai-review.md)).
- Masking finds more secrets before text goes to an AI provider: AWS secret keys next to their key
  ID, and values of 8 characters or more after a label such as `password:` in prose
  ([AI review](docs/guide/ai-review.md#how-secrets-are-masked)).
- Telemetry counts Task check and test protection, in numbers only
  ([Telemetry](docs/guide/telemetry.md)).

### Upgrade notes

- After the server and the scanner move to 0.19, a merge request that switches off a test, adds a
  suppression or narrows the analysis fails "Qualor way" until a person accepts the finding
  ([Test protection](docs/guide/test-protection.md)).
- `guard` is a reserved engine id: a `sarif:` entry with `engine: guard` is a configuration error,
  and a SARIF file whose tool is named `guard` is reported under `ext-guard`
  ([External SARIF](docs/guide/languages-and-analyzers.md#external-sarif)). Issues that an external
  engine named `guard` already holds are treated as test protection issues after the upgrade. On a
  merge request, the first analysis that runs test protection closes them; on other branches they
  stay open.

## [0.18.1] - 2026-12-02

### Changed

- Qualor for VS Code is on the
  [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=Qualor.qualor-vscode).
  VSCodium, Cursor and Windsurf install the file of their platform from the GitHub release until
  Qualor is listed on Open VSX ([Install](docs/guide/vscode.md#install)).

### Fixed

- VS Code on Windows: when Smart App Control refuses the program that OpenGrep unpacks, the
  **Local checks** view says `Windows blocked opengrep.exe` with what to do, instead of "exited with
  code 1" ([Troubleshooting](docs/guide/vscode.md#troubleshooting)).

### Security

- The scanner reads repository files and tool output in linear time where a crafted value made a
  regular expression take quadratic time: `composer.json`'s `vendor-dir`, `.swiftlint.yml`'s
  `included` and `excluded`, Gitleaks' version line and the comments of a PMD ruleset. So does the
  server for the parameters of a vulnerability database mirror's `WWW-Authenticate` header.

- `qualor/scanner` and the VS Code extension: the `sonarjs` engine uses cross-spawn 7.1.2 (was
  7.0.6), which fixes CVE-2026-137199, and the HTML and CSS linters use glob 14.0.6 (was 14.0.3),
  which fixes CVE-2026-137196.
- Both engines use minimatch 11.0.10 (was 11.0.7), which fixes CVE-2026-140006 and
  CVE-2026-140007.

## [0.18.0] - 2026-12-02

### Added

- Qualor for VS Code: the server's open issues on the files you open, local checks while you type and
  when you save, the quality gate, and actions on an issue (rule description, false positive, won't
  fix, AI explanation). It works without a server too, and also in VSCodium, Cursor and Windsurf
  ([VS Code](docs/guide/vscode.md)).
- Sign in to the extension from the browser or with a personal token, and bind each folder to a
  project and branch by the git remote, `qualor.yml` or a picker
  ([Sign in](docs/guide/vscode.md#sign-in),
  [Bind a folder to a project](docs/guide/vscode.md#bind-a-folder-to-a-project)).
- The Qualor view in the Activity Bar: the connection and its quality gate, the branch's open issues
  by file or severity, and the local checks that were skipped or blocked
  ([The Qualor view](docs/guide/vscode.md#the-qualor-view)).
- Local checks in the editor: Qualor's code quality rules, Gitleaks, Ruff and sonarjs while you
  type, and Qualor's security rules, PMD, staticcheck and go vet when you open or save a file
  ([What runs where](docs/guide/vscode.md#what-runs-where)).
- Suggest a fix with AI in the editor: review it as a diff and apply it with one click
  ([Actions](docs/guide/vscode.md#actions)).
- **Open in VS Code** on an issue's page opens the file at its line in the folder bound to the
  project ([Actions](docs/guide/vscode.md#actions)).
- The release carries the extension as six VSIX files (Windows x64, macOS on Apple silicon and Intel,
  Linux x64 and arm64, and a universal one for other platforms), for a closed network. They are
  published to the Visual Studio Marketplace and Open VSX ([Install](docs/guide/vscode.md#install)).
- `qualor lsp`, the language server the extension runs ([CLI reference](docs/guide/cli.md#qualor-lsp)).
- The Windows programs Qualor ships are signed. Windows shows the publisher as Gurfing Oy
  ([Versions](docs/guide/vscode.md#versions)).
- Qualor's own code quality rules, on ast-grep, for C#, Java, Python, Go, JavaScript and TypeScript. They run in the scanner and in
  the editor
  ([Code quality rules](docs/guide/languages-and-analyzers.md#code-quality-rules-qualor)).
- The OAuth scopes `api:read` and `api:write` for editor apps. An editor app's login works on the
  REST API only and an MCP app's on `/mcp` only, so each refuses the other's tokens
  ([Editor extensions](docs/guide/mcp.md#editor-extensions)).
- `GET /api/v0/projects/by-repository?remote=` finds the projects mapped to a git remote, including
  projects mapped by a GitLab numeric id or an Azure DevOps repository GUID.
  `GET /api/v0/projects/:id/branches?name=` finds a branch by name
  ([API](docs/guide/webhooks-and-api.md)).

### Changed

- A refresh token that was just replaced stays valid for 30 seconds for the same app, so processes
  that renew a login at the same moment are not signed out
  ([Troubleshooting](docs/guide/mcp.md#troubleshooting)).
- `GET /api/v0/issues` items carry `fingerprint`, `lineHash`, `contextHash` and the rule's `cwe`, and
  branch items carry `lastScannerVersion` ([API](docs/guide/webhooks-and-api.md)).
- When `scm.mainBranch` is not set, a branch scan uses the project's **Main branch** setting on the
  server before CI's default branch, `origin/HEAD` or `main`
  ([Configuration](docs/guide/configuration.md)).
- The images pin `qualor-rules` 2026.12.0, the first rules pack with the code quality rules. Its
  security rules are those of 2026.10.7.
- Files matching `tests.py`, `tests/**/*.py`, `test/**/*.cs` and `tests/**/*.cs` count as test code by
  default, so a Django app's `tests.py`, a Python `tests/` package and a .NET repository's `test/` or
  `tests/` projects are no longer scanned as main code
  ([Languages and analyzers](docs/guide/languages-and-analyzers.md#what-is-scanned)).

### Fixed

- On Windows, `staticcheck` runs: Qualor read its version line, which begins `staticcheck.exe`, as
  no version and skipped it.

### Security

- `qualor/scanner` and the VS Code extension: the `sonarjs` engine and the HTML and CSS linters use
  minimatch 11.0.7 (was 11.0.3), which fixes GHSA-cf2h-pxjq-68xw.

## [0.17.1] - 2026-11-30

### Changed

- `sonarjs`: discovers nested `tsconfig.json` files and follows TypeScript project `references` in
  monorepos, analyses each project separately (releasing TypeScript caches between projects), and
  lints both untyped files and multi-project groups in parallel worker threads.
- `sonarjs` and `qualor`: skip files larger than 1 MiB (matching OpenGrep's `--max-target-bytes`
  bound) and log how many were skipped.
- `qualor`: passes only OpenGrep rule files matching the languages in scope and sets container-aware
  `-j` parallelism.
- Security rules pack pinned to `qualor-rules` 2026.10.7: JavaScript/TypeScript taint rules gate on
  HTTP handler signatures in OpenGrep's prefilter so non-server files are skipped before parsing.
- Debug logging (`QUALOR_LOG_LEVEL=debug`) prints a scope discovery summary (counts by kind and
  language, total size, and the five largest files of 256 KiB or more).
- The Qualor extension for Azure Pipelines is public in the
  [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=Qualor.qualor):
  Azure DevOps Services installs it from there
  ([Pick a pipeline](docs/guide/azure-devops.md#pick-a-pipeline)).
- The extension and its task show the Qualor icon.

## [0.17.0] - 2026-11-25

### Added

- Azure DevOps, on Azure DevOps Services and on Azure DevOps Server 2022 or later. An organisation
  admin connects it with a service principal or a personal access token, tests it and maps each
  project to a repository ([Azure DevOps](docs/guide/azure-devops.md#connect)).
- On a pull request, Qualor posts a `qualor/<project key>` status, a summary thread and a thread on
  each new issue. A Status check policy on that status blocks the merge when the gate fails
  ([Block the merge on the gate](docs/guide/azure-devops.md#block-the-merge-on-the-gate)).
- AI review, replies and commands work on Azure DevOps pull requests. Service hooks deliver the
  replies and commands at once
  ([AI review](docs/guide/azure-devops.md#ai-review-replies-and-commands),
  [Service hooks](docs/guide/azure-devops.md#service-hooks)).
- Fix pull requests, and AI fix suggestions as threads with **Apply**
  ([Fix pull requests](docs/guide/azure-devops.md#fix-pull-requests)).
- Azure Boards, in every edition: **Create work item** turns a code issue of the main branch or a
  vulnerability into a work item. Qualor shows its id and state, and adds a note to its discussion
  when the problem is gone or back ([Azure Boards](docs/guide/azure-devops.md#azure-boards)).
- A Project admin maps each project in **Project → Settings → Azure Boards**: an Azure DevOps
  project, a work item type Qualor can fill, the area and iteration paths and up to 10 tags. A
  project uses Jira or Azure Boards, not both
  ([Map a project to Azure Boards](docs/guide/azure-devops.md#map-a-project-to-azure-boards)).
- **Create work items for new vulnerabilities** creates work items at or above a severity. It is
  off by default. Business and Enterprise add **Exploited vulnerabilities (CISA KEV)**
  ([The automatic rule](docs/guide/azure-devops.md#the-automatic-rule)).
- **Test** on an Azure DevOps connection says when the identity may not create work items in a
  mapped project.
- API: the Azure Boards routes ([Webhooks and API](docs/guide/webhooks-and-api.md)); `boards` and
  `boardsLinkable` on issues and vulnerabilities; `work_items` in a connection test's
  `missingAccess`.
- **Add repositories** sets up CI on Azure DevOps: it opens a pull request with the pipeline file,
  creates the pipeline and its secret variable, and adds a Build validation policy that does not
  block the merge ([Add repositories and set up CI](docs/guide/azure-devops.md#add-repositories-and-set-up-ci)).
- The `Qualor@0` task of the Qualor extension for Azure Pipelines, and pipeline files that run the
  scanner with `docker run` and need no extension
  ([Pick a pipeline](docs/guide/azure-devops.md#pick-a-pipeline)). The extension's VSIX file is
  attached to the GitHub release. On Azure DevOps Services, use the `docker run` files until its
  Marketplace listing is public.
- The scanner detects Azure Pipelines by itself. The project key is `<project>/<repository>`, with
  characters a key cannot hold replaced by `-`, the key **Add repositories** gives
  ([The project key](docs/guide/azure-devops.md#the-project-key)).
- Telemetry reports whether an Azure DevOps connection exists, and counts pull request analyses and
  analyses that ran in Azure Pipelines ([Telemetry](docs/guide/telemetry.md)).
- Opt-in cleanup of inactive branches and merge requests: an instance admin sets a server default in
  **Settings → Cleanup**, a project admin overrides it per project, and the main branch, tracked
  branches and your keep patterns stay
  ([Clean up old branches and merge requests](docs/guide/users-projects-tokens.md#clean-up-old-branches-and-merge-requests),
  issue #38).

### Changed

- A new Qualor icon: a ring that reads as Q, with a dot set into it. It replaces the magnifier in
  the browser tab, the header, the sign-in page and the email header.
- The coverage meters and the quality gate's emblem are now the Qualor ring. Coverage fills the
  ring clockwise; with no data the ring stays empty and its dot hollow. The gate's dot is green when
  the gate passed, red when it failed and amber on an error.
- New illustrations in the same style on the sign-in, server-unavailable and not-found pages and in
  empty lists. A filter that matches nothing has its own picture. On wide screens a project's
  header shows the mark in its corner, in place of the halftone picture.
- AI review and fix-suggestion texts say "pull request" on GitHub and Azure DevOps.

### Security

- The `qualor/scanner` image keeps `QUALOR_TOKEN` out of the analyzers' environment: its entrypoint,
  `/usr/local/bin/qualor-entrypoint`, hands the token to `qualor` on a file descriptor
  ([Environment variables](docs/guide/configuration.md#environment-variables-scanner)). A job that
  replaces the entrypoint, such as a GitLab job with `entrypoint: ['']`, runs `qualor` directly and
  keeps the token in the environment.
- The scanner's own git calls ignore the repository's hooks and `core.fsmonitor`.

### Upgrade notes

- Migrations 0034 to 0038 run at the server's first start.
- The cleanup of inactive branches and merge requests is off after the upgrade.
- Move the server to 0.17 before you point an Azure Pipelines task at it.

## [0.16.0] - 2026-11-19

### Added

- Fix merge requests, in every edition: Qualor opens a merge request that bumps a vulnerable
  dependency, and your package manager regenerates the lockfile. It opens one per package, for npm,
  pnpm, Yarn, Go, Maven, uv and Poetry ([Fix merge requests](docs/guide/fix-merge-requests.md)).
- **Create fix MR** on a row of the **Vulnerabilities** tab, or the **Fix MR** card of a Trivy
  issue, requests a fix. **Request fix MRs for new vulnerabilities** requests them by itself; it is
  off by default ([The automatic mode](docs/guide/fix-merge-requests.md#the-automatic-mode)).
- **Allow fix MRs** on the connection and **Project → Settings → Fix MRs** start off. The token
  needs GitLab's `api` scope and Developer role, or the GitHub App's `contents: write` and
  `pull_requests: write` ([Turning it on](docs/guide/fix-merge-requests.md#turning-it-on)).
- The fix job runs `qualor fix` in your CI, with your package managers and registry access. Add it
  with the GitLab component's `fix: true`, with `qualor-dev/scan-action/fix@v0.16`, or with the
  scanner image's `qualor` binary ([The fix job](docs/guide/fix-merge-requests.md#the-fix-job)).
- The server never runs a package manager. It checks the manifests and lockfiles the fix job
  uploads by content, then commits them and opens the merge request.
- API: `/projects/{id}/fixes`, `/projects/{id}/fixes/settings` and `/fixes/{id}`; `fix` and
  `fixable` on vulnerabilities and issues; `fixMrsAllowed` on SCM connections.
- SBOM upload, in every edition: a CycloneDX (1.2 to 1.7) or SPDX (2.2, 2.3) JSON file becomes a
  version whose packages the server checks. **Upload SBOM** sits on the **Vulnerabilities** and
  **Dependencies** tabs; CI uses `qualor upload-sbom` ([SBOM upload](docs/guide/sbom-upload.md)).
- An image SBOM's `deb`, `rpm` and `apk` packages are checked against the advisories of its
  distribution. Those of RHEL 10 and CentOS 10 are stored but not checked
  ([OS packages](docs/guide/sbom-upload.md#os-packages)).
- A version label belongs to its highest source: a tag scan, then an SBOM, then a branch label. An
  upload onto a tag-scan version answers 409 `VERSION_LABEL_TAKEN`
  ([Precedence](docs/guide/sbom-upload.md#precedence)).
- **Delete version** in a version's row menu on the **Vulnerabilities** tab deletes any version
  (Project admin and above). Analyses and compliance reports stay
  ([Delete a version](docs/guide/releases.md#delete-a-version)).
- Business and Enterprise: **Export SBOM** on the **Dependencies** tab downloads the branch or
  version shown, also while vulnerability monitoring is off
  ([The Dependencies tab](docs/guide/dependency-licenses.md#the-dependencies-tab)).
- Where used, in every edition: **Packages** in the top bar finds a package by name or purl in
  every project, branch and version you can read, with its open vulnerabilities. The MCP tool is
  `qualor_package_usages` ([Where used](docs/guide/dependency-vulnerabilities.md#where-used)).
- API: `PUT /projects/sbom`, `DELETE /projects/{id}/versions/{versionId}` and
  `GET /packages/usages`; a version's `source` can be `sbom`.
- The guide's [Migrating from Dependency-Track](docs/guide/migrate-from-dependency-track.md) maps
  Dependency-Track's projects, BOM uploads and component search to Qualor.
- Jira, in every edition: **Create Jira issue** turns a code issue of the main branch or a
  vulnerability into a Jira issue. Qualor shows its status, and comments on it when the problem is
  gone or back. Jira Cloud, and Data Center or Server 9.0 or later ([Jira](docs/guide/jira.md)).
- An Organization admin connects Jira in **Settings → Jira**, and a Project admin maps each project
  in **Project → Settings → Jira** ([Map a project](docs/guide/jira.md#map-a-project)).
- **Automatic creation** creates Jira issues for new vulnerabilities at or above a severity. It is
  off by default. Business and Enterprise add **Exploited vulnerabilities (CISA KEV)**
  ([The automatic rule](docs/guide/jira.md#the-automatic-rule)).
- New setting `QUALOR_JIRA_INTERNAL_HOSTS` (Helm `config.jiraInternalHosts`): a Jira Data Center
  on your network, or on plain `http`. Links back to Qualor need `QUALOR_PUBLIC_URL`
  ([Connect Jira Data Center or Server](docs/guide/jira.md#connect-jira-data-center-or-server)).
- API: `/organizations/{id}/jira`, `/projects/{id}/jira`, `/projects/{id}/jira/links` and
  `/jira-links/{id}`; `jira` on issues and vulnerabilities; permission `org.jira.manage`.
- Infrastructure as code, in every edition: Trivy's misconfiguration checks on Terraform,
  CloudFormation, Kubernetes, Helm, Dockerfiles and ARM give security issues that count in the gate
  ([Infrastructure as code](docs/guide/languages-and-analyzers.md#infrastructure-as-code-trivy)).
- The `trivy-iac` pass runs offline, with trivy-checks 2.3.0 pinned in `qualor/scanner`. Outside
  the image, `QUALOR_TRIVY_CHECKS_DIR` names the checks; without them, the scan warns
  `IAC_CHECKS_EMBEDDED`.
- Organisations can be deleted ([#37](https://github.com/qualor-dev/qualor/issues/37)): an
  instance admin deletes one with all its projects in **Settings → Organizations**, typing its key
  ([Delete an organisation](docs/guide/users-projects-tokens.md#delete-an-organisation)).
- An instance admin can rename a user with **Edit** in **Settings → Users**. The user keeps their
  password, roles, tokens and sessions, and single sign-on and SCIM keep working
  ([Rename a user](docs/guide/users-projects-tokens.md#rename-a-user)).
- API: `DELETE /organizations/{id}?confirm=<key>` (409 `LAST_ORGANIZATION` for the last one),
  `deleting` on organisations, `username` in `PATCH /users/{id}`; audit `organization.deleted`.

### Changed

- The GitHub workflow templates and the CI setup for GitHub use `actions/checkout` and
  `actions/cache` v5.1.0, on Node 24: a self-hosted runner needs 2.327.1 or later. GitHub
  Enterprise Server stays on v4 ([GitHub](docs/guide/github.md#2-the-workflow)).
- `qualor/scanner` is about 2.7 GB (was 4.1 GB) and `qualor/scanner-dotnet` about 4.4 GB (was
  5.8 GB). Their own Trivy database keeps library sources only; a scan uses it only when it cannot
  get one from the server ([Sources](docs/guide/vulnerability-database.md#sources-and-licences)).
- Business and Enterprise: the day-one exploited email goes out once per project. Turning
  monitoring or the feature off and on, or replacing the main branch, no longer sends it again
  ([Vulnerability emails](docs/guide/email.md#vulnerability-emails)).
- A branch whose scan found no dependencies counts as scanned. The projects list shows "No critical
  or high" for such a main branch instead of "–", and packages added later alert as new.
- **Settings → Vulnerability database** names the file of each upload button and the size limit
  of a refused upload. Its footer credits CISA KEV and FIRST EPSS as their terms ask.
- An uploaded Trivy database may carry pax headers, unless they set a size or a name. New limits
  stop an archive that unpacks to more than 6 GiB or for more than 10 minutes, and an upload that
  takes more than an hour ([States](docs/guide/vulnerability-database.md#states)).
- On the **Vulnerabilities** tab, a row shows the KEV date, "Used in ransomware" and the EPSS
  percentile as text, and the row menu works with the arrow keys. With the server's monitoring
  switch off, the tab and the project's **Vulnerability monitoring** panel say so.
- `PATCH /projects/{id}/versions/{versionId}` with the tracking a version already has writes no
  audit entry and queues no re-check. A tag scan refused for its label emails the watchers.
- Business and Enterprise: a SAML connection can be saved disabled without the identity provider's
  values (`null` in the API), so its SP values can go into Entra ID or Okta first. **Test** says
  `incomplete` until then ([SAML](docs/guide/sso-and-scim.md#add-a-saml-connection)).

### Fixed

- Dependency-Track and Trivy apply Qualor's CycloneDX VEX. It names each decision under every id
  Trivy reports, GHSA and OSV ids included, and names its SBOM by a stable serial number
  ([Which file a tool reads](docs/guide/dependency-vulnerabilities.md#which-file-a-tool-reads)).
- The upgrade writes the project decisions that the 0.15 upgrade missed for Trivy issues on `main`
  that were closed while False positive or Won't fix
  ([Migrated decisions](docs/guide/dependency-vulnerabilities.md#migrated-decisions)).
- The highest fixed version ("Fix x.y.z") follows version order on the **Vulnerabilities** tab and
  in alerts, so 4.17 ranks above 4.9.
- A crashed re-check holds up the next one for about 5 minutes, not 30. One bad `.trivyignore`
  entry no longer drops the whole list from a re-check.
- Business and Enterprise: a daily vulnerability digest delayed past midnight UTC no longer makes
  the next day's digest drop its items.
- A version keeps its dependency list when its analysis is deleted, so its SBOM and VEX export and
  its compliance report still work.
- A vulnerability decision on a project you cannot see answers 404, not 422. A refused or failed
  decision costs nothing against the rate limit
  ([The rate limit](docs/guide/dependency-vulnerabilities.md#the-rate-limit)).
- The scanner's database cache inside the checkout stays out of every scan, so a lockfile planted
  there never enters the dependency list.
- `VULNERABILITY_DB_FETCH_FAILED` names the cause, such as `size mismatch`, `checksum mismatch` or
  a slow unpack, not "unexpected response" ([Troubleshooting](docs/guide/troubleshooting.md)).
- The server removes only its own copies in `QUALOR_VULNDB_DIR`. Before, a directory of yours named
  like one could be removed. An upgraded server also removes the copy 0.15 left, about 1.6 GiB.
- Enterprise: the compliance PDF of a version no longer lists its dependency findings twice. The
  Compliance tab says when a project has more than its newest 100 versions
  ([Compliance reports](docs/guide/compliance-reports.md#the-formats)).
- With the embedded database, the server starts after a crash, such as an out-of-memory kill, that
  left PostgreSQL's lock file behind. Before, the container restarted in a loop
  ([Start](docs/guide/install-server.md#start)).
- Before code goes to the AI provider, Qualor masks a URL password made only of digits and the
  password of a URL with a very long user name. Before, both could reach the provider
  ([What is sent, and where](docs/guide/ai-assistant.md#what-is-sent-and-where)).
- Business and Enterprise: single sign-on with Microsoft Entra ID over OIDC stores people's emails,
  with the optional claims `email` and `xms_edov` in the ID token
  ([Microsoft Entra ID](docs/guide/sso-and-scim.md#microsoft-entra-id)).
- The user menu no longer offers **Change password** to an account without a password (single
  sign-on only), and `/change-password` says why instead of showing a form.
- A server stopped right after it started, such as a pod restarted at once, now shuts down
  cleanly. Before, the stop could kill it before its workers and database were closed.

### Security

- A guest of the demo mode could change things when `QUALOR_DEMO_USER` was set in another letter
  case than the account's name. The name now matches in any letter case.
- `qualor/scanner`: the `gosec` engine is built with go.opentelemetry.io/otel/trace 1.47.0 (was
  1.45.0), which fixes GHSA-q7gw-24fr-5p69.
- `qualor/scanner`: the `gosec` engine is built with golang.org/x/crypto 0.59.0 (was 0.58.0), which
  fixes GO-2026-5932.
- The release pin check (`tools/release/check-pins.sh`) installs dnspython 2.9.2 (was 2.9.0), which
  fixes GHSA-vvf4-9x63-8xvv.

### Known issues

- Enterprise: with one Entra ID app for SAML and SCIM, SCIM answers 409 for people who signed in
  before it, such as after a move from Business. Set up SCIM before people sign in; deactivate
  leavers in **Settings → Users** ([SCIM](docs/guide/sso-and-scim.md#scim-with-entra-id-and-okta)).

### Upgrade notes

- Migrations 0027 to 0033 run at the server's first start. Migration 0031 builds two search indexes
  for **Packages**: about 25 MB per million inventory rows, 3 seconds for 2.4 million
  ([Upgrades](docs/guide/install-server.md#upgrades)).
- After its first start, the server re-checks every tracked branch and version once, in the
  background ([The re-check](docs/guide/vulnerability-database.md#the-re-check)).
- The 0.16 scanner reports `trivy-iac` issues in repositories with infrastructure files. Those on
  lines a change did not touch are not new code. `analyzers.trivy-iac.enabled: false` turns the
  pass off. Outside the scanner image, it needs Trivy on `PATH`, or the scan is incomplete.
- Move the server to 0.16 before you add `qualor upload-sbom` or the fix job to CI: both need a
  0.16 server.

## [0.15.1] - 2026-11-13

### Changed

- When **Add repositories** cannot set up CI, the server log line
  `repository setup could not set up CI` names the step that failed (`read`, `branch`, `files`,
  `secret`, `variables` or `merge_request`) and the request, such as
  `PUT /repos/{owner}/{repo}/contents/{path}`. The request never includes the names of the
  repository, branch or file. A refused read now says "refused a request to read the repository",
  not "refused the change"
  ([GitHub](docs/guide/github.md#troubleshooting), [GitLab](docs/guide/gitlab.md#troubleshooting)).

### Fixed

- **Add repositories** sets up CI in a GitHub repository that a user account owns. Before, CI setup
  failed there with "GitHub refused the change" every time: GitHub answers HTTP 422 when Qualor
  looks for organisation secrets in such a repository, and Qualor took that for a refusal
  ([#34](https://github.com/qualor-dev/qualor/issues/34)).

### Security

- `qualor/scanner`: the `gosec` engine is built with golang.org/x/net 0.62.0 (was 0.58.0), which
  fixes CVE-2026-78659, CVE-2026-78660, CVE-2026-78661, CVE-2026-78663, CVE-2026-78669,
  CVE-2026-97032 and CVE-2026-97045.

## [0.15.0] - 2026-11-10

### Added

- Business and Enterprise: Slack and Teams post exploited vulnerabilities (CISA KEV) at once, and
  the weekly security digest lists the new High and Critical vulnerabilities in tracked versions
  ([Slack and Teams](docs/guide/chat-notifications.md)).
- Enterprise: compliance reports cover a released version (its dependencies only), name the
  vulnerability of each dependency finding (fixed versions, KEV, EPSS), give the reason of each
  dependency triage decision and the dates of the vulnerability data, and attach the SBOM
  (CycloneDX 1.6) of a branch or version, with its SHA-256, as a fourth download (`format=sbom`).
  New reports have `schemaVersion` 2 ([Compliance reports](docs/guide/compliance-reports.md)).
- Enterprise: the portfolio counts vulnerable releases and exploited vulnerabilities per project,
  in the page, the CSV and the PDF ([Portfolio reports](docs/guide/portfolio.md)).
- Business and Enterprise: export a branch's or version's SBOM (CycloneDX 1.6, SPDX 2.3) and VEX
  (CycloneDX VEX, OpenVEX) from the Vulnerabilities tab or with `GET /projects/sbom` and
  `GET /projects/vex` (`sbom`). A project analysis token reads its own project's documents.
- Business and Enterprise: vulnerability alerts (`vuln.alerts`). The **Watch** menu and **Settings →
  Notifications** gain **New vulnerabilities in tracked versions**. Watchers get a daily digest of
  new High and Critical vulnerabilities and an email at once for exploited ones (KEV). Generic
  webhooks get the `vulnerabilities.found` event. Every email has a stop link.
- Business and Enterprise: exploited vulnerabilities (CISA KEV) and exploit probability (FIRST EPSS)
  on the Vulnerabilities tab (`vuln.priority`).
- Versions: a scan in a tag pipeline (GitLab `CI_COMMIT_TAG`, a GitHub tag push), or with
  `qualor scan --tag <name>`, records a version of the project. A version is a label and the
  release's dependency list. The label is `project.version`, else the tag. A tag scan runs no code
  analyzer and no quality gate, and exits 0 once the version is recorded.
- **Project → Settings → Vulnerability monitoring**: which branches and released versions a project
  tracks. By default it tracks the newest version of each of the last 5 major.minor lines. Versions
  can also come from analyses of tracked branches that carry `project.version` (off by default).
- The **Dependencies** tab lists the project's versions in its **Branch** picker.
- API: `GET /projects/{id}/versions`, `PATCH /projects/{id}/versions/{versionId}`,
  `GET/PUT /projects/{id}/vulnerability-monitoring`, and `?version=` on
  `GET /projects/{id}/dependencies`. An analysis has `version`. The audit events are
  `project_version.updated` and `project.vulnerability_monitoring_updated`.
- The scanner sends the ids of the root `.trivyignore`, with their `exp:` dates, to the server.
- **Settings → Vulnerability database**: the server keeps its own copy of the Trivy vulnerability
  database, from the official registry, your mirror or an uploaded file, and checks it every 1 to 24
  hours. A **Vulnerability monitoring** switch (on by default) turns the downloads and
  re-checks off. The tracked branches and versions are re-checked after an analysis, a new version,
  a settings change and a new database. The server needs a cache volume for the copy (Helm:
  `vulnerabilityDatabase.cacheSizeLimit`; Compose: the `vulndb-cache` volume),
  and reaches `ghcr.io` and `pkg-containers.githubusercontent.com` while the switch is on. Add the
  `vulndb-cache` volume to an existing `compose.yml`
  ([The vulnerability database](docs/guide/vulnerability-database.md)). The file upload needs a
  1 GiB body at the reverse proxy: the Helm chart adds an Ingress for its path
  (`vulnerabilityDatabase.uploadBodySize`), and the guide's nginx example a `location`.
- New settings `QUALOR_VULNDB_DIR`, `QUALOR_TRIVY_PATH`, `QUALOR_VULNDB_INTERNAL_HOSTS` and
  `QUALOR_VULNDB_UPLOAD_MAX_BYTES`. When the database is stale (more than 3 days old), instance
  admins get one email.
- API: `GET/PUT /system/vulnerability-db`, `POST /system/vulnerability-db/update` and
  `PUT /system/vulnerability-db/file`.
- **Project → Vulnerabilities**, between Issues and Dependencies: the open vulnerabilities of the
  main branch, the tracked branches and the tracked versions, by version (Critical, High, Medium and
  "N new") or by vulnerability. The row menu of a version pins it, marks it unsupported, or returns
  it to the rule. A badge "New vulnerabilities in main and 2 versions" shows in the projects list
  and on the project page. The tab shows while both vulnerability monitoring switches are on
  ([Dependency vulnerabilities](docs/guide/dependency-vulnerabilities.md)).
- Triage by vulnerability: **Change status** sets Open, Not affected (false positive) or Affected,
  won't fix for a package and vulnerability id, for the whole project or for one branch or version.
  Not affected needs a reason, one of the five VEX justifications, and a comment. A decision applies
  to the matching Trivy issues and to new ones. On the main branch and tracked branches it also
  applies to a closed or resolved Trivy issue that an analysis finds again.
- API: `GET /projects/{id}/vulnerabilities/targets`, `GET /projects/{id}/vulnerabilities` and
  `PUT /projects/{id}/vulnerability-decisions`, whose problem codes are `REASON_REQUIRED` and
  `COMMENT_REQUIRED`. The audit event is `vulnerability.decision_changed`.
- Scanners take the Trivy vulnerability database from the Qualor server, so every scan checks
  against the data the server checks against. **Settings → Vulnerability database → Scanners** has
  the switch "Scanners take the database from this server" (on by default) and the policy "At most
  once a day" (default) or "At every analysis". The scanner keeps the download in
  `QUALOR_TRIVY_CACHE_DIR` (default `~/.cache/qualor/trivy`) and uses it only after its sha256
  matches a digest the server lists. When the download fails, the scan goes on with the cached copy
  or the database in the scanner image, with the warning `VULNERABILITY_DB_FETCH_FAILED`. An older
  server, `--dry-run` and tag scans behave as before
  ([Dependencies (Trivy)](docs/guide/languages-and-analyzers.md#the-vulnerability-database)).
- The GitLab component, the GitHub templates and the scan-action cache the database between runs
  (`.qualor/trivy`). With the scan-action, add the restore, `mkdir` and save steps from its README.
- New setting `QUALOR_VULNDB_MAX_DOWNLOADS` (1 to 64, default 4): scanners downloading the database
  at once. More get `503 DOWNLOADS_BUSY`.
- API: `GET /scanner/vulnerability-db` and `GET /scanner/vulnerability-db/{sha256}`, open to any
  authenticated caller.

### Changed

- A false positive on a Trivy issue of the main branch or a tracked branch needs a reason, and
  writes the project's decision. `POST /issues/{id}/transition`, `POST /issues/bulk-transition` and
  the MCP tool `qualor_transition_issue` take `reason`, and answer 422 `REASON_REQUIRED` without
  it: API scripts and MCP agents that mark such issues false positive must send one. Existing
  false positive and won't fix Trivy issues on the main branch became decisions with "Reason not
  given".
- The GitLab component, the GitHub workflow templates and the CI that **Add repositories** sets up
  run the Qualor job on tags too.
- `QUALOR_TRIVY_CACHE_DIR` inside the checkout is no longer an error. The scanner uses an archive
  there only after the server confirms its checksum, and never a database unpacked there. When the
  server gives no database and the directory holds one of its own (`db/trivy.db`), the scan uses the
  image's with the warning `VULNERABILITY_DB_CACHE_UNTRUSTED`.
- The built-in guide's overview and the Docker Hub descriptions present Qualor as three parts: code
  quality, AI code review and dependency vulnerability tracking. The guide lists Dependency
  vulnerabilities and The vulnerability database after Releases and versions.

### Security

- `qualor/scanner`: the `sonarjs` engine uses minimatch 11.0.3 (was 9.0.9 and 10.2.6), and the
  HTML and CSS linters use glob 14.0.3 and minimatch 11.0.3 (were 13.0.6 and 10.2.6), which fix
  GHSA-g3hv-75wg-m249 and GHSA-3g3m-2fjr-6pw4.

## [0.14.1] - 2026-11-09

### Added

- cppcheck addons: `analyzers.cppcheck.addons` runs `misra`, `misc`, `threadsafety` and `y2038` from
  the `qualor/scanner` image, and `analyzers.cppcheck.misraRuleTexts` names a repository file with
  the MISRA rule texts. Qualor never runs an addon file from the repository.

### Changed

- The `qualor/scanner` image includes Python 3, which runs cppcheck's addons.

## [0.14.0] - 2026-10-30

### Added

- Add repositories: on **Projects**, an organization admin picks a GitHub or GitLab connection and
  ticks up to 50 repositories. Qualor creates a project for each, with the repository path as its
  key, and maps an existing project with that key to the repository. With **Set up CI with a merge
  request**, it opens a merge request that adds the Qualor job and stores the project's token as a
  CI secret, and it merges nothing. Where it cannot edit safely, it shows the CI snippet and the
  token, once. CI setup needs `QUALOR_PUBLIC_URL`.
- The setup checklist **Set up Qualor**: a corner panel for organization admins with the steps
  Connect GitHub or GitLab, Add repositories, Get the first analysis, Turn on AI review and Invite
  your team. It ticks from the server's state, and **Don't show again** hides it for good.
- CI-setup settings: a GitLab connection has the setting **Allow Qualor to set up CI**, off for
  existing connections. A GitHub App needs **Contents**, **Workflows** and **Secrets** (each read and
  write) for CI setup, and **Settings → GitHub** shows which are missing.
  `integrations/github/app-manifest-ci-setup.json` registers a new App with all three. Existing Apps
  add the missing ones, and the installations accept them.
- Trial keys: an instance admin on the community edition selects **Request a trial** in
  **Settings → Licence** and gets a 30-day key for Business or Enterprise by email. With a trial key
  the licence page says when the trial ends. Instance admins see a banner in the last 7 days and
  get emails 7 days and 1 day before the end and on the day it ends. A trial has no grace period:
  on the end date the server runs as the community edition. Trial keys need Qualor 0.14.0 or later.
  `PUT /license` refuses an expired trial key with `LICENSE_EXPIRED` and `reason: trial`.

### Changed

- The enterprise licence allows a trial key in production for its 30 days, as well as a
  subscription.

## [0.13.0] - 2026-10-29

### Added

- Rule scope: a rule applies to main code, test code or all code, and reports nothing in the other
  files. The sonarjs rules take theirs from SonarSource's rule metadata, for example the limit on
  nested functions (S2004) is main code only. A quality profile can change a rule's scope, and
  **Rules** and the profile page show it. A child profile inherits it. In a report, a rule's scope
  is `main`, `test` or `all`. A report without one means `all`, and the report schema version
  stays 1.
- API: a rule has a `scope`. A profile rule has the effective `scope` and `scopeOverride`, this
  profile's own setting (null when it has none). `PUT /quality-profiles/{id}/rules/{ruleKey}` takes
  `scope` (`main`, `test`, `all`, or null to clear it), and `active` is optional when `scope` is
  given. The analysis warning `FINDINGS_FILTERED_BY_SCOPE` counts the findings dropped for their
  scope.

### Changed

- After the upgrade, the next analysis with the 0.13 scanner closes the issues that main-code rules
  raised in test files, and the issues that test-code rules raised in main files. Open issue counts
  can fall. A scanner before 0.13 sends no scope.
- The scan log names each analyzer that ran with its duration and finding count.
- Qualor's security rules analyse main code only, so scans are faster. They report nothing in test
  files, the files `tests.include` names. Open Qualor findings in test files close on the next
  analysis.
- Telemetry is schema 3. Besides the schema-2 report, the server counts which features are in use,
  in counts, flags and fixed lists only. These are automatic fix suggestions, MCP clients, Slack and
  Teams notifications and digests, e-mail by kind, compliance exports, SonarQube imports, licence
  policies, and merge request analyses and CI systems. No names, addresses, hosts or time zones.
  `QUALOR_TELEMETRY=false` still turns it off. See the telemetry guide.
- On a small context window, the rules files (`AGENTS.md`, `CLAUDE.md`, `REVIEW.md`) are cut to
  fit instead of skipping the AI review as too large for the window. A review that fitted before
  runs as before. Only when the window has no room for them do the rules files share half of its
  room: a short file stays whole, the long ones are cut evenly, and the summary says they were
  shortened. Only a change that does not fit the window is skipped. The room a model has to think
  before it answers shrinks with the window too, so on a window of 28 000 tokens no call is refused
  for it first.
- An AI review has 45 minutes in all. The reviewers stop at 60 % of it, so the judge has time to
  answer, and a retry never waits past the end. A review that reaches the limit says so in its
  summary. One whose judge cannot answer in time fails with "AI review failed because it ran out
  of time.", and the next push reviews again. Set another time, 5 to 240 minutes, with
  `QUALOR_AI_REVIEW_MAX_MINUTES`.

### Fixed

- Semgrep and OpenGrep run the rule files they found when another entry in
  `analyzers.semgrep.configs` is skipped: `qualor-default` on a runner without the scanner image,
  or a named file that does not exist. Before, either skipped the engine and your other files never
  ran. A URL or a path outside the repository still stops the engine. A missing file is logged and
  reported as a `SEMGREP_CONFIG_MISSING` warning, and an AI review snapshot is not sent while a
  named file is missing.
- On Windows, a scan that times out or is interrupted reads the process table and stops the
  processes below its analyzers before it stops the analyzers, as long as their parent is still
  running.
- On an issue's page, the File link keeps the line number with the file name: a long path wraps
  at its slashes, and `limits.ts:12` stays on one line.

## [0.12.1] - 2026-10-29

### Fixed

- Qualor's security rules report SQL and NoSQL injection in TypeScript calls with type arguments,
  such as `await pool.query<Row>(sql)`, which they missed. The images pin qualor-rules 2026.10.6.
- PHPStan analyses PHP code that calls an `mb_*` function with constant arguments, such as
  `mb_strlen('abc')`. Before, it failed with "Call to undefined function
  Symfony\Polyfill\Mbstring\iconv_strlen()" and the scan had none of its findings. Qualor's
  `php.ini` for PHPStan now loads `iconv`, which the mbstring polyfill in PHPStan's phar needs.
- On an issue's page, the file's line number stays whole instead of breaking inside it, and the
  project's Issues tab counts and opens the issues of the merge request the page shows rather than
  always the main branch's. The issues list does the same for `?branch=`.
- In AI review comments and replies on pull and merge requests, a word that an em or en dash joins
  to a code span, as in `page`—and, no longer turns into one code span with the words around it.
  Links and references beside the dash stay inert.
- An analyzer's message in the summary comment and in the inline note reads as ordinary text, with
  its code in code spans, instead of one code block with literal backticks. Mentions, references,
  links and HTML in a message still stay inert.
- GitHub's secondary rate limit no longer delays reviews posted at the same time: one installation
  decorates one pull request at a time, and the next waits a moment.
- An AI review retries a model provider that answers 5xx, cannot be reached or times out twice
  instead of once, waiting the time the provider asks for (at most a minute), so one short outage
  no longer fails the review.
- Reviews, replies, commands and the connection test keep working on a GitLab project that was
  renamed or moved, instead of failing with an HTTP error. Qualor follows GitLab's redirect to the
  project on the same GitLab only.
- A table that scrolls sideways can be reached and scrolled from the keyboard, and a screen reader
  announces it by the name of its panel or table.

### Security

- Dependencies: `nodemailer` 10.1.4, `fast-uri` 4.2.3 and `ip-address` 10.7.5 in the server, and
  `fast-uri` 3.1.9 in the scanner's HTML and CSS linters, which fix published advisories in these
  packages.

## [0.12.0] - 2026-10-28

### Added

- AI review settings (**Settings → AI**) and the repository snapshot the scanner sends for
  merge requests when it is on. An organisation admin switches AI review on after confirming a
  warning that names the AI provider's host and model, chooses the projects and sets the budgets;
  when the instance admin changes the provider, reviews stop until the warning is confirmed again.
  Instance admins can cap the tokens per organisation and day in **Settings → AI provider**. For
  the merge requests of the chosen projects, the scanner uploads a copy of the repository with its
  secrets masked. The server deletes the copy when the merge request is merged or closed (within an
  hour), at once when AI review stops covering the project (switched off, the project left out,
  unmapped or mapped to another repository (a remap, even one right after an unmap, drops the old
  repository's copies at once), the provider removed or changed), when a newer analysis replaces it,
  and after 14 days at most. The server gets `QUALOR_REVIEW_SNAPSHOT_MAX_COMPRESSED_BYTES` and
  `QUALOR_REVIEW_SNAPSHOT_MAX_DECOMPRESSED_BYTES`. See [the guide](docs/guide/ai-review.md). The API
  gains `GET` and `PUT /api/v0/organizations/{id}/ai/review`, `GET /api/v0/projects/review-context`
  and `POST /api/v0/analyses/{id}/review-snapshot`, and project objects gain `aiReview`.
- AI review of merge requests on GitLab and GitHub, in every edition and off by default. After a
  merge request scan, the server reviews the change on the model of the AI assistant: reviewers for
  quality, tests, security and performance, a judge that drops the weak findings, and a second
  check of serious security findings. It adds an **AI review** section to the summary comment and a
  thread on each finding of high or medium severity (up to 20 per merge request, beside the
  analyzers' 50), with a GitLab suggestion or a GitHub suggested change where the fix replaces lines
  the merge request added. A later push is reviewed again: only its new changes raise new findings,
  fixed findings are closed and their threads resolved, and a dismissed finding is never raised
  again. The findings are issues of the engine `ai`, marked **AI** in the issue list and on the file
  page, with an **AI review** card on the issue, and `qualor_issues` and `qualor_issue` of the MCP
  server show them as such. They never count in the quality gate or the measures, and a review that
  fails never fails the analysis. With branch protection that requires resolved conversations, its
  open threads block the merge like the analyzers'. The review needs a model that can call tools:
  **Save and test** in **Settings → AI provider** now checks it. The budgets in **Settings → AI**
  are enforced, and the page shows today's use. The server gets `QUALOR_REVIEW_WORKER_CONCURRENCY`
  (reviews run at once, 2 by default, each with a masking worker of up to 512 MiB of heap). The API
  gains `aiReview` on `GET /api/v0/issues/{id}`, `usage` on `GET` and
  `PUT /api/v0/organizations/{id}/ai/review`, `toolCalling` on `POST /api/v0/system/llm/test`, and
  `engine` on the issues of `GET /api/v0/branches/{id}/file`. See
  [the guide](docs/guide/ai-review.md).
- AI review answers replies and commands. When someone replies in one of Qualor's threads on a
  merge request or pull request, whether it comes from an analyzer or from AI review, Qualor
  answers once for each round of replies, in plain prose in the language of the person's last note.
  A reply from a member of the project (GitLab: Developer or more; GitHub: a repository role of
  admin, maintain, write or triage) can mark an open AI finding **Won't fix**, for a stated decision
  of priority, or **False positive**, for a claim that the code bears out, and Qualor then resolves
  the thread. Nothing else in a reply changes anything, and the thread of an analyzer's finding is
  only explained. The issue's history records the change with no user and a comment that names the
  person who replied, and the audit log records it as `system`. A note that starts with
  `qualor review` (from a project member) reviews the merge request's newest commit, a draft
  included, once for each analysis; `qualor fix` and `qualor stop` are reserved and answer that
  auto-fix is not switched on. The answers draw on the budgets of AI review, with 5 rounds of one
  thread a UTC day and 60 000 tokens for each reply, which the answer keeps to as far as it can tell
  ahead (each call may take up to 16 000 more for thinking), and Qualor keeps one record of each
  reply or command for 90 days. See
  [the guide](docs/guide/ai-review.md#replies-and-commands).
- Webhooks for answers at once. A GitLab connection takes a webhook secret (**Settings → GitLab**;
  `webhookSecret` when a connection is created or changed, `gitlab.webhookUrl` in its answer), and a
  GitLab project's webhook for Comments sends its events to `POST /api/v0/gitlab/webhooks/{id}`,
  which answers every delivery GitLab made with 204 so that GitLab never disables the hook for
  Qualor's choices. The GitHub App now asks for **Issues: Read-only** and subscribes to **Issue
  comment** and **Pull request review comment**. Without a webhook, replies and commands are
  answered at the next analysis. See [GitLab](docs/guide/gitlab.md#answers-to-replies-and-commands-webhook)
  and [GitHub](docs/guide/github.md#turn-on-the-webhook-recommended).
- Model tiers for AI review. Besides the model, **Settings → AI provider** takes an optional strong
  model (the judge and the second check of security findings) and an optional fast model (the
  quality reviewer of a review of 10 changed lines or fewer), each with its own prices when prices
  are set. The Test checks every model, the AI review warning names all of them, and changing one
  asks an organisation admin to confirm again. `GET` and `PUT /api/v0/system/llm` gain
  `provider.strongModel`, `provider.fastModel`, `pricing.strong` and `pricing.fast`; the Test answer
  gains `models`; `GET /api/v0/organizations/{id}/ai/review` gains `provider.models`, and
  `acknowledgeDataSharing` takes `models`. See [the guide](docs/guide/ai-assistant.md#model-tiers).
- The current OpenAI and Anthropic models. OpenAI's Responses API (**API** in the provider settings,
  `provider.api`), which its newest models need for tool calling, is called statelessly
  (`store: false`); the Test says when a model needs it (`hint` in its answer). An Anthropic provider
  takes a workspace ID (`provider.workspaceId`) for a key that is not scoped to a workspace
  (`PROVIDER_WORKSPACE_REQUIRED`), and no temperature. Calls ask for room to think, 16 000 output
  tokens beyond the answer for review and reply calls and 4 000 for Explain, Suggest triage, Suggest
  a fix and the Test, and ask again once without it after any refusal of so large a limit (a 400 or
  a 422, in any words). See [the guide](docs/guide/ai-assistant.md#the-current-models).
- Review and reply calls stream their answers on all three APIs, so that a gateway that cuts idle
  connections does not cut a long answer. A call waits for the first piece and between two pieces
  as long as the provider's timeout or 5 minutes, whichever is longer, and 15 minutes in all; a
  server that refuses streaming is asked again without it, and the later calls of that model are
  not streamed until a restart. Explain, Suggest triage, Suggest a fix and the Test do not stream.
- Read-only API fields for the AI settings pages. `GET /api/v0/system/llm` answers
  `organizations[id].reviewStatus` (`enabled`: the organisation's admins switched AI review on;
  `consentCurrent`: their confirmation covers the provider as it is now) and the top-level
  `lastTest`, the outcome of the last `POST /api/v0/system/llm/test`, kept until the provider's
  settings or its key change. `GET /api/v0/organizations/{id}/ai/review` answers `providerTest`,
  whether that Test found the provider's models able to call tools. The project's `aiReview.reason`
  (`GET /api/v0/projects` and `GET /api/v0/projects/{id}`) says why AI review does not run for it
  (`no_provider`, `organization_disabled`, `review_disabled`, `consent_outdated`,
  `project_not_selected` or `not_mapped`; `null` while it runs). `PUT /api/v0/system/llm` accepts
  the `GET` answer put back and ignores `reviewStatus` and `lastTest`. See
  [the guide](docs/guide/ai-review.md#api).
- AI review keeps each call within the model's context window: the AI provider's **Context window**
  (1 000 000 tokens unless set; set it for a local or older model with a smaller window). The
  `provider` of `GET` and `PUT /api/v0/system/llm` gains `contextWindowTokens` (8 000 to
  10 000 000, or `null`).
- AI review and replies use the provider's prompt cache, and the AI provider's prices take a
  **Cached input** price per model. Token budgets count every prompt token, cached or not.

### Changed

- **Breaking:** `ai` is now a reserved engine id: it is the engine of the findings of AI review. A
  `qualor.yml` `sarif:` entry with `engine: ai` is a configuration error (exit 2): rename it. A
  SARIF file whose tool is named `ai` is reported as `ext-ai`. A report that names `ai` as an
  external engine, as an older scanner would write it, is refused with `REPORT_INVALID`: update the
  scanner.
- The AI settings are one page per level. **Settings → AI assistant** is now **Settings → AI
  provider**: a status at the top, then **Provider**, **Organizations**, **Limits** and **Data and
  privacy**, each saved on its own. **Save and test** saves the provider and tests it, **Test
  again** tests it again, and the last Test is kept until the provider changes. A change of the
  address or the models asks first, naming the organisations whose AI review it pauses. Whether an
  organisation may use AI, its features and its projects never sent to the provider are edited in
  its own row of a table with a filter, and the instance page no longer edits automatic fix
  suggestions. **Settings →
  AI review** and **Settings → Automatic fixes** are now one page, **Settings → AI**: its status
  shows AI review, today's use and the assistant's features; AI review is switched on with **Switch
  on AI review…** and confirmed again with **Review and confirm…**, its projects are added with a
  search and say whether each is reviewed, and the switch-on warns when the last Test found a model
  that cannot call tools; automatic fix suggestions are a section of it (`/settings/auto-fix` opens
  that section). A project's two panels are one, **AI** in **Project → Settings**, which says why AI
  review does not run and who changes it. The routes stay. The server's messages name the AI
  provider settings, and the AI review summary names **Settings → AI**. See
  [the guide](docs/guide/ai-assistant.md#configuration).
- No community limit on AI fix suggestions; your own budget applies. The 25 a day that every
  organisation was held to is gone, and the fix budget (**Fix suggestions per day** in **Settings →
  AI provider**, 25 by default, up to 100 000) is the only limit. A licence key that lists
  `llm.fix-quota` stays valid and changes nothing. `GET` and `PUT /api/v0/system/llm` no longer have
  `maxFixPerDay`.
- GitHub: findings on changed lines are now pull request review comments, posted together as one
  review, instead of check run annotations. The check run keeps the status and the summary.
- GitHub: Qualor resolves a comment when its issue is fixed or marked in Qualor, and reopens it
  when the issue comes back, unless someone else resolved it (a person or another App). A reply by
  anyone else keeps a fixed issue's comment open.
- GitLab and GitHub: a thread of Qualor's that a person's reply keeps open gets one note from
  Qualor when its issue is fixed, "Fixed in `<sha>`", which names the commit; once more when the
  issue comes back and is fixed again.
- GitHub: the App asks for **Contents: Read and write**, which Qualor uses only to resolve and
  reopen its own conversations (GitHub lets an App resolve one only with it). Qualor asks for it
  only where the installation grants it. An App without it keeps working and leaves the
  conversations open: the summary says how many could not be resolved or reopened, and a reply
  that marks a finding won't fix or false positive is answered and changes its status all the same.
  The **Test** of an App with a repository on **Settings → GitHub** lists what the App lacks
  (Contents, Issues and the three events) and what each costs; the answer of
  `POST /api/v0/scm-connections/{id}/test` gains `missingAccess`. See
  [the guide](docs/guide/github.md#update-an-app-you-created-before).
- GitHub, when you upgrade: open pull requests get comments for all their open new issues on
  changed lines (up to 50 each) at their next analysis. With branch protection that requires
  conversation resolution, Qualor's open comments now block the merge, including comments on low
  and info issues that pass the gate. Mark the issue in Qualor, or resolve the comment.
- GitHub, when you upgrade: an App you created before keeps its permissions and events. For Qualor
  to resolve and reopen its conversations, add **Contents: Read and write** in the App's settings;
  they stay open until the owner of each installation accepts it. To get answers to replies and
  `qualor review` comments at once, add **Issues: Read-only** and the events **Issue comment** and
  **Pull request review comment**. Replies in review threads are answered at once from then on:
  they need only the events. A `qualor review` comment also waits for the owner of each
  installation to accept the new permission, and until then it is answered at the next analysis.
  The webhook secret now serves these answers as well as the **Re-run** button.
- A temperature stored for an Anthropic provider is ignored, and saving one is refused: the current
  Anthropic models take none.
- An Explain, Suggest triage or Suggest a fix that is waiting or running when the server is stopped
  in time is answered after the restart, instead of failing as "interrupted".
- A review that a newer push replaced while it was storing its findings is replaced quietly, and no
  longer ends as "merged or closed".
- AI review: a merge request whose list of changes is too long for the first message is reviewed
  with shorter lists, and the reviewers read the rest with their tools; only one that Tokens per
  review cannot hold even so (below about 110 000 tokens) is skipped as too large.
- Telemetry: the daily report (schema 2) also counts how AI review and the AI assistant are used:
  numbers and flags only, never names, addresses or models
  ([Telemetry](docs/guide/telemetry.md)).

### Security

- Node.js 22.23.4 (was 22.23.3) in all images; it fixes CVE-2026-111497, an out-of-bounds write
  in its bundled Brotli decoder, and CVE-2026-105481, CVE-2026-105482, CVE-2026-106069,
  CVE-2026-106072, CVE-2026-106073 and CVE-2026-106074.
- `qualor/scanner-dotnet`: the .NET SDKs 8.0.427 and 10.0.403 (were 8.0.425 and 10.0.401), with
  the runtimes 8.0.33 and 10.0.14, which fix CVE-2026-111497 in .NET's Brotli decoder too, and
  CVE-2026-70197 and CVE-2026-114148 (10.0 also CVE-2026-102870).
- `qualor/scanner` and `qualor/scanner-dotnet`: Debian's brotli 1.0.9-2+deb12u1 (was 1.0.9-2),
  whose `libbrotli1` git's libcurl links, fixes CVE-2026-111497 there too (DLA-4855-1), with
  Debian's current security updates of openssl, expat, pcre2, PHP 8.2 and ca-certificates.
- Dependencies: `@modelcontextprotocol/server` and `client` 2.3.0, `@angular/*` 22.2.1, `vite`
  8.3.3, `vitest` 5.0.3, `fastify` 5.12.6 and `zod` 4.6.7, which fix published advisories in these
  packages.

## [0.11.0] - 2026-10-19

### Added

- The GitHub Action [`qualor-dev/scan-action`](https://github.com/qualor-dev/scan-action) scans,
  uploads and fails on the quality gate in one step (`@v0.10`, `@v0` or `@v0.10.0`), and
  `qualor-dev/scan-action/dotnet` does the same for C# around your build. See
  [the guide](docs/guide/github.md).
- The GitLab CI/CD component is released again as 0.10.0, so `@0.10` resolves.
- Slack and Microsoft Teams notifications: in **Settings → Webhooks** (or a project's settings),
  **New webhook** now asks the type. A Slack or Teams webhook posts a formatted message when the
  main branch's quality gate fails or passes again, and a weekly security digest on Monday at 09:00
  in its time zone; **Send test** checks it. The URL is stored encrypted and shown masked. Teams
  uses a Workflows webhook (Office 365 connector URLs are refused). See
  [the guide](docs/guide/chat-notifications.md). The webhooks API gains `kind`, `timezone`,
  `urlMasked` and `POST /api/v0/webhooks/{id}/test`.

## [0.10.0] - 2026-10-18

### Added

- MCP server at `/mcp` with OAuth sign-in (Claude Code, Cursor, claude.ai and other MCP clients):
  quality gate status, issues, rules, measures, the AI assistant and issue status changes;
  **Connected apps** and **Settings → MCP**. It needs `QUALOR_PUBLIC_URL`; see
  [the guide](docs/guide/mcp.md). `GET /api/v0/system/info` reports whether it is on (`mcp`).

## [0.9.0] - 2026-10-16

### Added

- OpenGrep is given the built-in excludes and the `sources.exclude` patterns starting with `**/` as
  `--exclude` arguments whenever it
  selects the files itself (a file list too long for one command line, mostly on Windows, and the
  `semgrep` analyzer). Vendored and minified bundles are no longer parsed, which kept large repositories
  from finishing within the analyzer's time limit. `*.min.mjs` and `*.min.cjs` are built-in excludes.
- Email. Instance administrators set up an SMTP server in **Settings → Email**, or the operator
  sets `QUALOR_SMTP_URL` and `QUALOR_SMTP_FROM` (Helm: `secrets.smtpUrl` and `config.smtpFrom`).
  **Send test** shows the server's answer, and **Recent messages** lists every message with its
  status. Qualor emails the instance administrators 30, 7 and 1 day before the licence expires,
  when its grace period starts and when it ends, and when a webhook delivery gives up (at most once
  a day per webhook); each alert can be turned off. Messages have an HTML and a plain-text part,
  are retried on temporary failures, and their body is deleted once sent.
- Forgotten passwords: with email set up and `QUALOR_PUBLIC_URL` set, **Forgot password?** on the
  sign-in page sends a one-time link that works for 60 minutes. It follows the password sign-in
  policy: break-glass-only servers send links to break-glass admins only, and the demo account and
  single sign-on accounts without a password get none.
- Invitations: instance admins invite a new user by email from **Settings → Users** instead of
  making up an initial password. The link works for 7 days and can be resent or revoked.
- A "Your Qualor password was changed" email after a reset through a link, a change of one's own
  password, or a reset by an administrator (to accounts that have an email address).
- API: `POST /auth/password-reset`, `POST /auth/password-reset/complete`,
  `POST /auth/invitations/inspect`, `POST /auth/invitations/accept`, and
  `POST`/`DELETE /users/{id}/invitation`; `POST /users` takes `invite`, users carry `invitation`,
  and `GET /auth/methods` says `passwordReset`.
- Project notifications by email: press **Watch** on a project to get an email when its quality
  gate fails, when it passes again, and when an analysis fails, on the main branch or on every
  branch and merge request. **Settings → Notifications** lists your watched projects and turns
  notification email off. Every email has a **Stop watching** link that works without signing in,
  and mail apps' one-click unsubscribe works too. Organisation administrators also get the
  failing-webhook email for their organisation.
- API: `GET`/`PUT`/`DELETE /projects/{id}/watch`, `GET`/`PUT /me/notifications`, and the public
  `GET` and `POST /notifications/unsubscribe` (RFC 8058 one-click).
- Dependency licences: every scan now records the project's dependencies and their licences,
  through a second, offline Trivy pass that needs no database. A project's new **Dependencies**
  tab lists them by branch or merge request, with their lockfile line, licences and whether they
  are direct, filters, and how many have a known licence; `GET /api/v0/projects/{id}/dependencies`
  returns the same. npm and Composer lockfiles carry the licences; for pnpm, Yarn, Go, NuGet and
  Maven, install the dependencies in the scan job before `qualor scan` (Gradle gives licences only
  in part). Development dependencies and lockfiles the scan does not analyse are left out. The
  new `qualor.yml` keys `analyzers.trivy.licenses` (`auto`, `true` or `false`) and
  `analyzers.trivy.licenseTimeoutSeconds` (default 300) control the pass; a failure or a timeout
  is a warning (`LICENSE_SCAN_FAILED`, `LICENSE_SCAN_TIMEOUT`) and never fails the scan. The
  measure `unknown_licenses_ratio` gives the share of packages with an unknown licence. This is
  in every edition. See
  [Dependency licences](docs/guide/dependency-licenses.md).
- A licence policy (Business and Enterprise): an organisation admin sets, in **Settings → Licence
  policy** or through `GET/PUT /api/v0/organizations/{id}/license-policy`, which licences the
  organisation's projects may use: Qualor's licence groups (network copyleft, strong copyleft,
  weak copyleft, non-commercial or source-available), SPDX ids to forbid or to allow, or an allow
  list. A dependency under a forbidden licence becomes an issue `license:forbidden` (severity
  high) of the new quality **Licensing**, which has no rating; with **Warn about dependencies with
  unknown licences**, a package without a licence becomes an Info issue `license:unknown`. They
  get the new-code treatment and the merge request decoration, won't fix accepts one package, and
  the new gate metrics `licensing_issues`, `forbidden_licenses` and their `new_` forms count them.
  The built-in "Qualor way" gate is unchanged: its `new_issues > 0` already fails on a new
  forbidden licence. Compliance and portfolio reports leave licence issues out. A policy change
  applies from each project's next analysis. It needs a licence key listing the new feature
  `license-policy`. The new permission `org.licenses.manage` (Organization admin) and the audit
  action `organization.license_policy_changed` go with it.
- Name suggestions: the user name fields of **Settings → Members** (Add member), **Project →
  Access** and the **Settings → Audit log** filter suggest active users as you type, by the start
  of their user name or of a word of their display name. Pick one with the arrow keys and Enter, or
  click it; typing the whole user name still works. Add member leaves out the organisation's
  members, and Access leaves out the people who already have a role on the project.
- API: `GET /users/search?q=` returns up to 10 matching active users (id, user name and display
  name; never the email address), with `limit`, `excludeOrganization` and `excludeProject`. It has
  the permission of `GET /users/lookup` and allows 60 requests a minute per caller.
  `GET /organizations/{id}/members` takes `q` with the same match.
- Qualor's security rules cover C# (ASP.NET Core): 12 rules for SQL, command, LDAP, XPath and
  regular expression injection, path traversal, SSRF, XSS, open redirects, unsafe deserialization,
  XML external entities and disabled TLS verification, in qualor-rules 2026.10.5 (69 rules, which
  the images pin). They need Qualor 0.9.0 or later:
  Qualor 0.8.0 and older refuse a rules pack that holds C# rules (its images pin their own pack and
  are unaffected).
- C#: under `qualor dotnet begin` and `end`, Qualor's own Roslyn taint engine runs these rules on
  the whole solution in place of OpenGrep, for the files of the projects the build compiled. It
  follows request data across methods, files and projects and into the code generated for Razor
  views and components, and shows the path as each finding's related locations. Its budget is 10
  minutes and, by default, half of the job's memory (at least 4 GB where the machine has it,
  and 1024 MB left free where the job has at least 2 GB; `QUALOR_TAINT_TIME_LIMIT`, `QUALOR_TAINT_MEMORY_LIMIT`). When it cannot give a
  complete result, the OpenGrep C# rules run as before and the report warns
  (`TAINT_ENGINE_FALLBACK`) with the reason. A finding whose path goes through stored data, a
  lookup by a request key or a call or view the engine could not narrow down is marked
  **Possible** on the issue list, the issue and file pages, in merge request comments and pull
  request annotations, and in the GitLab Code Quality and SAST reports; the issues API returns it as `confidence` (`high`, `medium`, or `null` when the analyzer
  sets none).

### Changed

- C#: a project the engine could not load falls back to the OpenGrep rules (fallback reason `load`); a project
  with compile errors or unresolved references is still analysed and reported once as
  `TAINT_ENGINE_PROJECT_ERRORS`. The engine's memory limit defaults to half of the job's memory (the container's
  limit counts). `qualor dotnet begin` refuses a checkout path that contains a semicolon, which the compiler
  rejects in its Roslyn log option.
- **Breaking:** `license` and `trivy-licenses` are now reserved engine ids: `license` is the engine
  of the licence policy's issues, `trivy-licenses` the scanner's licence pass. A `qualor.yml`
  `sarif:` entry with `engine: license` or `engine: trivy-licenses` is a configuration error
  (exit 2): rename it. A SARIF file whose tool is named `license` or `trivy-licenses` is reported
  as `ext-license` or `ext-trivy-licenses`.
- C#: `qualor dotnet begin` runs the SDK's analyzers in the Recommended mode with all security
  rules on (it was the All mode). Noisy rules such as CA2007 are no longer reported, so their open
  issues close at the next scan. Builds of large solutions no longer stall: one rule of the All
  mode (CA1508) never finished on a method that passes a large dictionary initializer, and the
  mode cost three times the analyzer time.

## [0.8.0] - 2026-10-14

### Added

- Compliance reports (Enterprise): OWASP Top 10 2021 and 2025, CWE Top 25 2025, OWASP ASVS 4.0.3
  and PCI DSS 4.0.1 §6.2.4, for a project branch or an organisation, as JSON, CSV and PDF, kept
  for a year with a SHA-256 to verify them. Create them on a project's **Compliance** tab or in
  **Settings → Compliance reports**, or through `/api/v0/ee/compliance`. They need a licence key
  listing the new feature `compliance-export`. Project admins and organisation admins create a
  project's reports (the permission `project.compliance.create`); organisation admins create the
  organisation's and delete reports (`org.compliance.manage`). The audit log records each report
  created, downloaded or deleted. See [Compliance reports](docs/guide/compliance-reports.md).
- Portfolio reports (Enterprise): **Portfolio** in the top bar shows the quality of every project
  you can read, of one organisation or of all of them, on each project's main branch: quality
  gates, security and reliability ratings, lines of code, coverage and duplication weighted by
  lines of code, open issues by severity, secrets and vulnerable dependencies. It adds 12-week or
  12-month trends, a table per organisation, and four lists of the projects that need attention
  (failing gates, the worst security ratings, the most blocker and high issues, no analysis in 30
  days). Download it as CSV (one row per project) or as PDF, or read it through
  `/api/v0/ee/portfolio`. Each user sees only the projects they can read. It needs a licence key
  listing the new feature `portfolio`. See [Portfolio reports](docs/guide/portfolio.md).
- Automatic fix suggestions (Enterprise): an organisation admin can switch on, in **Settings →
  Automatic fixes**, fix suggestions for the new findings of each analysed merge request or pull
  request. Qualor asks the AI assistant's model on its own and posts the answers as a GitLab
  suggestion or a GitHub suggested change, with a line saying they were posted automatically.
  The admin chooses the minimum severity (default high) and the maximum per analysis (1 to 25,
  default 10); a project admin can opt a project out. Only new-code findings are used, an issue
  is never suggested twice, the organisation's daily fix budget applies, and the safety checks
  are those of a person's suggestion. It is off by default and needs a licence key listing the
  new feature `llm.auto-fix`. This is the one case where Qualor calls the model without a click.
  The new permission `org.ai.manage` (Organization admin) and the audit actions
  `organization.auto_fix_changed` and `project.auto_fix_changed` go with it. See
  [Automatic fix suggestions](docs/guide/ai-assistant.md#automatic-fix-suggestions-enterprise).
- The support bundle (Business and Enterprise): **Settings → Support** downloads one zip with the
  versions, the configuration and settings without any secret, the licence state, the health of
  the database and queues, the recent failed jobs and analyses, the connections to GitLab and
  GitHub and the recent server logs, for an instance admin; the download is recorded in the audit
  log (`support.bundle_downloaded`). When the web UI is down, `node dist/main.js support-bundle`
  in the server image writes the same zip, without logs, and records nothing. It needs a licence
  key listing the new feature `support-bundle`. See [The support bundle](docs/guide/support-bundle.md).
- While telemetry is on, the server checks Docker Hub daily for a newer release: it logs it, shows
  instance admins a dismissible banner and a note in the user menu, and `GET /api/v0/system/version`
  returns it as `latest`, which `qualor scan` logs. `QUALOR_TELEMETRY=false` turns it off. See
  [Telemetry](docs/guide/telemetry.md#update-check).

## [0.7.1] - 2026-10-12

### Added

- `qualor import sonarqube` maps SonarQube's taint rules (`javasecurity`, `jssecurity`,
  `tssecurity`, `pythonsecurity`, `gosecurity`) to Qualor's own security rules of the same kind,
  such as `javasecurity:S3649` to `qualor:java/sql-injection`. The mappings are pending review, so
  they carry issue statuses (false positive, accepted) and leave profiles unchanged.

### Changed

- Qualor's own security rules: `qualor/scanner` runs qualor-rules 2026.10.4 (57 rules). Taint
  rules follow request data through the functions of one file: a value that goes into a helper
  function in the same file and comes back out is still followed. The scanner runs them this way
  whenever the rules release says it was tested that way. Fewer false positives, above all in the
  Java injection rules: on the OWASP Benchmark their false-positive rate fell from 45 % to 19 %.
  Python: requests in Starlette and FastAPI middleware, the program of `os.exec*()` and
  `os.spawn*()`, PowerShell's `-File` and `-CommandWithArgs`, and the TLS switches of redis-py,
  Motor and OpenSearch's `ssl_assert_hostname`. Java: disabled TLS checks in OkHttp, Apache
  HttpClient and Jakarta REST clients, XML `Validator`s, and pages fetched with `HttpClient` from
  a fixed origin taken as safe in XSS. JavaScript: XSS through the output `execFile()` hands to
  its callback, pages fetched from a configured origin taken as safe, and awaited Next.js
  redirects. Go: XSS through buffers and the request body copied to the response, PowerShell's
  `-File` and `-CommandWithArgs`, and dangerous calls inside a comparison; code that only serves a test is
  no longer reported. Scans are faster: every rule now skips files that cannot contain what it
  looks for.

### Fixed

- Several `qualor scan` runs started at the same time on one machine (parallel jobs on one CI
  runner) could fail Qualor's security rules or the OpenGrep analyzer with `exited with code null`
  on a fresh home directory. OpenGrep unpacks itself on its first run, and those runs now take
  turns at that step only.
- `qualor/scanner`: the HTML and CSS linters use source-map-js 1.2.2 (was 1.2.1;
  GHSA-68fv-2mgg-jv7q).

## [0.7.0] - 2026-10-07

### Added

- Qualor's own security rules: `qualor/scanner` runs qualor-rules 2026.10.3, 57 rules
  (source-available under PolyForm Shield 1.0.0, not MIT), with eight new ones. Python: command
  injection (`os`, `subprocess`, `asyncio` in Flask, Django and FastAPI). Java (Servlets, Spring
  MVC, JAX-RS): XPath injection (`javax.xml.xpath`) and regex injection (`java.util.regex` and the
  `String` regex methods), plus misuse rules for disabled TLS verification (trust managers that
  accept any certificate, host name verifiers that accept any host) and broken ciphers (DES, Triple
  DES, RC2, RC4, Blowfish, RC5, ECB mode, RSA without padding, `NullCipher`). New security hotspots:
  cookies without `Secure` or `HttpOnly` in Node.js (Express, express-session, cookie-session,
  Fastify, Next.js), tar archives extracted in Python without a safe extraction filter (`tarfile`,
  `shutil.unpack_archive`), and lxml parsers that load the document's DTD or lift its size limits.

### Changed

- Qualor's security rules cover more code. Disabled TLS verification: in Node.js also the TLS
  options of node-postgres, knex, nodemailer, got and `ws` clients and MongoDB's
  `tlsAllowInvalidCertificates` and `tlsInsecure`; in Python also aiohttp's `ssl=False`, host name
  checks turned off, the legacy `ssl.wrap_socket()` and the certificate switches of boto3,
  Elasticsearch, OpenSearch, PyMongo and hvac. Go: the broken-cipher rule also reports insecure TLS
  cipher suites in a `tls.Config`, and SSRF covers `net/http/httputil` reverse proxies. Python: open
  redirects through `Location` headers, Django's `RedirectView` and the request path in middleware,
  path traversal into `shelve` and `dbm` files. Node.js command injection follows `cmd /c` and
  PowerShell's `-Command`, `-EncodedCommand` and `-File`. Java request rules also take Spring
  `HttpEntity`, `RequestEntity` and `@RequestPart` parameters as request data, and Java's weak
  ciphers include the PBE names written with mode and padding.
- Qualor's JavaScript TLS verification rule takes much less time on each file, and the JavaScript
  open redirect rule scans large bundled or minified files in seconds instead of minutes.

### Fixed

- Qualor's Python security rules reported nothing in large Django modules: a module with many views
  and Django imports lost every finding of the file. They now report them, and scan large files much
  faster.
- Fewer false positives from Qualor's security rules: XSS no longer reports the results of other
  rules' sinks (Node.js, Java, Go), Django's `url_has_allowed_host_and_scheme()` and URL validators
  before a Go redirect count as guards, and Go's path traversal skips test support code.
- Qualor's Python command injection rule and Ruff's `S602` and `S605` for the same problem on the
  same line now show as one issue (Qualor's, the other its duplicate).

## [0.6.0] - 2026-10-06

### Added

- Telemetry: the server sends anonymous usage statistics (version, edition, platform, counts,
  languages, analyzers and features in use) to qualor.dev about a minute after it starts and then
  daily. `QUALOR_TELEMETRY=false` (Helm `config.telemetry: false`) turns it off. See
  [Telemetry](docs/guide/telemetry.md).
- Rule links in merge request threads, pull request check-run annotations and the summary
  comments: a rule's key links to its documentation (an `https://` link only).
- Qualor's own rules link to their pages in the qualor-rules repository
  (`docs/rules/<lang>/<name>.md`), on the issue page, in the rules list and in comments, also for
  issues found before this version.

### Fixed

- SonarJS rule links: rules.sonarsource.com no longer exists, so they open the rule in
  SonarCloud's public rule browser (TypeScript-only rules under `typescript:`). Links stored by
  earlier scans show the new page at once, and C# SonarAnalyzer links are fixed the same way.
- The links of the go vet analyzers `copylocks` and `composites` open their package pages.
- Qualor's own security rules and another analyzer's rule for the same problem on the same line
  now show as one issue (Qualor's, the other its duplicate) also where the other rule carries no
  CWE or another one: Ruff's flake8-bandit rules (`S608`, `S610`, `S611`, `S307`, `S102`, `S301`,
  `S302`, `S506`, `S501`, `S323`, `S308`, `S704`), the SonarJS rules `S2077`, `S4721`, `S1523`,
  `S4830` and `S5527` (also as a project's own `sonarjs/*` ESLint rules) and ESLint's `no-eval`,
  gosec's `G107`, `G708` and `G710`, and SpotBugs' `PT_RELATIVE_PATH_TRAVERSAL`,
  `PT_ABSOLUTE_PATH_TRAVERSAL`, `XSS_REQUEST_PARAMETER_TO_SERVLET_WRITER`, `SPEL_INJECTION` and
  `EL_INJECTION`. A merge request no longer gets two threads for one line.

## [0.5.0] - 2026-10-06

### Added

- Qualor's own security rules: a new built-in engine, `qualor`, runs qualor-rules 2026.10.1, a
  pack of 49 OpenGrep rules (source-available under PolyForm Shield 1.0.0, not MIT) that
  `qualor/scanner` includes. Taint rules follow HTTP request data to a dangerous call, misuse rules
  report unsafe settings, and hotspots point at code to review. JavaScript/TypeScript (Express,
  Next.js, Fastify, Node.js `http`): SQL injection (`pg`, `mysql2`, Knex, Sequelize, Prisma,
  TypeORM), NoSQL injection (MongoDB, Mongoose), command, code and template injection, path
  traversal, SSRF, open redirect, XSS, regex injection, prototype pollution and disabled TLS
  verification; raw HTML in React's `dangerouslySetInnerHTML` is a hotspot. Python (Flask, Django,
  FastAPI): SQL, code, template, XPath and regex injection, unsafe deserialization, path traversal,
  SSRF, open redirect, XSS, XXE and disabled TLS verification. Java (Servlets, Spring MVC, JAX-RS):
  SQL, command, expression-language, template and LDAP injection, unsafe deserialization, path
  traversal, SSRF, open redirect, XSS, XXE and zip slip. Go (`net/http`, Gin, Echo, chi,
  gorilla/mux): SQL, command and template injection, path traversal, SSRF, open redirect, XSS, zip
  slip, disabled TLS verification and broken ciphers (DES, 3DES, RC4); weak hashes (MD5, SHA-1)
  and cookies without `Secure` or `HttpOnly` are hotspots. Issues count in the quality gate,
  hotspots never do. Rule keys look like `qualor:java/sql-injection`; the UI shows the engine as
  "Qualor". Configure it with `analyzers.qualor`; `QUALOR_RULES_DIR` points at another copy of the
  rules (releases at <https://github.com/qualor-dev/qualor-rules/releases>). `nosemgrep` comments
  do not hide its findings; mark them as false positives instead.
- Where Qualor's rules and another analyzer report the same problem on a line, Qualor's issue is
  primary; if you had marked the other issue as a false positive or won't fix, the new issue
  starts with that status when it is first created (a later reopen is kept), and its history
  names the other rule and repeats the comment on that status, if there was one.
- Java security analysis: `qualor/scanner` bundles FindSecBugs 1.14.0 (LGPL-3.0) in SpotBugs. Its
  144 patterns report injections (SQL, command, path, LDAP, XPath, XSS, SSRF, expression languages),
  XXE, unsafe deserialisation configuration, weak cryptography and hard-coded passwords as
  `spotbugs:` rules. Taint findings and definite misuse are issues; review findings (weak random
  numbers, cookie flags, CORS, weak hashes, request parameters, endpoints) are security hotspots,
  which the gate never counts. The engine's version names the plugin
  (`4.10.4 + FindSecBugs 1.14.0`). `qualor import sonarqube` maps 24 SonarQube Java security rules
  to them (three activate profile rules, the rest import statuses).

### Changed

- `SEMGREP_*` and `OPENGREP_*` environment variables no longer reach OpenGrep or Semgrep:
  `SEMGREP_BASELINE_REF` and `SEMGREP_BASELINE_COMMIT` silently hid every finding older than
  that commit.
- Where a SpotBugs security rule and FindSecBugs report the same problem on one line (SQL from a
  non-constant string, a constant or empty database password, a request parameter in a header,
  cookie, file path or servlet response), the FindSecBugs issue is a duplicate of SpotBugs' own, so issues you
  already triaged stay as they are.
- `findsecbugs*` environment variables are dropped from SpotBugs' environment, so a custom
  FindSecBugs configuration named there is not read.

## [0.4.1] - 2026-10-02

### Added

- A public, read-only demo: `QUALOR_DEMO_USER` names a user anyone may sign in as from the
  sign-in page's **Explore the demo**, without a password (`POST /api/v0/auth/demo`). Every change
  made as that user is refused with 403 `DEMO_READ_ONLY`, whatever its role; the button shows only
  while the user is active, no instance admin, needs no password change and holds no role above
  Viewer. Demo sessions last at most 24 hours. `GET /auth/methods` and `GET /auth/me` say `demo`.

## [0.4.0] - 2026-10-02

### Added

- **Project → Settings** in the UI: the new-code definition (last N days, since the previous
  version, or a fixed analysis, with the current baseline), the quality gate and the quality
  profile of each language, the main branch, project analysis tokens, the project's webhooks, and
  deleting the project (type its key). Each panel shows only to those who may change it.
- Webhooks in the UI: a webhook applies to every project or to one project, a delivery can be
  sent again, the deliveries list has **Refresh**, and **Rotate secret** issues a new secret shown
  once.
- An issue's **Related locations** (the secondary locations an analyzer reports) on its page,
  numbered and marked in the code snippet, each linking to its file.
- The **Code** tab: a branch's directories and files with lines of code, complexity, coverage,
  duplication and open issues, and a page per file with a line map of coverage, new code,
  duplicated blocks and issues. Source code is not stored or shown.
- PHP: `.php` files are a language of their own (`php`) with metrics, duplication and a `php`
  quality profile, and a new `phpstan` engine runs PHPStan 2.2 (MIT) from `qualor/scanner` on
  Debian's PHP 8.2, at level 2 (`analyzers.phpstan.level`, 0-10 or `max`), with Qualor's own
  configuration. It never loads the project's `phpstan.neon`, its bootstrap files, PHPStan
  extensions or Composer's autoloader, and runs on a copy of the sources; installed dependencies
  in `vendor/` are read as symbols, never run. Unknown classes, methods and functions are not
  reported. `qualor import sonarqube` imports PHP profiles where a PHPStan rule is the same rule.
  `QUALOR_PHPSTAN_PHAR` names another phar.
- Ruby: `.rb`, `.rake`, `.gemspec`, `.ru`, `Gemfile` and `Rakefile` are a language of their own
  (`ruby`) with metrics and duplication, and a new `rubocop` engine
  runs RuboCop 1.91 (MIT) on Ruby 4.0.7 from `qualor/scanner` with Qualor's own selection
  (`qualor-default`: RuboCop's Lint and Security cops, minus a few that misfire in a Qualor
  scan; the guide lists them). It never reads the project's `.rubocop.yml`;
  choose cops with `analyzers.rubocop.select` and `ignore`, and the parsed Ruby version with
  `targetRubyVersion`. A `ruby` quality profile is created for every organisation.
  `qualor import sonarqube` imports Ruby profiles where a RuboCop cop checks the same thing (two
  rules are equivalent and activate their cop; the others are overlaps that only import issue
  statuses), and keeps the statuses of issues SonarQube imported from RuboCop.
- Go: `.go` files are language `go`, with metrics, duplication and a `go` quality profile, and three
  engines run from `qualor/scanner`: `staticcheck` (staticcheck 2026.2.1), `govet` (go vet of Go
  1.27.1) and `gosec` (gosec 2.29.0, security; G104, G115 and G304 left out by default). They
  analyse each Go module offline: run `go mod download` (or vendor your dependencies) before
  `qualor scan`; a package whose dependencies are missing is not analysed and the log says so.
  Nothing the repository asks for is run (no `go generate`, no other toolchain, no cgo), and a
  module that replaces a dependency with an outside directory or links out of the repository is
  skipped. Go coverage profiles (`go test -coverprofile`) import as the new `gocover` format.
  `qualor import sonarqube` maps the statuses of issues SonarQube imported from go vet, and 18
  curated `go:` rules (statuses only until reviewed).
- C and C++: `qualor/scanner` runs cppcheck 2.22.0 (GPL-3.0-or-later, built from source; its
  source ships in `qualor/scanner-sources`) as the `cppcheck` engine, on by default, with no build
  needed. A clang-tidy (LLVM 14+) on `PATH` runs as the `clang-tidy` engine when the job also has a
  `compile_commands.json`; no image bundles it. Qualor reads compile databases and `.clang-tidy`
  itself and never passes plugins, response files or compiler wrappers. C and C++ files get metrics
  and duplication (tree-sitter-c 0.24.1, tree-sitter-cpp 0.23.4), built-in C and C++ quality
  profiles, and `qualor import sonarqube` maps common C/C++ rules (pending review). gcovr and
  llvm-cov coverage reports already work.

### Changed

- A report that holds PHP, Ruby, Go, C or C++ files, or findings of the `phpstan`, `rubocop`,
  `staticcheck`, `govet`, `gosec`, `cppcheck` or `clang-tidy` engine, is refused (422) by a Qualor
  server older than this release: upgrade the server before the scanner.
- `.php` files were language `other`; they now count in lines of code, complexity and
  duplication, and `*Test.php` files are test files by default.
- PHPStan is skipped when `composer.json` requires packages but `vendor/` is not installed: run
  `composer install` (scripts and plugins are not needed) before the scan.
- `phpstan` is now a built-in engine id: a `sarif:` entry with `engine: phpstan` no longer
  validates, and your own PHPStan SARIF import is reported as `ext-phpstan` and counted once.
- `.rb`, `.rake`, `.gemspec`, `.ru`, `Gemfile` and `Rakefile` were language `other`; they now count
  in lines of code, complexity and duplication, which can move the new-code duplication condition.
  `*_spec.rb`, `*_test.rb` and Ruby files below `spec/` and `test/` are test files by default.
- New built-in excludes: `.bundle` directories and `db/schema.rb`.
- `rubocop` is now a built-in engine id: a `sarif:` entry with `engine: rubocop` no longer
  validates. Qualor runs RuboCop itself: remove your own RuboCop SARIF import; one you keep is
  reported as `ext-rubocop` and counts once with the built-in finding.
- `**/testdata/**` and `**/*.pb.go` are built-in excludes (Trivy's `--skip-dirs` included); the
  `testdata/` exclude applies to every language, so secret and dependency scanning skip it too, and
  `**/*_test.go` files are tests by default. `.go` files were `other` and now count in lines of
  code and duplication.
- `staticcheck`, `govet` and `gosec` are reserved engine ids: a `qualor.yml` `sarif:` entry with one
  of them fails validation. A SARIF of your own from staticcheck or gosec becomes `ext-staticcheck`
  or `ext-gosec` and is counted once with the built-in finding; remove it, Qualor runs these tools
  itself.
- `.c`, `.cpp`, `.h` and the other C/C++ files were `other`; they now count as `c` or `cpp` in
  lines of code and duplication. `CMakeFiles/`, `cmake-build-*/` and `_deps/` are built-in
  excludes. `cppcheck` and `clang-tidy` are reserved engine ids (`ext-cppcheck` and
  `ext-clang-tidy` are the names of your own imported SARIF of these tools, and count once).
- `qualor/scanner` is about 115 MB larger compressed (about 4.1 GB unpacked, was 3.5 GB) with
  PHP 8.2 and PHPStan, Ruby and RuboCop, the Go toolchain and cppcheck; `qualor/scanner-dotnet`
  is about 100 MB larger compressed (about 5.8 GB unpacked, was 5.3 GB).

### Fixed

- The `semgrep` engine skipped files larger than 1,000,000 bytes without a word (OpenGrep and
  Semgrep do so when they scan a directory); it now scans every file up to Qualor's own 1 MiB limit.

## [0.3.2] - 2026-10-01

### Changed

- The summary comment on GitLab merge requests and GitHub pull requests is easier to read: a status
  icon in the headline, the gate name, the commit and the number of new issues on one line, a table
  of every gate condition (passed ones too) with its value and the value it requires, the conditions
  the gate skipped and why, severity markers, a numbered list of the most severe new issues with
  their quality, rule and a link to each in Qualor, and an **Open in Qualor** link.

### Fixed

- sonarjs: S2430 no longer reports calls to HTTP-verb methods such as `client.GET()` or
  `client.POST()` (openapi-fetch style clients) as constructors called without `new`.

## [0.3.1] - 2026-10-01

### Added

- The user guide is built into the server: **Docs** in the top bar opens `/docs`, the guide of the
  server's own release, for signed-in users, with the page list, the sections of each page and
  Copy buttons on code blocks and AI prompts.
- The user menu shows the server's version and edition.
- `GET /api/v0/system/version` returns the server's version to any token, project analysis tokens
  included.
- `qualor scan` logs its own version when it starts and, with a server configured, the server's
  version; it warns when the scanner and the server are different releases. The check never fails
  a scan.
- The server logs its version when it starts.

## [0.3.0] - 2026-10-01

### Added

- Python: `.py` files are a language of their own (`python`) with metrics and duplication, and a
  new `ruff` engine runs Ruff 0.16 (MIT) from `qualor/scanner` with Qualor's own rule selection
  (`qualor-default`: Pyflakes, pycodestyle errors, flake8-bugbear, Pylint errors and
  flake8-bandit's security rules). It never reads the project's Ruff configuration; choose rules
  with `analyzers.ruff.select` and `analyzers.ruff.ignore`. A `python` quality profile is created
  for every organisation. `qualor import sonarqube` imports Python profiles where a Ruff rule is
  the same rule, and keeps the statuses of issues SonarQube imported from Ruff. The curated
  SonarQube-rule-to-Ruff-rule mappings (88 rules) are reviewed: each was compared against both
  rules' public documentation, and an imported Python profile now activates the mapped Ruff rule
  where the two are equivalent. A mapping marked overlap (partial counterpart) only imports issue
  statuses and does not activate the rule.
- HTML and CSS: `.html`/`.htm` files are language `html`, `.css` and `.scss` files language `css`,
  with their own quality profiles, and HTML and CSS get line, comment and duplication metrics.
  `qualor/scanner` runs HTMLHint 1.9.2 (`htmlhint` engine) and stylelint 17.15 (`stylelint`
  engine) with the project's `.htmlhintrc` or JSON/YAML stylelint configuration, or Qualor's own
  (HTMLHint rules that suit templates; `stylelint-config-recommended`). A stylelint configuration
  written in JavaScript or TypeScript is never run: stylelint is skipped with the reason, and
  `analyzers.stylelint.configFile: qualor-default` uses Qualor's configuration instead.
- Kotlin: `.kt` and `.kts` files are a language of their own (`kotlin`), with complexity, size and
  duplication metrics and a "Qualor way" Kotlin quality profile. `qualor/scanner` runs detekt 1.23.8
  (Apache-2.0) on them as a new `detekt` engine (rule keys such as `detekt:MagicNumber`), with the
  repository's own detekt config (`config/detekt/detekt.yml`, `config/detekt.yml`, `detekt.yml` or
  `.detekt.yml`) on top of detekt's defaults, or detekt's default rule set with the settings
  detekt recommends for Jetpack Compose. Rules that need the project's classpath do not run, and
  plugins and baselines from the checkout are never loaded. A detekt config Qualor cannot use
  makes detekt skip (fail under `analyzers.detekt.enabled: true`); an
  `analyzers.detekt.configFile` outside the repository stops the scan with exit 2. Turn it off
  with `analyzers.detekt.enabled: false`.
- Swift: `.swift` files are a language of their own (`swift`), with complexity, size and
  duplication metrics (tree-sitter-swift 0.7.3) and a "Qualor way" Swift quality profile.
  `qualor/scanner` runs SwiftLint 0.65.1 (MIT), its static Linux build with no Swift toolchain, on
  them as a new `swiftlint` engine (rule keys such as `swiftlint:force_cast`). It uses the
  repository's own `.swiftlint.yml`, read and filtered by Qualor (settings that write files, fetch
  URLs or change the exit code are ignored), or, without one, SwiftLint's default rules with
  adjustments for code that Xcode, SwiftPM and the common formatters write (`todo`,
  `multiple_closures_with_trailing_closure`, `trailing_comma` and `comment_spacing` off,
  `trailing_whitespace` ignoring empty lines, `identifier_name` excluding `i`, `j`, `k`, `x`, `y`,
  `z` and `id`, `line_length` ignoring URLs and comments, `opening_brace` accepting `{` on its own
  line after a wrapped condition, type header or signature, and `nesting` allowing types two
  deep). The rules that need SourceKit, and custom rules, do not run; Swift files over 1 MiB are
  not passed to SwiftLint, and files with CRLF line ends are passed with LF ends, so SwiftLint's
  line numbers are right. Rule ids SwiftLint does not know and rule settings it cannot read (it
  then uses the rule's defaults) are warned about in the scan log. A `.swiftlint.yml` Qualor
  cannot use (`parent_config` or `child_config`, `only_rules` combined with `disabled_rules`,
  `opt_in_rules` or `enabled_rules`, invalid YAML, larger than 1 MiB) makes SwiftLint skip (fail
  under `analyzers.swiftlint.enabled: true`); `analyzers.swiftlint.configFile: qualor-default`
  uses the defaults instead, and a `configFile` that is a URL or outside the repository stops the
  scan with exit 2. Turn it off with `analyzers.swiftlint.enabled: false`.
  `qualor import sonarqube` carries over the statuses of SwiftLint issues SonarQube imported
  (`external_swiftlint`).

### Changed

- A report that holds Python files is refused (422) by a Qualor server older than this release:
  upgrade the server before the scanner.
- `.py` files were language `other`; they now count in lines of code, complexity and duplication,
  and `test_*.py`, `*_test.py` and `conftest.py` are test files by default.
- New built-in excludes: `.venv`, `venv`, `.tox`, `.nox`, `__pycache__`, `__pypackages__`,
  `.eggs` and `site-packages` directories.
- Qualor now runs Ruff itself. If you imported your own Ruff SARIF to cover Python, remove that
  import (the `--sarif` flag, or the `qualor.yml` `sarif:` entry) and run Ruff with
  `analyzers.ruff` instead. `ruff` is now a reserved engine id: a `sarif:` entry with
  `engine: ruff` is a config error. A Ruff SARIF you still import is reported as `ext-ruff`, and
  each of its findings counts once with the built-in `ruff` finding of the same code on the same
  line (the built-in one is shown).
- `stylelint` and `htmlhint` are reserved engine ids: a `qualor.yml` `sarif:` entry with
  `engine: stylelint` or `engine: htmlhint` no longer validates, and a SARIF tool with that name
  becomes `ext-stylelint` / `ext-htmlhint`, so issues imported that way before get new rule keys.
- `.html`, `.htm` and `.css` files were language `other`; they now count in lines of code and
  duplication, which can move a new-code duplication condition. `.scss` files, `other` before too,
  are now language `css` (linted by stylelint, without metrics).
- Qualor now runs stylelint and HTMLHint itself. If you imported your own stylelint or HTMLHint
  SARIF, remove that import (the `--sarif` flag, or the `qualor.yml` `sarif:` entry). A stylelint
  or HTMLHint SARIF you still import is reported as `ext-stylelint` / `ext-htmlhint`, and each of
  its findings counts once with the built-in finding of the same code on the same line.
- `**/*.min.css` is a built-in exclude, like `**/*.min.js`.
- A report with `html` or `css` files needs a server of this version; upgrade the server with the
  scanner.
- Qualor now runs detekt itself. If you imported your own detekt SARIF to cover Kotlin, remove
  that import (the `--sarif` flag, or the `qualor.yml` `sarif:` entry). `detekt` is now a reserved
  engine id: a `sarif:` entry with `engine: detekt` is a config error. A detekt SARIF you still
  import is reported as `ext-detekt`, and each of its findings counts once with the built-in
  `detekt` finding of the same rule on the same line.
- A report that holds Kotlin files or the `detekt` engine is refused (422) by a Qualor server older
  than this release: upgrade the server before the scanner.
- `.kt` and `.kts` files were language `other`; they now count in lines of code, complexity and
  duplication, which can move a new-code duplication condition.
- `**/src/androidTest/**` and `**/src/*Test/**` are test sources by default. `**/src/*Test/**`
  covers Kotlin Multiplatform's test source sets, but applies to every language: Gradle's
  `src/integrationTest` or `src/functionalTest`, for example, become test files too, which leave
  lines of code, complexity, duplication and coverage.
- Qualor now runs SwiftLint itself. If you imported your own SwiftLint SARIF to cover Swift,
  remove that import (the `--sarif` flag, or the `qualor.yml` `sarif:` entry). `swiftlint` is now a
  reserved engine id: a `sarif:` entry with `engine: swiftlint` is a config error. A SwiftLint SARIF
  you still import is reported as `ext-swiftlint`, and each of its findings counts once with the
  built-in `swiftlint` finding of the same rule on the same line.
- A report that holds Swift files or the `swiftlint` engine is refused (422) by a Qualor server
  older than this release: upgrade the server before the scanner.
- `.swift` files were language `other`; they now count in lines of code, complexity and
  duplication, which can move a new-code duplication condition.
- `Pods/`, `Carthage/` and `.build/` are built-in excludes. Trivy skips them too, so a dependency
  lockfile that lives only inside one of them is no longer scanned; the lockfiles at the repository
  root (`Podfile.lock`, `Package.resolved`, `Cartfile.resolved`) still are.
- A directory whose name holds a line break (LF, CR, U+0085, U+2028 or U+2029) is skipped with a
  `PATH_UNSUPPORTED` report warning. The files below one were left out without a warning before,
  except below a U+0085 name, which were scanned.

## [0.2.0] - 2026-09-30

### Added

- SonarQube-compatible rules: `qualor/scanner-dotnet` adds SonarAnalyzer.CSharp 9.32 to the .NET
  build (rule keys `roslyn:S####`), and `qualor/scanner` runs eslint-plugin-sonarjs 2.0.4 with its
  recommended rules as a new `sonarjs` engine for JavaScript and TypeScript (`sonarjs:S####`). Both
  are the last LGPL-3.0 releases and do not change. `qualor import sonarqube` maps `csharpsquid:`,
  `javascript:` and `typescript:` rules one to one where the bundled versions have them. A project's
  own SonarAnalyzer reference replaces the bundled one; an ESLint issue and the sonarjs rule that
  decorates it count once. Turn them off with `analyzers.roslyn.sonarAnalyzer: false` and
  `analyzers.sonarjs.enabled: false`.
- **Settings → Organizations**: an instance admin sees every organisation and creates one with
  **New organization**.
- The **Branches** tab of a project deletes a branch or merge request, after a confirmation.

### Changed

- The web UI is redesigned, in the light and dark themes, and every page fits a phone and a
  tablet. A project's overview shows the quality gate's verdict with the condition that failed,
  the measures on new code, coverage, issues, duplication and size with their trends, and the
  history of open issues. The issues list has a filter bar and collapsible facets, and an issue
  shows its code, the AI assistant and its history beside its details. A quality gate's
  conditions are changed in their own rows. Settings are grouped as **Your account**,
  **Organization** and **Instance**, and creating or deleting something asks in a dialog. The
  account, **Change password** and **Sign out** are in a menu on the top bar.
- Projects are mapped to their GitLab and GitHub repositories on a page of their own, **Settings →
  Repositories**, instead of the **Projects** table of **Settings → GitLab**.
- `sonarjs` is now a built-in engine id. A `qualor.yml` `sarif:` entry with `engine: sonarjs` no
  longer validates (pick another id), and an imported tool whose name becomes `sonarjs` is reported
  as `ext-sonarjs`.
- `qualor dotnet begin` writes a new version of its MSBuild hook. The `qualor dotnet begin` of an
  older CLI treats that hook as not its own and stops with exit 2, so on a self-hosted runner whose
  builds share one MSBuild user directory, upgrade every `qualor` CLI on it together.

## [0.1.1] - 2026-09-29

### Fixed

- `restore` (the embedded database) no longer drops the database before the dump has loaded. It
  loads the dump into a new database and replaces the old one only on success; a truncated, empty or
  wrong file now fails with "the existing database was not changed" and the data stays as it was.
- `qualor import sonarqube` no longer fails the issue-status import with HTTP 500 on SonarQube
  Server 9.9 and Community Build: only rules the server has are queried, so rules from plugins it
  lacks (PMD) or newer than its analyzers no longer break the query. Reviewed security hotspots are
  counted on 9.9–10.1 too, and the SonarQube reads reuse one connection.
- `--help` and `-h` print the usage and exit 0 after any command or subcommand, instead of
  "Unknown option".
- GitLab: a 403 is no longer reported as "GitLab refused the token". The log and the connection
  test say the token lacks a permission; a commit status on a protected branch needs Maintainer.
- GitLab: after the decoration token is replaced by one of another user, the old summary comment
  is deleted instead of staying beside the new one (needs a Maintainer token).
- Connection tests and webhooks: a host name whose lookup does not finish in time, such as a
  single-label name, is reported as unresolved instead of a timeout.
- SSO: **Read metadata** on a SAML connection says why the metadata URL could not be read (host not
  public, name not resolved, timeout, TLS certificate, HTTP status, not SAML metadata) and logs a
  warning with the host and the reason. The connection **Test** reports a failed TLS certificate
  as `fetch.tls`.
- Signing in with single sign-on no longer asks for a new password when an admin set the user's
  password; the next password sign-in still does.
- AI assistant: a key the provider refuses names the provider's HTTP status (401: wrong key; 403:
  no access to the model or no credit), in the provider **Test** (`problem.providerStatus`) and the
  `AI request finished` log line. The error code stays `PROVIDER_REFUSED_KEY`.
- AI assistant: a request that failed without using tokens, because the provider refused the key
  or nothing was sent, no longer counts against the organisation's daily budgets. The hourly bound
  per person still counts every request.
- `qualor/scanner`: the notices name the five MPL-2.0 Go modules compiled into Gitleaks, and
  `qualor/scanner-sources` carries their source.

### Changed

- GitLab: the connection test reports the token's access level in the project, and the settings
  page warns when it is below Maintainer. The guide now asks for a Maintainer token.
- Docs: the GitLab guide covers self-managed GitLab (a one-time import of the component, included
  by its full version); the SonarQube migration guide says what the import moves today and when
  the scanner image needs `--allow-insecure-http`; troubleshooting covers a project reused across
  git histories.

### Security

- `qualor/scanner` and `qualor/scanner-dotnet`: Gitleaks 8.30.1 is built from its release source
  with Go 1.27.1 and current `golang.org/x/crypto` and `golang.org/x/text`, instead of the upstream
  binary built with Go 1.24.11 (CVE-2025-68121 and others).
- Node.js 22.23.3 (was 22.23.2) in all images; its npm bundles tar 7.5.22 (CVE-2026-59873,
  CVE-2026-59874, CVE-2026-73566).
- The HIGH and CRITICAL image vulnerabilities that no release fixes yet are listed with reasons
  and a review date in `deploy/scanner/.trivyignore.yaml`.

## [0.1.0] - 2026-09-28

The first public release.

### Added

- The server, `qualor/server`: the API, the web UI and the analysis worker in one image, with its
  own PostgreSQL 18 on a volume, or an external PostgreSQL 16 or later through `DATABASE_URL`.
  Docker Compose and a Helm chart (`docs/guide/install-server.md`).
- The scanner, `qualor/scanner`, and the `qualor` CLI: ESLint from the project's own
  configuration, PMD, SpotBugs, OpenGrep, Gitleaks and Trivy, any SARIF file, coverage import,
  duplication and metrics. `qualor/scanner-dotnet` adds C# with the .NET 8 and .NET 10 SDKs,
  the SDK's analyzers and Roslynator, hooked into the project's own build
  (`qualor dotnet begin`, the build, `qualor dotnet end`).
- Quality gates on new code, issue tracking across commits and branches, and quality profiles.
- GitLab: merge request comments, inline discussions and a commit status, the CI/CD component
  `gitlab.com/qualor/qualor`, and GitLab's Code Quality, SAST and Dependency Scanning reports.
- GitHub: a GitHub App with check runs and pull request comments, and GitHub Actions workflows
  in `integrations/github/`.
- `qualor import sonarqube`: quality profiles, gates and issue statuses from SonarQube Server or
  SonarQube Cloud.
- The AI assistant with your own model: explain an issue, suggest a triage, suggest a fix.
- Roles and project access in every edition: Organization admin, Project admin, Maintainer and
  Viewer, and roles on a single project.
- Webhooks and a documented HTTP API (`server/openapi.json`).
- The enterprise edition, with an offline licence key (`docs/guide/enterprise.md`): single sign-on
  with OIDC and SAML, SCIM 2.0 for Entra ID and Okta, a tamper-evident audit log with export and
  SIEM streaming, and a higher AI fix suggestion limit. The enterprise code is source-available
  under the Qualor Enterprise Licence (`enterprise/LICENSE`); everything else is MIT.
- Signed releases: cosign signatures and SPDX SBOMs for every image and the chart, and a signed
  `SHA256SUMS` for the release files (`SECURITY.md`).
