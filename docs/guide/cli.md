# CLI reference

The `qualor` CLI is the entrypoint of the `qualor/scanner` and `qualor/scanner-dotnet` images:
`docker run qualor/scanner:<tag> scan` runs `qualor scan`. In GitLab CI, set `entrypoint: ['']`
and call `qualor` in `script`. `qualor help` (or `--help`) prints the usage.

## `qualor scan`

```text
qualor scan [--config PATH] [--project-key KEY] [--organization KEY] [--sarif PATH]...
            [--coverage PATH]... [--branch NAME] [--mr ID --mr-target BRANCH] [--tag NAME]
            [--no-wait] [--token-file PATH] [--server-url URL] [--ca-file PATH]
            [--offline] [--dry-run --output report.json.gz]
            [--gitlab-code-quality FILE] [--gitlab-sast FILE]
            [--gitlab-dependency-scanning FILE]
```

It runs the analyzers, computes metrics, duplication, coverage and the diff against the baseline,
and uploads one gzip report. Then it waits for the quality gate, prints the failed conditions and
exits. Run it from the repository root. In a tag pipeline, or with `--tag`, it records the checkout
as a [version](./releases.md) instead.

| Option | Meaning |
| --- | --- |
| `--config PATH` | config file (default `qualor.yml` at the repository root) |
| `--project-key KEY` | the Qualor project key (default: the CI project path) |
| `--organization KEY` | organisation key when auto-creating a project across multiple organisations (overrides `QUALOR_ORGANIZATION`) |
| `--sarif PATH` | an extra SARIF 2.1.0 file, added to `qualor.yml`'s list. Repeatable |
| `--coverage PATH` | an extra coverage report. Repeatable |
| `--branch NAME` | the branch name, when CI detection does not give it |
| `--mr ID --mr-target BRANCH` | analyse as a merge or pull request into `BRANCH`. The scan also runs [test protection](./test-protection.md#when-it-runs); the log says `guard: skipped (<reason>)` when it does not |
| `--tag NAME` | record the checkout as the [version](./releases.md) of tag `NAME`, so check out the tag first. Not with `--branch` or `--mr` |
| `--no-wait` | exit 0 once the server has queued the analysis, without waiting for the gate |
| `--token-file PATH` | read the token from a file (overrides `QUALOR_TOKEN`) |
| `--server-url URL` | the server (overrides `QUALOR_URL`) |
| `--ca-file PATH` | a PEM CA bundle for the server and for the engine bundle's download (overrides `QUALOR_CA_FILE`) |
| `--offline` | do not download the [engine bundle](#outside-the-scanner-image). The scan still talks to your Qualor server |
| `--dry-run --output FILE` | build the report and write it to `FILE`. Nothing is uploaded |
| `--gitlab-code-quality FILE` | also write GitLab's Code Quality report |
| `--gitlab-sast FILE` | also write GitLab's SAST report (security findings) |
| `--gitlab-dependency-scanning FILE` | also write GitLab's Dependency Scanning report (Trivy findings) |

The GitLab report paths must be inside the working directory.

Started through the image's entrypoint, the scanner keeps `QUALOR_TOKEN` out of the environment of
the analyzers it runs.

**Versions.** The first line is the scanner's version (`qualor 0.20.1 (linux-x64)`). With a server
configured, it then logs the server's (`server https://qualor.example.com runs Qualor 0.20.1`). If
the two are different releases (`0.3` against `0.4`), it warns and names the scanner tag that
matches the server. If the server knows of a newer release (its
[update check](./telemetry.md#update-check)), the scanner logs `Qualor 0.20.2 is available …` and
the tag to move to. This check never fails a scan. A server that does not answer it is noted only in
the debug log.

**Analyzer times.** Each analyzer that ran logs one line when it finishes, such as
`sonarjs: 83.2 s, 12 findings`. The time is the one in the report. The count is what the analyzer
reported, before Qualor leaves out duplicates and files outside the scope. A skipped or failed
analyzer logs its reason instead.

**AI review.** On a merge request, when [AI review](./ai-review.md) is on for the project, the scan
also uploads a snapshot of the repository right after the report. Its log lines start with
`AI review`. A failure there is only a warning: the exit code stays the quality gate's. A scan that
exits 3 sends no snapshot.

### Outside the scanner image

The `qualor` binary also scans without the image, with no setup. When an analyzer that applies to
your files is not installed, the scan takes it from Qualor's engine bundle. It looks for each tool in
this order:

1. `PATH`. A tool you installed is the one that runs. Only a Ruff or staticcheck of a version Qualor
   does not support gives way to the bundle's, in a scan that uses the bundle.
2. `/opt/qualor`, where the image keeps its tools.
3. The engine bundle: `QUALOR_ENGINES_DIR`, the user cache, or an installed Qualor extension for
   VS Code or Visual Studio of the same `major.minor` version.
4. A download of the bundle from the GitHub release, about 120 MB, once per release and machine. Its
   signature is checked before it is unpacked
   ([how](./agent-hooks.md#first-run-engine-download-and-cosign-verification)).

- The log names what the bundle is used for: `using Qualor's engine bundle in … for gitleaks,
  qualor, sonarjs`.
- Nothing inside the checkout is ever used as an engine.
- Scans that start together on one machine share one download: the others wait for it, and say so.
- When the download fails, the scan logs a warning and goes on with the tools it has. `--offline` or
  `QUALOR_OFFLINE=1` turns the download off.
- In the image, nothing is looked for and nothing is downloaded.
- A tag scan records dependencies only. It does not use the bundle.

[Without Docker](./other-ci.md#without-docker) lists the analyzers that run this way, and those that
still need the image.

## `qualor upload-sbom`

```text
qualor upload-sbom FILE [--version LABEL] [--project-key KEY] [--organization KEY]
                   [--config PATH] [--token-file PATH] [--server-url URL] [--ca-file PATH]
```

It uploads a CycloneDX or SPDX JSON file as a [version](./sbom-upload.md). The server, token,
project key and organisation (`--organization` / `QUALOR_ORGANIZATION`) come from the same
flags, environment and `qualor.yml` as `qualor scan`. The CLI gzips the file, prints what the
server stored, and retries for up to 300 seconds while the server is busy (503 `UPLOADS_BUSY`).

| Code | When |
|---|---|
| 0 | the server stored the version |
| 2 | the file cannot be read, a flag is wrong, or there is no server, token or project key |
| 4 | the server refused the upload (the CLI prints its code, title and detail, such as `VERSION_LABEL_TAKEN` or `PROJECT_NOT_FOUND` when the project is missing and the token cannot create it), is unreachable, or stayed busy |
| 5 | 401 or 403: the token is wrong, or lacks the permission |

## `qualor fix`

```text
qualor fix [--project-key KEY] [--max N] [--timeout 30m] [--config PATH] [--token-file PATH]
           [--server-url URL] [--ca-file PATH]
```

It prepares the [fix merge requests](./fix-merge-requests.md) that people or the automatic mode
requested. It claims fixes from the server, runs your package managers in a scratch copy of the
checkout, and uploads the changed manifests and lockfiles. It never changes the checkout. Run it in
the main branch's checkout, in a glibc image that has your package managers
([The fix job](./fix-merge-requests.md#the-fix-job)). The server, token and project key come from
the same flags, environment and `qualor.yml` as `qualor scan`, and the token is a project analysis
token.

| Option | Meaning |
|---|---|
| `--max N` | prepare at most N fixes, from 1 to 10. Default 10 |
| `--timeout DURATION` | the job's time, such as `45m` or `2h`: from 2 minutes to 6 hours. Default 30 minutes. With less than a minute left, it claims no more |

An upload waits for the server's `Retry-After` and retries three times.

| Code | When |
|---|---|
| 0 | the run ended, also when a fix failed (its reason shows in Qualor), and when the project cannot take fixes now: the CLI logs why (fix merge requests off, no repository, monitoring off) |
| 2 | a flag is wrong, there is no server, token or project key, HEAD is not the main branch's checkout (a detached HEAD, a tag pipeline, a commit other than the job's), or the system is musl |
| 4 | the server is unreachable or answered an error |
| 5 | 401 or 403: the token is wrong, revoked, of another project, or not a project token |

## `qualor dotnet begin | end | abort`

The C# route ([Languages and analyzers](./languages-and-analyzers.md#c)):

```sh
qualor dotnet begin [--config PATH]      # before your build: install the MSBuild hook
dotnet build --no-incremental            # your own build
qualor dotnet end [qualor scan options]  # remove the hook, read the Roslyn logs, run Qualor's Roslyn taint engine (C# rules), then run qualor scan
qualor dotnet abort                      # after a failed build: clean up, scan nothing
```

## `qualor validate`

```sh
qualor validate [--config PATH]
```

It checks `qualor.yml` and prints the resolved configuration, with every default filled in and
secrets redacted.

## `qualor import sonarqube`

It imports issue statuses, quality gates, and projects with their gate assignments from SonarQube
Server or SonarQube Cloud. It imports quality profiles as their rule mappings are reviewed. See
[Migrating from SonarQube](./migrate-from-sonarqube.md).

## `qualor version`

It prints the CLI version, its platform and the bundled grammars.

## `qualor lsp`

```text
qualor lsp --stdio [--engines-dir DIR] [--rules-dir DIR] [--node FILE] [--log-file FILE]
```

The language server that the [Qualor extension for VS Code](./vscode.md) runs. You do not run it by
hand.

| Flag | Meaning |
| --- | --- |
| `--stdio` | Speak LSP over stdin and stdout, the only transport. |
| `--engines-dir DIR` | Absolute directory with the engines OpenGrep, Gitleaks, Ruff and ast-grep, the sonarjs check (`sonarjs/worker.mjs`), PMD (`pmd/`), staticcheck and Qualor's Go runner (`golang/run.mjs`). Engines come only from here, never from `PATH` or the repository. Without it, no local analysis runs. |
| `--rules-dir DIR` | Absolute directory of Qualor's security rules pack. Without it, Qualor's security rules do not run locally. |
| `--node FILE` | Absolute path of the Node that runs the sonarjs check of JavaScript and TypeScript files. The extension passes it in a trusted workspace only; it is never taken from the repository. Without it, sonarjs does not run in the editor. PMD, staticcheck and go vet also run only when it is given. |
| `--log-file FILE` | Append the log here. It never holds a token or a secret. |

With a server URL and a token from the editor, it also shows that server's issues next to the local findings. It calls only that server.

PMD, staticcheck and go vet run when a file is opened or saved, not while you type. PMD uses your Java 17 or newer (`JAVA_HOME`, else `java` on `PATH`); staticcheck and go vet use your Go toolchain (`GOROOT`, else `go` on `PATH`), its module cache and build cache, and never download a module or a toolchain. A `java` or `go` inside the workspace is never run. While a Go file has unsaved changes, staticcheck and go vet wait for the save. They do not read settings made with `go env -w` (GOFLAGS, GOPROXY, GOMODCACHE): they use `GOMODCACHE`, `GOPATH` or the default module cache, offline.

It exits 0 after the editor's `shutdown` and `exit`, 1 when the editor goes away without them, and
2 on a usage error.

## `qualor check`

```text
qualor check [--base REF] [--format text|json|claude-hook|openhands-hook]
             [--min-severity info|low|medium|high|blocker] [--all-lines]
             [--no-guard] [--max-retries N] [--timeout SECONDS]
             [--engines-dir DIR] [--rules-dir DIR] [--node FILE] [--offline]
             [--config PATH] [--project-key KEY]
             [--server-url URL] [--token-file PATH] [--ca-file PATH]
             [--require-server] [FILE...]
```

Checks uncommitted changes (staged, unstaged, and untracked files) locally for security, code
quality, secret, and test-protection issues, and optionally filters against your Qualor server. See
[Coding agent hooks](./agent-hooks.md) for setup, engines, loop protection, and connected mode.

| Option | Meaning |
| --- | --- |
| `--base REF` | Compare working tree against `REF` (merge base with `HEAD`; default `HEAD`) |
| `--format FORMAT` | Output format: `text` (default), `json`, `claude-hook`, or `openhands-hook` |
| `--min-severity LEVEL` | Minimum blocking severity for non-guard issues: `info` (default), `low`, `medium`, `high`, or `blocker` |
| `--all-lines` | Include findings outside changed lines |
| `--no-guard` | Skip [test protection](./test-protection.md) (`guard`) |
| `--max-retries N` | Maximum consecutive hook blocks before allowing (`0`–`10`, default `2`; `0` warns only) |
| `--timeout SECONDS` | Timeout in seconds (`5`–`300`; default `45` in hook formats, `120` in `text`/`json`) |
| `--engines-dir DIR` | Absolute directory outside the repo holding local engines (`QUALOR_ENGINES_DIR`) |
| `--rules-dir DIR` | Absolute directory outside the repo holding Qualor's rules (`QUALOR_RULES_DIR`) |
| `--node FILE` | Absolute path outside the repo to Node for `sonarjs` and Go checks |
| `--offline` | Skip first-run engine download (`QUALOR_OFFLINE=1`) |
| `--config PATH` | Config file (default `qualor.yml` at the repository root, or `QUALOR_CONFIG`) |
| `--project-key KEY` | Project key for connected mode (overrides `QUALOR_PROJECT_KEY` and `qualor.yml`) |
| `--server-url URL` | Server URL for connected mode (overrides `QUALOR_URL`; `qualor.yml` is ignored) |
| `--token-file PATH` | Read personal (`qlr_pat_*`) or organisation (`qlr_org_*`) token from a file |
| `--ca-file PATH` | PEM CA bundle for server calls and downloads (`QUALOR_CA_FILE`; `qualor.yml` is ignored) |
| `--require-server` | Fail `text` or `json` instead of falling back locally if connected mode fails |
| `FILE...` | Explicit file paths inside the repo to check in full instead of git diff discovery |

In `text` and `json` formats, `qualor check` exits `0` when clean, `1` when blocking issues exist,
`2` on usage or configuration errors, and `4` or `5` on server or authentication errors with
`--require-server`. Under `claude-hook`, which also serves Codex and GitHub Copilot, it exits `0`
(empty stdout when clean, `{"decision":"block","reason":...}` when blocking, `{"systemMessage":...}`
on notices or errors). In Copilot CLI, notices and errors go to stderr with exit `2` instead.
Under `openhands-hook`, it exits `0` when clean or on fail-open warnings (stderr), and `2` with
`{"decision":"deny","reason":...}` on stdout when blocking.

## `qualor engines install`

```text
qualor engines install [--version VERSION] [--dir DIR] [--from-file VSIX] [--ca-file PATH]
```

Downloads, Cosign-verifies, and extracts the local analyzer engines and rules pack for
`qualor check`, and for `qualor scan` [outside the scanner image](#outside-the-scanner-image), into
the user cache (or installs offline from `--from-file`). See
[Offline and air-gapped setup](./agent-hooks.md#offline-and-air-gapped-setup).

| Option | Meaning |
| --- | --- |
| `--version VERSION` | Release version to install (default: the CLI's version) |
| `--dir DIR` | Destination directory (default: the OS user cache for that version) |
| `--from-file VSIX` | Install offline from a verified `qualor-vscode-<version>-<target>.vsix` file |
| `--ca-file PATH` | PEM CA bundle for the HTTPS download (overrides `QUALOR_CA_FILE`) |

Exits `0` when installed or already present, `2` on invalid flags or an unreadable `--from-file`,
`3` if verification or extraction fails, and `4` on a download error.

## `qualor hook init`

```text
qualor hook init --agent claude|codex|copilot|openhands [--dir PATH] [--base REF] [--offline]
```

Idempotently writes or updates Qualor's Stop hook while keeping existing configuration. See
[Coding agent hooks](./agent-hooks.md#quick-start).

| Agent | File |
| --- | --- |
| `claude` | `.claude/settings.json` |
| `codex` | `.codex/hooks.json` |
| `copilot` | `.github/hooks/qualor.json` |
| `openhands` | `.openhands/hooks.json` |

| Option | Meaning |
| --- | --- |
| `--agent AGENT` | Required: `claude`, `codex`, `copilot`, or `openhands` |
| `--dir PATH` | Target repository directory (default: current directory) |
| `--base REF` | Pass `--base REF` in the generated `qualor check` hook command |
| `--offline` | Write the hook configuration without downloading engines |

Exits `0` when configured or already up to date, and `2` on invalid flags, a missing directory, or
invalid existing JSON.

## Exit codes

| Code | Meaning | What to do |
| --- | --- | --- |
| 0 | report accepted, and the gate passed (or `--no-wait`, or the project has no gate) | — |
| 1 | the **gate failed**, or ended in `error` (for example, no baseline) | fix the new issues, or read the printed conditions |
| 2 | usage or configuration error: invalid `qualor.yml`, no URL or token, not a git work tree, no project key | read the message; run `qualor validate` |
| 3 | a required analyzer (`enabled: true`) failed or is missing, or the [architecture rules](./architecture-rules.md) could not be checked | run `qualor engines install`, use the scanner image, or set `enabled: auto`; for the rules, see the reason in the log |
| 4 | server unreachable, upload rejected (including `PROJECT_NOT_FOUND` when the token cannot create a missing project), gate wait timed out, or an internal error | check `QUALOR_URL`, the proxy and TLS setup, and the server logs |
| 5 | authentication or authorisation failure (401/403) | check the token, its scope and its project |
| 130 / 143 / 129 | interrupted (SIGINT / SIGTERM / SIGHUP) | — |

An unknown project exits `4` (`PROJECT_NOT_FOUND`) rather than `5` when the token cannot create
projects (`projects:create` missing, wrong role, or project token): the CLI keeps the original
`404 PROJECT_NOT_FOUND` answer from the upload.

A tag scan has exit codes of its own ([Releases and versions](./releases.md#exit-codes)).

Set `QUALOR_LOG_LEVEL=debug` to see each analyzer's command and output.
