# Coding agent hooks

`qualor check` checks uncommitted changes locally and stops Claude Code, Codex, GitHub Copilot or
OpenHands when a turn adds security issues, bugs, leaked secrets, or weakened tests. No Qualor server
is required.

A turn without changes passes in under a second. Otherwise the check takes as long as the analyzers
need for the changed files: about 7 seconds for one JavaScript file, most of it `sonarjs`.

## Quick start

### 1. Install the `qualor` CLI

Download the binary for your platform from the
[GitHub releases](https://github.com/qualor-dev/qualor/releases), verify it against
`SHA256SUMS` (see [Verifying a release](../../SECURITY.md#verifying-a-release)), and place it on
`PATH` outside any repository.

| Platform | Binary name | Standard install path |
| --- | --- | --- |
| Linux x64 / arm64 | `qualor-<version>-linux-x64`, `qualor-<version>-linux-arm64` | `~/.local/bin/qualor` |
| macOS Apple Silicon / Intel | `qualor-<version>-darwin-arm64`, `qualor-<version>-darwin-x64` | `~/.local/bin/qualor` |
| Windows x64 | `qualor-<version>-windows-x64.exe` | `%LOCALAPPDATA%\Qualor\bin\qualor.exe` |

Check the install with `qualor version`. Inside `qualor/scanner`, `qualor` and the engines under
`/opt/qualor` are already installed.

### 2. Enable the hook in your coding agent

| Agent | Setup | What it writes |
| --- | --- | --- |
| Claude Code (plugin) | Run `/plugin marketplace add qualor-dev/qualor` then `/plugin install qualor@qualor` | Installs the `qualor` Stop hook plugin globally |
| Claude Code (per repository) | Run `qualor hook init --agent claude` | Adds the Stop hook to `.claude/settings.json` |
| Codex (plugin) | Run `codex plugin marketplace add qualor-dev/qualor` then `codex plugin add qualor@qualor`, and [trust the hook](#codex) | Installs the same plugin for Codex |
| Codex (per repository) | Run `qualor hook init --agent codex`, and [trust the hook](#codex) | Adds the Stop hook to `.codex/hooks.json` |
| Copilot CLI (plugin) | Run `copilot plugin marketplace add qualor-dev/qualor` then `copilot plugin install qualor@qualor` | Installs the same plugin for Copilot CLI |
| GitHub Copilot (per repository: CLI, VS Code, [cloud agent](#copilot-cloud-agent)) | Run `qualor hook init --agent copilot` | Adds the Stop hook to `.github/hooks/qualor.json` |
| OpenHands (per repository) | Run `qualor hook init --agent openhands`, or copy [`integrations/openhands/hooks.json`](../../integrations/openhands/hooks.json) | Adds the stop hook to `.openhands/hooks.json` |

- `qualor hook init` merges Qualor's Stop hook without overwriting your other settings or hooks,
  and running it again is idempotent.
- Pass `--base REF` to `qualor hook init` to compare against another git branch or revision, `--dir
  PATH` to target another folder, or `--offline` to skip warming the engine cache.
- The plugin searches `PATH` and the standard install paths outside the repository and sets
  `QUALOR_TELEMETRY=false`. If `qualor` is not installed, it shows a notice and lets the agent stop.

### 3. Run manually from the command line

```sh
qualor check
```

`qualor check` prints a text summary and exits `1` when blocking issues exist. See
[CLI reference](./cli.md#qualor-check) for all flags.

## Notes for each agent

### Codex

Codex runs a hook only after you trust it. Open Codex in the repository, run `/hooks` and trust the
Qualor hook. Do it again whenever the hook changes.

`codex exec` skips an untrusted hook without saying so.

### GitHub Copilot

Qualor is tested with Copilot CLI. For VS Code and the cloud agent, the setup follows GitHub's and
Microsoft's documentation. In VS Code, the older Local harness ignores the hook's block.

- Copilot runs a repository's hooks only in a trusted folder. With `copilot -p`, pass
  `--trust-folder`.
- Copilot CLI and VS Code also run the hooks in `.claude/settings.json`. A repository with the Claude
  Code hook needs `.github/hooks/qualor.json` only for the cloud agent. With both files, Copilot CLI
  runs one check after the other, so each stop takes twice as long.
- Copilot ends a turn itself after 8 blocks, whatever `--max-retries` says.

### Copilot cloud agent

The cloud agent reads only `.github/hooks/*.json`, and only from the default branch. Its machine
starts without `qualor`, so install it in `.github/workflows/copilot-setup-steps.yml`, also on the
default branch:

```yaml
name: Copilot setup steps
on: workflow_dispatch
jobs:
  copilot-setup-steps: # Copilot looks for this name
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - name: Install Qualor
        env:
          QUALOR_VERSION: 0.20.1
        run: |
          cd "$(mktemp -d)"
          url="https://github.com/qualor-dev/qualor/releases/download/v$QUALOR_VERSION"
          curl -fsSLO "$url/qualor-$QUALOR_VERSION-linux-x64" -O "$url/SHA256SUMS"
          sha256sum --ignore-missing -c SHA256SUMS
          sudo install -m 755 "qualor-$QUALOR_VERSION-linux-x64" /usr/local/bin/qualor
          qualor engines install
```

`qualor engines install` downloads the analyzers before the agent starts, so its first check does not
have to. To try the file, run the workflow from the repository's **Actions** tab.

## What runs and what blocks

In a git repository, `qualor check` inspects staged, unstaged, and untracked files (excluding
`.gitignore`) against `HEAD` by default, or against the merge base with `--base REF`. In an
empty repository with no commits yet, it checks staged and untracked files. Passing explicit `FILE`
arguments checks those files in full.

At most 100 changed files run per invocation. `qualor.yml` and analyzer configuration files take
priority, followed by source and test files, then other files.

| Engine | What it checks | Needs |
| --- | --- | --- |
| Qualor security rules (OpenGrep) | Security rules on main files in JS/TS, Python, Java, Go, and C# | Cached engines, `/opt/qualor`, or `opengrep` on `PATH` with `--rules-dir` / `QUALOR_RULES_DIR` |
| Qualor code quality rules (ast-grep) | Code quality rules on main files in C#, Java, Python, Go, and JS/TS | Cached engines, `/opt/qualor`, or `ast-grep` on `PATH` with `--rules-dir` / `QUALOR_RULES_DIR` |
| `sonarjs` | SonarQube-compatible rules for JS/TS | Cached engines or `/opt/qualor`, plus Node |
| Ruff | Python lint and security rules | Cached engines, `/opt/qualor`, or `ruff` on `PATH` |
| PMD | Java source rules | Cached engines or `/opt/qualor`, plus Java 17+ outside the repo |
| `staticcheck`, `go vet` | Go static checks | Cached engines or `/opt/qualor`, plus Go and Node outside the repo |
| Gitleaks | Secrets in changed text files up to 1 MiB (copied to a temp dir) | Cached engines, `/opt/qualor`, or `gitleaks` on `PATH` |
| [Architecture rules](./architecture-rules.md) (`architecture`) | Imports of main files that cross a boundary between your layers | An `architecture` section in `qualor.yml` |
| Test protection (`guard`) | `guard:test-skipped`, `guard:suppression-added`, `guard:analysis-config-changed` | A base commit (`--no-guard` skips it) |

- **Changed lines only.** Findings outside the lines touched by the diff are filtered out unless
  you pass `--all-lines` or name files explicitly. `guard` findings and repository-level findings
  always apply.
- **Blocking threshold.** `guard` findings and `issue` findings at or above `--min-severity`
  (default `info`) block. Security `hotspot` findings warn in `text` and `json` output and never
  block hooks.
- **File scopes.** Offline, rules scoped to `main` or `test` follow `qualor.yml`. Connected mode
  applies your project's active quality profile overrides.
- **Secret redaction.** Matched secret values are redacted in hook reasons, text output, and JSON
  output before anything is printed.

| `--format` | Clean exit | Blocking output and exit | Default timeout |
| --- | --- | --- | --- |
| `text` | Exit `0`, summary | Exit `1`, numbered findings and remediation actions | `120` s |
| `json` | Exit `0`, JSON result | Exit `1`, JSON result with `status: "failed"` | `120` s |
| `claude-hook` (Claude Code, Codex, GitHub Copilot) | Exit `0`, empty stdout | Exit `0`, `{"decision":"block","reason":...}` on stdout | `45` s |
| `openhands-hook` (OpenHands) | Exit `0`, empty stdout | Exit `2`, `{"decision":"deny","reason":...}` on stdout | `45` s |

Hook blocking payloads include up to 25 findings (capped at 8 KiB) with remediation actions and
rule links.

## Loop protection and fail-open behavior

Hooks include safeguards so an agent never gets stuck in an infinite stop loop:

- **Retry limit (`--max-retries N`).** Default `2` (allowed range `0` to `10`). After `N`
  consecutive blocking attempts, Qualor stops blocking and emits a notice for human review. Pass
  `--max-retries 0` for warn-only mode.
- **Stall detection.** If consecutive blocking runs produce the exact same blocking findings, Qualor
  stops blocking on the next attempt instead of repeating the same block.
- **Until your next prompt.** Once Qualor has stopped blocking, it does not block again until your
  next prompt or a clean check. New findings get a notice. OpenHands does not report prompts, so there
  the next stop starts a new count.
- **Two hooks count as one.** If the plugin and a repository hook run on the same stop with the same
  flags, only one of them answers. Hooks with different flags each answer and count for themselves.
- **Session state.** State lives under `<tmpdir>/qualor-check-state-<uid>/` (or
  `<tmpdir>/qualor-check-state/` on Windows), keyed by session id, repository root and the hook's
  flags (24-hour TTL), or without a session id (15-minute TTL). It stores only attempt counts,
  hashes of the findings and of the hook's input, timestamps, and a lock file while a check runs. A
  clean run deletes the state. With `claude-hook`, retries count only while `stop_hook_active` is
  `true`.
- **Fail-open on errors.** In `claude-hook` and `openhands-hook` modes, invalid `qualor.yml`, bad
  flags, a non-git folder, timeouts, or internal errors never block: you get a notice instead. Secrets
  are redacted from it.

A notice reaches you, not the agent. How depends on the agent, and the agent stops in every case:

| Agent | Notice |
| --- | --- |
| Claude Code, Codex | `{"systemMessage":...}` on stdout, exit `0` |
| Copilot CLI, which does not show `systemMessage` | Text on stderr, exit `2` |
| OpenHands | Text on stderr, exit `0` |

## Connected mode

Set `QUALOR_URL` and `QUALOR_TOKEN` (or pass `--server-url` and `--token-file`) to connect
`qualor check` to your Qualor server. Connected mode requires Qualor 0.16 or later, applies your
project's active quality profiles (including the `*` profile for `guard` rules), and suppresses
findings already marked **False positive** or **Won't fix** on the branch.

| Token | Accepted | Why |
| --- | --- | --- |
| Personal access token (`qlr_pat_…`) | Yes, with `read` scope | Reads project profiles and branch verdicts as the user |
| Organisation token (`qlr_org_…`) | Yes, with `read` scope | Reads project profiles and branch verdicts for the organisation |
| Project analysis token (`qlr_prj_…`) | No | Project tokens only upload analyses, export SBOM/VEX, and run `qualor fix`; they cannot read profiles or branch issues |

**`qualor.yml` cannot redirect tokens.** `server.url` and `server.caFile` inside `qualor.yml` are
ignored by `qualor check`, because repository files can be edited by untrusted changes. Always set
`QUALOR_URL` / `--server-url` and `QUALOR_CA_FILE` / `--ca-file`.

**Failure handling.** Hook mode caps server calls at 5 seconds and falls back to local checks on
timeouts, network failures, or rejected tokens. CLI mode (`text` and `json`) also falls back
unless you pass `--require-server`, which fails with exit `2` (missing server URL/token), `4`
(unreachable or unsupported server), or `5` (authentication error).

## First-run engine download and Cosign verification

On the first run of `qualor check` or `qualor hook init` for a version without local engines,
Qualor downloads the engine and rules bundle for your platform (`linux-x64`, `linux-arm64`,
`darwin-arm64`, `darwin-x64`, or `win32-x64`).

1. It makes three anonymous HTTPS `GET` requests under
   `https://github.com/qualor-dev/qualor/releases/download/v<version>/` for `SHA256SUMS`,
   `SHA256SUMS.bundle`, and `qualor-vscode-<version>-<target>.vsix`. Redirects are restricted to
   `github.com`, `objects.githubusercontent.com`, and `release-assets.githubusercontent.com`.
2. It verifies `SHA256SUMS` against `SHA256SUMS.bundle` using Qualor's compiled Cosign ECDSA P-256
   public key (without contacting Rekor).
3. It checks the VSIX file's SHA-256 against `SHA256SUMS`, rejects symlinks or path traversal in
   the archive, and extracts `engines/` and `rules/` atomically under a lock.

| OS | Default engine cache directory |
| --- | --- |
| Linux | `$XDG_CACHE_HOME/qualor/engines/<version>` (default `~/.cache/qualor/engines/<version>`) |
| macOS | `~/Library/Caches/Qualor/engines/<version>` |
| Windows | `%LOCALAPPDATA%\Qualor\engines\<version>` |

`qualor check` discovers engines in this order, always refusing any path inside the repository root.
`qualor scan` uses the same bundle outside the scanner image, after `PATH`
([its order](./cli.md#outside-the-scanner-image)).

1. Explicit `--engines-dir` or `QUALOR_ENGINES_DIR`.
2. `/opt/qualor` (the `qualor/scanner` container layout).
3. The versioned user cache when `.complete.json` is valid.
4. An installed Qualor Visual Studio runtime or VS Code, Cursor, Windsurf, or VSCodium extension
   matching the CLI's `major.minor` version.
5. First-run download from GitHub Releases (skipped when `--offline`, `QUALOR_OFFLINE=1`, or
   explicit `--engines-dir` is set).
6. `PATH` fallback for `opengrep`, `ast-grep`, `gitleaks`, `ruff`, and `node` (`sonarjs`, PMD, and
   Go checks need the extracted bundle or `/opt/qualor`).

## Offline and air-gapped setup

**Pre-install on a connected host:**

```sh
qualor engines install
```

**Install from a verified VSIX file on an air-gapped host:** download `SHA256SUMS`,
`SHA256SUMS.bundle`, and `qualor-vscode-<version>-<target>.vsix` from the
[GitHub release](https://github.com/qualor-dev/qualor/releases), verify them, and install:

```sh
curl -fsSLO https://qualor.dev/cosign.pub
cosign verify-blob --key cosign.pub --insecure-ignore-tlog=true --bundle SHA256SUMS.bundle SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
qualor engines install --from-file qualor-vscode-<version>-<target>.vsix
```

- Pass `--offline` or set `QUALOR_OFFLINE=1` (`true` also works) to disable first-run downloads.
- Pass `--engines-dir DIR`, `--rules-dir DIR`, and `--node FILE` (or `QUALOR_ENGINES_DIR` and
  `QUALOR_RULES_DIR`) to point directly at a pre-installed directory outside the repository.
- In `qualor/scanner` containers, `/opt/qualor` already holds the engines and rules, so no
  download runs.

## Environment variables

`qualor check`, `qualor engines install`, and `qualor hook init` send no telemetry.

| Variable | Meaning |
| --- | --- |
| `QUALOR_OFFLINE` | `1` or `true` skips first-run engine downloads |
| `QUALOR_ENGINES_DIR` | Absolute path outside the repo to the `engines/` folder (`--engines-dir`) |
| `QUALOR_RULES_DIR` | Absolute path outside the repo to Qualor's rules pack (`--rules-dir`) |
| `QUALOR_URL` | Qualor server URL for connected mode (`--server-url`) |
| `QUALOR_TOKEN` | Personal (`qlr_pat_…`) or organisation (`qlr_org_…`) token with `read` scope |
| `QUALOR_TOKEN_FD` | File descriptor (`>= 3`) holding the token |
| `QUALOR_PROJECT_KEY` | Overrides `project.key` for connected mode (`--project-key`) |
| `QUALOR_CONFIG` | Path to `qualor.yml` (`--config`) |
| `QUALOR_CA_FILE` | PEM CA bundle for connected mode and engine downloads (`--ca-file`) |
| `QUALOR_LOG_LEVEL` | `error`, `warn` (default in hook formats), `info` (default otherwise), or `debug` |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | Proxy settings for connected mode and engine downloads |
