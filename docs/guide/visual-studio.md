# Visual Studio

Qualor for Visual Studio shows your Qualor server's issues in Visual Studio and finds new ones
while you type and when you save. It works in Visual Studio 2022 and Visual Studio 2026 (64-bit)
on Windows.

Without a server, the local checks still run. With one, Visual Studio also shows the open issues
of your branch, the quality gate and the actions: rule descriptions, false positive, won't fix and
the AI assistant.

## Install

| Where | How |
| --- | --- |
| Visual Studio Marketplace | Install [Qualor for Visual Studio](https://marketplace.visualstudio.com/items?itemName=qualor.qualor-vs) (`qualor.qualor-vs`), or search for `Qualor` under **Extensions → Manage Extensions** |
| A closed network | Download `qualor-vs-<version>.vsix` from the [GitHub release](https://github.com/qualor-dev/qualor/releases) and open it with the VSIX Installer |

Qualor supports Visual Studio 2022 (`17.0` or later) and Visual Studio 2026 (`18.x`) Community,
Professional and Enterprise on Windows x64 (`amd64`). Visual Studio 2019, 32-bit `x86` and Windows
on Arm are not supported.

To verify a file from GitHub Releases, check the release's `SHA256SUMS` with Qualor's public key,
then check the file against it. Cosign needs `--insecure-ignore-tlog=true`, as in
[Install the server](./install-server.md#images):

```sh
curl -fsSLO https://qualor.dev/cosign.pub
cosign verify-blob --key cosign.pub --insecure-ignore-tlog=true --bundle SHA256SUMS.bundle SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

## First-run runtime and offline setup

The `.vsix` bundles the extension, Qualor's CLI and `runtime-manifest.json`. The analyzer binaries
and Node.js runtime sit in a separate archive, `qualor-vs-runtime-<version>-win32-x64.zip`.

On first launch for a version, when no offline path is set, the extension downloads
`qualor-vs-runtime-<version>-win32-x64.zip` from GitHub Releases:

```text
https://github.com/qualor-dev/qualor/releases/download/v<version>/qualor-vs-runtime-<version>-win32-x64.zip
```

The request is an anonymous HTTPS `GET` that honours **CA Certificate File** and the Windows system
proxy.

Before extracting into `%LOCALAPPDATA%\Qualor\VisualStudio\runtime\<version>\`, the extension
checks the archive size and SHA-256 against `runtime-manifest.json` inside the signed `.vsix`. If
either check fails, the archive is discarded and nothing runs.

The runtime contains an official OpenJS-signed `node.exe`, Authenticode-signed Windows `engines/`
and Qualor's `rules/` pack. Progress appears in the status bar and in **CONNECTION**; if setup
fails, click **Retry**.

For offline or air-gapped networks, choose either option before opening a solution:

1. **Pre-stage the archive:** Download `qualor-vs-runtime-<version>-win32-x64.zip` from the GitHub
   release, verify it against `SHA256SUMS`, and copy it to
   `%LOCALAPPDATA%\Qualor\VisualStudio\runtime\qualor-vs-runtime-<version>-win32-x64.zip`. On first
   start, the extension verifies its size and SHA-256 against `runtime-manifest.json` and extracts
   it with no network request.
2. **Use an unpacked folder:** Extract `qualor-vs-runtime-<version>-win32-x64.zip` to a folder
   outside your workspace (holding `node.exe`, `engines/` and `rules/`) and set **Runtime Path** in
   **Tools → Options → Qualor → General** to that folder. You can also set **Node Path** and
   **Engines Path** separately. No runtime download runs when an offline path is set.

## Sign in

1. Click **Sign In** in the Qualor window, or run **Extensions → Qualor → Sign In...**.
2. In **Sign in to Qualor**, enter **Server URL** (for example `https://qualor.example.com`) and
   click **Sign in with browser**. Visual Studio saves the address in **Tools → Options →
   Qualor → General → Server URL** unless `.qualor-vs.json` sets `serverUrl`.
3. Your browser opens the server. Sign in if needed, and allow the extension.
4. Visual Studio shows **Signed in to `<host>`.** Tokens and the install id stay in **Windows
   Credential Manager**.

If browser sign-in is unavailable, enter a **personal access token** (`qlr_pat_...`) in **Sign in
to Qualor** and click **Use personal access token**. Create one in Qualor under **Settings →
Access tokens** ([Tokens](./users-projects-tokens.md#personal-tokens)). **Read** shows the issues.
**Write** is also needed to mark issues or use the AI assistant.

| Where | Use |
| --- | --- |
| **Server URL** (**Tools → Options → Qualor → General**) | Your Qualor server address (`https://`, or `http://` on loopback `127.0.0.1`, `localhost`, or `[::1]` only) |
| **CA Certificate File** (**Tools → Options → Qualor → General**) | A PEM CA root certificate bundle when the server or a proxy uses a private CA |
| `.qualor-vs.json` at the workspace root | Optional JSON file with `serverUrl` and `projectKey` shared with the team |

```json
{
  "serverUrl": "https://qualor.example.com",
  "projectKey": "my-project"
}
```

A repository can change `.qualor-vs.json`, so when it names a server whose origin is not yet
confirmed and differs from your **Server URL** (including when **Server URL** is empty), Visual
Studio prompts **This workspace connects Qualor to `<host>`.** before sending your sign-in there.
Until you click **Use `<host>`**, the status bar shows `Qualor: confirm server` and local checks
still run.

## Bind a solution or folder

Qualor works in both Solution mode (`.sln` and `.slnx`) and **Open Folder** mode. When a solution
lives in a subfolder such as `src\App.sln`, Qualor walks upward from the solution folder for
`qualor.yml` or `.git` (stopping below your home folder and drive root), falling back to the
solution folder if neither exists. Loose files outside an open solution or folder are not checked.

Visual Studio resolves the project in this order:

1. `projectKey` in `.qualor-vs.json`.
2. `project.key` in `qualor.yml`.
3. The projects whose repository is the folder's git remote. When one matches, it is used.
4. A picker (**Select Qualor Project**): **Extensions → Qualor → Select Project...**, **Change**
   next to **Project** in the Qualor window, or the connected status bar item.

Then it picks the branch: the one you have checked out, else a merge request from that branch, else
the project's main branch, shown as `showing main`.

The status bar shows the state of the open solution or folder:

| Status bar | Meaning |
| --- | --- |
| `Qualor: <project> · <branch>` | Connected. Click to select a project. Shows `(showing main)` when falling back to main |
| `Qualor: local only` | No server is set (click to connect one), or no solution or folder is open |
| `Qualor: sign in` | A server is set, but you are not signed in. Click to sign in |
| `Qualor: confirm server` | `.qualor-vs.json` names a server you have not confirmed. Click to confirm it |
| `Qualor: limited` | The server is older than 0.18 ([Versions](#versions)) |
| `Qualor: checking runtime…` / `downloading runtime (<pct>%)` / `verifying runtime…` / `extracting runtime…` | First-run runtime setup is in progress. Click for the **Qualor** Output pane |
| `Qualor: runtime setup failed` | Runtime download or verification failed. Click to retry |
| `Qualor` | Starting, stopped (click to restart) or error (click for **Output**, or the project picker when no project is bound) |

## What runs where

| Where | What | Languages | Needs |
| --- | --- | --- | --- |
| While you type | Qualor's code quality rules | C#, Java, Python, JavaScript, TypeScript, Go | Nothing |
| While you type | Gitleaks: leaked secrets | Every file | Nothing |
| While you type | Ruff | Python | Nothing |
| While you type | SonarJS | JavaScript, TypeScript | Nothing |
| When you open or save a file | Qualor's security rules | [The languages of the rules](./languages-and-analyzers.md) | Nothing. Set **Security Rules While Typing** to `True` to run on every edit |
| When you open or save a file | PMD | Java | Java 17 or newer (`JAVA_HOME` or `PATH` outside the workspace) |
| When you open or save a file | staticcheck and go vet | Go | Go toolchain (`GOROOT` or `PATH` outside the workspace) |
| From the server | The open issues of the branch's last analysis from every CI analyzer, including Roslyn taint and SpotBugs | All | Sign in |

- Findings appear both as editor squiggles and in Visual Studio's **Error List** (source `Qualor`),
  and a problem found both locally and on the server shows once.
- Qualor leaves Visual Studio's built-in Roslyn C# and VB IntelliSense untouched.
- A Java or Go toolchain inside the workspace is never run. staticcheck and go vet read the saved
  package and wait for save while a Go file has unsaved changes.
- The engines' versions are in [Languages and analyzers](./languages-and-analyzers.md).

## The Qualor window

Open **View → Other Windows → Qualor** or **Extensions → Qualor → Show Qualor Window**. It
has three sections:

| Section | What it shows |
| --- | --- |
| **CONNECTION** | **Sign In** (when signed out), **Refresh** and **Open in Qualor** buttons, plus **Server** and version, **Project** (with **Change**), **Branch**, **Last analysis**, **Quality gate** with failed conditions, and **Show Output** on errors |
| **ISSUES** | Open branch issues with a count badge, **By File** / **By Severity** and **New Code Only** / **All Code** toggles. Double-click a row to open the file and select the finding's range |
| **LOCAL CHECKS** | Skipped or blocked local engines with reasons, plus **Show All** / **Problems Only** and **Options** |

**LOCAL CHECKS** stays hidden while all engines are healthy or idle, and opens when any engine is
skipped or blocked or when analysis is not running. **Extensions → Qualor → Show Local Checks**
toggles **Show All** on and off; when on, it shows all eight engines with their last file and
duration.

Right-click an issue row in **ISSUES** for **Open File**, **Open in Qualor**, **Show Rule
Description**, **Mark as False Positive**, **Mark as Won't Fix**, **Explain with AI** and
**Suggest a Fix with AI**.

## Actions

Press `Ctrl+.` (Light Bulb) on a squiggle, or right-click a row in **ISSUES**:

| Action | Light Bulb title | What happens |
| --- | --- | --- |
| **Show Rule Description** | `Show the description of <rule>` | Opens the rule's description in a Qualor window |
| **Mark as False Positive**, **Mark as Won't Fix** | `Qualor: Mark as false positive`, `Qualor: Mark as won't fix` | Opens **Qualor Triage** for a mandatory comment and updates the issue on the server. Not available for Trivy findings |
| **Explain with AI** | `Qualor: Explain with AI` | Asks the [AI assistant](./ai-assistant.md) and opens **Qualor: AI Explanation** |
| **Suggest a Fix with AI** | `Qualor: Suggest a fix with AI` | Opens a side-by-side comparison window with **Apply fix** (writes to the open unsaved buffer so `Ctrl+Z` undoes it) and **Discard** |

- Marking an issue needs a project role that may triage it
  ([Roles and the audit log](./roles-and-audit.md)).
- The AI actions appear when the AI assistant is on for the project's organisation and you may use
  it. Suggesting a fix also needs fixes allowed for the organisation.
- With browser sign-in, you allow issue status changes and AI assistant use on the consent page
  ([Editor extensions](./mcp.md#editor-extensions)). With a personal access token, the scope is
  **Write**.

## Options

Open **Tools → Options → Qualor → General** (or **Extensions → Qualor → Options...**):

| Category | Option | Default | Meaning |
| --- | --- | --- | --- |
| Server | **Server URL** | empty | Address of your Qualor server (`https://`, or loopback `http://`). Empty runs local checks only |
| Server | **CA Certificate File** | empty | Optional PEM CA root certificate bundle for a self-hosted server or proxy |
| Runtime & Overrides | **Runtime Path** | empty | Offline directory holding `node.exe`, `engines/` and `rules/`; skips runtime download |
| Runtime & Overrides | **Node Path** | empty | Absolute path to `node.exe` outside the open workspace |
| Runtime & Overrides | **CLI Path** | empty | Absolute path to a Qualor CLI outside the open workspace (must match extension `major.minor`) |
| Runtime & Overrides | **Engines Path** | empty | Absolute path to an `engines` directory outside the open workspace |
| Local Analysis | **Security Rules While Typing** | `False` | Run Qualor security rules on every edit instead of only on open and save |
| Local Analysis | **Qualor Security Rules** | `True` | Enable Qualor security rules (OpenGrep) locally |
| Local Analysis | **Qualor Code Quality Rules** | `True` | Enable Qualor code quality rules (ast-grep) locally |
| Local Analysis | **SonarJS (JavaScript / TypeScript)** | `True` | Enable SonarJS locally for JavaScript and TypeScript |
| Local Analysis | **Gitleaks (Secrets)** | `True` | Enable Gitleaks secret detection locally |
| Local Analysis | **Ruff (Python)** | `True` | Enable Ruff locally for Python |
| Local Analysis | **PMD (Java, on save)** | `True` | Enable PMD for Java on open and save |
| Local Analysis | **staticcheck (Go, on save)** | `True` | Enable staticcheck for Go on open and save |
| Local Analysis | **go vet (Go, on save)** | `True` | Enable go vet for Go on open and save |

Paths in **Runtime Path**, **Node Path**, **CLI Path** and **Engines Path** must be absolute and
outside the open workspace. The extension also reads `qualor.yml` at the workspace root.

**Extensions → Qualor → Show Output** opens the **Qualor** Output pane. The language server
writes logs to `%LOCALAPPDATA%\Qualor\VisualStudio\storage\logs\lsp.log`. Logs never contain
tokens.

## Versions

The extension's version is Qualor's version.

| Server | What works |
| --- | --- |
| 0.18 or later | Everything, with browser sign-in or a personal access token |
| 0.16 and 0.17 | Personal access token only, with `Qualor: limited` in the status bar |
| Older than 0.16 | Local analysis only |

When CI analysed the branch with another Qualor release than the extension's, Qualor warns you once.
Keep the scanner and the extension on the same release.

Qualor signs its `.vsix`, extension assemblies and Windows analyzer executables as `Gurfing Oy`.
`node.exe` in the runtime archive carries the official OpenJS Foundation signature.

## Privacy

The extension sends no telemetry (`QUALOR_TELEMETRY=false`). It talks only to the server you
configured, plus the one-time anonymous HTTPS `GET` on first launch for a version to download
`qualor-vs-runtime-<version>-win32-x64.zip` from GitHub Releases (skipped when cached or an offline
path is set). Tokens stay in Windows Credential Manager.

## Troubleshooting

Run **Extensions → Qualor → Show Output** first. Find the message you see:

| Symptom | Cause | Fix |
| --- | --- | --- |
| `<host> does not offer browser sign-in.` | The server has no `QUALOR_PUBLIC_URL` set | Use a personal access token, or ask an administrator to set `QUALOR_PUBLIC_URL` ([MCP server](./mcp.md#requirements)) |
| `This server does not allow editors to register.`, or "The administrator of this server does not allow this app." in the browser | The server restricts which apps may sign in | Add the prefix `https://qualor.dev/clients/vs/` to **Allowed apps** in **Settings → MCP** ([For administrators](./mcp.md#for-administrators)), or use a personal access token |
| `Qualor: runtime setup failed`, or `Failed to download Qualor runtime` | Network, proxy or private CA blocked the GitHub release download | Check proxy settings, set **CA Certificate File**, or pre-stage `qualor-vs-runtime-<version>-win32-x64.zip` / **Runtime Path** ([First-run runtime and offline setup](#first-run-runtime-and-offline-setup)) |
| `Windows blocked opengrep.exe (Smart App Control or an application control policy)` | OpenGrep unpacks an unsigned internal core binary when it starts, so Smart App Control refuses it | Set **Qualor Security Rules** to `False` in **Tools → Options → Qualor → General**. Other local checks and CI server issues still run |
| `Windows blocked <file> (Smart App Control or an application control policy)` | An application control policy does not trust the signer | Allow publisher `Gurfing Oy` (and `OpenJS Foundation` for `node.exe`), or turn off the blocked local check in **Tools → Options → Qualor → General** |
| `PMD needs Java 17 or newer: …` | No Java 17+, or `JAVA_HOME` lies inside the workspace | Set `JAVA_HOME` or put `java` on `PATH` outside the workspace |
| `staticcheck and go vet need the Go toolchain: …` | No Go toolchain, or `GOROOT` lies inside the workspace | Set `GOROOT` or put `go` on `PATH` outside the workspace |
| `the file has unsaved changes; staticcheck and go vet check it once it is saved` | Go checks read the saved package | Save the file |
| `<setting> is inside the workspace; Qualor runs only … from outside it.` | An override path points inside the open solution or folder | Move **Runtime Path**, **Node Path**, **CLI Path** or **Engines Path** outside the workspace |
| `Qualor's analysis stopped: qualor.cliPath runs Qualor …, and this extension (…) needs …` | **CLI Path** points to another release | Use the CLI matching the extension's `major.minor` release, or clear **CLI Path** |
| `Cannot reach <server>` | Network, proxy or private CA failure | Check **Server URL**, proxy and network, or set **CA Certificate File** |
| `Project <key> is not visible to you on <server>` | Wrong key or missing project access | Fix `projectKey` in `.qualor-vs.json` or `project.key` in `qualor.yml`, or ask for access |

Without a fix here, open an issue at
[github.com/qualor-dev/qualor](https://github.com/qualor-dev/qualor/issues) with the log from
**Extensions → Qualor → Show Output**.
