# Malicious and new packages

Qualor checks the dependencies of every analysis for two risks that a vulnerability database does
not cover. A package can be known malware. Or its name can be wrong: made up by a coding agent, or
registered a few days ago by someone who waits for that mistake.

| Check | Reports | Default |
|---|---|---|
| [Malicious packages](#malicious-packages) | a package that the OpenSSF list of malicious packages names | on |
| [New packages](#new-packages) | a direct dependency that its public registry does not know, or has had for less than 30 days | off: it sends package names to a Google service |

Both are in every edition. The server makes the check, so an older scanner needs no update. An
instance admin sets both in **Settings → Vulnerability database**.

## What you see

A finding is an ordinary issue at the package's line in the lockfile. It shows in the merge request
comment, counts as a security issue, and fails a quality gate that allows no new issues.

| Rule | Severity | Example message |
|---|---|---|
| `malicious-packages:known` | blocker | chalk 5.6.1 is a known malicious package (MAL-2025-46969). Remove it, and treat the machines that installed it as compromised. Details: https://osv.dev/vulnerability/MAL-2025-46969 |
| `new-packages:not-found` | high | ex-press is not in the public npm registry. If the name is a mistake, fix it: anyone can register it. If the package is private, ask an administrator to exclude it from the registry check. Did you mean express? |
| `new-packages:recent` | medium | fresh-kit was first published on 2026-12-25. Few people have looked at a package this new: check that it is the one you meant. |

"Did you mean …?" is a hint. It appears when the name is one letter away from a much used npm or
PyPI package, or differs only in `-`, `_` and `.`. A name that merely looks like another makes no
issue.

The checks read the [dependency inventory](./dependency-licenses.md#what-the-scanner-collects), so
they need Trivy in the scan, as in the `qualor/scanner` image. Development dependencies are not in
the inventory, nor are your own folders (the members of a workspace, and `file:` dependencies in an
npm lockfile). An older scanner lists the folders of an npm lockfile as direct dependencies: update
it, or exclude their names from the [new packages](#new-packages) check.

## Malicious packages

The server keeps its own copy of the
[OpenSSF list of malicious packages](https://github.com/ossf/malicious-packages) and compares every
package with it, transitive ones too. A package matches by its registry, name and version. No
package name leaves the server.

| Registry | Lockfiles of |
|---|---|
| npm | npm, pnpm, Yarn |
| PyPI, RubyGems, NuGet, crates.io, Go, Maven, Packagist | the package managers of these registries |

**What to do about one.** Remove the package or go back to a version from before the attack. Malware
runs when a package is installed, so treat every machine and CI job that installed it as
compromised: change the passwords, tokens and keys it could read.

### The Vulnerabilities tab

A malicious package in a tracked branch or version also shows on the project's
[Vulnerabilities](./dependency-vulnerabilities.md) tab, as a critical entry with its `MAL-` id. It
appears there without a new scan when the list names a package you already use, and goes when the
list withdraws it. The tab needs a loaded [vulnerability database](./vulnerability-database.md) as
well: without one it shows no malicious packages either. The issue does not need it.
[Alerts](./dependency-vulnerabilities.md#alerts-business-and-enterprise) and the SBOM and VEX exports
treat the entry like any other critical vulnerability.

The issue and the entry on the tab are separate: a decision on one does not change the other.

### In the quality gate

The issue follows the rules of every other issue: it is new when its line in the lockfile is new. So
a merge request that adds or updates a malicious package fails a gate that allows no new issues.

A package can get on the list after you started to use it. Then its line is old, and the issue does
not fail that gate. The Vulnerabilities tab and its alerts tell you about it.

Some lockfiles give no line for a package. There the issue is new from the analysis that first finds
it on the branch, and stays new until the package is gone.

### Which lists are loaded

The server loads the list of a registry when an analysis, a tag scan or an SBOM has the first package
from it. While all projects use only PyPI, npm's is never loaded. Until the list is there, the
analysis has the warning `MALICIOUS_PACKAGES_NOT_CHECKED`; the next analysis makes the issues, and
the tab shows the package before that.

| | npm | The others |
|---|---|---|
| Packages in the list (December 2026) | about 226 000 | PyPI 12 300, RubyGems 4 400, NuGet 800, the rest under 50 each |
| First download | about 226 MB, once | 3 to 40 MB each, once |
| Later | only what changed, with each check for a new vulnerability database | the same |

A first load of the npm list took 44 seconds in a container with 1.5 GiB of memory. The lists take
about 70 MB in PostgreSQL.

The state of each list is under **Data** in **Settings → Vulnerability database**: its age, its size
and the last error. Where the lists come from follows the source set there: the official one, your
[mirror](./vulnerability-database.md#a-mirror), or
[files you upload](./vulnerability-database.md#offline). With a mirror, set **Malicious packages URL**
too: while it is empty, the lists come from the official source.

### Switching it off

Turn off **Report known malicious packages**, and save. Open issues stay as they are. The entries on
the Vulnerabilities tab go with the re-check that follows. Turning off **Vulnerability monitoring**
stops this check too.

## New packages

A name that a coding agent made up often does not exist, and anyone can register it. A package that
is a few days old has hardly been looked at: most malicious packages are found within their first
weeks. This check reports both.

It asks [`api.deps.dev`](https://docs.deps.dev/), a service of Google, when a package was first
published. That sends the **names of your direct dependencies** to Google, so it is off until an
instance admin switches it on:

1. Open **Settings → Vulnerability database**.
2. List your private packages under **Names that are never sent**, one per line. `*` stands for any
   text: `@acme/*`, `acme-*`, `com.acme:*`. Upper and lower case do not matter, nor do `-`, `_` and
   `.`. Up to 200 names.
3. Turn on **Report packages that the public registry does not know, or has for less than 30
   days**, and save.

List the private names first. A private package that is not excluded is sent, and then reported as
unknown.

| | |
|---|---|
| Asked about | direct dependencies from npm, PyPI, RubyGems, NuGet, crates.io and Maven. Every name in a `requirements.txt` counts as direct, as the file does not say which are |
| Not asked about | transitive dependencies, and Go and Packagist packages |
| Sent | the registry and the package's name, and `User-Agent: Qualor/<version>`. No version, project, organisation or address of your server |
| Remembered | the publication date for good; "not found", or found without a date, for 24 hours |
| Limits | 2 000 names and 20 seconds for one analysis. What is not answered by then is asked in the next one |

A package from a private registry, or from a Maven repository other than the public ones, is
unknown to the public registry. Exclude it. `api.deps.dev` may also not know a package yet that was
published in the last 12 hours; the check asks again after a day.

This check has its own switch: it runs also while **Vulnerability monitoring** is off.

A known malicious package gets only the issue `malicious-packages:known`, although its registry has
often removed it by then.

An issue closes with the next analysis when the package is known, is 30 days old, is removed, or is
excluded. Switching the check off closes all of its issues in the same way.

With your own `egress` rules or firewall, allow `api.deps.dev` on port 443. The server does not use
a proxy.

## Warnings of an analysis

| Warning | Meaning | What to do |
|---|---|---|
| `MALICIOUS_PACKAGES_NOT_CHECKED` | the list of a registry is not loaded, so its packages were not compared. Open issues stay open | on a first analysis, none: the server is loading the list. Otherwise read the state under **Data** in **Settings → Vulnerability database** |
| `REGISTRY_CHECK_INCOMPLETE` | `api.deps.dev` did not answer about some packages. Open issues stay open | none if it happens once. Otherwise check that the server can reach `api.deps.dev` |
| `REGISTRY_CHECK_REFUSED` | `api.deps.dev` does not accept a package's name, so nothing is known of that package. The warning names up to three. The other packages were checked | look at the package yourself: a registry rarely has a package whose name is not valid |

## False reports

When a report is wrong, mark the issue as **False positive** with the reason, and set
**Not affected** on the Vulnerabilities tab. Tell the
[list's maintainers](https://github.com/ossf/malicious-packages) too: when they withdraw the report,
the server follows with its next check.

npm replaces the malware it removes with an empty package of the version `0.0.1-security`. Qualor
does not report that version.
