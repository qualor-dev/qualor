# qualor/scanner: third-party notices

The `qualor/scanner` image bundles the Qualor CLI (MIT, `/opt/qualor/licenses/qualor/LICENSE`)
with third-party programs, each under its own licence. The programs are unmodified upstream
releases, installed by `tools/analyzers/install.sh` (pinned versions, SHA-256 checked), compiled
into the `qualor` binary from the pinned lockfile, or copied from the pinned base images named in
`deploy/scanner/Dockerfile`. Trivy's vulnerability database and the trivy-checks bundle are the exceptions: `install.sh` pins
each by digest, and Qualor filtered both (see below). The licence texts are in
`/opt/qualor/licenses/` of the image (`deploy/scanner/licenses/` in the repository) unless the
table names another place.

| Component                                                                             | Version                                        | Licence                                                                                                                                                                                        | Source                                                                                                |
| ------------------------------------------------------------------------------------- | ---------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| OpenGrep                                                                              | 1.30.0                                         | LGPL-2.1 (`OPENGREP-LICENSE.txt`)                                                                                                                                                              | https://github.com/opengrep/opengrep/tree/v1.30.0                                                     |
| SpotBugs                                                                              | 4.10.4                                         | LGPL-2.1 (`SPOTBUGS-LICENSE.txt`; its libraries: `/opt/qualor/lib/spotbugs-4.10.4/LICENSE-*.txt`)                                                                                              | https://github.com/spotbugs/spotbugs/tree/4.10.4                                                      |
| FindSecBugs (SpotBugs plugin: security rules of the spotbugs engine)                  | 1.14.0                                         | LGPL-3.0 (`FINDSECBUGS-LICENSE.txt`; the GPL-3.0 text it incorporates: `CPPCHECK-LICENSE.txt`)                                                                                                 | https://github.com/find-sec-bugs/find-sec-bugs/tree/version-1.14.0                                    |
| Qualor security rules (the qualor engine's rules, `/opt/qualor/rules/qualor`)         | see `/opt/qualor/rules/qualor/manifest.json`   | **not MIT:** PolyForm Shield 1.0.0, source-available (`qualor-rules/LICENSE`, `qualor-rules/NOTICE`)                                                                                           | https://github.com/qualor-dev/qualor-rules                                                            |
| detekt (the detekt engine, Kotlin)                                                    | 1.23.8                                         | Apache-2.0 (`DETEKT-LICENSE.txt`); the libraries its jar bundles: see below (`DETEKT-THIRD-PARTY.txt`), Trove4J LGPL-2.1 (`TROVE4J-LICENSE.txt`)                                               | https://github.com/detekt/detekt/tree/v1.23.8                                                         |
| SwiftLint (the swiftlint engine, Swift)                                               | 0.65.1                                         | MIT (`SWIFTLINT-LICENSE.txt`, with mimalloc's MIT licence); what its static build links: see below (`SWIFTLINT-THIRD-PARTY-NOTICES.txt`)                                                       | https://github.com/realm/SwiftLint/tree/0.65.1                                                        |
| PHPStan (the phpstan engine, PHP)                                                     | 2.2.16                                         | MIT (`PHPSTAN-LICENSE.txt`); the Composer packages inside its phar (MIT, BSD-3-Clause, Apache-2.0; Nette's under its BSD-3-Clause option): see `PHPSTAN-DEPENDENCIES.txt`                      | https://github.com/phpstan/phpstan/tree/2.2.16                                                        |
| Ruby (the rubocop engine's runtime)                                                   | 4.0.7                                          | Ruby's licence, used under its BSD-2-Clause option (`RUBY-BSDL.txt`; `RUBY-COPYING.txt`; `RUBY-LEGAL.txt` lists the parts under other permissive licences)                                     | https://www.ruby-lang.org/                                                                            |
| RuboCop and the gems it runs on                                                       | 1.91.0                                         | MIT; json and racc: Ruby's licence or BSD-2-Clause (`RUBOCOP-DEPENDENCIES.txt`)                                                                                                                | https://github.com/rubocop/rubocop/tree/v1.91.0                                                       |
| Ruby's MIT default gems (prism, syntax_suggest, bundler, psych, …)                    | those of Ruby 4.0.7                            | MIT, each with its own licence text (`RUBOCOP-DEPENDENCIES.txt`); the other default gems: Ruby's licence (`RUBY-BSDL.txt`)                                                                     | https://github.com/ruby/prism                                                                         |
| Go (the go command and toolchain of the staticcheck, govet and gosec engines)         | 1.27.5                                         | BSD-3-Clause with Google's patent grant (`GO-LICENSE.txt`); its vendored packages carry their own licence files in `/opt/qualor/lib/go/src` (BSD-3-Clause; github.com/google/pprof Apache-2.0) | https://go.dev/dl/                                                                                    |
| staticcheck (the staticcheck engine, Go)                                              | 2026.2.2                                       | MIT (`STATICCHECK-LICENSE.txt`, with its LICENSE-THIRD-PARTY)                                                                                                                                  | https://github.com/dominikh/go-tools/tree/2026.2.2                                                    |
| gosec (the gosec engine, Go)                                                          | 2.29.0                                         | Apache-2.0 (`GOSEC-LICENSE.txt`); the modules linked into it: `GOSEC-THIRD-PARTY.txt`                                                                                                          | https://github.com/securego/gosec/tree/v2.29.0                                                        |
| cppcheck (the cppcheck engine, C and C++)                                             | 2.22.0                                         | GPL-3.0-or-later (`CPPCHECK-LICENSE.txt`, with the simplecpp 0BSD, tinyxml2 zlib and picojson BSD-2-Clause licences of what it compiles in)                                                    | https://github.com/cppcheck-opensource/cppcheck/tree/2.22.0                                           |
| PMD                                                                                   | 7.30.0                                         | BSD-style, with Apache-2.0 parts (`PMD-LICENSE.txt`); its bundled libraries: see below                                                                                                         | https://github.com/pmd/pmd/tree/pmd_releases/7.30.0                                                   |
| Gitleaks                                                                              | 8.30.1                                         | MIT (`GITLEAKS-LICENSE.txt`); its MPL-2.0 Go modules: see below                                                                                                                                | https://github.com/gitleaks/gitleaks/tree/v8.30.1                                                     |
| Trivy                                                                                 | 0.77.0                                         | Apache-2.0 (`TRIVY-LICENSE.txt`, `TRIVY-NOTICE.txt`); its MPL-2.0 Go modules: see below                                                                                                        | https://github.com/aquasecurity/trivy/tree/v0.77.0                                                    |
| Trivy vulnerability database (a filtered snapshot: library packages only)             | see `/opt/qualor/share/trivy/db/metadata.json` | each source's own terms: see below                                                                                                                                                             | https://github.com/aquasecurity/trivy-db                                                              |
| trivy-checks 2.3.1 (a filtered bundle: the checks of the `trivy-iac` engine)          | 2.3.1 (`/opt/qualor/share/trivy-iac/version`)  | MIT (text below)                                                                                                                                                                               | https://github.com/aquasecurity/trivy-checks                                                          |
| eslint-plugin-sonarjs (Qualor's own `sonarjs` pass)                                   | 2.0.4                                          | LGPL-3.0 (`ESLINT-PLUGIN-SONARJS-LICENSE.txt`); its npm dependency tree, axe-core (MPL-2.0) included: see below (`SONARJS-DEPENDENCIES.txt`)                                                   | https://github.com/SonarSource/SonarJS/tree/273825f98b35b29b409fbf4f89efce075c651d96                  |
| ast-grep (the code quality rules of the Qualor rules pack)                            | 0.51.3                                         | MIT (`AST-GREP-LICENSE`); the Rust crates it compiles in: see below (`AST-GREP-DEPENDENCIES.txt`)                                                                                              | https://github.com/ast-grep/ast-grep/tree/0.51.3                                                      |
| Ruff (the ruff engine)                                                                | 0.16.9                                         | MIT (`RUFF-LICENSE.txt`, which also carries the licences of the projects Ruff derives from); the Rust crates it compiles in: see below (`RUFF-DEPENDENCIES.txt`)                               | https://github.com/astral-sh/ruff/tree/0.16.9                                                         |
| stylelint and HTMLHint (Qualor's HTML and CSS linters, `/opt/qualor/weblint`)         | 17.15.0 and 1.9.2                              | MIT; their npm dependency tree (MIT, ISC, BSD, MIT-0, BlueOak-1.0.0, CC0-1.0, Python-2.0): see below (`WEBLINT-DEPENDENCIES.txt`)                                                              | https://github.com/stylelint/stylelint/tree/17.15.0, https://github.com/htmlhint/HTMLHint/tree/v1.9.2 |
| Eclipse Temurin JRE                                                                   | 17.0.21.1+2                                    | GPL-2.0 with the Classpath Exception (`/opt/java/openjdk/legal/`)                                                                                                                              | `qualor/scanner-sources`                                                                              |
| Node.js                                                                               | 22.24.0                                        | MIT and bundled licences (`NODE-LICENSE.txt`)                                                                                                                                                  | https://github.com/nodejs/node/tree/v22.24.0                                                          |
| npm, Corepack and Yarn (from the Node.js image)                                       | 10.9.9, 0.37.0, 1.22.22                        | Artistic-2.0, MIT, BSD-2-Clause (the `LICENSE` in each package's directory)                                                                                                                    | https://github.com/nodejs/docker-node                                                                 |
| Bun runtime (inside the `qualor` binary)                                              | 1.3.13                                         | MIT; it links JavaScriptCore/WebKit (LGPL-2), tinycc (LGPL-2.1) and others (`BUN-LICENSE.txt`)                                                                                                 | https://github.com/oven-sh/bun/tree/bun-v1.3.13                                                       |
| npm packages inside the `qualor` binary (below)                                       | as locked                                      | MIT, ISC, BSD-3-Clause, Apache-2.0 OR BSD-2-Clause (`qualor/npm/<package>@<version>/`; saxes: `SAXES-LICENSE.txt`; tree-sitter-c-sharp, tree-sitter-kotlin: see below)                         | https://www.npmjs.com/                                                                                |
| SPDX License List identifiers (`spdx-ids.json`, in the Qualor packages)               | 3.29.0                                         | CC0-1.0                                                                                                                                                                                        | https://github.com/spdx/license-list-data                                                             |
| Debian packages (git, ca-certificates, php8.2-cli, libyaml-0-2, python3, base system) | bookworm                                       | per package, `/usr/share/doc/*/copyright`                                                                                                                                                      | `qualor/scanner-sources` (`debian/`)                                                                  |
| .NET SDK (software only in `qualor/scanner-dotnet`)                                   | 8.0.428 and 10.0.405                           | MIT (`DOTNET-LICENSE.txt`, identical for both versions); their own third-party notices, per version: `DOTNET-8.0.428-ThirdPartyNotices.txt`, `DOTNET-10.0.405-ThirdPartyNotices.txt`           | https://github.com/dotnet/sdk                                                                         |
| Roslynator.Analyzers (software only in `qualor/scanner-dotnet`)                       | 5.0.0                                          | Apache-2.0, Josef Pihrt and contributors (`ROSLYNATOR-LICENSE.txt`)                                                                                                                            | https://github.com/dotnet/roslynator/tree/v5.0.0                                                      |
| SonarAnalyzer.CSharp (software only in `qualor/scanner-dotnet`)                       | 9.32.0.97167                                   | LGPL-3.0 (`SONARANALYZER-CSHARP-LICENSE.txt`)                                                                                                                                                  | https://github.com/SonarSource/sonar-dotnet/tree/9.32.0.97167                                         |

`deploy/scanner/Dockerfile` copies the whole `deploy/scanner/licenses/` directory, so the .NET SDK
and Roslynator licence files above ship in the plain `qualor/scanner` image too, unused; only
`qualor/scanner-dotnet` (`deploy/scanner-dotnet/Dockerfile`) actually adds the SDKs and Roslynator
themselves.

Qualor's security rules are a separate pack of OpenGrep rules, installed unmodified from a release pinned by SHA-256 (`tools/analyzers/install-qualor-rules.sh`; releases at https://github.com/qualor-dev/qualor-rules/releases). They are licensed under the PolyForm Shield License 1.0.0, not under the MIT licence of the Qualor CLI: you may use, change and share them for any purpose except providing a product that competes with Qualor or with the rules, and anyone you give a copy to must also get the licence terms.

PMD's distribution bundles third-party Java libraries under their own licences. Its CycloneDX
SBOM, `/opt/qualor/lib/pmd-bin-7.30.0/sbom/pmd-7.30.0-cyclonedx.json` (and `.xml`), lists every one
with its version and licence. Besides Apache-2.0, MIT and BSD-2/3-Clause libraries these are:
Saxon-HE 12.10 and Rhino 1.7.15.1 (MPL-2.0), jsr250-api 1.0 (CDDL-1.0), jline 3.29.0
(`jline-terminal`, `jline-native`) and the Scalameta parsers 4.17.4 (`parsers`, `trees`, `trees2`,
`common`, `common2`, `io`; BSD-4-Clause), and JNA 5.12.1 (LGPL-2.1-or-later or Apache-2.0, at the
recipient's choice). They are PMD's unmodified jars in `/opt/qualor/lib/pmd-bin-7.30.0/lib/`. The source code of the MPL-2.0 and CDDL-1.0 libraries is
available from Maven Central, as the `-sources.jar` next to each jar:
https://repo1.maven.org/maven2/net/sf/saxon/Saxon-HE/12.10/,
https://repo1.maven.org/maven2/org/mozilla/rhino/1.7.15.1/ and
https://repo1.maven.org/maven2/javax/annotation/jsr250-api/1.0/ (also
https://github.com/Saxonica/Saxon-HE and https://github.com/mozilla/rhino).

FindSecBugs is one unmodified jar, `findsecbugs-plugin-1.14.0.jar`, in SpotBugs'
`plugin/` directory, pinned by SHA-256. It bundles no third-party code.

detekt's CLI is one shaded jar, `/opt/qualor/lib/detekt/detekt-cli.jar` (detekt-cli 1.23.8), unmodified
and pinned by SHA-256 in `tools/analyzers/install.sh`. It bundles the Kotlin compiler 2.0.21 and
its IntelliJ core; `DETEKT-THIRD-PARTY.txt` lists the libraries inside. They are Apache-2.0 except
ASM, jline 3, picocontainer (BSD-3-Clause; its text is the upstream PicoContainer1 `LICENSE.txt`),
stax2 (BSD-2-Clause), JDOM (its own BSD-style licence) and Trove4J 1.0.20200330 (LGPL-2.1,
`TROVE4J-LICENSE.txt`), whose source is in `qualor/scanner-sources`.

SwiftLint is SwiftLint's own static Linux build (`swiftlint-static` of the release zip), unmodified,
pinned by SHA-256 in `tools/analyzers/install.sh` and installed as `/opt/qualor/bin/swiftlint`.
`SWIFTLINT-THIRD-PARTY-NOTICES.txt` holds the licence text of each of the 21 components it is
statically linked with:

- the Swift runtime and standard library of Swift 6.3.2, Foundation (swift-corelibs-foundation
  and swift-foundation), Dispatch (swift-corelibs-libdispatch) and the ICU 76.1 data of
  swift-foundation-icu (Apache-2.0 with the Runtime Library Exception; the Unicode licence for
  ICU, given without the GPL-licensed build-script sections of ICU's own licence file, which cover
  files that are not in the binary);
- LLVM libc++, libc++abi, libunwind and compiler-rt (Apache-2.0 with the LLVM Exception);
- musl 1.2.5 (MIT) and musl-fts 1.2.7 (BSD-3-Clause);
- curl 8.15.0 (the curl licence);
- BoringSSL at commit 817ab07 (OpenSSL and SSLeay licences, ISC, and MIT for fiat-crypto);
- libxml2 2.14.5 (MIT);
- zlib 1.3.1 (Zlib) and mimalloc (MIT, in `SWIFTLINT-LICENSE.txt`);
- SwiftLint's Swift packages: SourceKitten, Yams (with libyaml), swift-syntax,
  swift-argument-parser, CollectionConcurrencyKit, swift-filename-matcher, SwiftyTextTable and
  SWXMLHash (MIT and Apache-2.0), and CryptoSwift 1.10.0 (a zlib-style licence with an
  acknowledgment clause).

None of them is copyleft. BoringSSL's licence carries the OpenSSL and SSLeay advertising clauses,
whose acknowledgments are these: This product includes software developed by the OpenSSL Project
for use in the OpenSSL Toolkit. (http://www.openssl.org/) This product includes cryptographic
software written by Eric Young (eay@cryptsoft.com). This product includes software written by Tim
Hudson (tjh@cryptsoft.com). CryptoSwift's licence asks for this acknowledgment: This product
includes software developed by the "Marcin Krzyzanowski" (http://krzyzanowskim.com/).

The Gitleaks binary is built in the image from the source of its release tag with Go 1.27, statically
linked with the Go standard library and 65 Go modules (`go version -m /opt/qualor/bin/gitleaks`
lists them; `golang.org/x/crypto`, `golang.org/x/text` and `github.com/klauspost/compress` (v1.21.0)
are raised to fixed releases). Five are
under MPL-2.0 and have their source in `qualor/scanner-sources`: hashicorp's `errwrap` 1.1.0,
`go-multierror` 1.1.1, `go-version` 1.7.0, `golang-lru/v2` 2.0.7 and `hcl` 1.0.0; the rest is MIT,
BSD, Apache-2.0 or CC0-1.0.

The Trivy binary is a statically linked upstream build (Go 1.27). Of the 378 Go modules it
compiles in (`go version -m /opt/qualor/bin/trivy` lists them), ten are under MPL-2.0 and have
their source in `qualor/scanner-sources`: hashicorp's `aws-sdk-go-base/v2` v2.0.0-beta.74,
`errwrap` 1.1.0, `go-cleanhttp` 0.5.2, `go-getter` 1.8.10, `go-multierror` 1.1.1,
`go-uuid` 1.0.4, `go-version` 1.9.0, `golang-lru/v2` 2.0.7 and `hcl/v2` 2.25.0, and
`cyphar/filepath-securejoin` 0.7.0 (BSD-3-Clause with MPL-2.0 files). `spdx/tools-golang` is
Apache-2.0 or GPL-2.0-or-later at the recipient's choice, taken as Apache-2.0; the rest is
Apache-2.0, MIT, BSD or ISC.

trivy-checks 2.3.1 (`/opt/qualor/share/trivy-iac/`) is the set of misconfiguration checks that
Trivy runs for the `trivy-iac` engine: the layer
`sha256:dcd18f01c06facd064fcb5fc124da29e6724fc0d98aea5d781502e46ebbe076a` of
`ghcr.io/aquasecurity/trivy-checks:2.3.1` (`TRIVY_CHECKS_VERSION` and `TRIVY_CHECKS_DIGEST` in
`tools/analyzers/install.sh`). Qualor modified the bundle when it built this image
(`tools/analyzers/filter-trivy-checks.sh`): it removed the Kubernetes cluster checks (the ones
with an id that starts with `KCV-`) and the `specs/` directory. Everything else is as upstream.

Qualor is an independent product and has not been authorized, sponsored or otherwise approved by CIS. Some check descriptions refer to or quote CIS Benchmark recommendations; Qualor does not assess or certify CIS compliance.

trivy-checks is licensed under the MIT licence:

```text
MIT License

Copyright (c) 2024 Aqua Security

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

Trivy's vulnerability database (`/opt/qualor/share/trivy/db/`) is a filtered snapshot of
`ghcr.io/aquasecurity/trivy-db:2`: the layer
`sha256:d7057b10ccb4a243dd72d23f1524e879abf8b4f28e981ee2a8baf2ef7ee72dab` of
2026-12-15T07:46:05Z (`TRIVY_DB_DIGEST` and `TRIVY_DB_CREATED` in `tools/analyzers/install.sh`).
Aqua Security builds the database from public advisories. Qualor modified the snapshot when it
built this image (`tools/analyzers/filter-trivy-db.sh`):

- it removed every operating-system and vendor source, so only the library packages the scanner
  checks remain (it runs `trivy fs --pkg-types library`);
- it removed the vulnerability details that only those sources referenced;
- in the details it kept, it removed those sources' severities and CVSS scores.

The snapshot keeps these sources:

| Source                                                                                                | Copyright holder                       | Licence                                                 | Link                                                                    |
| ----------------------------------------------------------------------------------------------------- | -------------------------------------- | ------------------------------------------------------- | ----------------------------------------------------------------------- |
| trivy-db, the database build                                                                          | Aqua Security Software Ltd.            | Apache-2.0 (`TRIVY-LICENSE.txt`, `TRIVY-DB-NOTICE.txt`) | https://github.com/aquasecurity/trivy-db                                |
| GitHub Advisory Database: Composer, Erlang, Go, Maven, npm, NuGet, pip, Pub, RubyGems, Rust and Swift | GitHub, Inc.                           | CC-BY-4.0                                               | https://github.com/advisories                                           |
| Go Vulnerability Database                                                                             | The Go Authors                         | CC-BY-4.0                                               | https://go.dev/security/vuln                                            |
| Official Kubernetes CVE Feed                                                                          | The Kubernetes Authors                 | CC-BY-4.0                                               | https://kubernetes.io/docs/reference/issues-security/official-cve-feed/ |
| Julia Ecosystem Security Advisories                                                                   | the SecurityAdvisories.jl contributors | CC-BY-4.0                                               | https://github.com/JuliaLang/SecurityAdvisories.jl                      |
| GitLab Advisory Database Community: Conan                                                             | GitLab B.V.                            | MIT (`GITLAB-ADVISORIES-COMMUNITY-LICENSE.txt`)         | https://gitlab.com/gitlab-org/advisories-community                      |
| Node.js Ecosystem Security Working Group                                                              | Node.js Foundation                     | MIT (`NODEJS-SECURITY-WG-LICENSE.txt`)                  | https://github.com/nodejs/security-wg                                   |
| Bitnami Vulnerability Database                                                                        | Broadcom Inc.                          | Apache-2.0 (the text: `TRIVY-LICENSE.txt`)              | https://github.com/bitnami/vulndb                                       |
| The Aqua Security Vulnerability Database: pip                                                         | Aqua Security Software Ltd.            | Apache-2.0 (the text: `TRIVY-LICENSE.txt`)              | https://github.com/aquasecurity/vuln-list-aqua                          |
| PHP Security Advisories Database                                                                      | FriendsOfPHP                           | Unlicense (public domain)                               | https://github.com/FriendsOfPHP/security-advisories                     |
| Ruby Advisory Database                                                                                | RubySec                                | public-domain dedication                                | https://github.com/rubysec/ruby-advisory-db                             |
| NVD, in the vulnerability details                                                                     | NIST (a U.S. Government work)          | public domain, under the NVD's terms of use             | https://nvd.nist.gov/                                                   |
| CVE records, in the vulnerability details                                                             | The MITRE Corporation                  | the CVE Terms of Use (below)                            | https://www.cve.org/Legal/TermsOfUse                                    |
| Red Hat security data, in the vulnerability details                                                   | Red Hat, Inc.                          | CC-BY-4.0                                               | https://access.redhat.com/security/data                                 |

A vulnerability detail (title, description, references, severity) is trivy-db's merge of its
sources, the NVD first. Where the NVD has none, the text comes from Red Hat or from another source
of trivy-db, operating-system sources included (Aqua Security lists them at
https://trivy.dev/docs/latest/guide/scanner/vulnerability/). Each text keeps its source's terms.

The GitHub Advisory Database (CC-BY-4.0) takes a link as its attribution:
https://github.com/advisories. The CC-BY-4.0 licence is at
https://creativecommons.org/licenses/by/4.0/legalcode; its licensors offer the material as is,
without warranties (its section 5).

This product uses the NVD API but is not endorsed or certified by the NVD.

The CVE Terms of Use: "MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge,
royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly
display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™).
Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright
designation and this license in any such copy." Copyright © 1999-2026, The MITRE Corporation. CVE
is a trademark and the CVE logo is a registered trademark of The MITRE Corporation.

Qualor's licence (MIT) does not cover this data, and Qualor adds no terms to it: each source's
terms apply to what it publishes. When the snapshot was built:
`/opt/qualor/share/trivy/db/metadata.json` (`UpdatedAt`), also recorded in every report
(`engines[].database`).

The OpenGrep release binary is a Nuitka one-file Python program. When it runs it unpacks, into
`~/.cache/opengrep/<version>/`, CPython 3.13 (PSF-2.0) and its extension modules, the Python
packages OpenGrep needs, some AlmaLinux 8 libraries, and `opengrep-core`, a static musl binary.
Their copyleft parts, all with source in `qualor/scanner-sources`:

- GMP 6.3.0 (LGPL-3.0-or-later or GPL-2.0-or-later), linked statically into `opengrep-core`
  from Alpine 3.22's `gmp-static` 6.3.0-r3;
- GNU Readline 7.0 (GPL-3.0-or-later): `libreadline.so.7` from AlmaLinux 8's
  `readline-7.0-10.el8`, loaded by CPython's `readline` module;
- certifi 2026.7.22 (MPL-2.0).

The rest is permissive: the OCaml runtime and OpenGrep's OCaml libraries (their LGPL parts carry
the OCaml static-linking exception), tree-sitter and its grammars, PCRE2, libev (BSD option),
OpenSSL, zlib and zstd, musl, the GCC runtime (GCC Runtime Library Exception), and from AlmaLinux
8 `libtinfo` (ncurses), `libffi`, `libuuid`, `libbz2`, `liblzma`, OpenSSL 1.1.1k, SQLite and
mpdecimal. The Python packages are MIT, BSD, Apache-2.0, PSF or 0BSD (chardet 7).

The npm packages compiled into the `qualor` binary are ignore, picomatch, saxes, xmlchars, yaml,
zod, semver, @renovatebot/pep440, smol-toml, web-tree-sitter, vscode-languageserver 11.0.1,
vscode-languageserver-protocol 3.18.6, vscode-jsonrpc 10.0.1, vscode-languageserver-types 3.18.6 and
vscode-languageserver-textdocument 1.0.16 (Microsoft, MIT) and the tree-sitter grammars for Java,
JavaScript, TypeScript, C#, Python, HTML, CSS, Kotlin, PHP, Ruby, Go, C and C++
(`tree-sitter-c-sharp` 0.23.5, MIT, `TREE-SITTER-C-SHARP-LICENSE.txt`; `tree-sitter-html` 0.23.2,
`tree-sitter-css` 0.25.0, `@tree-sitter-grammars/tree-sitter-kotlin` 1.1.0, tree-sitter-php 0.24.2,
tree-sitter-ruby 0.23.1, tree-sitter-go 0.25.0, tree-sitter-c 0.24.1 and tree-sitter-cpp 0.23.4,
all MIT; tree-sitter-go's `LICENSE` is in `qualor/npm/tree-sitter-go@0.25.0/`, tree-sitter-kotlin's
in `qualor/npm/@tree-sitter-grammars/tree-sitter-kotlin@1.1.0/`), in the versions `pnpm-lock.yaml`
locks. semver (ISC), @renovatebot/pep440 and smol-toml come with `@qualor/shared`, whose version
and manifest readers `qualor fix` uses. @renovatebot/pep440 is under Apache-2.0 OR BSD-2-Clause, at
the recipient's choice; both texts are in `qualor/npm/@renovatebot/pep440@<version>/`. smol-toml is
under BSD-3-Clause. The Swift grammar, tree-sitter-swift 0.7.3 (MIT,
`TREE-SITTER-SWIFT-LICENSE.txt`), is vendored in the CLI's source (`cli/grammars`), because no npm
package ships it as WebAssembly. The `qualor` binary, and so this grammar, is the same in
`qualor/scanner` and `qualor/scanner-dotnet`: the image only adds the .NET SDKs and Roslynator
around it. The image keeps the licence files of every production dependency of the CLI and of
`@qualor/shared`, as installed, in `/opt/qualor/licenses/qualor/npm/`.

PHPStan is PHPStan's own phar, unmodified, pinned by SHA-256 in `tools/analyzers/install.sh` and
installed as `/opt/qualor/lib/phpstan/phpstan.phar`. `PHPSTAN-DEPENDENCIES.txt` lists the 67
Composer packages inside it with their licence texts (MIT, BSD-3-Clause and Apache-2.0).

PHP 8.2 (Debian's `php8.2-cli`, which runs PHPStan) is under the PHP License 3.01 and, for the Zend
Engine, the Zend Engine License 2.00; its full copyright file is
`/usr/share/doc/php8.2-common/copyright`, and its source is in `qualor/scanner-sources` with the
other Debian packages. This product includes PHP software, freely available from
<http://www.php.net/software/>. This product includes the Zend Engine, freely available at
<http://www.zend.com>. This product includes software developed by the University of California,
Berkeley and its contributors (PHP's `main/mergesort.c`).

Python 3.11 (Debian's `python3`, which runs cppcheck's addons) is under the Python Software
Foundation License; its full copyright file is `/usr/share/doc/python3.11/copyright`, and its source
is in `qualor/scanner-sources` with the other Debian packages.

Go is the upstream distribution, unmodified except that `api/`, `doc/`, `misc/`, `test/`,
`lib/wasm/`, the standard library's `testdata/` directories and `*_test.go` files, and the unused
test fixtures `src/crypto/x509/platform_root_key.pem` and `src/crypto/x509/platform_root_cert.pem`
are left out; `/opt/qualor/bin/go` links to it. staticcheck and gosec are built in the image from
the upstream modules of those releases (`honnef.co/go/tools` v0.8.2, `github.com/securego/gosec/v2`
v2.29.0), with gosec raising `google.golang.org/grpc`, `golang.org/x/net` and its updated
`golang.org/x/*` dependencies (`crypto`, `mod`, `sys`, `text`, `tools`) to fixed releases; every
module is pinned by hash in `tools/analyzers/go-tools/*/go.sum` (`deploy/scanner/Dockerfile`, stage
`gotools`). None of these components is copyleft.

Qualor's own `sonarjs` pass (`/opt/qualor/sonarjs`) runs eslint-plugin-sonarjs 2.0.4 (LGPL-3.0, the
last release before the SONAR Source-Available License) on its own ESLint 9, installed at image
build with `npm ci --omit=dev` from `tools/analyzers/sonarjs/package-lock.json`. Its installed npm
tree is otherwise permissively licensed (MIT, ISC, BSD, Apache-2.0 and others,
`SONARJS-DEPENDENCIES.txt`) except axe-core 4.13.0 (MPL-2.0), a dependency of
eslint-plugin-jsx-a11y, which eslint-plugin-sonarjs itself depends on; its source is in
`qualor/scanner-sources`, same as eslint-plugin-sonarjs's own.

Qualor's own HTML and CSS linters, stylelint 17.15.0 and HTMLHint 1.9.2 (`/opt/qualor/weblint`),
are installed at image build with `npm ci --omit=dev` from
`tools/analyzers/weblint/package-lock.json`. Every package in that installed npm tree is
permissively licensed (MIT, ISC, BSD, MIT-0, BlueOak-1.0.0, CC0-1.0 and Python-2.0,
`WEBLINT-DEPENDENCIES.txt`), so none of it needs a source offer.

Ruby is built from its release source in the image (`tools/analyzers/install-rubocop.sh`); of its
bundled gems only racc is kept, and its default json is replaced by json 2.21.2. RuboCop 1.91.0
and the 13 gems it runs on are the unmodified upstream releases, pinned by SHA-256 in
`tools/analyzers/rubocop/gems.lock` and installed offline into `/opt/qualor/rubocop`;
`RUBOCOP-DEPENDENCIES.txt` lists each with its licence. It also carries the licence texts of
Ruby's default gems that have a licence of their own (MIT: bundler, did_you_mean, error_highlight,
prism, psych and syntax_suggest), taken from their release `.gem` files at the versions Ruby ships
(`tools/analyzers/rubocop/licence-gems.lock`); the other default gems are under Ruby's licence. None
is copyleft, so none needs a source offer.

cppcheck is built in the image from its 2.22.0 tag archive (pinned by SHA-256 in
`tools/analyzers/install-cppcheck.sh`), unmodified, and installed as `/opt/qualor/bin/cppcheck`
with its library files in `/opt/qualor/share/cppcheck`. It is free software under the GNU General
Public License version 3 or later; the archive it is built from is its complete corresponding
source, published in `qualor/scanner-sources` with the same tag. Qualor runs it as a separate
program and does not link it. clang-tidy is not part of this image.

The Ruff binary is the upstream release build for glibc, a Rust program.

- Of the crates it compiles in (`RUFF-DEPENDENCIES.txt` lists each with its licence files,
  generated from the release's `Cargo.lock`), three are under MPL-2.0 and have their source in
  `qualor/scanner-sources`: `colored` 3.1.1, `option-ext` 0.2.0 and `version-ranges` 0.1.1.
- `terminfo` 0.9.0 is under the WTFPL, and `libcst` 1.9.0 includes PSF-2.0 code.
- The rest is MIT, Apache-2.0, BSD, ISC, Zlib, Unlicense, CC0-1.0, BSL-1.0 or the Unicode licence.

The ast-grep binary is the upstream release build for glibc, a Rust program.

- Of the crates it compiles in (`AST-GREP-DEPENDENCIES.txt` lists each with its licence files,
  generated from the tag's `Cargo.lock`), one is under MPL-2.0 and has its source in
  `qualor/scanner-sources`: `option-ext` 0.2.0.
- The rest is under MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception, Unlicense, Zlib, MIT-0, ISC,
  Unicode-3.0 or BSD-3-Clause, alone or combined.

## The .NET SDK, Roslynator and SonarAnalyzer.CSharp (software only in `qualor/scanner-dotnet`)

`qualor/scanner-dotnet` (`deploy/scanner-dotnet/Dockerfile`) is `qualor/scanner` plus the
.NET SDKs and analyzers `tools/analyzers/install-dotnet.sh` installs into `/opt/qualor`, for C#
projects (`qualor dotnet begin` and `end`). Their licence files ship in both images (see above); the SDKs,
Roslynator and SonarAnalyzer.CSharp themselves only in `qualor/scanner-dotnet`:

| Component            | Version              | Licence                                                                                                                                                                                                                                                                                                                              | Source                                                        |
| -------------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------- |
| .NET SDK             | 8.0.428 and 10.0.405 | MIT (`DOTNET-LICENSE.txt`, Microsoft, identical for both versions); their own third-party notices, per version (see below): `DOTNET-8.0.428-ThirdPartyNotices.txt`, `DOTNET-10.0.405-ThirdPartyNotices.txt`                                                                                                                          | https://github.com/dotnet/sdk                                 |
| Roslynator.Analyzers | 5.0.0                | Apache-2.0, Josef Pihrt and contributors (`ROSLYNATOR-LICENSE.txt`)                                                                                                                                                                                                                                                                  | https://github.com/dotnet/roslynator/tree/v5.0.0              |
| SonarAnalyzer.CSharp | 9.32.0.97167         | LGPL-3.0 (`SONARANALYZER-CSHARP-LICENSE.txt`), the last release before the SONAR Source-Available License; its bundled third-party code (Google.Protobuf, BSD-3-Clause; StyleCop Lightup, MIT; Roslyn, Apache-2.0) under the package's own notices, `SONARANALYZER-CSHARP-THIRD-PARTY-NOTICES.txt` (only in `qualor/scanner-dotnet`) | https://github.com/SonarSource/sonar-dotnet/tree/9.32.0.97167 |

All three are unmodified upstream releases, pinned by hash in `tools/analyzers/install-dotnet.sh`; a
project that already references SonarAnalyzer.CSharp itself builds with its own version only, so
this adds no duplicate analyzer. Both
SDKs share one `DOTNET_ROOT` (`/opt/qualor/share/dotnet`), so the second tarball's
top-level `LICENSE.txt`/`ThirdPartyNotices.txt` would silently overwrite the first's; the install
script now keeps a per-version copy of each (`LICENSE-<version>.txt`,
`ThirdPartyNotices-<version>.txt`) before that happens, and `deploy/scanner/licenses/` carries the
per-version notices (the two SDKs' `LICENSE.txt` were checked and are byte-identical, so only one
`DOTNET-LICENSE.txt` is kept). **Each SDK's own `ThirdPartyNotices.txt` was checked separately**
for a copyleft licence (`GPL`, `LGPL`, `MPL`, `EPL`, `CDDL`, `EUPL`) naming a bundled component:
neither names one (`grep -niE "\b(L?GPL|MPL|EPL|CDDL|EUPL|copyleft)\b"` finds nothing in either),
so neither component's source is published in `qualor/scanner-sources`.

Semgrep (LGPL-2.1) is **not** bundled. The CLI uses a Semgrep you install yourself only when no
OpenGrep is present; its licence then applies to that copy.

No Semgrep or OpenGrep rules are bundled: `/opt/qualor/rules/semgrep` is
empty, so `configs: [qualor-default]` runs no rules and the analyzer is skipped unless the
repository names its own rule files.

## Source code

The complete corresponding source of every copyleft component of `qualor/scanner`, and of what
`qualor/scanner-dotnet` adds on top of it, is published next to them, in the same registry, as the
one image `qualor/scanner-sources:<same tag>` (the files are in its `/sources/` directory), and as
files attached to the Qualor release page of the same tag:

- OpenGrep 1.30.0 (LGPL-2.1): its tag's source tree and each of its git submodules at the commit
  the tag records; and what its release binary links or bundles: GMP 6.3.0 (the upstream tarball
  and Alpine's build recipe), GNU Readline (the AlmaLinux source RPM `readline-7.0-10.el8`) and
  certifi 2026.7.22 (its PyPI sdist); what its macOS release binaries bundle, for the VS Code
  extension: Homebrew's build recipe of their GMP 6.3.0 (`gmp-6.3.0-homebrew.rb`); and what its
  Windows release binary bundles, for the VS Code extension: Cygwin's source package of its GMP
  6.3.0 DLL (`mingw64-x86_64-gmp-6.3.0-1-src.tar.zst`);
- SpotBugs 4.10.4 (LGPL-2.1): the source archive of its release;
- FindSecBugs 1.14.0 (LGPL-3.0): its source jar from Maven Central;
- eslint-plugin-sonarjs 2.0.4 (LGPL-3.0), Qualor's own sonarjs pass: the source tree of the commit
  its release was published from, without its integration-test project sources; and axe-core 4.13.0
  (MPL-2.0), the one copyleft package its installed npm tree carries (a dependency of
  eslint-plugin-jsx-a11y): its source on GitHub's own release tag archive;
- SonarAnalyzer.CSharp 9.32.0.97167 (LGPL-3.0), software only in `qualor/scanner-dotnet`: the
  source tree of its tag's commit, without its integration-test harness;
- cppcheck 2.22.0 (GPL-3.0-or-later), built in the image: its tag archive, with the simplecpp
  (0BSD), tinyxml2 (zlib) and picojson (BSD-2-Clause) sources it compiles in;
- the ten MPL-2.0 Go modules compiled into Trivy 0.77.0 and the five compiled into Gitleaks
  8.30.1: each module's source zip from the Go module proxy (`proxy.golang.org`) at the version the
  binary names;
- the MPL-2.0 and CDDL-1.0 Java libraries SpotBugs and PMD bundle: Saxon-HE 12.10, Rhino 1.7.15.1
  and jsr250-api 1.0 (their `-sources.jar` from Maven Central);
- the Eclipse Temurin JRE 17.0.21.1+2 (GPL-2.0 with the Classpath Exception): the source archive
  Adoptium publishes with that release, `OpenJDK17U-jdk-sources_17.0.21.1_2.tar.gz`;
- JavaScriptCore/WebKit (LGPL-2.0 and BSD) inside the Bun runtime of the `qualor` binary: Bun's
  fork `oven-sh/WebKit` at commit `4d5e75ebd84a14edbc7ae264245dcd77fe597c10`, the one Bun 1.3.13
  pins (`WEBKIT_VERSION` in its `scripts/build/deps/webkit.ts`), without its test suites,
  benchmarks and website;
- TinyCC (LGPL-2.1) inside the Bun runtime: Bun's fork `oven-sh/tinycc` at commit
  `12882eee073cfe5c7621bcfadf679e1372d4537b` (`TINYCC_COMMIT` in `scripts/build/deps/tinycc.ts`),
  with the patch Bun applies;
- Bun 1.3.13 itself (MIT), whose build scripts pin, patch and build the two above;
- every Debian package of the image (the base system, git, ca-certificates and their
  dependencies, among them glibc, bash, coreutils, perl and gnutls): the source package at the
  installed version, the `.dsc` and the files it lists, in `debian/`.

`/opt/qualor/SOURCES.md` in this image lists every file with its version, licence, SHA-256 and
upstream location; the files in `qualor/scanner-sources` have exactly those SHA-256 digests.

You may replace any of these components with a modified version of your own, for example by
building a derived image. The `qualor` binary is the unmodified Bun runtime with the Qualor CLI's
JavaScript bundle appended (`bun build --compile`); the CLI's source is MIT and public, so you can
build the same binary on a Bun that you have modified or relinked with a modified JavaScriptCore
or TinyCC (`pnpm --filter @qualor/cli build`, `cli/scripts/build.ts`).

As a courtesy, and not as the way we meet the licences: for at least three years after we last
distribute this image, we will also give any third party a complete machine-readable copy of that
source on request, for no more than the cost of physically performing the distribution: open an
issue in the Qualor repository (https://github.com/qualor-dev/qualor) or write to the maintainers
listed there. Upstream copies:
https://github.com/opengrep/opengrep/tree/v1.30.0, https://github.com/spotbugs/spotbugs/tree/4.10.4,
https://github.com/oven-sh/bun/tree/bun-v1.3.13, https://github.com/adoptium/jdk17u (tag
`jdk-17.0.21.1+2`), https://sources.debian.org/ and https://snapshot.debian.org/.
