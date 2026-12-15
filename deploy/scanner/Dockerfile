# syntax=docker/dockerfile:1
# The qualor/scanner image: the `qualor` CLI binary plus the pinned analyzer toolchain of
# tools/analyzers/install.sh (PMD, SpotBugs (with the FindSecBugs plugin), OpenGrep, ast-grep, Gitleaks, Trivy with a snapshot of its
# vulnerability database in /opt/qualor/share/trivy, filtered to library packages, Ruff, SwiftLint's static build (a musl
# binary that needs no Swift runtime), detekt's CLI jar in /opt/qualor/lib/detekt, PHPStan's phar in
# /opt/qualor/lib/phpstan), cppcheck (built from source, `install-cppcheck.sh`), Qualor's
# sonarjs pass in /opt/qualor/sonarjs (eslint-plugin-sonarjs 2.0.4 on its own ESLint 9,
# tools/analyzers/sonarjs), Qualor's HTML and CSS linters in
# /opt/qualor/weblint (stylelint and HTMLHint, tools/analyzers/weblint), Qualor's Ruby pass in
# /opt/qualor/rubocop (Ruby built from source and RuboCop, at the versions of
# tools/analyzers/install-rubocop.sh) and what they need to run:
# Node.js (to run a project's own ESLint), an exact Temurin JRE 17 (PMD, SpotBugs, detekt), git and
# Debian's PHP 8.2 CLI (PHPStan) and Python 3 (cppcheck's addons).
# Also Go 1.27.5 (trimmed, `/opt/qualor/lib/go`, `go` on PATH), staticcheck and gosec, and Qualor's
# Go runner in /opt/qualor/go (tools/analyzers/install-go.sh, plan 9C).
# Also Qualor's own security rules (the qualor-rules pack, source-available, in /opt/qualor/rules/qualor).
# Build from the repository root:
#   docker build -f deploy/scanner/Dockerfile -t qualor/scanner:dev .
# Every base image is pinned by version and digest (multi-arch index); bump both together.

FROM node:22.24.0-bookworm@sha256:a9d1a8d55c021ed343f07bf360b214da01a663c00e1ea1ab925e64b296611a31 AS cli
ARG TARGETARCH
WORKDIR /src
RUN corepack enable && npm install -g bun@1.3.13
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY packages/shared/package.json packages/shared/
COPY server/package.json server/
COPY cli/package.json cli/
COPY ui/package.json ui/
COPY enterprise/package.json enterprise/
RUN pnpm install --frozen-lockfile
COPY . .
RUN case "$TARGETARCH" in amd64) T=linux-x64 ;; arm64) T=linux-arm64 ;; *) exit 1 ;; esac \
  && pnpm --filter @qualor/cli build "$T" \
  && install -m 0755 "cli/dist/qualor-$T" /qualor
# The binary bundles the CLI's production npm packages, and those of the workspace package it
# compiles in (@qualor/shared: semver, @renovatebot/pep440, smol-toml, …; hence "@qualor/cli..."):
# keep their licence files, as installed.
RUN pnpm --filter "@qualor/cli..." licenses list --prod --json > /tmp/npm-licenses.json \
  && node -e 'const fs = require("fs"), path = require("path"); \
    for (const list of Object.values(JSON.parse(fs.readFileSync("/tmp/npm-licenses.json", "utf8")))) \
      for (const pkg of list) pkg.paths.forEach((dir, i) => { \
        const files = fs.readdirSync(dir).filter((f) => /^(licen[cs]e|copying|notice)/i.test(f)); \
        if (files.length === 0) return; \
        const out = path.join("/npm-licenses", `${pkg.name}@${pkg.versions[i]}`); \
        fs.mkdirSync(out, { recursive: true }); \
        for (const f of files) fs.copyFileSync(path.join(dir, f), path.join(out, f)); \
      });'

# Gitleaks' own release binaries of GITLEAKS_VERSION (the latest release) are built with Go 1.24.11
# and golang.org/x/crypto 0.35.0, both with known vulnerabilities fixed since. The image builds the
# same tag from its source archive (checked against its SHA-256) as the release does (tag
# gore2regex, no cgo, -s -w, the version stamped in), with a current Go and the vulnerable
# golang.org/x modules raised to fixed releases; every other module stays as the tag's go.sum pins
# it, and `go get` checks what it adds against the Go checksum database. Keep GITLEAKS_VERSION equal
# to tools/analyzers/install.sh's (tools/deploy/images.test.ts checks), and drop this stage for
# install.sh's release binary once a release is built with a fixed Go.
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS gitleaks
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SOURCE_SHA256=e90fb266d75837e75894c778bf594ab8e2787f12dce5a62651f21b893eaf9abb
ARG GITLEAKS_GO_UPGRADES="golang.org/x/crypto@v0.57.0 golang.org/x/text@v0.42.0 github.com/klauspost/compress@v1.21.0"
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
WORKDIR /src
RUN curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 7 --retry-connrefused -o /tmp/gitleaks.tar.gz \
    "https://github.com/gitleaks/gitleaks/archive/refs/tags/v${GITLEAKS_VERSION}.tar.gz" \
  && echo "${GITLEAKS_SOURCE_SHA256}  /tmp/gitleaks.tar.gz" | sha256sum -c - \
  && tar -xzf /tmp/gitleaks.tar.gz --strip-components=1 \
  && go get $GITLEAKS_GO_UPGRADES \
  && go build -tags gore2regex \
    -ldflags "-s -w -X=github.com/zricethezav/gitleaks/v8/version.Version=${GITLEAKS_VERSION}" \
    -o /gitleaks . \
  && /gitleaks version

# staticcheck's and gosec's release binaries of install-go.sh's versions link golang.org/x/mod
# v0.35.0 (CVE-2026-56864, CVE-2026-56865) and google.golang.org/grpc v1.83.1 (CVE-2026-84445),
# fixed since. As for Gitleaks above, the image builds the same releases from source with those
# modules raised to fixed releases, but every module is hash-pinned in this repository: the build
# modules tools/analyzers/go-tools/{staticcheck,gosec} hold the go.mod and go.sum, and -mod=readonly
# fails the build on any module or hash they do not list (ruling G9-6). The module proxy only
# delivers the archives go.sum names. Keep the versions equal to tools/analyzers/install-go.sh's
# (tools/deploy/images.test.ts checks; the RUN checks the built versions), and drop this stage for
# install-go.sh's release binaries once a release links fixed modules.
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS gotools
ARG STATICCHECK_VERSION=2026.2.2
ARG GOSEC_VERSION=2.29.0
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS="-trimpath -mod=readonly"
COPY tools/analyzers/go-tools/ /src/go-tools/
# The gosec version check below is tautological: -X main.Version sets the very string it greps. The
# real pin is the gosec build module's go.mod (github.com/securego/gosec/v2 v${GOSEC_VERSION}),
# which tools/deploy/images.test.ts checks; the staticcheck check reads the version the module built.
RUN mkdir -p /out \
  && go build -C /src/go-tools/staticcheck -ldflags "-s -w" -o /out/staticcheck honnef.co/go/tools/cmd/staticcheck \
  && go build -C /src/go-tools/gosec -ldflags "-s -w -X main.Version=${GOSEC_VERSION} -X main.GitTag=v${GOSEC_VERSION}" \
    -o /out/gosec github.com/securego/gosec/v2/cmd/gosec \
  && /out/staticcheck -version | grep -F "staticcheck ${STATICCHECK_VERSION} " \
  && /out/gosec -version | grep -Fx "Version: ${GOSEC_VERSION}"
# Qualor's Trivy database filter (0.16 debts D31-1), from its hash-pinned build module like the two
# above: its tests first, then the binary that the tools stage runs once and deletes.
WORKDIR /src/go-tools/trivy-db-filter
RUN go test ./... \
  && go build -ldflags "-s -w" -o /out/trivy-db-filter .

FROM node:22.24.0-bookworm@sha256:a9d1a8d55c021ed343f07bf360b214da01a663c00e1ea1ab925e64b296611a31 AS tools
RUN apt-get update && apt-get install -y --no-install-recommends unzip && rm -rf /var/lib/apt/lists/*
COPY tools/analyzers/install.sh tools/analyzers/filter-trivy-checks.sh tools/analyzers/install-sonarjs.sh /tmp/
RUN sh /tmp/install.sh
# The Gitleaks built above replaces install.sh's release binary of the same version.
COPY --from=gitleaks /gitleaks /opt/qualor/bin/gitleaks
# Qualor's sonarjs pass (config.md §6): install-sonarjs.sh installs eslint-plugin-sonarjs on
# Qualor's own ESLint 9 from its lockfile without install scripts, and builds categories.json from
# the RSPEC metadata of the SonarJS source archive at the plugin's commit (install.sh's SONARJS_*
# pins), checked against its SHA-256 before it is unpacked; only the rule metadata is unpacked, and
# the archive is deleted. The same script installs it in CI (tools/ci.test.ts checks that).
COPY --chmod=0644 tools/analyzers/sonarjs/package.json tools/analyzers/sonarjs/package-lock.json tools/analyzers/sonarjs/run.mjs tools/analyzers/sonarjs/worker.mjs tools/analyzers/sonarjs/categories.mjs /tmp/sonarjs/
RUN sh /tmp/install-sonarjs.sh && rm -rf /tmp/sonarjs /tmp/install-sonarjs.sh
# Qualor's HTML and CSS linters (config.md §6, plan 8D): install-weblint.sh installs stylelint with
# the configs Qualor bundles and HTMLHint from their lockfile, without install scripts, next to the
# two runner scripts. The same script installs them in CI (tools/ci.test.ts checks that).
COPY tools/analyzers/install-weblint.sh /tmp/
COPY --chmod=0644 tools/analyzers/weblint/package.json tools/analyzers/weblint/package-lock.json tools/analyzers/weblint/bundled.mjs tools/analyzers/weblint/files.mjs tools/analyzers/weblint/stylelint.mjs tools/analyzers/weblint/htmlhint.mjs /tmp/weblint/
RUN sh /tmp/install-weblint.sh && rm -rf /tmp/weblint /tmp/install-weblint.sh
# Qualor's Ruby pass (config.md §6, plan 9B): install-rubocop.sh builds Ruby from its release
# source (checked against its SHA-256) into /opt/qualor/rubocop, with RuboCop and the gems of
# tools/analyzers/rubocop/gems.lock (each checked against its SHA-256) and Qualor's runner. The
# same script installs it in CI (tools/ci.test.ts checks that).
COPY tools/analyzers/install-rubocop.sh /tmp/
COPY --chmod=0644 tools/analyzers/rubocop/gems.lock tools/analyzers/rubocop/licence-gems.lock tools/analyzers/rubocop/run.rb /tmp/rubocop/
RUN QUALOR_RUBOCOP_SRC=/tmp/rubocop sh /tmp/install-rubocop.sh && rm -rf /tmp/rubocop /tmp/install-rubocop.sh
# Qualor's Go toolchain (config.md §6, plan 9C): install-go.sh installs Go, staticcheck, gosec and
# Qualor's Go runner, each checked against its SHA-256; the gotools stage's builds of the same
# tags replace its two release binaries.
COPY tools/analyzers/install-go.sh /tmp/
COPY --chmod=0644 tools/analyzers/golang/run.mjs /tmp/golang/
RUN QUALOR_GO_SRC=/tmp/golang sh /tmp/install-go.sh && rm -rf /tmp/golang /tmp/install-go.sh
COPY --from=gotools /out/staticcheck /out/gosec /opt/qualor/bin/
# Trivy's database, filtered to its library sources (0.16 debts D31-1, ruling B2-b):
# filter-trivy-db.sh runs the gotools stage's filter over install.sh's snapshot and checks the
# result, as the analyzers toolbox and CI do. The filter does not reach the image.
COPY --from=gotools /out/trivy-db-filter /tmp/
COPY tools/analyzers/filter-trivy-db.sh /tmp/
RUN QUALOR_TRIVY_DB_FILTER=/tmp/trivy-db-filter sh /tmp/filter-trivy-db.sh && rm /tmp/trivy-db-filter /tmp/filter-trivy-db.sh
# cppcheck (plan 9D, config.md §6.2), built from its pinned tag archive (no Linux release binary)
# with this stage's g++ and make; only the binary and its library files reach /opt/qualor.
COPY tools/analyzers/install-cppcheck.sh /tmp/
RUN sh /tmp/install-cppcheck.sh && rm /tmp/install-cppcheck.sh
# Qualor's own security rules (plan 6B-1, config.md §6) into /opt/qualor/rules/qualor:
# install-qualor-rules.sh checks the pack against install.sh's QUALOR_RULES_SHA256 before it
# unpacks it. It comes from tools/analyzers/qualor-rules/ (git-ignored) when that holds the
# pinned tarball, otherwise from the pack's release (QUALOR_RULES_URL). A failed download fails
# the build; QUALOR_RULES_REQUIRED=1, which `pnpm deploy:release-images` passes, also fails it
# when there is no URL. Its own layer, so a new pack does not rebuild the tools.
ARG QUALOR_RULES_REQUIRED=0
COPY tools/analyzers/install-qualor-rules.sh /tmp/
COPY tools/analyzers/qualor-rules/ /tmp/qualor-rules/
RUN QUALOR_RULES_REQUIRED="$QUALOR_RULES_REQUIRED" sh /tmp/install-qualor-rules.sh && rm -rf /tmp/qualor-rules /tmp/install-qualor-rules.sh

FROM eclipse-temurin:17.0.21.1_2-jre-noble@sha256:115348f555cbf3025f5e4815e942538d642038a74976b6236cd6130f3b039004 AS jre

FROM node:22.24.0-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
RUN apt-get update \
  && apt-get upgrade -y \
  && apt-get install -y --no-install-recommends git ca-certificates php8.2-cli libyaml-0-2 python3 \
  && rm -rf /var/lib/apt/lists/* \
  # CI runners check out as another user than the image's; the scanner only reads the checkout.
  && git config --system --add safe.directory '*'
COPY --from=jre /opt/java/openjdk /opt/java/openjdk
COPY --from=tools /opt/qualor /opt/qualor
COPY --from=cli /qualor /usr/local/bin/qualor
COPY deploy/scanner/NOTICE.md /opt/qualor/NOTICE.md
# Keeps QUALOR_TOKEN out of the environment of the analyzers (see the script).
COPY --chmod=0755 deploy/scanner/qualor-entrypoint.sh /usr/local/bin/qualor-entrypoint
# The index of the corresponding source published as qualor/scanner-sources:<same tag>.
COPY deploy/scanner/SOURCES.md /opt/qualor/SOURCES.md
COPY deploy/scanner/licenses/ /opt/qualor/licenses/
COPY LICENSE /opt/qualor/licenses/qualor/LICENSE
COPY --from=cli /npm-licenses /opt/qualor/licenses/qualor/npm/
# No Semgrep rules are bundled yet, so `qualor-default` finds an empty directory and the
# Semgrep/OpenGrep analyzer is skipped under `enabled: auto` (bring your own rules in `configs`).
RUN install -d /opt/qualor/rules/semgrep \
  && find /opt/qualor/licenses -type d -exec chmod 0755 {} + \
  && find /opt/qualor/licenses /opt/qualor/NOTICE.md /opt/qualor/SOURCES.md -type f -exec chmod 0644 {} +
ENV JAVA_HOME=/opt/java/openjdk \
    PATH=/opt/qualor/bin:/opt/java/openjdk/bin:$PATH
# Plan 9C (ruling G9-11), defence in depth: any go command in the image runs the bundled Go and
# never downloads the toolchain a go.mod asks for (Qualor's Go runner sets this itself too).
ENV GOTOOLCHAIN=local
# A scan is a job that exits, not a service: there is nothing for a health check to probe.
HEALTHCHECK NONE
USER node
WORKDIR /src
ENTRYPOINT ["/usr/local/bin/qualor-entrypoint"]
CMD ["scan"]
