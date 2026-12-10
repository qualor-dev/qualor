#!/bin/sh
# Installs the pinned analyzer toolchain (plan 1D, Task 2) into $QUALOR_TOOLS (default
# /opt/qualor): PMD, SpotBugs (with the FindSecBugs plugin), detekt, OpenGrep, ast-grep, Gitleaks, Trivy, Ruff, SwiftLint and PHPStan, each checked
# against its SHA-256 before it is unpacked, and Trivy's vulnerability database (plan 2B), a snapshot pinned by the
# digest of its OCI layer, into $QUALOR_TOOLS/share/trivy/db. Java (>= 17) must already be on
# PATH for PMD, SpotBugs and detekt. The same versions are what the qualor/scanner image ships; bump them
# here only (tools/ci.test.ts checks the pins). `pnpm trivy-db:pin` moves the database pin to
# the newest snapshot (upstream builds one every 6 hours; how long it keeps an old one is not
# documented); the trivy-checks bundle (0.16 IaC) is pinned and cached the same way. QUALOR_DOWNLOAD_CACHE (optional, CI) names a directory that keeps Trivy's
# release archive and database layer between runs, each named by its SHA-256 and checked on every
# use like a download; it holds only the current pins, so a CI cache of it keeps the pinned
# database installable for as long as the cache lives, whatever upstream deletes.
set -eu

PMD_VERSION=7.27.0
PMD_SHA256=4ae396ffaf2b0d3ef0b73a10b2925e77066f73d57a4ce9078c60e7302bcddec9
SPOTBUGS_VERSION=4.10.4
SPOTBUGS_SHA256=72bc0d4edd686e462c0f71f42a049b27bf4da6708797ff7b2b56dd202714b4e5
OPENGREP_VERSION=1.30.0
OPENGREP_SHA256_X64=35779bdd72e92129c8df2a77f0c55e8c08356801ea92591ef32108d6b28d564c
OPENGREP_SHA256_ARM64=a5d5a4a58ba5d46ff51e921663da1c2bba38f4b03987f4aeec87f16c6ad3ecae
# The VS Code and Visual Studio extensions (tools/vscode/pins.ts) bundle these release assets for
# Windows x64 (`opengrep-core_windows_x86.zip`, native core + DLLs) and macOS; this script never installs them.
OPENGREP_SHA256_DARWIN_ARM64=0f5bc3dec09d995c61331a4017b856ede508f90d95b018d95f1dc6166be89fdd
OPENGREP_SHA256_DARWIN_X64=650772a849a2986880982b7dea0371f96a75d354de95f94e8c1a2e6f8f6262d1
OPENGREP_SHA256_WINDOWS_X64=d21382af5eb1a99c637af08abc1e45ff0d35f7e749c66f12534207479abc780f
GITLEAKS_VERSION=8.30.1
GITLEAKS_SHA256_X64=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
GITLEAKS_SHA256_ARM64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
# Trivy's checksums file was checked with cosign against the release workflow's identity
# (https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.74.0).
TRIVY_VERSION=0.74.0
TRIVY_SHA256_X64=2ae6fe3ee734b7fdf11335663e18c75ea12dccc76062f09f164a3b0f8be4371a
TRIVY_SHA256_ARM64=b94ce1976bbf3c15b514b605ee88be7c6d94a29be2302847ff01cb794d47aad5
# ghcr.io/aquasecurity/trivy-db:2, the db.tar.gz layer (schema 2) of the snapshot built at
# TRIVY_DB_CREATED; architecture-independent.
TRIVY_DB_DIGEST=sha256:7d0ae3ee84ece1ecae274d9ac146c7241ae483c981f68aeb3f4953f6c2fbc6b0
TRIVY_DB_CREATED=2026-09-25T06:43:29Z
# ghcr.io/aquasecurity/trivy-checks:2.3.0, the bundle layer (media type
# application/vnd.cncf.openpolicyagent.layer.v1.tar+gzip) that Trivy 0.74.0 pulls as
# trivy-checks:2, the misconfiguration checks of the `trivy-iac` engine (0.16 IaC). The tags 2
# and 2.3.0 carried this same layer when it was pinned; architecture-independent.
# filter-trivy-checks.sh removes the KCV checks and specs/ after the unpack (Q-L180).
TRIVY_CHECKS_VERSION=2.3.0
TRIVY_CHECKS_DIGEST=sha256:4bf8ba41d342b378e63707561806d7784373ddd6cc04fdaf085ec7f38a19ec9d
# Ruff (plan 8C), the Python linter of the `ruff` engine: the upstream release binary for
# glibc, checked against the release's sha256.sum (the same as GitHub's asset digests of the
# immutable release 0.16.9). RUFF_VERSION must equal RUFF_VERSION in
# packages/shared/src/rules/ruff.ts (tools/ci.test.ts checks), and a bump regenerates
# packages/shared/rules/ruff-*.json (tools/analyzers/ruff-keys.ts) and
# deploy/scanner/licenses/RUFF-DEPENDENCIES.txt (tools/analyzers/ruff-licences.mjs, from
# RUFF_SOURCE_SHA256's source.tar.gz).
RUFF_VERSION=0.16.9
RUFF_SHA256_X64=1bfbb819b5d4f9af501748862276b60e412d336034d99387691a4d4bce7a6f13
RUFF_SHA256_ARM64=a13061e8f471b49c9d2aa284c32dd54a0e5534d702d1a44e1d7f4c875569586d
# The VS Code extension's platform VSIX files (tools/vscode/pins.ts) bundle these release assets for
# Windows x64 and macOS; this script never installs them.
RUFF_SHA256_DARWIN_ARM64=33d35394499094cf6eb90f730dc82f11c0fab05d176378ae4f67de985ecc4146
RUFF_SHA256_DARWIN_X64=e98ea259a021c87d3a1f8bf18639d2e32dcd45cb2ef1afcb41b13e295de1e2b3
RUFF_SHA256_WINDOWS_X64=fe5eb06b2f185b0d8035e17df9df0c831e59b3c98f11170206500650218a0b76
RUFF_SOURCE_SHA256=87df064eb5582c59e2575959b8b43ab6550c727d6a9875cc515d0299b826c067
# detekt (plan 8E), the Kotlin analyzer: its CLI as one shaded jar from Maven Central, run by the
# CLI with `java -jar` on the image's JRE (config.md §6). Maven Central's build, not the GitHub
# release asset of the same name, which is a different build with another checksum.
DETEKT_VERSION=1.23.8
DETEKT_SHA256=3afe89a11120303c73c9bdda3d8fe558dd9070a6937d27819ddc04b275381245
# FindSecBugs (plan 6A), the SpotBugs plugin of security (taint) rules: its jar from Maven Central,
# installed into the SpotBugs home's plugin/ directory, where SpotBugs loads every jar on start (the
# CLI passes -Dspotbugs.home, never -pluginList). LGPL-3.0; its source jar is in
# qualor/scanner-sources (deploy/scanner/sources.json). FINDSECBUGS_VERSION must equal
# FINDSECBUGS_VERSION in packages/shared/src/rules/findsecbugs.ts and the version of
# packages/shared/rules/findsecbugs.json (tools/ci.test.ts checks); a bump re-reviews that table
# against the new jar (tools/analyzers/findsecbugs-patterns.test.ts fails until it matches).
FINDSECBUGS_VERSION=1.14.0
FINDSECBUGS_SHA256=6fa340344fa433ff46c2985dab1010e8bc739f9395c983594a5240095e92abc8
# ast-grep (plan 0.18-7), the engine of the code quality rules of the Qualor rules pack: the upstream
# release zip for glibc (its `ast-grep` binary only; the `sg` alias is not installed), checked
# against the digest GitHub records for each asset of the release 0.51.3. AST_GREP_VERSION must
# equal the `astGrep` of the pinned pack's manifest (install-qualor-rules.sh checks it, for a pack
# that lists astGrepRules). A bump regenerates deploy/scanner/licenses/AST-GREP-DEPENDENCIES.txt
# (tools/analyzers/ruff-licences.mjs, from AST_GREP_SOURCE_SHA256's source archive, the tag's
# tarball: GitHub's own archive, as the release has no source asset) and re-checks AST-GREP-LICENSE.
AST_GREP_VERSION=0.51.3
AST_GREP_SHA256_X64=22803eb0c5bf83164fb7fd76d4721d355ecf0c8466ef47342c1ec7d80897ca47
AST_GREP_SHA256_ARM64=5b44fd68e78744934b359b07badce347d4197ed50b341d50f1f99d056ecedb08
# The VS Code extension's platform VSIX files (tools/vscode/pins.ts) bundle these release assets for
# Windows x64 and macOS; this script never installs them.
AST_GREP_SHA256_DARWIN_ARM64=7954eab1e2803d1485f263377be7f359db6d3915312b5d773cd575eb009330b1
AST_GREP_SHA256_DARWIN_X64=af04ed50179e51316a0139b8bb39502a3841d6c8e9fd9a4bac40987a8c7c3acd
AST_GREP_SHA256_WINDOWS_X64=1f27ff60ee033bdfe5d7ea781a869e410b2d882d6c84a6afea8280fc4bbf0716
AST_GREP_SOURCE_SHA256=2a40a15fe439f24e24a88d2dd0bd3433a47bbd5032d43f6a4aa2522e397e8def
# Qualor's own security rules (plan 6B-1, config.md §6): the qualor-rules pack, a separate,
# source-available repository (PolyForm Shield 1.0.0, not MIT), installed into
# $QUALOR_TOOLS/rules/qualor by install-qualor-rules.sh, which reads these pins (tools/ci.test.ts
# checks them here). The pack is published: the installer downloads it from QUALOR_RULES_URL, the
# release of the qualor-rules repository, unless tools/analyzers/qualor-rules/ (git-ignored) holds
# qualor-rules-$QUALOR_RULES_VERSION.tar.gz; release builds and the real-tool tests require it.
# A bump re-runs the fixtures (fixtures/qualor-security) and the real-tool tests in the toolbox.
QUALOR_RULES_VERSION=2026.12.1
QUALOR_RULES_SHA256=0ea7145d3ea5de7d9e614a972342ea4fec45c413fed99aded2c75c2f186664cd
QUALOR_RULES_URL=https://github.com/qualor-dev/qualor-rules/releases/download/v$QUALOR_RULES_VERSION/qualor-rules-$QUALOR_RULES_VERSION.tar.gz
# SwiftLint (plan 8F), the Swift linter of the `swiftlint` engine. The release zip holds a
# dynamically linked `swiftlint` (it needs the Swift runtime and glibc 2.38, neither in bookworm)
# and `swiftlint-static`, a fully static build (Swift 6.3.2 static Linux SDK, musl) that cannot
# load SourceKit; only the static one is installed, as $PREFIX/bin/swiftlint. SWIFTLINT_VERSION
# must equal SWIFTLINT_VERSION in packages/shared/src/rules/swiftlint.ts (tools/ci.test.ts
# checks); a bump regenerates packages/shared/rules/swiftlint-rules.json
# (tools/analyzers/swiftlint-rules.mjs) and re-checks deploy/scanner/licenses/SWIFTLINT-*.
SWIFTLINT_VERSION=0.65.1
SWIFTLINT_SHA256_X64=caeed6f4a679c35539ffaf124f6c4ab4a8416917f7d8796279dc52b74026059d
SWIFTLINT_SHA256_ARM64=9ffa52f478e6d8eb485d37d14715ffac90abc81c58f3370d598bf75be05605f8
# PHPStan (plan 9A), the PHP analyzer: the release phar, run by the image's php8.2-cli (Debian).
# PHPSTAN_VERSION must equal PHPSTAN_VERSION in packages/shared/src/rules/phpstan.ts
# (tools/ci.test.ts checks). A bump also sets PHPSTAN_IDENTIFIERS_SHA256 (the sha256 of that tag's
# website/src/errorsIdentifiers.json; only tools/analyzers/phpstan-identifiers.mjs reads it) and
# regenerates packages/shared/rules/phpstan-identifiers.json, tools/analyzers/phpstan-licence-pins.json
# and deploy/scanner/licenses/PHPSTAN-DEPENDENCIES.txt (tools/analyzers/phpstan-licences.mjs).
# Only the phar is installed, alone in its directory: PHPStan would load a native extension
# placed next to it, and Qualor ships none.
PHPSTAN_VERSION=2.2.16
PHPSTAN_SHA256=1a2fb5460c142502d3cd06272529c18b19fda004ada974bd2581cb9fd6c0a53b
PHPSTAN_IDENTIFIERS_SHA256=8d1877cd4a6ad738064032f2e61d628a7efa8198e307bd6cf96c54d1e734d824
# Qualor's sonarjs pass (tools/analyzers/sonarjs, plan 8A/8B), which this script does not install:
# the qualor/scanner and tools/analyzers Dockerfiles run `npm ci` from its package-lock.json and
# read these pins. SONARJS_VERSION must equal that package.json's eslint-plugin-sonarjs (the last
# LGPL-3.0 release; never a later one). SONARJS_COMMIT is that release's npm gitHead in
# SonarSource/SonarJS; its source archive, checked against SONARJS_SOURCE_SHA256, holds the RSPEC
# metadata that categories.mjs turns into categories.json at image build.
# Regenerate tools/analyzers/sonarjs/package-lock.json with npm >= 11: npm 10 wrote a lockfile
# that failed its own `npm ci` with the earlier `minimatch@10.0.1` override.
SONARJS_VERSION=2.0.4
SONARJS_COMMIT=273825f98b35b29b409fbf4f89efce075c651d96
SONARJS_SOURCE_SHA256=17af65bcc0c8b631da9f135afb0a9ef1da82eb31049e9ce7d90dc40e04e83dc1

PREFIX="${QUALOR_TOOLS:-/opt/qualor}"
GH=https://github.com
case "$(uname -m)" in
  x86_64 | amd64) OG_ARCH=x86; OG_SHA=$OPENGREP_SHA256_X64; GL_ARCH=x64; GL_SHA=$GITLEAKS_SHA256_X64; TV_ARCH=64bit; TV_SHA=$TRIVY_SHA256_X64; RF_ARCH=x86_64; RF_SHA=$RUFF_SHA256_X64; SL_ARCH=amd64; SL_SHA=$SWIFTLINT_SHA256_X64; AG_ARCH=x86_64; AG_SHA=$AST_GREP_SHA256_X64 ;;
  aarch64 | arm64) OG_ARCH=aarch64; OG_SHA=$OPENGREP_SHA256_ARM64; GL_ARCH=arm64; GL_SHA=$GITLEAKS_SHA256_ARM64; TV_ARCH=ARM64; TV_SHA=$TRIVY_SHA256_ARM64; RF_ARCH=aarch64; RF_SHA=$RUFF_SHA256_ARM64; SL_ARCH=arm64; SL_SHA=$SWIFTLINT_SHA256_ARM64; AG_ARCH=aarch64; AG_SHA=$AST_GREP_SHA256_ARM64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$PREFIX/bin" "$PREFIX/lib"

get() { # url file
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 7 --retry-connrefused --retry-all-errors -o "$TMP/$2" "$1"
}
fetch() { # url sha256 file [other urls of the same file]...
  # --retry-all-errors: downloads have answered a 404 that went away, in CI (2026-11-19), and
  # Maven Central's CDN (repo1.maven.org and repo.maven.apache.org alike) kept answering 404 to
  # some runners: further arguments name other hosts of the same file, tried in turn. The SHA-256
  # is checked whichever host answered; a file gone from every host fails, named.
  f_url=$1
  f_sum=$2
  f_file=$3
  shift 3
  until get "$f_url" "$f_file"; do
    [ $# -gt 0 ] || { echo "download failed: $f_url" >&2; exit 1; }
    echo "download failed: $f_url; trying $1" >&2
    f_url=$1
    shift
  done
  echo "$f_sum  $TMP/$f_file" | sha256sum -c - >/dev/null || { echo "checksum mismatch: $f_url" >&2; exit 1; }
}

CACHE="${QUALOR_DOWNLOAD_CACHE:-}"
from_cache() { # sha256 file: the cached copy into $TMP, when there is one with that checksum
  [ -n "$CACHE" ] && [ -f "$CACHE/$1" ] || return 1
  cp "$CACHE/$1" "$TMP/$2"
  if echo "$1  $TMP/$2" | sha256sum -c - >/dev/null 2>&1; then echo "cached: $2"; return 0; fi
  rm -f "$TMP/$2" "$CACHE/$1"
  return 1
}
to_cache() { # sha256 file: a checked download into the cache
  [ -n "$CACHE" ] || return 0
  mkdir -p "$CACHE"
  cp "$TMP/$2" "$CACHE/$1.part" && mv "$CACHE/$1.part" "$CACHE/$1"
}

fetch "$GH/pmd/pmd/releases/download/pmd_releases/$PMD_VERSION/pmd-dist-$PMD_VERSION-bin.zip" "$PMD_SHA256" pmd.zip
rm -rf "$PREFIX/lib/pmd-bin-$PMD_VERSION"
unzip -q "$TMP/pmd.zip" -d "$PREFIX/lib"
ln -sf "$PREFIX/lib/pmd-bin-$PMD_VERSION/bin/pmd" "$PREFIX/bin/pmd"

fetch "$GH/spotbugs/spotbugs/releases/download/$SPOTBUGS_VERSION/spotbugs-$SPOTBUGS_VERSION.tgz" "$SPOTBUGS_SHA256" spotbugs.tgz
rm -rf "$PREFIX/lib/spotbugs-$SPOTBUGS_VERSION"
tar -xzf "$TMP/spotbugs.tgz" -C "$PREFIX/lib"
chmod +x "$PREFIX/lib/spotbugs-$SPOTBUGS_VERSION/bin/spotbugs"
ln -sf "$PREFIX/lib/spotbugs-$SPOTBUGS_VERSION/bin/spotbugs" "$PREFIX/bin/spotbugs"
fetch "https://repo1.maven.org/maven2/com/h3xstream/findsecbugs/findsecbugs-plugin/$FINDSECBUGS_VERSION/findsecbugs-plugin-$FINDSECBUGS_VERSION.jar" "$FINDSECBUGS_SHA256" findsecbugs.jar "https://repo.maven.apache.org/maven2/com/h3xstream/findsecbugs/findsecbugs-plugin/$FINDSECBUGS_VERSION/findsecbugs-plugin-$FINDSECBUGS_VERSION.jar" "https://maven-central.storage-download.googleapis.com/maven2/com/h3xstream/findsecbugs/findsecbugs-plugin/$FINDSECBUGS_VERSION/findsecbugs-plugin-$FINDSECBUGS_VERSION.jar"
install -m 0644 "$TMP/findsecbugs.jar" "$PREFIX/lib/spotbugs-$SPOTBUGS_VERSION/plugin/findsecbugs-plugin-$FINDSECBUGS_VERSION.jar"

fetch "https://repo1.maven.org/maven2/io/gitlab/arturbosch/detekt/detekt-cli/$DETEKT_VERSION/detekt-cli-$DETEKT_VERSION-all.jar" "$DETEKT_SHA256" detekt.jar "https://repo.maven.apache.org/maven2/io/gitlab/arturbosch/detekt/detekt-cli/$DETEKT_VERSION/detekt-cli-$DETEKT_VERSION-all.jar" "https://maven-central.storage-download.googleapis.com/maven2/io/gitlab/arturbosch/detekt/detekt-cli/$DETEKT_VERSION/detekt-cli-$DETEKT_VERSION-all.jar"
mkdir -p "$PREFIX/lib/detekt"
install -m 0644 "$TMP/detekt.jar" "$PREFIX/lib/detekt/detekt-cli.jar"
fetch "$GH/phpstan/phpstan/releases/download/$PHPSTAN_VERSION/phpstan.phar" "$PHPSTAN_SHA256" phpstan.phar
mkdir -p "$PREFIX/lib/phpstan"
install -m 0644 "$TMP/phpstan.phar" "$PREFIX/lib/phpstan/phpstan.phar"

fetch "$GH/opengrep/opengrep/releases/download/v$OPENGREP_VERSION/opengrep_manylinux_$OG_ARCH" "$OG_SHA" opengrep
install -m 0755 "$TMP/opengrep" "$PREFIX/bin/opengrep"

fetch "$GH/ast-grep/ast-grep/releases/download/$AST_GREP_VERSION/app-$AG_ARCH-unknown-linux-gnu.zip" "$AG_SHA" ast-grep.zip
unzip -q -o "$TMP/ast-grep.zip" ast-grep -d "$TMP"
install -m 0755 "$TMP/ast-grep" "$PREFIX/bin/ast-grep"

fetch "$GH/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_linux_$GL_ARCH.tar.gz" "$GL_SHA" gitleaks.tgz
tar -xzf "$TMP/gitleaks.tgz" -C "$TMP" gitleaks
install -m 0755 "$TMP/gitleaks" "$PREFIX/bin/gitleaks"

fetch "$GH/realm/SwiftLint/releases/download/$SWIFTLINT_VERSION/swiftlint_linux_$SL_ARCH.zip" "$SL_SHA" swiftlint.zip
unzip -q -o "$TMP/swiftlint.zip" swiftlint-static -d "$TMP"
install -m 0755 "$TMP/swiftlint-static" "$PREFIX/bin/swiftlint"

fetch "$GH/astral-sh/ruff/releases/download/$RUFF_VERSION/ruff-$RF_ARCH-unknown-linux-gnu.tar.gz" "$RF_SHA" ruff.tgz
tar -xzf "$TMP/ruff.tgz" -C "$TMP" --strip-components=1 "ruff-$RF_ARCH-unknown-linux-gnu/ruff"
install -m 0755 "$TMP/ruff" "$PREFIX/bin/ruff"

from_cache "$TV_SHA" trivy.tgz || {
  fetch "$GH/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/trivy_${TRIVY_VERSION}_Linux-$TV_ARCH.tar.gz" "$TV_SHA" trivy.tgz
  to_cache "$TV_SHA" trivy.tgz
}
tar -xzf "$TMP/trivy.tgz" -C "$TMP" trivy
install -m 0755 "$TMP/trivy" "$PREFIX/bin/trivy"

# The database is an OCI artifact: an anonymous pull token, then the layer by its digest (the
# registry redirects to its blob storage, https only), checked like every download.
if ! from_cache "${TRIVY_DB_DIGEST#sha256:}" trivy-db.tar.gz; then
  TOKEN="$(curl -fsSL --proto '=https' --tlsv1.2 --retry 7 --retry-connrefused \
    'https://ghcr.io/token?scope=repository:aquasecurity/trivy-db:pull' | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
  [ -n "$TOKEN" ] || { echo "no ghcr.io pull token for aquasecurity/trivy-db" >&2; exit 1; }
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 7 --retry-connrefused -H "Authorization: Bearer $TOKEN" \
    -o "$TMP/trivy-db.tar.gz" "https://ghcr.io/v2/aquasecurity/trivy-db/blobs/$TRIVY_DB_DIGEST" \
    || { echo "the pinned Trivy database $TRIVY_DB_DIGEST is gone from ghcr.io: run pnpm trivy-db:pin" >&2; exit 1; }
fi
echo "${TRIVY_DB_DIGEST#sha256:}  $TMP/trivy-db.tar.gz" | sha256sum -c - >/dev/null || { echo "checksum mismatch: trivy-db $TRIVY_DB_DIGEST" >&2; exit 1; }
to_cache "${TRIVY_DB_DIGEST#sha256:}" trivy-db.tar.gz
rm -rf "$PREFIX/share/trivy"
mkdir -p "$PREFIX/share/trivy/db"
tar -xzf "$TMP/trivy-db.tar.gz" --no-same-owner -C "$PREFIX/share/trivy/db" trivy.db metadata.json
chmod 0644 "$PREFIX/share/trivy/db/trivy.db" "$PREFIX/share/trivy/db/metadata.json"

# The checks bundle is an OCI artifact too: the same token, then its single layer by digest.
if ! from_cache "${TRIVY_CHECKS_DIGEST#sha256:}" trivy-checks.tar.gz; then
  TOKEN="$(curl -fsSL --proto '=https' --tlsv1.2 --retry 7 --retry-connrefused \
    'https://ghcr.io/token?scope=repository:aquasecurity/trivy-checks:pull' | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
  [ -n "$TOKEN" ] || { echo "no ghcr.io pull token for aquasecurity/trivy-checks" >&2; exit 1; }
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 7 --retry-connrefused -H "Authorization: Bearer $TOKEN" \
    -o "$TMP/trivy-checks.tar.gz" "https://ghcr.io/v2/aquasecurity/trivy-checks/blobs/$TRIVY_CHECKS_DIGEST" \
    || { echo "the pinned trivy-checks bundle $TRIVY_CHECKS_DIGEST is gone from ghcr.io" >&2; exit 1; }
fi
echo "${TRIVY_CHECKS_DIGEST#sha256:}  $TMP/trivy-checks.tar.gz" | sha256sum -c - >/dev/null || { echo "checksum mismatch: trivy-checks $TRIVY_CHECKS_DIGEST" >&2; exit 1; }
to_cache "${TRIVY_CHECKS_DIGEST#sha256:}" trivy-checks.tar.gz
rm -rf "$PREFIX/share/trivy-iac"
mkdir -p "$PREFIX/share/trivy-iac/policy/content"
tar -xzf "$TMP/trivy-checks.tar.gz" --no-same-owner -C "$PREFIX/share/trivy-iac/policy/content"
sh "$(dirname "$0")/filter-trivy-checks.sh" "$PREFIX/share/trivy-iac/policy/content"
chmod -R u=rwX,go=rX "$PREFIX/share/trivy-iac"
echo "$TRIVY_CHECKS_VERSION" > "$PREFIX/share/trivy-iac/version"
chmod 0644 "$PREFIX/share/trivy-iac/version"
# Only the current pins stay in the cache.
[ -z "$CACHE" ] || find "$CACHE" -maxdepth 1 -type f ! -name "$TV_SHA" ! -name "${TRIVY_DB_DIGEST#sha256:}" ! -name "${TRIVY_CHECKS_DIGEST#sha256:}" -delete

echo "installed PMD $PMD_VERSION, SpotBugs $SPOTBUGS_VERSION with FindSecBugs $FINDSECBUGS_VERSION, OpenGrep $OPENGREP_VERSION, ast-grep $AST_GREP_VERSION, Gitleaks $GITLEAKS_VERSION, Trivy $TRIVY_VERSION, Ruff $RUFF_VERSION, SwiftLint $SWIFTLINT_VERSION into $PREFIX/bin, detekt $DETEKT_VERSION into $PREFIX/lib/detekt, PHPStan $PHPSTAN_VERSION into $PREFIX/lib/phpstan, the Trivy database of $TRIVY_DB_CREATED into $PREFIX/share/trivy, and the trivy-checks $TRIVY_CHECKS_VERSION bundle into $PREFIX/share/trivy-iac"
