# Migrating from Dependency-Track

Existing JSON SBOM upload steps (`DependencyTrack/gh-upload-sbom`, Dependency-Track Maven and
Gradle upload plugins, `curl`, and upload-only `dtrack-audit` runs) work against Qualor once
pointed at `$QUALOR_URL` with a Qualor token, provided the SBOM is CycloneDX 1.2–1.7 JSON or
SPDX 2.2–2.3 JSON and `projectName` is a valid Qualor project key (or `project` is a Qualor
project UUID). Qualor checks the packages for new vulnerabilities and shows where each package is
used. Nothing is imported from Dependency-Track.

## The mapping

| Dependency-Track | Qualor |
|---|---|
| Project | a [project](./users-projects-tokens.md), created beforehand or on first upload with `autoCreate` |
| Project version | a [version](./releases.md) of that project (`projectVersion`, or `--version` with `qualor upload-sbom`, or the SBOM's own version) |
| One project per image | the same: a project of its own for an image ([Precedence](./sbom-upload.md#precedence)) |
| BOM upload (`POST /api/v1/bom`, `PUT /api/v1/bom`) | supported directly (multipart form or JSON + base64); or use `PUT /api/v0/projects/sbom` / `qualor upload-sbom` ([SBOM upload](./sbom-upload.md)) |
| Token poll (`GET /api/v1/bom/token/:uuid`) | returns `{"processing": false}` immediately; Qualor ingests the SBOM synchronously before answering the upload |
| API key (`X-Api-Key`) | a `qlr_org_` [organisation token](./users-projects-tokens.md#organization-tokens) (`analysis:write`, plus `projects:create` for `autoCreate`), a `qlr_prj_` [project token](./users-projects-tokens.md#project-analysis-tokens), or a `qlr_pat_` [personal token](./users-projects-tokens.md#personal-tokens) (`X-Api-Key` is accepted on `/api/v1/bom*` only; `Authorization: Bearer` also works) |
| Component search | the **Packages** page, and `qualor_package_usages` in the [MCP server](./mcp.md) ([Where used](./dependency-vulnerabilities.md#where-used)) |
| Components tab | the **Dependencies** tab |
| Vulnerability audit: analysis state, justification, comment | a [status with a VEX reason](./dependency-vulnerabilities.md#statuses-and-reasons) and a comment |
| Suppressing a finding | the status **Not affected (false positive)** or **Affected, won't fix** |
| VEX and SBOM export | [SBOM and VEX export](./dependency-vulnerabilities.md#export-sbom-and-vex-business-and-enterprise) (Business and Enterprise) |
| Vulnerability notifications | [Alerts](./dependency-vulnerabilities.md#alerts-business-and-enterprise) (Business and Enterprise) |
| The Jira notification publisher | [Jira](./jira.md): a Jira issue for each new vulnerability at or above a severity, with its status. Every edition |

Differences that matter:

- A Qualor project holds many versions. Dependency-Track keeps one project per name and version.
- Qualor can open a merge request that bumps a vulnerable dependency, which Dependency-Track does
  not do ([Fix merge requests](./fix-merge-requests.md)).
- A decision covers a package and a vulnerability id for the whole project, not for one version
  ([One decision, a wide scope](./dependency-vulnerabilities.md#one-decision-a-wide-scope)).
- The server checks packages against its own copy of the Trivy database, and re-checks tracked
  versions when it changes ([The vulnerability database](./vulnerability-database.md)).
- Which versions are tracked follows a rule per project
  ([Which versions are tracked](./releases.md#which-versions-are-tracked)).

## Change a pipeline

### Option 1: Keep your Dependency-Track step (drop-in)

Point your existing upload step to `$QUALOR_URL` and replace the Dependency-Track API key with
a Qualor token: an [organisation token](./users-projects-tokens.md#organization-tokens)
(`qlr_org_…`, `analysis:write` plus `projects:create` for `autoCreate`), a
[project token](./users-projects-tokens.md#project-analysis-tokens) (`qlr_prj_…`) for one
existing project (where both `project` and `projectName` may be omitted), or a
[personal token](./users-projects-tokens.md#personal-tokens) (`qlr_pat_…`, `analysis:write`
plus `projects:create` as an Organization admin with one eligible organisation for `autoCreate`).

`DependencyTrack/gh-upload-sbom` and upload-only `dtrack-audit` runs post multipart form data to
`POST /api/v1/bom`:

```sh
curl -fsS -X POST "$QUALOR_URL/api/v1/bom" \
  -H "X-Api-Key: $QUALOR_TOKEN" \
  -F "projectName=acme/shop" \
  -F "projectVersion=$TAG" \
  -F "autoCreate=true" \
  -F "bom=@sbom.cdx.json"
```

Dependency-Track Maven and Gradle upload plugins send JSON with a base64-encoded `bom` to
`PUT /api/v1/bom`:

```sh
curl -fsS -X PUT "$QUALOR_URL/api/v1/bom" \
  -H "X-Api-Key: $QUALOR_TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"projectName\":\"acme/shop\",\"projectVersion\":\"$TAG\",\"autoCreate\":true,\"bom\":\"$(base64 -w0 sbom.cdx.json)\"}"
```

`projectName` becomes the Qualor project key (`A–Z`, `a–z`, `0–9`, `.`, `_`, `/`, `:`, `-`,
1–255 characters). If a Dependency-Track project name contains spaces or other characters outside
that set, pass the Qualor project's UUID in `project` (which takes precedence over `projectName`)
or change `projectName`.

### Option 2: Switch to `qualor upload-sbom`

Create the project in Qualor (or pass an organisation token or Organization admin's personal token
with both `projects:create` and `analysis:write`), then upload with `qualor upload-sbom`:

```sh
docker run --rm -v "$PWD":/work -w /work \
  -e QUALOR_URL -e QUALOR_TOKEN -e QUALOR_PROJECT_KEY=acme/shop \
  qualor/scanner:0.20 upload-sbom sbom.cdx.json --version "$TAG"
```

[An image SBOM in CI](./sbom-upload.md#an-image-sbom-in-ci) shows the whole step, with Trivy or
Syft.

## What Qualor does not do

| Dependency-Track feature | In Qualor |
|---|---|
| Other Dependency-Track APIs (project listing/creation, findings, policy checks such as `dtrack-audit` polling, metrics, VEX upload) | not offered on `/api/v1/*`. Use the [Qualor REST API](./webhooks-and-api.md#rest-api) or UI |
| `parentName`, `parentVersion`, `parentUUID`, `projectTags`, `isLatest` and `active` | accepted on `/api/v1/bom` and ignored. A rule per project decides which versions are tracked (see above) |
| CycloneDX 1.0 and 1.1 | refused. Export CycloneDX 1.2 or later |
| CycloneDX XML | refused. Export CycloneDX JSON |
| Components without a purl | skipped and counted |
| Component search by CPE or hash, or by a version range such as `< 2.17` | not offered. Search by package name or purl, and an exact version |
| Vulnerability sources and analyzers besides one Trivy database: the NVD, GitHub Advisories, OSV, OSS Index, Snyk | not offered |
| Vulnerabilities and VEX sections of the uploaded BOM | ignored. Qualor finds the vulnerabilities itself |
| An SBOM with several distributions | refused. Split it, one file per image |

Other limits: [SBOM upload](./sbom-upload.md#limits).
