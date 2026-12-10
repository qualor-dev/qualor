# Users, projects and tokens

Organisations hold projects, people get roles in them, and CI uploads analyses with tokens.

## Organisations

An organisation is a tenant: it owns its projects, quality profiles, quality gates, webhooks and
GitLab, GitHub and Azure DevOps connections. The first start creates the organisation `default`, and
most companies need no other. Organisations, users, projects and lines of code are unlimited in
every edition.

An instance admin creates more in **Settings → Organizations** with **New organization**
(`POST /api/v0/organizations`). The key, 2 to 64 lowercase letters, digits and hyphens, is what the
CLI and the audit log use. The name and key cannot be changed later. You become the new
organisation's Organization admin, and the organisation switcher in the header lists it.

### Delete an organisation

An instance admin deletes an organisation in **Settings → Organizations** with **Delete** on its
row (`DELETE /api/v0/organizations/<id>?confirm=<key>`). The dialog says how many projects go with
it and asks for the organisation's key. A `confirm` that is not the key answers 422.

Deleting cannot be undone. The request answers 202 and a job does the deleting, so the row shows
**Deleting…** for a moment and then disappears. Until then, Delete is off for it.

| Answer | When |
|---|---|
| 202 | the delete is queued |
| 404 | the organisation does not exist |
| 422 | `confirm` is not the organisation's key |
| 409 `LAST_ORGANIZATION` | no other organisation would be left. The last one cannot be deleted |
| 409 `ORGANIZATION_DELETING` | a delete of it is already queued or running |

| Deleted with the organisation | Stays |
|---|---|
| its projects, with their analyses, issues, branches, merge requests, dependencies, SBOMs and tokens | the **audit log**, which records `organization.deleted` with the key, the name and the number of projects |
| its organisation tokens, quality gates, quality profiles, webhooks, members and project roles, compliance reports and AI usage history | issues already created **in Jira**: Qualor only forgets the links |
| its GitLab, GitHub and Azure DevOps connections, Jira connection, licence policy and AI settings | **merge requests and branches on the provider**, with their comments |
| | users: they only lose their role in it |

If the job fails, the organisation stays whole and Delete works again.

## Users and roles

These roles exist in every edition, without a licence:

| Role | Can |
|---|---|
| **Instance admin** | everything, including users and organisations |
| **Organization admin** (`admin`) | manage the organisation: projects, project tokens, organisation tokens, quality profiles, gates, webhooks, SCM connections and each project's mapping to a repository, members and roles on single projects; with the Enterprise plan, create and delete compliance reports of the organisation and of its projects (`org.compliance.manage`) |
| **Project admin** (`project_admin`) | what a Maintainer can, and also change project settings (except the repository mapping), manage project tokens, delete branches and merge requests, run the SonarQube status import, and, with the Enterprise plan, create compliance reports of the project (`project.compliance.create`) |
| **Maintainer** (`member`) | read the projects, upload analyses, triage issues (change a status, override a severity) and use the AI assistant |
| **Viewer** (`viewer`) | read the projects: code, issues, quality gate, quality profile and AI answers |

A role in an organisation applies to all its projects. An Organization admin can also give someone
Project admin, Maintainer or Viewer on a **single project**, in **Project → Access**. A project role
only adds to the organisation role. The full permission table is in
[Roles and the audit log](./roles-and-audit.md).

Instance admins manage users in **Settings → Users**: create or invite users, reset passwords,
deactivate users, and make or remove instance admins.

- Passwords have at least 12 characters, and sign-in is rate-limited.
- **Edit** on a user's row changes the username and the display name (`PATCH /api/v0/users/<id>`,
  instance admins only). See [Rename a user](#rename-a-user).
- A user created with an initial password, and a user whose password was reset, must choose a new
  password at their next password sign-in. A single sign-on sign-in does not ask.
- **Reset password** on a user's row ends that user's sessions and revokes their personal tokens.
  CI jobs that use one of those tokens need a new one.
- An instance admin needs an email address to get Qualor's [alerts by email](./email.md), and
  everyone needs one to get [project notifications](./email.md#project-notifications). An instance
  admin sets it in **Settings → Users**.

Organization admins manage membership and roles in **Settings → Members**: add someone by name,
change their role, or remove them. An organisation always keeps at least one Organization admin:
demoting or removing the last one answers 409 `LAST_ADMIN`, so make someone else Organization admin
first. The same screen calls the API:

```sh
# role: "admin", "project_admin", "member" or "viewer"
curl -fsS -X PUT -H "Authorization: Bearer $QUALOR_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"role":"member"}' "$QUALOR_URL/api/v0/organizations/<org id>/members/<user id>"
```

Roles on a single project use `/api/v0/projects/<project id>/members/<user id>` the same way
([Managing members](./roles-and-audit.md#managing-members)).

### Rename a user

Only an instance admin renames a user, with **Edit** on the row in **Settings → Users**
(`PATCH /api/v0/users/<id>` with `username`). The name is 1 to 64 letters, digits, dots,
underscores and hyphens. The user keeps their password, roles, tokens and sessions, and signs in
with the new name from then on.

- **Taken names.** A name another user has, in any letter case, answers 409 `USERNAME_TAKEN`.
  Changing only the case (`bob` to `Bob`) is allowed.
- **Old audit entries keep the old name.** The audit log, compliance reports and sent email name
  the person as they were then. The rename itself is recorded as `user.updated`, with the old and
  new name.
- **Single sign-on and SCIM keep working.** Linked accounts and SCIM records belong to the account,
  not to its name, and a SCIM sync never changes the username: it stays as renamed. For a SCIM
  user, the identity provider keeps setting the display name and email at each sync, so a display
  name changed in Qualor can be overwritten.
- **The demo account.** While `QUALOR_DEMO_USER` is set, the demo user cannot be renamed, and no
  one can be renamed to its name: both answer 409 `DEMO_USER`. Change the setting first.

### Forgotten passwords and invitations

Both need Qualor to send email ([Email](./email.md#account-emails)) and `QUALOR_PUBLIC_URL` to be
set. Without them, an instance admin resets a forgotten password in **Settings → Users**.

**Forgot password?** on the sign-in page sends a one-time link to the account's email address,
valid for 60 minutes. The page answers the same whether or not an account matches.

- Only people who sign in with a password get a link: not single sign-on accounts without one, not
  the [demo account](#a-public-read-only-demo), and, while password sign-in is limited to
  break-glass admins, only those admins.
- The new password signs out every session of the account. Personal tokens keep working.
- Each IP address may ask 5 times a minute, and each name or email typed gets at most 3 requests in
  15 minutes.

**Invitations.** In **Settings → Users → New user**, choose **Send an invitation email** instead of
setting an initial password. The user needs an email address, and chooses a password through the
link, which works for 7 days.

- The list shows **Invited · expires …** or **Invitation expired**, with **Resend invitation** (the
  earlier link stops working) and **Revoke invitation**.
- **Resend invitation** is refused for a user who already has a password or a single sign-on
  identity.
- Setting a password for the user, changing their email address or deactivating them ends the
  invitation and any reset link. So does linking the account to single sign-on.

### A public, read-only demo

To let anyone look around a server without an account:

1. Create a user, for example `guest`, with a long password nobody needs to know.
2. Sign in as that user once and choose a new password. Do it before step 4: the demo stays off
   while the user must change its password, and the demo user cannot change it.
3. Give it the **Viewer** role in the organisations it may show.
4. Set `QUALOR_DEMO_USER=guest` ([Server settings](./install-server.md#server-settings)).

The sign-in page then shows **Explore the demo**, which signs the visitor in as that user without a
password. The visitor sees everything a Viewer of those organisations sees: the projects' code,
issues and AI answers already given. Give the demo user only organisations whose code may be
public.

- **Read-only, whatever happens.** The server refuses every change made as the demo user with 403
  `DEMO_READ_ONLY`, even if someone later gives it a higher role or signs in with its password: no
  triage, no AI requests, no tokens, no password change. Signing out still works.
- **Shown only while it is safe.** The button appears, and `POST /api/v0/auth/demo` works, only
  while the user exists, is active, is not an instance admin, needs no password change, and holds
  no role above Viewer anywhere, single projects included. Otherwise the button is gone and the
  call answers 404 `DEMO_UNAVAILABLE`.
- **Short sessions.** A demo session lasts at most 24 hours, or less if `QUALOR_SESSION_TTL_HOURS`
  is shorter. The demo user's expired sessions are removed at each new demo sign-in. Demo sign-ins
  are rate-limited per address like password sign-ins, and recorded in the audit log with the
  method `demo`.

### Single sign-on users

With an enterprise licence that lists `sso`, people can also sign in through your identity provider
([Single sign-on and SCIM](./sso-and-scim.md)). Their account is created at their first sign-in, or
by SCIM, which needs the Enterprise plan. Such an account has **no password**: it signs in only
through single sign-on.

**Settings → Users** shows how each user signs in:

| Badge | Meaning |
|---|---|
| **No password** | the user cannot sign in with a password. The **No password** filter lists only these users (`GET /api/v0/users?signIn=no-password`) |
| **SSO** | the account is linked to an identity provider |
| **SCIM** | the identity provider provisions the account, and may overwrite changes made to it in Qualor |

In `GET /api/v0/users`, each user carries `hasPassword` and `sso` (`identities`, the number of
linked accounts, and `scim`).

**After the `sso` licence lapses**, users without a password cannot sign in. Give one a password
with **Reset password** on their row in **Settings → Users**, and they choose their own at their
next sign-in. The same works for a user whose only linked connection was deleted. Only an instance
admin can do this, because changing your own password needs the current one.
**Settings → Sign-in** sets who else may use a password.

Single sign-on group mappings can manage memberships too. **Settings → Members** marks such a
membership "From SSO group sync: _connection_", and `GET …/members` gives it a `managedBy` with the
connection's id and name (`null` for a membership made by hand). Changing its role by hand turns it
into a manual membership. Removing it works, but the next sync adds it back while the person's
group still maps to it.

## Projects

A project is one analysed codebase, usually one repository. A monorepo can hold several projects,
each with its own key and its own `sources.include`.

- **Create one** in **Projects → New project**, with a key and a name. To create many at once from
  a GitHub, GitLab or Azure DevOps connection, use **Add repositories**
  ([Quick start](./quick-start.md#fastest-path-add-repositories)). The first `qualor scan` or
  `qualor upload-sbom` also creates a missing project when it uses an organisation token with
  **Create projects** and **Upload analyses**, or an Organization admin's personal token with both
  scopes.
- **The key** is what the scanner reports. It defaults to the CI project path (`CI_PROJECT_PATH`,
  `GITHUB_REPOSITORY`, or in Azure Pipelines `<project>/<repository>`, with characters a key cannot
  hold replaced by `-`). Set it with `project.key` in `qualor.yml`, `QUALOR_PROJECT_KEY` or
  `--project-key`. Keys are unique on the instance and may contain letters, digits, `.`, `_`, `-`,
  `/` and `:`.
- **The main branch** is `main` by default. Every other branch and every merge request is compared
  with it.
- **View and search across organisations.** When you can see more than one organisation (including
  as an Instance admin), **Projects** shows **This organization** and **All organizations**
  (`?scope=all`). Searching by key or name searches across every project you can read in that
  scope (`GET /api/v0/projects?q=…` without `organizationId`).

### Project settings

A project's **Settings** tab has these panels, and shows each person only the ones they may use:

| Panel | What it does | Who sees it |
|---|---|---|
| **New code** | how new code is defined on the main branch ([Quality gates](./quality-gates.md#new-code)) | Project admin, Organization admin |
| **Quality gate and profiles** | the project's **Quality gate** (without a choice the organisation's default applies) and the **Quality profile per language** | Project admin, Organization admin |
| **Main branch** | the name of the main branch. Analyses of the previous main branch stay on that branch, and new code on the new one starts from its own analyses. The previous main branch then follows the cleanup like any branch: add it to the keep patterns to keep its history | Project admin, Organization admin |
| **Cleanup** | when Qualor deletes branches and merge requests that nobody analyses any more ([below](#clean-up-old-branches-and-merge-requests)) | everyone who reads the project; only Project admin and Organization admin change it |
| **Analysis tokens** | create and revoke the project's analysis tokens ([below](#project-analysis-tokens)) | Project admin, Organization admin |
| **Webhooks** | webhooks that fire for this project only ([Webhooks](./webhooks-and-api.md#webhooks)) | Organization admin |
| **Danger zone** | **Delete project** | Organization admin |

**Delete project** removes the project's branches and merge requests, analyses, issues and their
history, analysis tokens and project webhooks. It cannot be undone, so it asks you to type the
project key first. The API call is `DELETE /api/v0/projects/<id>?confirm=<key>`.

The same settings are available through `PATCH /api/v0/projects/<id>`, with a personal token that
has the **Admin** scope. The project id is in the project's URL.

```sh
curl -fsS -X PATCH -H "Authorization: Bearer $QUALOR_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"mainBranchName":"master","newCodeDefinition":{"type":"days","value":30}}' \
  "$QUALOR_URL/api/v0/projects/<project id>"
```

| Field | Meaning |
|---|---|
| `name` | display name |
| `mainBranchName` | the default branch |
| `newCodeDefinition` | how new code is defined on the main branch; see [Quality gates](./quality-gates.md#new-code) |
| `qualityGateId` | a gate for this project, or `null` for the organisation's default gate |
| `scmConnectionId`, `scmProjectRef` | the repository mapping (GitLab, GitHub or Azure DevOps). **Settings → Repositories** also sets it. Only an org admin can change it (403 `FORBIDDEN` otherwise, even for a Project admin) |

To assign a quality profile to one project, send `{"profileId": "..."}` to
`PUT /api/v0/projects/<id>/quality-profiles/<language>`. Send `null` to return that language to the
organisation's default profile.

### Clean up old branches and merge requests

Qualor can delete branches and merge requests that have had no analysis for a number of days. It is
off by default, so the branch list keeps growing until you turn it on.

| Where | Who | What it sets |
|---|---|---|
| **Settings → Cleanup** | instance admin | the server default: **Branches not analysed for** and **Merge requests not analysed for**, each off, 30, 60, 90, 180 or 365 days |
| **Project → Settings → Cleanup** | Project admin, Organization admin | per project, for branches and merge requests separately: the server default, off, or a number of days |

A project also has **Also keep branches matching**: up to 20 patterns, written like the branch
patterns of [vulnerability monitoring](./releases.md#the-settings-panel). Keep patterns never apply
to merge requests.

Qualor never deletes:

- the main branch,
- a branch that matches the project's vulnerability-monitoring branch patterns, even while
  monitoring is off,
- a branch that matches its keep patterns,
- a branch a project version takes its inventory from,
- a branch with an issue linked to a Jira issue or an Azure Boards work item,
- a merge request while its AI review, or Qualor's answer to a note on it, waits or runs.

A branch that merge requests target but that is no longer analysed itself, such as `release/1.x`,
is deleted like any inactive branch. Add it to the keep patterns.

The daily housekeeping job does the deleting ([Retention](./install-server.md#retention)). It
skips a project while an analysis of it waits or runs, and tries it again at the end of the run
or the next day. A merge request counts as inactive by its last analysis only, merged or closed or
not.

A deleted branch or merge request takes its analyses, issues and measures with it. They cannot be
recovered. A new analysis brings it back as a new, empty one: old links show "not found", and
triage (false positives, accepted issues) starts again from the reference branch.

Branches and merge requests that never had an analysis keep their 30-day retention, whatever these
settings say.

Qualor audits the changes to the settings (`project.cleanup_updated`, `cleanup.settings_updated`;
[Roles and the audit log](./roles-and-audit.md#what-is-recorded)). It does not audit the deletions.

The API: `GET/PUT /api/v0/system/cleanup` and `GET/PUT /api/v0/projects/<id>/cleanup`
([Webhooks and API](./webhooks-and-api.md)).

## Tokens

Every token is shown **once**, when it is created, and the server stores only a hash. Tokens look
like `qlr_pat_…` (personal), `qlr_org_…` (organisation) or `qlr_prj_…` (project). Qualor's own
Gitleaks configuration knows the `qlr_` prefix, so a leaked token is reported as a secret.

### Personal tokens

Create one in **Settings → Access tokens → New token**: choose the scopes and, if you like, an
expiry. Only a signed-in browser session can create a personal token, so a token can never create
another one.

| Scope (UI) | API name | Allows |
|---|---|---|
| Read | `read` | read the organisations you belong to |
| Write (triage issues) | `write` | also change issues, profiles and gates, as far as your role allows |
| Admin | `admin` | also everything your role allows administratively (includes **Create projects**) |
| Create projects | `projects:create` | create projects (`POST /api/v0/projects`) and auto-create missing projects (`POST /api/v0/projects/ensure`), when your role is Organization admin or Instance admin |
| Upload analyses | `analysis:write` | upload analyses (what CI needs) |

A token never exceeds its user's role: it has only the rights that both its scopes and the
user's role allow.

### Organization tokens

An organisation token (`qlr_org_…`) belongs to one organisation rather than a user account. It
needs no user or password, keeps working when password sign-in is limited to
[break-glass admins](./sso-and-scim.md#password-sign-in-and-break-glass-admins), and is deleted
with the organisation.

It accepts only `read`, `projects:create` and `analysis:write`. Each scope grants only itself, with
no hierarchy between them. An organisation token cannot carry `write` or `admin`, triage issues,
change settings, create or revoke tokens, call `/api/v0/ee/*` or run `qualor fix` (which needs a
[project analysis token](#project-analysis-tokens)). Requests to user-only, write or admin endpoints
answer 403 `TOKEN_NOT_ALLOWED`, and resources of another organisation answer 404 (lists omit them).

When `qualor scan`, `qualor upload-sbom` or `POST /api/v0/projects/ensure` runs with an
organisation token that has `projects:create`, omitting `--organization` (`QUALOR_ORGANIZATION`,
`project.organization`) or `organizationKey` targets the token's own organisation automatically.
Naming another organisation answers 404.

Organization admins and instance admins manage these tokens in **Settings → Organization tokens**
with **New token**: give it a name, pick its scopes and an **Expires after** period (**30 days**,
**90 days**, **365 days** or **Never**), then press **Done** once you have stored the token.
**Revoke** stops a token at once.

Through the API, create one with a personal token that has the **Admin** scope:

```sh
curl -fsS -X POST -H "Authorization: Bearer $QUALOR_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"ci-org","scopes":["projects:create","analysis:write"],"expiresInDays":90}' \
  "$QUALOR_URL/api/v0/organizations/<org id>/tokens"
# → {"token":"qlr_org_…", ...}   store it as the masked CI variable QUALOR_TOKEN
```

`expiresInDays` is optional (1 to 3 650 days; omit it for no expiry). List and revoke organisation
tokens with `GET` and `DELETE /api/v0/organizations/<org id>/tokens[/<token id>]`.

### Project analysis tokens

A project token works on its one project only. It uploads analyses and downloads that project's SBOM
and VEX ([how](./webhooks-and-api.md#sbom-and-vex-export-business-and-enterprise)). It is also the
only token that can run the fix job (`qualor fix`), which claims fixes and uploads their files. That
makes it the best token for CI. Create one in **Project → Settings → Analysis tokens** with
**New token**: give it a name and, if you like, an **Expires after** period. Press **Done** once you
have stored the token. **Revoke** stops a token at once.

Through the API, create one with a personal token that has the **Admin** scope:

```sh
curl -fsS -X POST -H "Authorization: Bearer $QUALOR_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"gitlab-ci"}' "$QUALOR_URL/api/v0/projects/<project id>/tokens"
# → {"token":"qlr_prj_…", ...}   store it as the masked CI variable QUALOR_TOKEN
```

List and revoke project tokens with `GET` and `DELETE /api/v0/projects/<id>/tokens[/<token id>]`.

### Apps connected through MCP

AI agents such as Claude Code or Cursor use no personal token. They sign in through your browser,
you allow the app on a consent page, and Qualor gives it its own short-lived login that works only
on the [MCP address](./mcp.md). You see these apps in **Settings → Connected apps** and disconnect
them there. An administrator can do the same for any user. They do not appear under **Access
tokens**.

Editor extensions, such as the Qualor extension for VS Code, sign in the same way, but their login
works on the REST API only ([Editor extensions](./mcp.md#editor-extensions)).

### Which token where

| Use | Token |
|---|---|
| CI of one repository (and `qualor fix`) | a project analysis token |
| One CI token for many repositories | an organisation token with **Upload analyses**. Add **Create projects** to create missing projects on the first scan or SBOM upload, and **Read** if the pipeline also reads the API |
| Read-only or project-onboarding scripts | an organisation token with **Read**, **Create projects**, or both |
| Scripts that triage issues, change settings or export reports | a personal token with **Write** or **Admin**, as needed |
| `qualor import sonarqube` | a personal token with **Admin**, of an org admin |
| An AI agent over MCP | no token: the app signs in through the browser ([MCP](./mcp.md)) |
| An editor extension | no token: it signs in through the browser. Where the administrator allows no such app, a personal token (**Read**; **Write** to mark issues) |

Keep `QUALOR_TOKEN` in the CI's secret store: a masked GitLab variable, a GitHub Actions secret or
an Azure Pipelines secret variable. Never put it in `qualor.yml`: the CLI refuses a config file that
has a `token` key.
