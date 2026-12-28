# Install the server

The server is one container, `qualor/server`: the API, the web UI, the analysis worker and its own
PostgreSQL 18 on a volume. It needs no Elasticsearch, Redis or message broker. Run it with
[Docker Compose](#docker-compose), which needs only `compose.yml` and `.env`, or with the
[Helm chart](#kubernetes-helm). For a managed database or several replicas, use an
[external PostgreSQL](#external-postgresql).

## Requirements

| | Minimum | Notes |
|---|---|---|
| CPU | 1 vCPU | 2 or more for many parallel pipelines |
| Memory | 1.5 GiB for the server with its database | about 4 GiB for reports near the 500 MiB decompressed limit. Vulnerability re-checks run Trivy ([memory](./vulnerability-database.md)). With [AI review](./ai-review.md) on, add up to 512 MiB for each AI review or answer to a reply that runs at once (`QUALOR_REVIEW_WORKER_CONCURRENCY`, 2 by default) |
| Disk | a few GiB for the data volume | reports are kept 7 days; analyses and measures are small. The [vulnerability database](./vulnerability-database.md) needs a cache volume of its own ([how big](./vulnerability-database.md)). PostgreSQL also holds up to two copies of the compressed file, about 131 MiB each |
| Software | Docker with Compose v2 | or Kubernetes 1.29+ with Helm, or any container platform that runs the image with a volume |
| Inbound network | HTTPS from CI runners and users | |
| Outbound network | your GitLab, GitHub or Azure DevOps, and your webhook receivers | for Azure DevOps: `login.microsoftonline.com` with a [service principal](./azure-devops.md#a-service-principal), and on Azure DevOps Services `vssps.dev.azure.com` or `<organization>.vssps.visualstudio.com` for [replies and commands](./azure-devops.md#ai-review-replies-and-commands). If configured: the AI model provider ([AI assistant](./ai-assistant.md)), the SMTP server ([Email](./email.md)), the identity provider ([Single sign-on](./sso-and-scim.md)), the Jira site an organisation admin configured ([Jira](./jira.md)), Slack or Teams ([Slack and Microsoft Teams](./chat-notifications.md)). Unless turned off: `qualor.dev` ([Telemetry](./telemetry.md)) and `hub.docker.com` ([Update check](./telemetry.md#update-check)). While [Vulnerability monitoring](./vulnerability-database.md) is on, which it is by default: `ghcr.io`, `pkg-containers.githubusercontent.com` and `osv-vulnerabilities.storage.googleapis.com`, or your mirror. If an instance admin switches on the [registry check](./new-packages.md#new-packages): `api.deps.dev`. Business and Enterprise (`vuln.priority`), with **Vulnerability monitoring** on: `www.cisa.gov` and `epss.empiricalsecurity.com`, or your mirror's URLs ([Telemetry](./telemetry.md#vulnerability-database)) |

## Images

The images are on Docker Hub, for `linux/amd64`, with the Helm chart next to them.

| Image | What it is | Size |
|---|---|---|
| [`qualor/server`](https://hub.docker.com/r/qualor/server) | API, web UI and worker in one Node process, plus PostgreSQL 18 and Trivy; distroless, user 65532 | ~640 MB |
| [`qualor/scanner`](https://hub.docker.com/r/qualor/scanner) | the `qualor` CLI (its entrypoint), Node.js, a JRE 17, git and the pinned analyzers, with Trivy's database | ~2.7 GB |
| [`qualor/scanner-dotnet`](https://hub.docker.com/r/qualor/scanner-dotnet) | `qualor/scanner` plus the .NET 8 and .NET 10 SDKs and Roslynator, for C# | ~4.4 GB |

**Tags.** Every release is tagged with its full version (`0.20.1`) and its minor version (`0.20`).
The minor tag moves to the newest patch release of that minor. In 0.x there is no `0` tag: a new
minor version may change behaviour, so you move to it on purpose. The examples use `0.20`. Pin the
full version where every pipeline must run exactly the same analyzers. Keep the server and the
scanner on the same release. Never use `latest`.

**Signatures.** Every release, from 0.1.0 on, signs its images, the Helm chart and its files with
cosign. Verify them with the published `cosign.pub`, as
[`SECURITY.md`](../../SECURITY.md#verifying-a-release) shows, and pin what you verified by digest.
The signatures are not recorded in the public Rekor transparency log, so cosign needs
`--insecure-ignore-tlog=true`. Without it, cosign looks for a log entry and fails:

```sh
cosign verify --key https://qualor.dev/cosign.pub --insecure-ignore-tlog=true qualor/server:0.20
```

The source of the copyleft components in each image is published next to it, as
`qualor/server-sources` and `qualor/scanner-sources` with the same tag.

**Air-gapped or rate-limited networks.** Copy the images into your own registry and use those names
everywhere below:

```sh
for image in server scanner scanner-dotnet; do
  docker pull qualor/$image:0.20
  docker tag  qualor/$image:0.20 mirror.acme.internal/qualor/$image:0.20
  docker push mirror.acme.internal/qualor/$image:0.20
done
```

For Compose, set `QUALOR_IMAGE_PREFIX=mirror.acme.internal/qualor` in `.env`.

To build the images from source, see [`deploy/README.md`](../../deploy/README.md).

## Docker Compose

Create a directory for Qualor, for example `/opt/qualor`, with two files in it.

### The compose file

Download [`deploy/server/compose.yml`](../../deploy/server/compose.yml) as `compose.yml`, or save
this copy:

```yaml
name: qualor

services:
  server:
    image: ${QUALOR_IMAGE_PREFIX:-qualor}/server:${QUALOR_VERSION:?set QUALOR_VERSION in .env}
    restart: unless-stopped
    environment:
      # Empty: the server runs its own PostgreSQL on the volume below.
      DATABASE_URL: ${DATABASE_URL:-}
      QUALOR_SECRET_KEY: ${QUALOR_SECRET_KEY:?set QUALOR_SECRET_KEY in .env}
      QUALOR_BOOTSTRAP_ADMIN_USERNAME: ${QUALOR_BOOTSTRAP_ADMIN_USERNAME:-admin}
      QUALOR_BOOTSTRAP_ADMIN_PASSWORD: ${QUALOR_BOOTSTRAP_ADMIN_PASSWORD:?set QUALOR_BOOTSTRAP_ADMIN_PASSWORD in .env}
      QUALOR_PUBLIC_URL: ${QUALOR_PUBLIC_URL:-}
      QUALOR_TRUST_PROXY: ${QUALOR_TRUST_PROXY:-}
      QUALOR_SCM_INTERNAL_HOSTS: ${QUALOR_SCM_INTERNAL_HOSTS:-}
      QUALOR_LLM_INTERNAL_HOSTS: ${QUALOR_LLM_INTERNAL_HOSTS:-}
      QUALOR_SSO_INTERNAL_HOSTS: ${QUALOR_SSO_INTERNAL_HOSTS:-}
      QUALOR_JIRA_INTERNAL_HOSTS: ${QUALOR_JIRA_INTERNAL_HOSTS:-}
      QUALOR_FORCE_PASSWORD_SIGN_IN: ${QUALOR_FORCE_PASSWORD_SIGN_IN:-}
      # Email (email.md), if you send it: the SMTP server and the sender.
      # QUALOR_SMTP_URL: ${QUALOR_SMTP_URL}
      # QUALOR_SMTP_FROM: ${QUALOR_SMTP_FROM}
      QUALOR_WORKER_CONCURRENCY: ${QUALOR_WORKER_CONCURRENCY:-1}
      QUALOR_LOG_LEVEL: ${QUALOR_LOG_LEVEL:-info}
    volumes:
      - data:/var/lib/qualor
      - vulndb-cache:/var/cache/qualor/vulndb # the vulnerability database copy
    ports:
      - '${QUALOR_BIND_ADDRESS:-127.0.0.1}:${QUALOR_PORT:-8080}:8080'
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ['no-new-privileges:true']
    stop_grace_period: 60s # time for the database to shut down cleanly
    healthcheck:
      test:
        - CMD
        - /usr/local/bin/node
        - -e
        - "fetch('http://127.0.0.1:8080/readyz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
      interval: 10s
      timeout: 5s
      start_period: 60s
      retries: 3

volumes:
  data:
  vulndb-cache:
```

### The settings file

Create `.env` with generated secrets, readable only by you:

```sh
cd /opt/qualor
umask 077
cat > .env <<EOF
QUALOR_VERSION=0.20
QUALOR_SECRET_KEY=$(openssl rand -hex 32)
QUALOR_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 16)
# The address users and CI open Qualor at (links in MR/PR comments, the GitHub webhook URL):
QUALOR_PUBLIC_URL=https://qualor.example.com
# A TLS reverse proxy on this host (see below):
QUALOR_TRUST_PROXY=1
# Self-managed GitLab / GitHub Enterprise / Azure DevOps Server on an internal network, if any:
# QUALOR_SCM_INTERNAL_HOSTS=gitlab.corp.example.com
# A local model for the AI assistant (see ai-assistant.md), if any:
# QUALOR_LLM_INTERNAL_HOSTS=ollama:11434
# An identity provider for single sign-on on an internal network (see sso-and-scim.md), if any:
# QUALOR_SSO_INTERNAL_HOSTS=keycloak.corp.example.com:8443
# A Jira Data Center on an internal network (see jira.md), if any:
# QUALOR_JIRA_INTERNAL_HOSTS=jira.corp.example.com
# An SMTP server for email (see email.md), if any:
# QUALOR_SMTP_URL=smtp://qualor%40example.com:<password>@smtp.example.com:587
# QUALOR_SMTP_FROM=Qualor <qualor@example.com>
EOF
grep BOOTSTRAP .env     # the first admin password; you change it at the first sign-in
```

### Start

```sh
docker compose up -d
docker compose ps       # wait until "server" is healthy (15–30 s)
```

- **Secrets.** `QUALOR_SECRET_KEY` (at least 32 characters) and `QUALOR_BOOTSTRAP_ADMIN_PASSWORD`
  (at least 12) are required. Compose refuses to start without them.
- **Database.** Without `DATABASE_URL`, the server runs the PostgreSQL 18 of its image on the volume
  at `/var/lib/qualor`. It listens only on a Unix socket inside the container and stops cleanly
  with the server. **One server per volume:** a second container on the same volume refuses to
  start. After a crash, such as the container killed for memory, the server removes the lock files
  PostgreSQL left and starts.
- **First sign-in.** The first start creates the `default` organisation and the instance admin
  `admin` (`QUALOR_BOOTSTRAP_ADMIN_USERNAME`). Sign in with the bootstrap password, then change it:
  open the menu under your name at the top right and choose **Change password**. Once a user
  exists, the bootstrap password is no longer used.
- **Network.** The server publishes `127.0.0.1:8080` only (`QUALOR_BIND_ADDRESS`, `QUALOR_PORT`).
  For other machines, put a [reverse proxy with TLS](#reverse-proxy-and-tls) in front.
- **Migrations** run at every start, under a lock, before the server listens. `/readyz` answers 503
  until they are applied.
- **Hardening.** The container runs as non-root, with a read-only root filesystem, no capabilities
  and `no-new-privileges`.

Add any other [server setting](#server-settings) to the `environment` of the `server` service, for
example `QUALOR_UPLOAD_MAX_COMPRESSED_BYTES: '104857600'`.

## Kubernetes (Helm)

The Helm chart `qualor` runs the same `qualor/server` image, and its version is the server's
version. It needs Kubernetes 1.29 or later and a default StorageClass for its volume.

Create the namespace and the secrets:

```sh
kubectl create namespace qualor
kubectl -n qualor create secret generic qualor-secrets \
  --from-literal=QUALOR_SECRET_KEY="$(openssl rand -hex 32)" \
  --from-literal=QUALOR_BOOTSTRAP_ADMIN_PASSWORD="$(openssl rand -hex 16)"
```

Write `values.yaml`:

```yaml
secrets:
  existingSecret: qualor-secrets
config:
  publicUrl: https://qualor.example.com
  trustProxy: '1'
ingress:
  enabled: true
  className: nginx
  host: qualor.example.com
  tls:
    secretName: qualor-tls # a certificate Secret, for example from cert-manager
```

Install, wait, and read the first admin password:

```sh
helm install qualor oci://registry-1.docker.io/qualor/qualor --version 0.20.1 -n qualor -f values.yaml
kubectl -n qualor rollout status statefulset/qualor
kubectl -n qualor get secret qualor-secrets -o jsonpath='{.data.QUALOR_BOOTSTRAP_ADMIN_PASSWORD}' | base64 -d
```

### Database

| `database.mode` | What runs | Replicas |
|---|---|---|
| `embedded` (default) | the server with its own PostgreSQL 18 on a 10 GiB volume (`persistence.size`) | 1. The chart refuses more |
| `external` | the server only. `DATABASE_URL` comes from the Secret `database.external.existingSecret` (key `DATABASE_URL`) | `replicaCount` |
| `bundled` | the server and a PostgreSQL 18 StatefulSet in the release, with its password from `database.bundled.existingSecret` (key `POSTGRES_PASSWORD`, hex) | `replicaCount` |

For a managed database (RDS, Cloud SQL, Azure Database), use `external`:

```sh
kubectl -n qualor create secret generic qualor-database \
  --from-literal=DATABASE_URL='postgres://qualor:<password>@db.example.com:5432/qualor?sslmode=require'
```

```yaml
database:
  mode: external
  external:
    existingSecret: qualor-database
replicaCount: 2
```

If a private CA signed the database's certificate, put the CA certificate in a Secret and name it
in `caSecret`. The chart mounts it read-only and sets `NODE_EXTRA_CA_CERTS`, so the server trusts
that CA, for GitLab, GitHub Enterprise, Azure DevOps Server and webhooks too:

```sh
kubectl -n qualor create secret generic qualor-database-ca --from-file=ca.crt=./ca.crt
```

```yaml
database:
  mode: external
  external:
    existingSecret: qualor-database
    caSecret: qualor-database-ca
```

Uninstalling the release **keeps** the embedded volume, the claim `data-qualor-0`. Delete it
(`kubectl -n qualor delete pvc data-qualor-0`) only when you want the data gone.

In `bundled` mode, PostgreSQL reads its password only when it creates the database. To change the
password, change it in PostgreSQL first, then in the Secret that `database.bundled.existingSecret`
names (here `qualor-postgres`), then restart the servers. If you use `database.bundled.password`
instead, the last two steps are one `helm upgrade` with the new value:

```sh
kubectl -n qualor exec qualor-postgres-0 -- psql -U qualor -d qualor -c "ALTER USER qualor PASSWORD '<new hex password>'"
kubectl -n qualor create secret generic qualor-postgres --from-literal=POSTGRES_PASSWORD='<new hex password>' \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n qualor rollout restart deployment/qualor
```

### Settings

These [server settings](#server-settings) have a value in `config`: `bootstrapAdminUsername`,
`publicUrl`, `trustProxy`, `scmInternalHosts`, `llmInternalHosts`, `ssoInternalHosts`,
`jiraInternalHosts`, `forcePasswordSignIn`, `telemetry`, `workerConcurrency`, `logLevel`, `smtpFrom` and `smtpReplyTo`.
Every other one goes into `extraEnv`:

```yaml
extraEnv:
  - name: QUALOR_UPLOAD_MAX_COMPRESSED_BYTES
    value: '104857600'
```

For [email](./email.md), put the SMTP URL into the Secret as the key `QUALOR_SMTP_URL`, and set the
sender. Then restart the server: the chart does not watch a Secret you own.

```sh
kubectl -n qualor patch secret qualor-secrets --type merge \
  -p '{"stringData":{"QUALOR_SMTP_URL":"smtp://qualor%40example.com:<password>@smtp.example.com:587"}}'
```

```yaml
config:
  smtpFrom: Qualor <qualor@example.com>
```

Without `secrets.existingSecret`, set `secrets.smtpUrl` instead, and the chart's own Secret holds
it.

The chart checks its values against a schema, so a misspelt key fails the install instead of being
ignored. To run exactly the image you verified with `cosign.pub`, pin it by digest with
`image.digest: sha256:…`.

### Security and network

The pods run as non-root, with a read-only root filesystem, no capabilities and no service account
token: they meet the Pod Security Standard `restricted`.

The default ingress annotations are for ingress-nginx: a 50 MB request body, no request buffering
and a 300 s read timeout. Give any other ingress controller or load balancer the same limits. Your
`ingress.annotations` add to these defaults. Set one to `null` to drop it.

The chart adds a second Ingress for the uploads of the vulnerability database page,
`/api/v0/system/vulnerability-db/file` and the paths below it, on the same host. It allows a body of
`vulnerabilityDatabase.uploadBodySize` (`1g`, which matches `QUALOR_VULNDB_UPLOAD_MAX_BYTES`). It
carries your `ingress.annotations` too, under its own body size, buffering and timeout.

The NetworkPolicy is off by default. With it on, the server accepts connections only on its port,
from the sources you list or from anywhere, and a `bundled` PostgreSQL only from the server.
Outgoing connections stay open unless you list `egress` rules. If you do, list your SCM, model,
webhook, SMTP and database hosts there.

```yaml
networkPolicy:
  enabled: true
  ingressFrom:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: ingress-nginx
```

### Backups and restore on Kubernetes

Back up the embedded database while it runs:

```sh
kubectl -n qualor exec qualor-0 -- /opt/postgresql/bin/pg_dump -h /var/lib/qualor/run -U qualor -Fc qualor \
  > qualor-$(date +%F).dump
```

Restore with the server stopped, in a one-off pod on the same volume:

```sh
kubectl -n qualor scale statefulset/qualor --replicas=0
kubectl -n qualor run qualor-restore --rm -i --restart=Never --image=qualor/server:0.20.1 \
  --overrides='{"spec":{"automountServiceAccountToken":false,"enableServiceLinks":false,"securityContext":{"runAsNonRoot":true,"runAsUser":65532,"runAsGroup":65532,"fsGroup":65532,"fsGroupChangePolicy":"OnRootMismatch","seccompProfile":{"type":"RuntimeDefault"}},"volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"data-qualor-0"}},{"name":"tmp","emptyDir":{"sizeLimit":"64Mi"}}],"containers":[{"name":"qualor-restore","image":"qualor/server:0.20.1","imagePullPolicy":"IfNotPresent","args":["restore"],"stdin":true,"stdinOnce":true,"env":[{"name":"QUALOR_SECRET_KEY","valueFrom":{"secretKeyRef":{"name":"qualor-secrets","key":"QUALOR_SECRET_KEY"}}}],"securityContext":{"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]}},"volumeMounts":[{"name":"data","mountPath":"/var/lib/qualor"},{"name":"tmp","mountPath":"/tmp"}]}]}}' \
  < qualor-YYYY-MM-DD.dump
kubectl -n qualor scale statefulset/qualor --replicas=1
```

The pod reads `QUALOR_SECRET_KEY` from the Secret `qualor-secrets`: put your own Secret's name there
if it differs. It has the chart's security settings, so a namespace that enforces `restricted`
admits it. `fsGroupChangePolicy: OnRootMismatch` stops the kubelet from re-owning the data
directory, which would leave it group-writable, and PostgreSQL refuses that.

With `external` or `bundled`, use the database's own tools, as in [Backups](#backups).

## External PostgreSQL

Use your own PostgreSQL 16 or later for a managed database (RDS, Cloud SQL, Azure Database), for
your DBA's backups and monitoring, or for more than one server replica. Qualor is tested with
PostgreSQL 18. Set `DATABASE_URL`, and the server starts no database of its own:

```sh
# in .env
DATABASE_URL=postgres://qualor:<password>@db.example.com:5432/qualor?sslmode=require
```

The user must own the database, or be allowed to create the extensions `citext` and `pg_trgm` in
it. The server's volume then stays empty.

While a scan stores its findings, the server holds up to 1 024 advisory locks for that
project in one transaction. With many scans at once on a database whose
`max_locks_per_transaction` is low (PostgreSQL's default is 64), raise it.

To run PostgreSQL next to the server with Compose, add it as a second service:

```yaml
services:
  server:
    # ... as above, plus:
    environment:
      DATABASE_URL: postgres://qualor:${POSTGRES_PASSWORD}@postgres:5432/qualor
    depends_on:
      postgres: { condition: service_healthy }

  postgres:
    image: postgres:18-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: qualor
      POSTGRES_DB: qualor
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD in .env}
    volumes:
      - pgdata:/var/lib/postgresql # PostgreSQL 18 images keep their data below this path
    healthcheck:
      test: ['CMD-SHELL', 'pg_isready -U qualor -d qualor']
      interval: 5s
      timeout: 5s
      retries: 20

volumes:
  pgdata:
```

Add `POSTGRES_PASSWORD=$(openssl rand -hex 32)` to `.env`. Use a hex value, because the password
goes into a `postgres://` URL.

## Server settings

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | none | an [external PostgreSQL](#external-postgresql) 16 or later. Unset: the server runs its own |
| `QUALOR_DATA_DIR` | `/var/lib/qualor` | the volume of the server's own PostgreSQL (unused with `DATABASE_URL`) |
| `QUALOR_SECRET_KEY` | required | at least 32 characters. It keys the CSRF tokens and encrypts stored secrets: SCM tokens, GitHub App keys, webhook secrets, the AI provider's API key and the SMTP password. Changing it signs everyone out and makes stored secrets unreadable until they are set again |
| `QUALOR_BOOTSTRAP_ADMIN_USERNAME` / `_PASSWORD` | `admin` / none | the first instance admin, used on the first start only |
| `QUALOR_PUBLIC_URL` | none | the address users open Qualor at. **Set it** once Qualor has a real address. Qualor uses it for the links in MR/PR comments, commit statuses, check runs and [Slack and Teams](./chat-notifications.md) messages, for the GitHub webhook URL, and for the single sign-on and SCIM addresses. With an SMTP server it turns on password reset links and invitations ([Email](./email.md#account-emails)). It also turns on the [MCP server](./mcp.md) at `/mcp` for AI agents, which needs HTTPS in front of the server. [Single sign-on](./sso-and-scim.md) needs it |
| `QUALOR_SCM_INTERNAL_HOSTS` | none | the GitLab, GitHub Enterprise or Azure DevOps Server hosts on your internal network that Qualor may call, comma-separated, each with an optional port (`gitlab.corp:8443`). Without an entry, Qualor calls only hosts that resolve to public addresses |
| `QUALOR_LLM_INTERNAL_HOSTS` | none | the same for the [AI assistant](./ai-assistant.md)'s model provider on your internal network (`ollama:11434`), which may then use plain `http`. A separate list: an SCM host listed above is not allowed for the model, nor the reverse |
| `QUALOR_SSO_INTERNAL_HOSTS` | none | the same for the identity provider of [single sign-on](./sso-and-scim.md) on your internal network (`keycloak.corp:8443`), which may then use plain `http`. A list of its own, like the two above |
| `QUALOR_JIRA_INTERNAL_HOSTS` | none | the same for a Jira Data Center on your internal network ([Jira](./jira.md#connect-jira-data-center-or-server)), which may then use plain `http`. A list of its own, at most 50 entries. Jira Cloud needs a public address |
| `QUALOR_CHAT_TEST_HOSTS` | none | for testing only: extra hosts a Slack or Teams webhook may use, comma-separated, each with an optional port, such as a local stand-in for Slack. Leave it unset in production |
| `QUALOR_FORCE_PASSWORD_SIGN_IN` | `false` | `true` lets every user who has a password sign in with it, whatever the single sign-on setting says. It is the emergency switch for a broken identity provider ([If your identity provider is down](./sso-and-scim.md#if-your-identity-provider-is-down)). It is logged as a warning at every start and recorded in the audit log. Any value but `true`, `false` or empty stops the start. Remove it once single sign-on works again |
| `QUALOR_TRUST_PROXY` | off | the reverse proxy in front: a hop count (`1`) or its IPs/CIDRs. `true` is rejected |
| `QUALOR_LOG_LEVEL` | `info` | `error`, `warn`, `info` or `debug` |
| `QUALOR_SESSION_TTL_HOURS` | `168` | browser session lifetime |
| `QUALOR_DEMO_USER` | none | a user name anyone may sign in as from the sign-in page, read-only and without a password: a [public demo](./users-projects-tokens.md#a-public-read-only-demo). Not the bootstrap admin |
| `QUALOR_TELEMETRY` | `true` | `false`, `0`, `off` or `no` turns off the daily anonymous usage statistics ([Telemetry](./telemetry.md)). Any other value but `true`, `1`, `on`, `yes` or empty stops the start |
| `QUALOR_SMTP_URL` | none | the SMTP server for [email](./email.md): `smtp://user:password@host:587` (STARTTLS), `smtps://…:465` (TLS), or `?security=none` for a relay without TLS. It replaces the server set in **Settings → Email**, which then shows it read-only |
| `QUALOR_SMTP_FROM` | none | the sender of Qualor's email, `Qualor <qualor@example.com>` or an address. Required with `QUALOR_SMTP_URL` |
| `QUALOR_SMTP_REPLY_TO` | none | an address replies go to |
| `QUALOR_UPLOAD_MAX_COMPRESSED_BYTES` | 50 MiB | largest report upload, as sent |
| `QUALOR_UPLOAD_MAX_DECOMPRESSED_BYTES` | 500 MiB | largest report once inflated (500 MiB is also the maximum) |
| `QUALOR_REVIEW_SNAPSHOT_MAX_COMPRESSED_BYTES` | 50 MiB | largest [AI review](./ai-review.md) snapshot upload, as sent |
| `QUALOR_REVIEW_SNAPSHOT_MAX_DECOMPRESSED_BYTES` | 500 MiB | largest snapshot once inflated (500 MiB is also the maximum, 1 MiB the minimum) |
| `QUALOR_MAX_CONCURRENT_UPLOADS` | `4` | uploads read at once, reports and AI review snapshots together. More get 503 with `Retry-After` |
| `QUALOR_REQUEST_TIMEOUT_MS` | `300000` | longest a request may run |
| `QUALOR_WORKER_CONCURRENCY` | `1` | analysis jobs processed at once. Each slot can use several times one report's size in memory |
| `QUALOR_REVIEW_WORKER_CONCURRENCY` | `2` | [AI reviews](./ai-review.md) and answers to replies that run at once, 1 to 8. They have a worker of their own, so a review never delays analyses or the AI assistant's answers. The masking worker of each running review or answer can use up to 512 MiB of heap: plan for that times this number |
| `QUALOR_AI_REVIEW_MAX_MINUTES` | `45` | an [AI review](./ai-review.md)'s time in all, 5 to 240 minutes. Raise it for a slow model. Any other value stops the start |
| `QUALOR_VULNDB_DIR` | `/var/cache/qualor/vulndb` | where the server unpacks the [vulnerability database](./vulnerability-database.md) for Trivy. Mount a writable volume ([size](./vulnerability-database.md)); it holds only a copy, so losing it costs nothing. Use a dedicated directory: Qualor removes only what it created there |
| `QUALOR_TRIVY_PATH` | `/usr/local/bin/trivy` | the Trivy program the server runs for re-checks. The image has it |
| `QUALOR_VULNDB_INTERNAL_HOSTS` | none | the mirror of the [vulnerability database](./vulnerability-database.md) on your internal network that Qualor may call, a list of its own, comma-separated, each with an optional port (`registry.corp:5000`). It lifts the check for private addresses only; the registry must still use HTTPS |
| `QUALOR_VULNDB_UPLOAD_MAX_BYTES` | 1 GiB | the largest `db.tar.gz` or list of malicious packages the vulnerability database page accepts |
| `QUALOR_VULNDB_MAX_DOWNLOADS` | 4 | how many scanners may download the [vulnerability database](./vulnerability-database.md#scanners) at once, 1 to 64. More get `503 DOWNLOADS_BUSY` and use their cached copy or image |
| `NODE_EXTRA_CA_CERTS` | none | a PEM bundle, when your GitLab, GitHub Enterprise, Azure DevOps Server, Jira Data Center, webhook receivers, SMTP server or vulnerability database mirror use a private CA. Mount the file into the container |
| `QUALOR_LICENSE` | none | an [enterprise licence](./enterprise.md) key. Not together with `QUALOR_LICENSE_FILE` |
| `QUALOR_LICENSE_FILE` | none | the path of a file holding the licence key, such as a Docker or Kubernetes secret, read at start: UTF-8, or UTF-16 with a byte-order mark. A file that cannot be read stops the start |

## Reverse proxy and TLS

Qualor does not terminate TLS. Put a reverse proxy on the same host in front of `127.0.0.1:8080`,
and set `QUALOR_TRUST_PROXY=1` in `.env`. Never publish the server on `0.0.0.0` without TLS: tokens
and passwords would cross the network in clear text.

Caddy obtains the certificate itself:

```text
qualor.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

With nginx, put this inside a `server` block that has your certificate:

```nginx
client_max_body_size 50m;          # = QUALOR_UPLOAD_MAX_COMPRESSED_BYTES
proxy_request_buffering off;       # the CLI waits for 100 Continue before it sends a report
location / {
  proxy_pass http://127.0.0.1:8080;
  proxy_set_header Host $host;
  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_read_timeout 300s;
}
location /api/v0/system/vulnerability-db/file {
  client_max_body_size 1g;         # = QUALOR_VULNDB_UPLOAD_MAX_BYTES
  proxy_request_buffering off;
  proxy_pass http://127.0.0.1:8080;
  proxy_set_header Host $host;
  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_read_timeout 300s;
}
```

The same body limit covers [AI review](./ai-review.md) snapshots, whose own limit
(`QUALOR_REVIEW_SNAPSHOT_MAX_COMPRESSED_BYTES`) is also 50 MiB by default. Set the proxy to the
larger of the two limits.

The second `location` is for the uploads of the
[vulnerability database](./vulnerability-database.md#offline) page: the database and the lists of
malicious packages. They have a limit of their own, `QUALOR_VULNDB_UPLOAD_MAX_BYTES`, 1 GiB by
default. Without it, the proxy refuses the file. Under a path prefix, put the prefix in this
`location`, for example `location /qualor/api/v0/system/vulnerability-db/file`. A `location =` from
the guide before 0.22 covers the database only: remove the `=`.

A cloud load balancer works too. Give it the same body size limits and a 300 s timeout, and set
`QUALOR_TRUST_PROXY` to its hop count or address range. A load balancer with one limit for every
path needs 1 GiB.

**Under a path**, such as `QUALOR_PUBLIC_URL=https://example.com/qualor`, the proxy removes
`/qualor` before it passes a request to Qualor. Pass every address that starts with
`/.well-known/oauth-` to Qualor unchanged, or AI agents cannot sign in to the
[MCP server](./mcp.md). They read these documents at the root of the host:
`https://example.com/.well-known/oauth-authorization-server/qualor` and
`https://example.com/.well-known/oauth-protected-resource/qualor/mcp`.

**A private CA.** If CI runners reach Qualor through a certificate from a private CA, set
`QUALOR_CA_FILE` (a path outside the checkout) or `NODE_EXTRA_CA_CERTS` in the job.

## Backups

With the server's own database, back up while it runs. From `/opt/qualor`:

```sh
docker compose exec -T server /opt/postgresql/bin/pg_dump -h /var/lib/qualor/run -U qualor -Fc qualor \
  > /var/backups/qualor/qualor-$(date +%F).dump
```

A dump holds user names, password hashes, token hashes and encrypted secrets: store it like a
secret. Back up `.env` too, **separately** from the dumps, since it holds `QUALOR_SECRET_KEY`.
Without that key, the restored secrets, such as SCM tokens and the AI provider's API key, cannot be
decrypted, and you have to enter them again.

**Restore** with the server stopped. The `restore` command loads the dump into a new database and
replaces the old one only when the whole dump has loaded, so a truncated or wrong file leaves the
data as it was:

```sh
docker compose stop server
docker compose run --rm -T server restore < qualor-YYYY-MM-DD.dump
docker compose up -d
```

With an [external PostgreSQL](#external-postgresql), use its own tools: `pg_dump -Fc`, and
`pg_restore` into an **empty** database while the server is stopped, never over the live one.

## Upgrades

1. Read the release notes.
2. [Back up](#backups) the database.
3. Set the new version in `.env`: `QUALOR_VERSION=0.20.1`, or the minor tag `0.20`, which takes
   patch releases (`0.20.1`, `0.20.2`) without a change here. Then:

   ```sh
   docker compose pull server
   docker compose up -d
   ```

   `/readyz` turns 200 once the migrations are applied. On Kubernetes:

   ```sh
   helm upgrade qualor oci://registry-1.docker.io/qualor/qualor --version 0.20.1 -n qualor -f values.yaml
   ```

   With the embedded database, the pod is replaced, not doubled.

4. Move the scanner in your CI to the same release. Until you do, every scan warns that the scanner
   and the server are different releases. The user menu (your name, top right) shows the server's
   version.

After the upgrade to 0.19, test protection is on: a merge request that switches off tests, adds suppressions or narrows the analysis fails "Qualor way" until a person accepts it ([Test protection](./test-protection.md#when-you-upgrade)).

Migrations only go forward. To roll back, set `QUALOR_VERSION` back to the previous version and
restore the backup you took before the upgrade.

**Migration `0006`** (single sign-on and SCIM) locks the organisation and project membership
tables while it adds a column, a foreign key and an index. With the server's own database, or a few
thousand memberships, that takes a moment. On a large external database it takes longer.
Meanwhile, servers of the previous version wait on nearly every request, since permission checks
read those tables. Run that upgrade at a quiet time.

**Migration `0031`** (SBOM upload) adds two search indexes on the package inventories, for
[Where used](./dependency-vulnerabilities.md#where-used). They take about 25 MB per million
inventory rows. On 2.4 million rows they were built in 3 seconds, and the upgraded server was ready
7 seconds after it started.

The server's own PostgreSQL follows the image within 18.x and needs nothing. A new major version
will come with steps in its release notes: back up with the old release, restore with the new one.

## Health and monitoring

| Endpoint | Meaning |
|---|---|
| `GET /healthz` | the process is alive (no database access) |
| `GET /readyz` | the database is reachable and migrations are applied |
| `GET /api/v0/system/info` (signed in) | version, edition, features and UI extensions |

The Compose health check only reports status. Watch `docker compose ps` or `/readyz` from your
monitoring.

## Retention

A daily housekeeping job deletes old data:

| Data | Kept |
|---|---|
| uploaded reports | 7 days after processing |
| closed issues | 30 days |
| branches and MRs that have no analysis | 30 days |
| webhook deliveries | 30 days |
| branches not analysed for N days | kept, unless **Settings → Cleanup** sets a number of days; a project can override it ([Clean up old branches and merge requests](./users-projects-tokens.md#clean-up-old-branches-and-merge-requests)) |
| merge requests not analysed for N days | kept, unless **Settings → Cleanup** sets a number of days; a project can override it ([Clean up old branches and merge requests](./users-projects-tokens.md#clean-up-old-branches-and-merge-requests)) |
| the email log (**Settings → Email**) | 30 days; a message still waiting after 2 days is given up |
| AI assistant requests and answers | 90 days, an automatic fix suggestion while its issue exists; stored prompts (off by default) 1–90 days, default 7 |
| [AI review](./ai-review.md) snapshots (copies of a merge request's repository) | until a newer analysis of the merge request replaces them, the merge request is merged or closed (within an hour), or AI review stops covering the project; 14 days at most; one the server refused, 1 day ([How long copies live](./ai-review.md#how-long-copies-live)) |
| Qualor's answers to replies and commands in merge requests (who wrote the note, what came of it, the answer, the tokens) | 90 days after they are finished, and with their merge request or project ([What Qualor keeps](./ai-review.md#what-qualor-keeps)) |
| audit log events (enterprise, `audit-log`) | 365 days by default, 30 days to 100 years (**Settings → Audit settings**; [Roles and the audit log](./roles-and-audit.md#retention)) |
| analyses and measures | as long as their branch or merge request: a manual delete takes them, and so does the cleanup when it is on ([Clean up old branches and merge requests](./users-projects-tokens.md#clean-up-old-branches-and-merge-requests)) |

## Trivy's vulnerability database

The server keeps a database of its own for re-checking your tracked branches and versions:
[The vulnerability database](./vulnerability-database.md). Scanners take it from the server by
default ([Scanners](./vulnerability-database.md#scanners)), so a scan is as current as the server.
Each scanner image still carries a snapshot from the day it was built, for scanners that cannot
reach the server's copy; a scan warns with `VULNERABILITY_DB_STALE` once the database it used is
more than 14 days old. Scanners call only the server you configured, so the egress rules below do
not change. With Helm, the volume is an `emptyDir` of
`vulnerabilityDatabase.cacheSizeLimit`; add `ghcr.io`, `pkg-containers.githubusercontent.com` and
`osv-vulnerabilities.storage.googleapis.com` to the `egress` rules. With `vuln.priority`, add
`www.cisa.gov` and `epss.empiricalsecurity.com` too. With the
[registry check](./new-packages.md#new-packages) on, add `api.deps.dev`.
