# Vezha Deployment Guide (Docker Swarm / Portainer)

This guide walks you through deploying the full Vezha stack behind Traefik on a Docker Swarm cluster managed by Portainer.

---

## Prerequisites

- Docker Swarm initialized (`docker swarm init`)
- Portainer installed and accessible
- Traefik running as a Swarm service with:
  - Entrypoint `web` on port 80
  - Entrypoint `websecure` on port 443
  - Docker provider with `swarmMode: true`
  - A TLS certificate resolver (Let's Encrypt or embedded)
- An external Docker network for Traefik (default: `traefik-net`)
- DNS records configured (see below)

---

## 1. DNS Records

Create **A records** pointing to your Swarm node IP:

| Subdomain | Example | Purpose |
|-----------|---------|---------|
| `app` | `app.vezha.io` | Frontend + Business API |
| `auth` | `auth.app.vezha.io` | Keycloak identity provider |
| `grpc` | `grpc.app.vezha.io` | Agent enrollment gRPC endpoint |
| `grafana` | `grafana.app.vezha.io` | Grafana observability dashboard |

---

## 2. Create the Traefik Network

If Traefik's external network doesn't exist yet:

```bash
docker network create --driver overlay --attachable traefik-net
```

---

## 3. Create Docker Swarm Configs

In Portainer go to **Configs** and create the following entries.
Use the content from the reference files in `stack/configs/`.

| Config Name | Source File |
|---|---|
| `vezha-realm` | `stack/vezha-realm.json` (or `docker/keycloak/vezha-realm.json`) |
| `prometheus-config` | `stack/configs/prometheus.yml` |
| `loki-config` | `stack/configs/loki.yml` |
| `promtail-config` | `stack/configs/promtail.yml` |
| `grafana-datasources` | `stack/configs/grafana-datasources.yml` |

> **Note on loki-config:** The Loki config uses environment variable placeholders
> (`${S3_ENDPOINT}`, `${S3_ACCESS_KEY}`, etc.). Paste the file as-is.
> Loki expands these at runtime via the `-config.expand-env=true` flag.

---

## 4. Configure Environment Variables

Copy `stack.env` and edit it for your environment. Every value marked
`CHANGE` below **must** be customized before deployment.

### Credentials (CHANGE these)

| Variable | Description |
|---|---|
| `VEZHA_POSTGRES_PASSWORD` | PostgreSQL password for Vezha databases |
| `VEZHA_S3_ACCESS_KEY` | MinIO root user |
| `VEZHA_S3_SECRET_KEY` | MinIO root password |
| `VEZHA_JWT_SECRET` | JWT signing secret (min 32 chars) |
| `VEZHA_KEYCLOAK_ADMIN_PASSWORD` | Keycloak admin console password |
| `VEZHA_KEYCLOAK_DB_PASSWORD` | PostgreSQL password for Keycloak database |
| `VEZHA_SMTP_HOST` | SMTP server hostname |
| `VEZHA_SMTP_PORT` | SMTP server port |
| `VEZHA_SMTP_USER` | SMTP username |
| `VEZHA_SMTP_PASS` | SMTP password |
| `VEZHA_SMTP_FROM` | Sender email address |
| `VEZHA_TELEGRAM_BOT_TOKEN` | Telegram bot token for notifications |
| `VEZHA_GRAFANA_ADMIN_PASSWORD` | Grafana initial admin password |
| `VEZHA_GRAFANA_OIDC_SECRET` | Grafana OIDC client secret (from Keycloak, see step 6) |

### Hostnames (CHANGE these)

| Variable | Description |
|---|---|
| `VEZHA_HOST` | Main app hostname (e.g. `app.vezha.io`) |
| `VEZHA_AUTH_HOST` | Keycloak hostname (e.g. `auth.app.vezha.io`) |
| `VEZHA_GRPC_HOST` | gRPC endpoint hostname (e.g. `grpc.app.vezha.io`) |
| `VEZHA_GRAFANA_HOST` | Grafana hostname (e.g. `grafana.app.vezha.io`) |

### Traefik Integration

| Variable | Default | Description |
|---|---|---|
| `TRAEFIK_ENTRYPOINT` | `websecure` | Traefik HTTPS entrypoint name |
| `TRAEFIK_CERT_RESOLVER` | `embedded` | TLS cert resolver (`letsencrypt` or `embedded`) |
| `TRAEFIK_NETWORK` | `traefik-net` | Name of the external Traefik overlay network |

### Client address behind Traefik: `TRUSTED_PROXY_COUNT` (REQUIRED for the HTTP API)

> **Set this when you deploy a build that contains VEZHA-209, or every user shares one address.**
> The backend no longer believes the client-written part of `X-Forwarded-For`. Its default is to
> use the TCP peer address, and behind Traefik the peer of every request is **Traefik's own
> address**. With the setting missing:
>
> - the **login / register / refresh rate limit is one bucket for everybody** (one user, or one
>   attacker, locks every other user out of signing in for five seconds at a time), and
> - every **audit row** (terminal open/close, integrity and forensic writes, incident
>   acknowledgement) records the proxy's address instead of the user's.
>
> The backend logs `a request carries X-Forwarded-For but TRUSTED_PROXY_COUNT is 0 ...` at WARN
> (at most once every 10 minutes) while it runs like that, and with `PRODUCTION` set it logs
> `PRODUCTION is set and TRUSTED_PROXY_COUNT is 0 (unset) ...` once at start. It does **not**
> refuse to start: it cannot tell whether a proxy is in front, and a refusal would take down
> every deployment that does not set the count (the single-host `docker-compose.yml` publishes
> the backend directly and is right with `0`). Read the start log after a deploy.

| Variable | Default | Description |
|---|---|---|
| `TRUSTED_PROXY_COUNT` | `0` | Number of reverse-proxy hops between the internet and `business-api`. Each hop appends the address it received the request from to `X-Forwarded-For`; the client address is the Nth entry from the **right**. `0` = trust no forwarded header (the TCP peer is the client). Whole number 0-16; anything else stops the start. |

Choosing the value: count the proxies that **append** to `X-Forwarded-For` and sit between the
client and the backend.

| Topology | Value |
|---|---|
| Traefik (this stack) faces the clients directly | `1` |
| A CDN / load balancer in front of Traefik, and Traefik's entrypoint trusts it (`forwardedHeaders.trustedIPs`) | `2` |
| Nothing in front (backend port exposed to clients directly, development) | `0` |
| One more proxy between Traefik and the backend that appends to `X-Forwarded-For` (for example the standalone nginx of `frontend/nginx.conf`, which is not part of `stack.yml`) | add `1` to the row above |

Check it after the deploy: sign in from a known address and read the audit log (or send a request
with a forged `X-Forwarded-For: 6.6.6.6` and confirm the audit row shows your own address, not
`6.6.6.6`).

Wiring (both are **commented out** in the files of this repository, so nothing changes until you
decide):

1. `stack.env`: uncomment `VEZHA_TRUSTED_PROXY_COUNT=1` (set the number for your topology).
2. `stack.yml`, service `business-api`, `environment:`: uncomment the line
   `TRUSTED_PROXY_COUNT: ${VEZHA_TRUSTED_PROXY_COUNT}`. `stack.yml` lists the variables it passes
   one by one, so a value in `stack.env` alone reaches nothing.

The count is a statement about the deployment: with `1` or more the backend takes the last
entry as written by the proxy, so the backend must be reachable **only through** the proxy (the
services of this stack publish no host port; keep it that way). A client that reaches the backend
directly could write that entry itself.

The login / register / refresh limit keys an IPv6 client on its **/64 prefix** (one client holds a
whole /64 and could otherwise take a new address for every request); IPv4 clients are keyed on the
address. The audit log always stores the full address.

The `ingress` gRPC service reads the forwarded header on its own for geo-blocking of agents (unchanged),
and reads `TRUSTED_PROXY_COUNT` for the per-address stream limits below (VEZHA-170). The `enrollment`
service reads `TRUSTED_PROXY_COUNT` for the per-peer limit below (VEZHA-230).

### Agent ingress: hello deadline and per-address stream limits (VEZHA-170)

The `ingress` service no longer holds a stream that says nothing or whose hello was rejected:

- a stream that has not sent its hello within **10 s** is ended with `DEADLINE_EXCEEDED`;
- a stream whose hello was **rejected** gets its `Welcome` with the reason and is closed within **3 s**;
- one client address may have at most **32** streams that are not admitted yet (waiting for the hello,
  being admitted, lingering after a rejection) and at most **512** admitted streams; the excess is
  refused at once with `RESOURCE_EXHAUSTED`. An agent that reconnects while the server still holds its
  old stream replaces that stream and is not counted against the limit. An IPv6 client counts as its /64.

| Variable | Default | Description |
|---|---|---|
| `INGRESS_MAX_UNAUTHENTICATED_STREAMS_PER_PEER` | `32` | Streams of one client address that have not been admitted yet. `0` = no limit. Whole number 0-1000000. |
| `INGRESS_MAX_STREAMS_PER_PEER` | `512` | Admitted streams of one client address (raise it when more than 512 agents share one address, for example behind one NAT). `0` = no limit. |

The two limits need `TRUSTED_PROXY_COUNT` on the `ingress` service (wiring as above: uncomment the line in the `ingress`
`environment:` of `stack.yml`). Without it, behind Traefik, a call that carries `X-Forwarded-For` cannot be told apart from
the others (every client has Traefik's address) and is **not limited per address**: only the 10 s hello deadline and the
3 s linger protect the ingress. The service logs that at start and, at most every 10 minutes, while it happens.
A value that is not a whole number in range stops the service at start.

### Enrolment code lock-out: `ENROLMENT_*` (VEZHA-230)

A join or reconnect code takes 5 guesses and is then locked (VEZHA-165). The lock used to last until an
Admin minted a new code, so anyone who knew a cluster or server id could keep the outstanding code
locked. Two settings of the `enrollment` service take that away; the numbers are **defaults the owner
may change** (the arithmetic is in `rust-backend/TESTING.md`, "Enrolment code lock-out"):

| Variable | Default | Description |
|---|---|---|
| `ENROLMENT_LOCK_COOLDOWN_SECONDS` | `60` | A used-up code unlocks itself this many seconds after the guess that used it up, and its count starts again (5 guesses per cooldown: about 50 over the 10 minutes a code lives, 5.6e-5 per code on 6 digits, against 5.6e-6 with the permanent lock; a value above 600 is the old "locked until the next code is minted"). Whole number 1-86400. While locked the right code is refused exactly like a wrong one. |
| `ENROLMENT_PEER_FAILURE_LIMIT` | `20` | Failed join/reconnect requests one client address may make per window; after that the address is refused with the same answer WITHOUT touching any code (its flood cannot burn the legitimate code's guesses). `0` turns the per-peer limit off. Whole number 0-1000000. An IPv6 client counts as its /64. |
| `ENROLMENT_PEER_FAILURE_WINDOW_SECONDS` | `600` | The window of the per-peer limit (fixed window). Whole number 1-86400. |

A value that is not a whole number in range stops the `enrollment` service at start (it names the
variable). The start log has one line with the values in force.

**Who a "peer" is, behind Traefik.** The limit keys on the client address, which is decided by
`TRUSTED_PROXY_COUNT` exactly as for the HTTP API (above). Behind Traefik every request reaches the
service from Traefik's address, so with the count unset **the callers cannot be told apart**; a shared
bucket would let one attacker use up the allowance of every customer, so the backend then applies **no
per-peer limit** to a request that carries `X-Forwarded-For` (it logs a warning once every 10 minutes
and one at start) and only the per-code cooldown protects the codes. To get the per-peer limit set the
count for `enrollment` as well (a commented line in `stack.yml`, service `enrollment`, and the
`VEZHA_TRUSTED_PROXY_COUNT` of `stack.env`; Traefik facing the clients directly = `1`). If you set it,
the `enrollment` port must be reachable only through the proxy, as for `business-api`. On a direct
deployment (no proxy) the TCP peer is used and nothing needs setting; a caller that adds an
`X-Forwarded-For` header of its own then escapes the per-peer limit (the cooldown still holds).
One address can keep a code locked for at most 4 cooldowns (240 s) per window; several addresses can
still lock a code for its whole life; longer codes or binding the code to the agent are VEZHA-179 and
VEZHA-233.

**Schema.** The cooldown needs one column, `last_attempt_at TIMESTAMPTZ NULL` (no default), on
`cluster_join_otps` and `server_reconnect_otps`. It is added by the schema script that every mode runs
at start (`ALTER TABLE ... ADD COLUMN IF NOT EXISTS`, additive, safe to run again, there is no
separate migration step and no data to fill); nothing is run by hand on the database. A code that an
older image locked has no timestamp and counts as expired (it unlocks at the first guess after the
update).

### Tunnel ownership over NATS: `VEZHA_TUNNEL_OUT_REQUIRE_OWNER` (optional, after a rolling upgrade)

A terminal / VNC / docker-exec session whose browser socket is on another node than the agent's
stream travels over NATS. Since VEZHA-174 the ingress node publishes agent output only for a
session a browser node opened for **that** agent, on
`vezha.tunnel-out.<session>.<kind>.<server id>`, and the browser node relays only messages that
name the agent it opened the session for. No proto, HTTP or subscription change.

| Variable | Default | Description |
|---|---|---|
| `VEZHA_TUNNEL_OUT_REQUIRE_OWNER` | off | Read once at start by the node that holds the browser socket (`business-api`). `1` or `true` (any case): refuse `vezha.tunnel-out.<session>.<kind>` messages that name no owner. Anything else (including `yes`, `on`) leaves it off. |

Why it is off by default: during a rolling upgrade an ingress node of the previous version still
publishes the owner-less form, and a refusing browser node would blank the terminals fed by it.
Owner-less messages are relayed and counted while the switch is off. Procedure: upgrade every
node, then uncomment the variable in `stack.env` **and** the matching line of `business-api` in
`stack.yml` (both are commented out in this repository; nothing changes until you decide), and
redeploy `business-api`.

Not covered: NATS itself has no authentication (VEZHA-210). Anything that can publish on NATS can
still forge the owner token, start a session for any agent, or use the owner-less form while the
switch is off; the checks stop an authenticated **agent** feeding another agent's session, not a
hostile NATS client. Refusals are logged without payload, at most one line per second per kind.

### Defaults (usually fine as-is)

| Variable | Default | Description |
|---|---|---|
| `VEZHA_IMAGE` | `ghcr.io/neemle/vezha:0.0.2` | Docker image tag |
| `VEZHA_S3_AUDIT_BUCKET` | `vezha-audit` | S3 bucket for audit log exports |
| `VEZHA_S3_LOKI_BUCKET` | `vezha-loki` | S3 bucket for Loki log chunks |
| `VEZHA_LOG_LEVEL` | `info` | Application log level |
| `VEZHA_TOPN_DEFAULT` | `500` | Default top-N query limit |
| `VEZHA_AUDIT_DB_RETENTION_DAYS` | `30` | Audit record retention |
| `VEZHA_TIMESCALE_RETENTION_DAYS` | `7` | TimescaleDB metric retention |

---

## 5. Deploy the Stack

### Option A: Portainer UI

1. Go to **Stacks > Add stack**
2. Paste the contents of `stack.yml`
3. Under **Environment variables**, either:
   - Upload `stack.env` using "Load variables from .env file", or
   - Add each variable manually
4. Click **Deploy the stack**

### Option B: CLI

```bash
# Load env vars and deploy
export $(grep -v '^#' stack.env | xargs)
docker stack deploy -c stack.yml vezha
```

---

## 6. Post-Deployment: Create Grafana OIDC Client in Keycloak

Grafana authenticates users via Keycloak's **master** realm.

1. Open Keycloak admin console: `https://<VEZHA_AUTH_HOST>/admin/`
2. Log in with `VEZHA_KEYCLOAK_ADMIN` / `VEZHA_KEYCLOAK_ADMIN_PASSWORD`
3. Select the **master** realm (top-left dropdown)
4. Go to **Clients > Create client**:
   - **Client ID:** `grafana`
   - **Client type:** OpenID Connect
   - **Client authentication:** ON (confidential)
5. In the client settings:
   - **Valid redirect URIs:** `https://<VEZHA_GRAFANA_HOST>/*`
   - **Web origins:** `https://<VEZHA_GRAFANA_HOST>`
6. Go to the **Credentials** tab, copy the **Client Secret**
7. Update `VEZHA_GRAFANA_OIDC_SECRET` in your stack environment and redeploy

---

## 7. Verify Deployment

After deployment, verify each service:

```bash
# Check all services are running
docker stack services vezha

# Check for any failing services
docker stack ps vezha --no-trunc --filter "desired-state=running"
```

| Service | Health Check |
|---|---|
| Frontend + API | `https://<VEZHA_HOST>` should load the login page |
| Keycloak | `https://<VEZHA_AUTH_HOST>` should show Keycloak welcome |
| Grafana | `https://<VEZHA_GRAFANA_HOST>` should show Grafana login |
| gRPC | Agents should be able to `vezha-agent join ...` |

### Check Logs

```bash
# Business API logs
docker service logs vezha_business-api --tail 50

# Keycloak logs
docker service logs vezha_keycloak --tail 50

# MinIO init (should show bucket creation)
docker service logs vezha_minio-init --tail 20
```

---

## 8. Installing Agents

Once the stack is running, navigate to `https://<VEZHA_HOST>/agent` in the UI
for platform-specific download links and installation instructions.

The general flow is:

1. **Download** the agent binary for your platform
2. **Enroll** using a one-time password generated from the Servers page:
   ```bash
   vezha-agent join \
     --cluster-id <CLUSTER_ID> \
     --otp <OTP> \
     --endpoint https://<VEZHA_GRPC_HOST> \
     --ingress-endpoint https://<VEZHA_GRPC_HOST>
   ```
   A code lives 10 minutes. A wrong, expired and locked code are refused alike (`NotFound`,
   `[0x000C0002] Invalid or expired OTP` for a join, `[0x000C0003]` for a reconnect; the server
   never says which). The agent adds the line `Invalid or expired code: ask an Admin for a new
   one [0x000C0002]` (the reason code stays in it, for support): get a new code from the Servers
   page (an Admin or Owner), do not retry the old one.
3. **Install as a system service** and start:
   ```bash
   sudo vezha-agent install
   sudo vezha-agent run
   ```

### Agent upgrades (`PUBLIC_BASE_URL`)

The "upgrade agent" action of a server sends the agent a download URL. That URL is built from
the **server's own configuration**, never from the request that asked for the upgrade (a forged
`Host` / `X-Forwarded-Host` header must not choose where the agent downloads from):

| Variable (stack.env) | Service variable | Description |
|---|---|---|
| `VEZHA_PUBLIC_BASE_URL` | `PUBLIC_BASE_URL` | Public scheme + host (+ port) of the web app, e.g. `https://app.vezha.io`. No path, query or user info, or the backend refuses to start. The agent fetches `<base>/api/downloads/<file>` |

- **Unset (the default): the upgrade action is refused** with `503` / code `0x000D0016` and a
  message naming the setting; no command is sent to the agent. To enable agent upgrades, set
  `VEZHA_PUBLIC_BASE_URL` in `stack.env` and add `PUBLIC_BASE_URL: ${VEZHA_PUBLIC_BASE_URL}` to the
  `business-api` environment in `stack.yml` (both lines are present, commented out).
- Development only: `INSECURE_DEV_UPGRADE_URL_FROM_HEADERS=1` (with `PUBLIC_BASE_URL` unset)
  restores the old behaviour, the URL built from `X-Forwarded-Proto` / `X-Forwarded-Host` / `Host`.
  It is ignored when `PRODUCTION` is set (as in `stack.yml`) and must not be used in a deployment.
- The agent bounds the download: the body may not be longer than the size the backend sends
  (the installed binary's size; at most 256 MiB, which is also the limit when an older backend
  sends none), the whole download must finish within 10 minutes, a redirect is followed only to
  the same host and port (never to another host or another port of it, never from https to
  http, at most 3 of them; the one exception is a proxy's plain `http` -> `https` hop between
  the default ports), and the body is streamed to disk and hashed as it arrives. A
  `Content-Encoding` is not undone (the limit counts the bytes on the wire). Only one upgrade
  runs at a time on an agent; a second command while one downloads is refused. The SHA-256 of
  the binary is still checked, as before.
- `PUBLIC_BASE_URL` may use `http`: the binary is pinned by the SHA-256 the backend sends over
  the agent's own channel, so a changed download is refused, but a plain-`http` base lets the
  network between the agent and the backend read the binary and cut the download. Use `https`
  in production: with `PRODUCTION` set and a plain-`http` base the backend logs a warning once at
  start-up (it does not refuse to start).
- The backend serves the binary by streaming it from disk (a chunk at a time, with its
  `Content-Length`), never reading the whole file into memory per request (nor at start-up, where
  the checksums of the binaries are computed chunk by chunk). The agent removes the
  `<install>.new` file an interrupted upgrade (a crash or a kill during the download) left next to
  its binary when it starts.

---

## Architecture Overview

```
                          Internet
                             |
                         [ Traefik ]
                        /    |     \            \
                       /     |      \            \
             app.vezha.io  auth.*  grpc.*   grafana.*
                  |          |       |           |
            business-api  keycloak enrollment  grafana
                  |                   |          |
     +-----------+-----------+       |     +---------+
     |           |           |       |     |         |
  postgres  timescaledb    redis   ingress prometheus loki
     |                       |             |         |
  keycloak-db              nats        promtail    minio
                                      (global)   (S3 storage)
```

### Services

| Service | Purpose |
|---|---|
| `business-api` | REST API + SPA frontend (port 8080) |
| `enrollment` | gRPC agent enrollment service |
| `ingress` | gRPC agent metric ingestion |
| `live-view` | Real-time metric streaming via NATS |
| `alert-evaluator` | Evaluates alert rules against metrics |
| `notifications` | Sends email/Telegram alert notifications |
| `audit-export` | Exports audit logs to S3 on schedule |
| `keycloak` | Identity provider (OIDC) |
| `prometheus` | Metrics collection |
| `loki` | Log aggregation (S3-backed) |
| `promtail` | Docker log collector (global mode) |
| `grafana` | Dashboards & log viewer |
| `minio` | S3-compatible object storage |
| `minio-init` | One-shot bucket creation |

### Storage

All persistent data uses either databases or S3. No service writes to local filesystem.

| Data | Storage |
|---|---|
| Business data | PostgreSQL (`postgres`) |
| Time-series metrics | TimescaleDB (`timescaledb`) |
| Keycloak users/realms | PostgreSQL (`keycloak-db`) |
| Cache / sessions | Redis |
| Event streaming | NATS JetStream |
| Audit log exports | MinIO S3 (`vezha-audit` bucket) |
| Log chunks & index | MinIO S3 (`vezha-loki` bucket) |
| Prometheus TSDB | Docker volume (`prometheus-data`) |
| Grafana state | Docker volume (`grafana-data`) |

---

## Updating

To update Vezha to a new version:

1. Change `VEZHA_IMAGE` in your environment to the new tag
   (e.g. `ghcr.io/neemle/vezha:0.0.3`)
2. Redeploy the stack in Portainer or run:
   ```bash
   docker service update --image ghcr.io/neemle/vezha:0.0.3 vezha_enrollment
   docker service update --image ghcr.io/neemle/vezha:0.0.3 vezha_business-api
   docker service update --image ghcr.io/neemle/vezha:0.0.3 vezha_ingress
   docker service update --image ghcr.io/neemle/vezha:0.0.3 vezha_live-view
   docker service update --image ghcr.io/neemle/vezha:0.0.3 vezha_alert-evaluator
   docker service update --image ghcr.io/neemle/vezha:0.0.3 vezha_notifications
   docker service update --image ghcr.io/neemle/vezha:0.0.3 vezha_audit-export
   ```

   **Join and reconnect codes (VEZHA-165).** A join or reconnect code takes 5 guesses and is then
   locked; the count lives in the `attempts` column that the first start of the new image adds,
   and only the new image counts it or resets it when a code is minted. Update `vezha_enrollment`
   BEFORE `vezha_business-api` (as above), so that no old-image enrollment replica is left taking
   uncounted guesses while codes are being minted. If you run more than one `enrollment` replica,
   update it with `--update-parallelism 0` (all tasks at once): a rolling update leaves old and
   new replicas side by side, and an old replica accepts any number of uncounted guesses and the
   right code on a locked row. A code that an old `business-api` replica minted over a locked
   one stays locked (its mint does not reset the count): once the update is finished, ask an
   Admin to generate a new code.

   **Process favourites saved with a command line (VEZHA-215).** Before this release the Processes
   page saved the FULL command line of the process as the pattern of a favourite
   (`process_favorites.cmdline_pattern`, shared by the cluster and listed to every member), and a
   command line often carries a credential. The page now saves the executable only, and the list
   route shows a member below Admin only the first word of a pattern that looks like a command line
   with arguments. The ROWS saved earlier are not changed by the update. The statement below is
   REVIEWED AND NOT RUN by anyone: running it is the owner's decision (it changes stored data, so it
   is no migration of this release). Run step 1 first and read the rows, then step 2 inside a
   transaction, check the count and COMMIT (or ROLLBACK):

   ```sql
   -- step 1 (read only): the rows that carry arguments (same test as the list route)
   SELECT id, cluster_id, user_id, display_name, cmdline_pattern
     FROM process_favorites
    WHERE cmdline_pattern ~ '^\s*/\S*\s+\S'
       OR cmdline_pattern ~ '\s(-|\S*[=@]|\S*://)';

   -- step 2: keep the executable (the first word), drop the arguments
   BEGIN;
   UPDATE process_favorites
      SET cmdline_pattern = substring(btrim(cmdline_pattern) from '^\S+')
    WHERE cmdline_pattern ~ '^\s*/\S*\s+\S'
       OR cmdline_pattern ~ '\s(-|\S*[=@]|\S*://)';
   -- check the reported row count against step 1, then COMMIT; (or ROLLBACK;)
   ```

   Limits: a secret passed as a bare positional argument (`login hunter2`) matches neither test:
   read the whole table once (`SELECT cmdline_pattern FROM process_favorites WHERE cmdline_pattern ~ '\s'`)
   and fix such rows by hand. A pattern that was copied into an alert rule (`alert_rules.metric_key`
   is `<metric>::<pattern>`) stays in that rule: check `SELECT id, metric_key FROM alert_rules WHERE
   metric_key LIKE '%::%'` for the same rows. A database backup taken before the update holds the old
   patterns until it is rotated out.

   **Lock-out cooldown (VEZHA-230).** The image that adds the `last_attempt_at` column (the first
   start of any mode adds it) also makes a lock expire after `ENROLMENT_LOCK_COOLDOWN_SECONDS`. An
   OLD `enrollment` replica running beside a new one does not write the column and still refuses a
   locked code until it is minted over, so update `vezha_enrollment` first and all at once, as
   above. Nothing else has to be done on the database.

---

## Proposed one-off cleanup: orphaned email verification codes (VEZHA-239)

**Status: PROPOSAL for the owner. Nothing here has been run, and no migration file was added
(that is the owner's decision; per the house rule, no direct database mutation outside
migrations: run it only if the owner approves it as a one-off, or turn it into a migration).**

Before VEZHA-201 the delete-channel route removed the `notification_channels` row but never the
channel's `otps` row (`otp_type = 'email_verify'`, `subject_id` = the channel id), so every email
channel that was added, mailed and deleted left a row behind (about 186 bytes each; the
backend re-reads `otps` into memory at start). A hard delete of a channel's owner row cascades to
the channels the same way, without touching `otps`. The current image removes the row together
with the channel; this cleans up what is already there.

What the rows are: one-time codes with a 10-minute life. An orphan can never be redeemed (its
channel is gone), so deleting it is safe. It is irreversible (the code is not kept anywhere
else), which does not matter for a code nobody can use. Only `email_verify` rows whose channel
id is not in `notification_channels` are touched; join codes, reconnect codes and the rows of
channels that still exist are not. The backend's in-memory copy of an orphan stays until the
next restart of the process (inert: nothing reads it, no channel has that id).

Run both against the **business** database (`VEZHA_BUSINESS_DB`, the `postgres` service), for
example `docker exec -it <postgres container> psql -U "$VEZHA_POSTGRES_USER" "$VEZHA_BUSINESS_DB"`.
Neither statement selects the `otp` column: never print a code.

**1. Detection (read-only).** Note the `orphans` number.

```sql
SELECT count(*)                                  AS orphans,
       count(*) FILTER (WHERE o.expires_at > now()) AS not_yet_expired,
       min(o.created_at)                         AS oldest,
       max(o.created_at)                         AS newest
FROM otps o
WHERE o.otp_type = 'email_verify'
  AND NOT EXISTS (SELECT 1 FROM notification_channels c WHERE c.id = o.subject_id);
```

`oldest` should predate the VEZHA-201 release and `newest` should not move after it. If `newest`
keeps moving, an old image replica is still running (see "Updating"); finish the update first.

**2. Deletion (one transaction, row-count checked).** Put the `orphans` number of step 1 into the
`SET LOCAL` line. If the number of rows the statement finds differs from it, the statement raises an
error and nothing is deleted (a `COMMIT` of an aborted transaction is a rollback).

```sql
BEGIN;
SET LOCAL vezha.expected_orphans = '<the orphans number from step 1>';
DO $$
DECLARE
    expected bigint := current_setting('vezha.expected_orphans')::bigint;
    deleted  bigint;
BEGIN
    WITH gone AS (
        DELETE FROM otps o
        WHERE o.otp_type = 'email_verify'
          AND NOT EXISTS (SELECT 1 FROM notification_channels c WHERE c.id = o.subject_id)
        RETURNING 1
    )
    SELECT count(*) INTO deleted FROM gone;
    IF deleted <> expected THEN
        RAISE EXCEPTION 'deleted % orphaned email_verify codes, expected %: nothing is changed',
            deleted, expected;
    END IF;
    RAISE NOTICE 'deleted % orphaned email_verify codes', deleted;
END $$;
-- Look at the NOTICE, then re-run the detection query: orphans must be 0.
COMMIT;   -- or ROLLBACK; to leave everything as it was
```

**Rollback.** Before `COMMIT`: `ROLLBACK;`. After it there is nothing to restore and nothing that
needs restoring: the codes were single-use, expired within 10 minutes of being sent, and belonged to
channels that no longer exist. Running step 2 again after the commit finds 0 rows (set the number
to 0).

**Not covered here.** Expired codes of channels that still exist stay until the owner of the
channel asks for a new code (that replaces the row); they are bounded by one row per channel.

---

## Troubleshooting

### Keycloak: "Failed to create user in identity provider"

The `vezha` realm is missing. Ensure:
- The `vezha-realm` Docker config exists with correct content
- Keycloak command includes `--import-realm`
- Restart the keycloak service after creating the config

### Agents: Cannot connect to gRPC

- Verify DNS for `grpc.<domain>` resolves to the Swarm node
- Verify Traefik routes the gRPC host with h2c scheme
- Check `docker service logs vezha_enrollment`

### Loki: S3 connection errors

- Check `docker service logs vezha_loki` for S3 errors
- Verify `minio-init` ran successfully: `docker service logs vezha_minio-init`
- Ensure the `vezha-loki` bucket exists in MinIO

### Grafana: OIDC login fails

- Verify the `grafana` client exists in Keycloak **master** realm
- Ensure `VEZHA_GRAFANA_OIDC_SECRET` matches the client secret
- Check that `GF_AUTH_GENERIC_OAUTH_AUTH_URL` uses the **external** Keycloak URL
- Token and userinfo URLs should use the **internal** URL (`http://keycloak:8080`)

### GeoIP: "Failed to load GeoIP database"

Ensure the Docker image is `v0.0.2` or later. Earlier images did not include
the GeoLite2-Country.mmdb in the production build.
