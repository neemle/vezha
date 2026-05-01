# TASK-039 — Security review (backend / cloud control plane)

**Status:** `IN PROGRESS`
**Created:** 2026-05-01
**Updated:** 2026-05-01

**Progress:**
- ✅ TASK-039-F (v1.11.14) — Keycloak response bodies removed from all
  `error!` logs across token-fetch, user create/lookup/update/delete,
  OIDC token-exchange, and OIDC userinfo paths.
- ✅ TASK-039-K (v1.11.15) — Email channel `config_json` switched from
  hand-built `format!("{{\"email\":\"{}\"}}"...)` to
  `serde_json::json!({"email": email}).to_string()` for proper RFC-8259
  escaping.
- ✅ TASK-039-L (v1.11.16) — `/metrics` now requires
  `require_prometheus_auth` (OIDC bearer or `PROMETHEUS_BEARER_TOKEN`).
  Was unauthenticated; now matches the per-user Prometheus surface.
- ✅ TASK-039-H (v1.11.17) — `verify_admin_role` decodes the JWT
  locally with `jsonwebtoken`, validates against Keycloak's JWKS
  (cached 1 h, refreshed lazily on kid miss), pins `alg=RS256`,
  validates `iss` against both internal and external issuer URLs,
  and reads roles only from the verified claims. Replaces the
  unverified base64-decode pattern at all four call sites.
- ✅ TASK-039-I (v1.11.17) — `/api/auth/register` now returns 403
  unless `ALLOW_SELF_SERVE_REGISTRATION=1` is set. Default is
  closed: anyone reachable could previously create Keycloak
  accounts without verification or rate limit.
- ✅ TASK-039-G (v1.11.19) — Per-IP rate limit on `/api/auth/login`,
  `/api/auth/register`, and `/api/auth/refresh` at 1 req / 5 s.
  In-process `Mutex<HashMap>` keyed by `(route, client_ip)`; sweep
  on every 100th call drops anything older than 2× window plus a
  10 000-entry hard cap. Brute-force budget per IP drops from
  unbounded to 12 attempts/minute. Per-replica only — fine for
  Hetzner CX33; Redis-backed when we shard.
- ✅ TASK-039-E (v1.11.21) — WebSocket periodic re-validation.
  `run_ws_with_session_watchdog` wraps every WS upgrade and re-calls
  `require_user_from_token` every 60 s; on any failure (token
  expired, account blocked / deleted, role revoked) the session
  future is cancelled and the socket closes from our side. Applied
  to `ws_terminal`, `ws_vnc`, `ws_docker_exec`, and
  `stream_admin_dashboard`. Was: token validated only at upgrade,
  long-lived sockets ran indefinitely on stale credentials.
- ✅ TASK-039-J (v1.11.22) — `cluster_access_grants` rows now
  confer Owner-equivalent access (per product intent: "act as
  owner, except removing the owner from cluster users"). Both
  `has_cluster_membership` and `get_caller_cluster_role_db` honour
  grants alongside `cluster_members`. Owner-removal protection at
  `remove_cluster_member` already blocks the carve-out.
  **Plus:** new `verify_server_admin_access` helper gates the three
  remote-control surfaces (terminal / VNC / docker-exec) on
  Admin/Owner role rank — Viewer and Manager get 403. Was: any
  cluster member could open an interactive root shell.
- ✅ TASK-039-B (v1.11.23) — Scope-keyed routing: `command_waiters`
  and `tunnel_senders` now record `(server_id, sender)` tuples.
  `deliver_command_result` and `deliver_tunnel_data` accept the
  inbound agent's `server_id` and reject mismatches (logged at
  `warn!`, dropped silently). Without this, an agent that observed
  or guessed another server's random-UUIDv4 command_id / session_id
  could poison its result or inject keystroke output into the real
  user's terminal session.
- 🟡 TASK-039-A (v1.11.25, phase 1a) — Internal CA in DB. New
  `ca_credentials` table (singleton row, generated lazily on first
  backend startup, race-safe via ON CONFLICT DO NOTHING). New
  `crate::ca` module with `ensure_ca_credentials` + `mint_agent_cert`.
  `mint_cert` enrollment RPC replaced: agents now receive real
  CA-signed 30-day client certs with `CN={server_id}` and a
  SPIFFE-style URI SAN. Hardcoded `DEV_CLIENT_CERT_PEM` /
  `DEV_CLIENT_KEY_PEM` / `DEV_CA_CERT_PEM` constants removed
  (~50 lines of source-tree-resident private key gone).
- ⏸ TASK-039-A (v1.11.26 → reverted in v1.11.27) — Dual-port
  Traefik-bypass mTLS architecture rolled back per operator
  preference: keep h2c between Traefik and backend, no Traefik
  static-config changes, no separate mTLS port.
- ✅ TASK-039-A (v1.11.28, residual closed) — Application-layer
  HMAC identity proof on every Hello. `mint_cert` now also issues
  a per-agent 32-byte secret (rotated on every cert renewal),
  persisted to `servers.identity_secret` and returned in
  `MintCertResponse.identity_secret_hex`. Agent stores it at
  `/var/lib/vezha/identity.secret` (chmod 0600) and signs every
  Hello with `HMAC-SHA256(secret, "identity_v1|{server_id}|
  {session_id}|{nonce_hex}|{timestamp}")`. Backend admission
  rejects mismatches when a secret exists for the server_id;
  legacy agents (no secret yet) keep working until their next
  cert renewal (graceful migration). ±120 s replay window.
  Closes the audit's "agent self-asserts server_id with no proof"
  concern without requiring Traefik changes, TLS-at-backend, or
  any new ports.

Remaining: 1 sub-task per the table below — TASK-039-D (couples
with the SPA cookie cutover).

## Raw Request

> document as potential bugs. also do complete security review

## Refined Description

End-to-end security audit of the Rust backend (multi-mode binary:
`business-api`, `ingress`, `alert-evaluator`, `notifications`) at
`rust-backend/crates/vezha-backend/src/`. Findings are listed by
severity. Each is rooted in a concrete file + line — no nice-to-haves.

This task tracks **backend** issues only. Agent and frontend findings
are in TASK-040.

**Scope:** auth bypass, JWT validation, SQL injection, path traversal,
SSRF, command injection, deserialisation, TLS, secrets handling, rate
limiting, CSRF, WebSocket auth, open redirect, CORS, gRPC privilege
escalation. Done as a one-shot audit during the post-v1.11.13 hardening
window.

**Non-goals:** redesigning auth (Keycloak OIDC stays); pen-testing
external dependencies (Keycloak, Postgres, Redis, NATS).

**Impacted UCs:** every cloud-side endpoint, the agent gRPC ingress,
every WebSocket relay (terminal / VNC / docker exec / live telemetry).

**Dependencies:** none — fixes can land independently of TASK-038.

**Risks / Open Questions:**
- Some findings (#1, #2, #3) require coordinated agent + backend
  changes. Sequencing matters — see Execution Order.
- A breaking change to gRPC mTLS will force every agent to rotate its
  cert; can be done lazily by accepting both old and new during
  transition.

## Estimation

**Level:** `HIGH`
**Justification:** 12 findings spanning auth, transport, identity, and
observability. Two are CRITICAL with material blast radius. Cannot be
treated as one quick fix.

## Findings

### CRITICAL

#### TASK-039-A — Hardcoded mTLS key + agent identity not bound to certificate
**Severity:** CRITICAL
**File:** `rust-backend/crates/vezha-backend/src/grpc_modes.rs:1954-2005`
(used at `:758-760`); compounded by `:614-624`, `:781-849`, `:924-936`.

`DEV_CLIENT_CERT_PEM` and `DEV_CLIENT_KEY_PEM` are baked in as
constants. `mint_cert` returns the *same* cert+key to every agent;
`DEV_CA_CERT_PEM` is literally aliased to the client cert. The ingress
gRPC `Server::builder()` is constructed without any `.tls_config(...)`
call, so client certs are never validated. Agent identity is taken
from the self-asserted `Hello.server_id` field.

**Attacker:** anyone who learns a target server's UUID (UUIDs appear in
URLs, audit logs, error toasts) connects to the public gRPC ingress,
claims that `server_id`, and (a) receives every command sent to that
server — including live terminal/Docker-exec session bytes — and
(b) feeds forged telemetry, command results, and terminal output back
to the customer. Private key is in the source tree.

**Fix:** issue per-server certs in `mint_cert` (sign with a real CA
private key kept out of source); enable `Server::tls_config(...)` in
`run_ingress_server` with a verifier that pins cert SAN to `server_id`;
reject `Hello` whose `server_id` doesn't match the presented cert.

#### TASK-039-B — Command/tunnel routing keyed only by ID (no server scope)
**Severity:** CRITICAL
**File:** `grpc_modes.rs:44, 81, 365-372, 467-471, 473-486`
(`command_waiters`, `tunnel_senders`).

`deliver_command_result` and `deliver_tunnel_data` look up the recipient
by ID alone. They never verify that the message came from the agent
that was sent the command. Combined with TASK-039-A (or any
compromised agent), an attacker can poison results targeted at *other*
servers if they observe/guess the random-UUIDv4 command_id or
session_id.

**Fix:** key the maps by `(server_id, command_id)` and
`(server_id, session_id)`; on inbound `AgentToServer`, verify the
sending connection is registered for the same server_id that owns the
waiter.

### HIGH

#### TASK-039-C — Plaintext gRPC for agent ingress
**Severity:** HIGH
**File:** `grpc_modes.rs:617-624` (`run_ingress_server`),
`:587-604` (`run_enrollment_server`).

Neither gRPC server configures TLS. All telemetry, terminal bytes, and
bootstrap tokens travel in cleartext h2c.

**Attacker:** any on-path observer (corporate proxy, hostile Wi-Fi for
self-hosted deployments, cloud LB misconfig) reads + tampers with
metrics, terminal sessions, steals bootstrap tokens minted at `:669`
and `:699`.

**Fix:** mandatory TLS on both servers. If behind a TLS-terminating
LB, enforce that the LB is the only reachable path (network policy or
PROXY protocol with verified upstream).

#### TASK-039-D — WebSocket access tokens passed in query string
**Severity:** HIGH
**Files:** `main.rs:13322-13331` (terminal), `:13395-13405` (VNC),
`:13415-13425` (docker exec), `:7933-7944` (admin dashboard);
helpers `:14121` and `:7952`.

Long-lived bearer access tokens accepted via `?token=...`. URLs land
in browser history, ingress access logs, referrer headers, any APM
that captures URLs. Same Keycloak access token used for REST.

**Fix:** require `Authorization: Bearer ...` header on the upgrade
request (axum supports this); or mint a single-use, short-TTL
handshake token via `POST /ws-ticket` and consume in the first WS
frame.

#### TASK-039-E — WebSockets do no auth re-validation on long-lived sessions
**Severity:** HIGH
**Files:** every WS handler from TASK-039-D, plus
`stream_admin_dashboard_socket` (`main.rs:7966-8000`),
`stream_live_telemetry`, `stream_historical_metrics`.

Token checked only at upgrade. If the token expires, the user is
blocked, or their admin role is revoked mid-session, the WS continues
indefinitely (the dashboard loop is `loop { sleep 3s }`).

**Fix:** track `expires_at` from the OIDC exchange and tear the socket
down on expiry; every ~60 s re-call `reject_if_blocked_or_deleted`
and the role check.

#### TASK-039-F — Verbose error logging leaks Keycloak response bodies
**Severity:** HIGH
**File:** `main.rs:1448` (`error!(%status, %body, "Keycloak admin
token request failed")`), `:1507`, `:1546`.

`body` is the raw Keycloak response. On some misconfigurations it
contains tokens, credential hints, or stack traces.

**Fix:** log only `status` + sanitised message; never the full body
for auth flows.

### MEDIUM

#### TASK-039-G — No rate limiting on auth or any state-changing endpoint
**Severity:** MEDIUM
**Files:** entire `main.rs` Router (`:2497-2844`); login (`:3527`),
OTP verification (`:6591`), enrollment gRPC `JoinWithOtp` /
`ReconnectWithOtp`, OTP generator (`:11758-11761` — 6 digits over
10 min).

No `tower::limit` / `tower-governor`. Brute force OTP (1M space, 10
min window). Brute force login. DoS via parallel SSE/WebSocket opens.

**Fix:** front auth + OTP routes with per-IP and per-user-id rate
limits; bound concurrent WS sessions per user.

#### TASK-039-H — `is_admin` derived from JWT body without local signature verification
**Severity:** MEDIUM
**File:** `main.rs:3918-3938` (`has_keycloak_admin_role`),
called from `:3784-3795` and `:3809`.

Function base64-decodes the JWT payload and trusts `realm_access.roles`
from it. Signature verification is implicit only because
`fetch_oidc_profile` (`:3731-3776`) sends the same token to Keycloak's
userinfo endpoint, which would reject a tampered signature. There is
no defence-in-depth — no local `aud`/`iss`/`exp`/`alg` check, no JWKS
validation. If a future change splits the userinfo call from the role
decode (e.g. an "if cached, skip userinfo" optimisation), role
elevation becomes trivial.

**Fix:** decode + verify the JWT locally with `jsonwebtoken` against
Keycloak's JWKS, pinning `alg=RS256`, validating `iss`/`aud`/`exp`,
reading roles from the verified claims.

#### TASK-039-I — `/api/auth/register` self-serve user creation
**Severity:** MEDIUM
**File:** `main.rs:3496-3525`.

Anyone reachable can create a Keycloak account: no email verification,
no captcha, no rate limit. Each call costs a Keycloak admin-token
round-trip.

**Fix:** disable self-serve registration in production, or require
invitation token / email verification + rate limit.

#### TASK-039-J — `cluster_access_grants` silently doesn't extend to server endpoints
**Severity:** MEDIUM (behaviour bug, not a privilege bypass)
**File:** every server route discards the path's `cluster_id`
(e.g. `main.rs:12557, 12601, 12668, 12781, 13079, 13322`) and re-derives
the cluster from `servers.cluster_id` in `verify_server_access`
(`:14128`).

This is **correct for tenancy** — the server's true cluster is used —
but means a `cluster_access_grants`-only user (visible in
`list_clusters`, `:11438-11451`) currently can't reach any server
endpoint because `verify_server_access` checks only `cluster_members`
+ ownership.

**Fix:** decide: drop `cluster_access_grants` from `list_clusters` so
the surface is consistent, OR extend `verify_server_access` and
`has_cluster_membership` (`:14167`) to honour grants explicitly.

### LOW

#### TASK-039-K — Hand-built JSON for Email channel config
**Severity:** LOW
**File:** `main.rs:6162` —
`format!("{{\"email\":\"{}\"}}", email.replace('"', ""))`.

Value goes into a `$4` parameter (no SQL injection), but the JSON is
hand-built. `\` is not escaped. An email containing a backslash before
the closing brace breaks the parser when read back. Email validation
at `:6159` rejects most weird inputs, so impact is low; pattern is
fragile.

**Fix:** `serde_json::json!({"email": email}).to_string()`.

#### TASK-039-L — `/metrics` endpoint is unauthenticated
**Severity:** LOW
**File:** `main.rs:3400-3439`.

Exposes total user/server/cluster counts and per-server gauges. Likely
fine if the ingress restricts `/metrics`, but the backend itself
doesn't enforce it.

**Fix:** require an auth token, or bind `/metrics` to a separate
internal listener.

## What was checked and ruled out

- All SQL queries use parameterised `$N` binds, including `ORDER BY`
  and `LIMIT`. No SQL injection.
- No `Command::new` / `process::Command` usage on the backend itself —
  command-injection risk is on the agent (TASK-040), not here.
- No `danger_accept_invalid_certs` in any reqwest builder.
- Agent download is allowlisted to fixed filenames at `main.rs:44-49`,
  no path traversal in `serve_agent_download` (`:3366`).
- No cookies (`grep -i cookie` empty) — CSRF/SameSite N/A.
- No CORS layer, same-origin only via `spa_fallback`. Fine.
- Notifications ship to hardcoded API URLs (`notify.rs:196-198`), no
  webhook-config endpoint, no SSRF surface.

## Execution Order

1. **TASK-039-A + TASK-039-C** (agent identity / mTLS) — together,
   because A depends on TLS being on. Coordinate with TASK-040-D
   (agent-side cert validation). **Ship first**: this is the worst
   bug.
2. **TASK-039-B** — small scope-key change once mTLS is in.
3. **TASK-039-D + TASK-039-E** — WebSocket auth pair.
4. **TASK-039-F** + **TASK-039-G** — observability + rate-limit, can
   land in parallel.
5. **TASK-039-H** — defensive JWT verification (low effort).
6. **TASK-039-I** — flip a flag + add captcha, easy.
7. **TASK-039-J** — design call, then implement.
8. **TASK-039-K** + **TASK-039-L** — janitorial.

A, B, C are coupled (mTLS rollout). D, E coupled (WebSocket auth). The
rest are independent.
