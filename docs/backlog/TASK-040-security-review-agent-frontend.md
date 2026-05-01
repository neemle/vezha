# TASK-040 — Security review (agent + frontend)

**Status:** `IN PROGRESS`
**Created:** 2026-05-01
**Updated:** 2026-05-01

**Progress:**
- ✅ TASK-040-A (v1.11.14) — UUID + snapshot-ts validators in
  `agent/src/integrity.rs`, applied at every `cmd_*` handler that
  derives a path from a cloud-supplied id; 4 traversal-payload tests.
- ✅ TASK-040-E (v1.11.14) — `SAFE_GRPC_TRAILERS` whitelist in
  `agent/src/grpc/client.rs`. Anything outside the allowlist logs
  as `<redacted>`.
- ✅ TASK-040-F (v1.11.15) — chmod 0700 on `/etc/vezha` and
  `/var/lib/vezha`; chmod 0600 on `agent.toml`, `client.crt`,
  `client.key`, `ca.crt`, `cert_meta.json`.
- ✅ TASK-040-H (v1.11.15) — chmod 0600 on integrity diff temp files
  and forensic report temp files at create time.
- ✅ TASK-040-J (v1.11.14) — covered by the 040-E whitelist; bootstrap
  tokens can no longer leak via the cert-mint trailer-spew path.
- ✅ TASK-040-M (v1.11.16) — silentRefresh now short-circuits when the
  refresh token itself is expired (no wasted POST + clearSession in
  one place).
- ✅ TASK-040-N (v1.11.16) — OIDC config moved from localStorage to
  sessionStorage; client-side validation rejects any cached config
  whose issuer URL isn't https:// (or http://localhost for dev) and
  carries no embedded credentials. Stale localStorage copy from older
  SPA versions is removed on first load.
- ✅ TASK-040-I (v1.11.17) — `cmd_watch_set` now consults
  `integrity_allowed_paths` in `agent.toml`. If non-empty, every
  cloud-supplied watch path must canonicalise under one of the
  allowlist prefixes. Empty allowlist preserves the old
  "any-absolute-dir" behaviour for backward compat. Operators can
  lock a host down so a compromised cloud can't baseline `/root/.ssh`
  or other secrets.
- ✅ TASK-040-G (v1.11.18) — `new_docker_exec` refuses to attach to
  containers running with `--privileged`, host PID/network/IPC/UTS
  namespaces, host-FS bind mounts (`/`, `/etc`, `/proc`, `/root`,
  `/var/run/docker.sock`), or dangerous capabilities
  (CAP_SYS_ADMIN, CAP_SYS_PTRACE, ALL). docker inspect failures
  fail closed.
- ✅ TASK-040-L (v1.11.18) — Backend now stamps Content-Security-
  Policy + X-Frame-Options + X-Content-Type-Options + Referrer-
  Policy on every static-asset response (including the SPA fallback).
  CSP allows `'self'` for scripts (no inline), pinned style sources
  for the cdn.jsdelivr / Google Fonts CSS the app already pulls,
  `object-src 'none'`, `frame-ancestors 'none'`, `base-uri 'self'`.
- ✅ TASK-040-D (v1.11.19) — `discover_public_ip` (api.ipify.org
  call) removed; agent sends `agent_public_ip = ""` and the cloud's
  existing `effective_ip_for_*` fallback chain (X-Forwarded-For →
  gRPC peer address) takes over. Stops the agent's third-party
  egress and respects operator proxy configs.
- 🟡 TASK-040-K (v1.11.20, phase 1) — Backend dual-mode auth foundation:
  `/api/auth/login` and `/api/auth/refresh` now also set `auth_token`
  + `auth_refresh_token` httpOnly + SameSite=Strict + (Secure unless
  `INSECURE_DEV_COOKIES=1`) cookies; `extract_bearer_token` falls
  back to reading the cookie if no Authorization header is present.
  New `/api/auth/logout` endpoint clears the cookies (the SPA can't
  clear httpOnly cookies itself).
- 🟡 TASK-040-K (v1.11.29, phase 2 main flow) — OIDC code exchange
  moved server-side. New `/api/auth/oidc-exchange` endpoint takes
  `{code, code_verifier, redirect_uri}`, performs the Keycloak
  round-trip, sets HttpOnly+SameSite=Strict cookies, returns only
  minimal user info. SPA's `handleCallback` no longer touches
  Keycloak directly — tokens never reach JS for new logins.
- ✅ TASK-040-K + TASK-039-D (v1.11.30, cookie-cutover finale) —
  silentRefresh + restoreSession migrated to cookie path
  (`/api/auth/refresh-cookie` + `/api/auth/me`). Tokens no longer
  written to localStorage anywhere on the new path. CSRF
  synchronizer cookie (non-HttpOnly `csrf_token`) issued on every
  cookie-setting endpoint; backend `csrf_guard` middleware
  enforces matching `X-CSRF-Token` header on state-changing
  requests when the request is using cookie auth (Bearer-auth
  bypasses, since CLI / API consumers aren't subject to CSRF).
  All `?token=` query strings dropped from WebSocket and SSE URLs;
  `extract_streaming_token` no longer accepts the query fallback.
  Browser attaches the auth cookie to same-origin upgrades
  automatically.
- 🟡 TASK-040-B (v1.11.31, framework shipped) — Agent's
  `perform_upgrade` now verifies Ed25519 signatures against an
  embedded `SIGNING_PUBKEY_HEX` constant. Backend reads sidecar
  `.sig` files from `/app/downloads/` and forwards via the
  `signature_b64` command param. Policy:
    * pubkey set + sig set     → verify; refuse on mismatch
    * pubkey set + sig empty   → refuse
    * pubkey empty + sig empty → legacy mode (during rollout)
    * pubkey empty + sig set   → refuse
  **Operator activation** (still needed): generate an Ed25519
  keypair on a workstation (`openssl genpkey -algorithm Ed25519`),
  put the 32-byte pubkey hex in `agent/src/upgrade.rs`'s
  `SIGNING_PUBKEY_HEX` const, store the private key in 1Password +
  GitHub Actions secret `VEZHA_AGENT_SIGNING_KEY`. Add a CI step
  to sign each agent binary's SHA256 with the private key and
  publish `${filename}.sig` next to it. Until that lands the agent
  runs in legacy unsigned mode (current behaviour).
- ⏸ TASK-040-C — **WON'T FIX (by design)**. Operators rely on the
  agent providing a root shell over the terminal feature; this is a
  product contract, not a bug. Other defenses reduce blast radius
  without breaking that contract:
    * mTLS rollout (TASK-039-A/B/C) makes agent identity tamper-proof
    * signed updates (TASK-040-B) prevent malicious binary swap
    * docker-exec privileged-container refusal (TASK-040-G shipped
      v1.11.18) closes the cheapest pivot
    * path traversal validation (TASK-040-A shipped v1.11.14) closes
      the host-wipe vector even if cloud is compromised
  Per-session user-issued authorisation tokens are the right
  follow-up if root is ever revisited; for now, this is operator-
  visible behaviour we won't change.

Remaining: 3 sub-tasks per the table below.

## Raw Request

> document as potential bugs. also do complete security review

## Refined Description

End-to-end security audit of:

- **Agent** (`agent/src/`): Rust binary deployed to customer hosts,
  runs as root via systemd / launchd / Windows service, connects via
  gRPC to the SaaS ingress, executes cloud-issued commands locally
  (terminal, docker exec, integrity scans, web-log forensics, agent
  self-update).
- **Frontend** (`frontend/src/`): Angular SPA served by the same
  backend.

This task is paired with TASK-039 (cloud-side findings). Several items
require coordinated changes across all three.

**Scope:** agent command-execution surface, path traversal, auto-update
integrity, subprocess privilege, gRPC TLS / cert validation on the
agent side, local file permissions, log redaction, network egress;
frontend XSS, token storage, CSP, session timeout, open redirect, CSRF.

**Non-goals:**
- Re-architecting the agent to drop root (mentioned in TASK-040-C as a
  follow-up).
- Replacing Angular auth with cookie-based sessions (TASK-040-K is the
  tracking item).

**Impacted UCs:** every interactive remote-control feature (terminal,
VNC, docker exec); auto-update; integrity / forensics; SPA login.

**Dependencies:**
- TASK-040-A and TASK-040-B require coordinated cloud changes (see
  TASK-039-A which establishes proper agent identity).
- TASK-040-D pairs with TASK-039-A + TASK-039-C (mTLS work).

**Risks / Open Questions:**
- TASK-040-C (drop privileges) is a behaviour change — current users
  expect a root shell over the terminal. Needs operator-side opt-out
  for backward compat.
- TASK-040-K (token storage) requires a backend change to issue
  httpOnly cookies; sequencing matters with TASK-039-D.

## Estimation

**Level:** `HIGH`
**Justification:** 14 findings with two CRITICAL items that touch
agent identity + auto-update integrity. Fixes span Rust, TypeScript,
and HTML; not a single-author one-shot.

## Findings — Agent

### CRITICAL

#### TASK-040-A — Path traversal in integrity command handlers
**Severity:** CRITICAL
**File:** `agent/src/integrity.rs:250-258` (`cmd_watch_delete`); same
pattern in `cmd_watch_get`, `cmd_watch_reset_baseline`,
`cmd_snapshot_*`, `cmd_diff_*`. Input plumbing at
`agent/src/grpc/stream.rs:600, 605, 622, 627, 632, 637, 642`.

Every handler builds `Store { root: integrity_root().join(watch_id) }`
from a cloud-supplied `watch_id`. `Path::join` honours `..`. With
`watch_id = "../../../../etc"`, `cmd_watch_delete` reaches
`fs::remove_dir_all("/var/lib/vezha/integrity/../../../../etc")` →
**`/etc`**. Same risk in every other handler that constructs a path
from the parameter.

**Attacker scenario:** A compromised cloud (or any code that pivots
through it — including a malicious admin in another tenant, an SSRF in
the cloud, or the agent-impersonation path in TASK-039-A) sends
`Command{cmd_id=DirWatchDelete, params={"watch_id":"../../../../"}}`.
Agent runs as root → host file system destroyed.

**Fix:** validate `watch_id` and `report_id` match
`^[0-9a-f-]{36}$` (UUID) at the gRPC dispatcher
(`agent/src/grpc/stream.rs`) before any handler is called. Reject any
input containing `/`, `\`, `..`, or NUL. Same validation for `from_ts`
and `to_ts`.

#### TASK-040-B — No signature on auto-update; cloud-supplied SHA defeats integrity check
**Severity:** CRITICAL
**File:** `agent/src/upgrade.rs:6-63`.

`perform_upgrade(url, expected_sha256, target_version)` takes both the
download URL **and** the expected hash from the same cloud command
(plumbed from `stream.rs:484-486`). The hash check is checksum-vs-
checksum, not signature-vs-pubkey. A compromised cloud trivially
supplies any binary plus its matching SHA-256.
Compounding: `download_file` (`:175-186`) uses plain
`reqwest::Client::new()` with no certificate pinning, no proxy
honoured, accepts any HTTPS site or `http://`.

**Attacker scenario:** anyone with write access to the upgrade
orchestration (cloud DB, deploy pipeline, malicious staff, RCE on
cloud) issues `UpgradeAgent{download_url:"http://attacker/x",
expected_sha256:"<sha of x>"}`. Every customer agent fetches and
executes attacker's binary as root.

**Fix:** embed an Ed25519 / Cosign public key in the agent at build
time. Require the cloud to ship a detached signature alongside the
URL+SHA. Verify signature over `(version || sha256)` before swap.
Reject `http://` URLs.

### HIGH

#### TASK-040-C — Agent runs every privileged command as root forever (no privilege drop)
**Severity:** HIGH
**File:** `agent/src/terminal/pty_session.rs:38-163`; install path in
`agent/src/main.rs`.

The PTY shell (`/bin/sh -l`) and `docker exec` PTY both inherit the
agent's UID. Agent is installed as a systemd service running as root.
Every browser-side terminal session is a root shell on the host.
`docker_action`, `docker_image_prune`, `docker_logs` go straight to
the docker socket as root.

**Attacker scenario:** any compromised cloud opens a `TerminalStart`
for any server and gets a root shell — no further escalation needed.
No per-command authorisation, no break-glass workflow, no MFA.

**Fix:** at minimum, require the cloud to send a per-session,
user-issued, server-signed authorisation token (separate from the mTLS
bootstrap) that the agent verifies before spawning a PTY. Better:
drop privs (`setresuid`) for the PTY child to a configured non-root
user, or require an explicit local "shell-allowed" toggle in
`agent.toml`.

#### TASK-040-D — `proxy_in_use=false` path leaks host public IP to ipify.org
**Severity:** HIGH
**File:** `agent/src/grpc/stream.rs:751-761` (`discover_public_ip`).

On every reconnect, agent calls `https://api.ipify.org` with
`.no_proxy()`. A customer who specifically configured a proxy to hide
their host's IP from external services has that effort silently
bypassed; the IP is sent to a third-party SaaS, then to the cloud in
the `Hello` message.

**Fix:** make ipify lookup opt-in. Resolve public IP server-side from
the gRPC peer address instead.

#### TASK-040-E — gRPC error logging dumps response trailers
**Severity:** HIGH
**File:** `agent/src/grpc/client.rs:38-46`.

On any `JoinWithOtp` failure, every gRPC trailer is logged at ERROR
(journald / files readable by anyone with read access). If the cloud
ever reflects the OTP, request-id, or auth metadata in trailers
(common for debug builds), they end up in plaintext logs forever.

**Fix:** whitelist headers to log (`grpc-status`, `grpc-message`);
redact everything else.

### MEDIUM

#### TASK-040-F — Cert dir + config dir lack restrictive perms
**Severity:** MEDIUM
**File:** `agent/src/tls/mod.rs:11-38`, `agent/src/config.rs:69-77`.

Only `client.key` is `chmod 0600`. `client.crt`, `ca.crt`,
`cert_meta.json`, `agent.toml`, and the parent dirs (`/etc/vezha`,
`/var/lib/vezha`) are created with default umask (typically `0755`).
`agent.toml` contains `server_id` (a long-lived identity bearer for
the gRPC stream session) and certificate paths. Any non-root local
user can read it.

**Fix:** chmod `/etc/vezha` and `/var/lib/vezha` to `0700`; chmod
`agent.toml` and `client.crt` to `0600`.

#### TASK-040-G — `docker exec` shell hardcoded `/bin/sh`, container_id from cloud
**Severity:** MEDIUM
**File:** `agent/src/terminal/pty_session.rs:182-185`.

`cmd.args(["exec", "-it", container_id, "/bin/sh"])` — args form, no
shell-injection from `container_id`, but cloud picks any container,
including ones bind-mounting host paths. Combined with TASK-040-C
(root agent), the cloud can `docker exec` into a privileged container,
escape, own the host. Also: `docker_image_prune` (`stream.rs:460`)
wipes all dangling images — destructive primitive with no
confirmation.

**Fix:** refuse `docker exec` for containers running with
`--privileged`, `--pid=host`, or sensitive bind mounts; or require a
user-issued per-action token (see TASK-040-C).

#### TASK-040-H — Forensic / diff temp files written world-readable in `/tmp`
**Severity:** MEDIUM
**Files:** `agent/src/integrity.rs:398`,
`agent/src/metrics/webstats.rs:1232`.

On Linux `/tmp` is shared. Files contain integrity diff output (full
file paths, hashes) and forensic web-log scans (request paths, IPs).
Default umask (no chmod). Any local user can read them between scan
completion and DELETE.

**Fix:** chmod 0600 on create, or write under `/var/lib/vezha/tmp/`
with 0700 dir.

### LOW

#### TASK-040-I — `DirWatchSet` has no path allowlist
**Severity:** LOW (pairs with TASK-040-A; the cloud can already path-
traverse, this is the "expected use" oracle)
**File:** `agent/src/integrity.rs:159-227`.

Only restriction is `is_absolute() && is_dir()`. A compromised cloud
can request a watch on `/root/.ssh`, then call `cmd_diff_fetch` to
obtain SHA-256 hashes of `id_rsa` plus their sizes — offline-crackable
for weak keys, and a powerful filesystem-listing oracle (every file
path under any directory).

**Fix:** operator-side allowlist in `agent.toml`
(`integrity_allowed_paths = ["/var/www", ...]`); reject any watch path
not under it.

#### TASK-040-J — Bootstrap-token-related logs may spill on cert renewal
**Severity:** LOW
**File:** `agent/src/grpc/stream.rs:54`; pairs with TASK-040-E.

The bootstrap token itself isn't logged, but the next `mint_cert` call
logs full trailers on error. If cert-mint failure ever leaks the
token via trailers, it ends up in logs.

**Fix:** covered by the TASK-040-E whitelist.

## Findings — Frontend

### HIGH

#### TASK-040-K — Access + refresh tokens in localStorage; XSS-to-account-takeover
**Severity:** HIGH
**File:** `frontend/src/app/core/auth/auth.service.ts:233-246`.

Both `vezha_access_token` and `vezha_refresh_token` live in
`localStorage`. Any XSS in any third-party JS, any future Angular
template injection, or a compromised CDN dependency reads them and
exfiltrates. Refresh token is long-lived; one XSS = persistent access.
No CSP (TASK-040-L) means an attacker doesn't even need to bypass one.

**Fix:** move tokens to httpOnly + Secure + SameSite=Strict cookies
issued by the backend (treat the refresh token like a session
cookie); the SPA never touches them. Coordinate with TASK-039-D
(WebSocket auth header) so the cookie also covers the WS upgrade.

#### TASK-040-L — No Content-Security-Policy header anywhere
**Severity:** HIGH
**Files:** `frontend/src/index.html` (no `<meta>` CSP); backend serves
no `Content-Security-Policy` header
(`grep -rn "Content-Security-Policy" rust-backend/crates/...src/`
empty).

The SPA pulls a stylesheet from `cdn.jsdelivr.net`
(`index.html:9`) — a supply-chain compromise of jsdelivr enables
script-via-CSS or worse.

**Attacker scenario:** jsdelivr or any future inline-injection bug →
arbitrary script execution → reads localStorage tokens (TASK-040-K).

**Fix:** backend sends
`Content-Security-Policy: default-src 'self'; style-src 'self'
cdn.jsdelivr.net; script-src 'self'; object-src 'none'; frame-ancestors
'none'; base-uri 'self'`. Pin jsdelivr to SRI hash.

### MEDIUM

#### TASK-040-M — Token expiry race; refresh-token expiry not checked
**Severity:** MEDIUM
**File:** `frontend/src/app/core/auth/auth.interceptor.ts:36-65`,
`auth.service.ts:264-306` (`restoreSession`).

Interceptor only refreshes on a 401 response. `restoreSession` does
not check whether the refresh_token itself is expired before silently
retrying with it.

**Fix:** decode refresh-token expiry in `restoreSession`; if expired,
jump straight to `clearSession()`.

### LOW

#### TASK-040-N — OIDC config cached in localStorage
**Severity:** LOW (depends on TASK-040-L being unfixed to be exploitable)
**File:** `frontend/src/app/core/auth/auth.service.ts:382-400`.

`OIDC_CONFIG_KEY` (issuer URL, client ID) cached in localStorage. If
an attacker can write to localStorage (XSS), they swap `issuerUrl` to
attacker-controlled — next `login()` sends the user (and the auth
code) to attacker.

**Fix:** don't cache, or verify against a hardcoded allowlist of
issuers before use.

## Execution Order

Sequencing matters because fixes interact across services.

**Phase 1 — must ship together (mTLS rollout):**
1. TASK-039-A + TASK-039-C (cloud) and the agent-side acceptance of
   the new cert format (no separate sub-task; happens inside
   TASK-040-A scope work).
2. TASK-040-A (path traversal validation at the agent dispatcher) —
   independent landing, but the fix prevents the worst outcome of
   any cloud compromise during phase 1 rollout.
3. TASK-040-B (signed updates) — independent, ship in parallel with
   phase 1 if pubkey infrastructure is ready.

**Phase 2 — auth surface:**
4. TASK-040-K + TASK-040-L (tokens off localStorage + CSP) —
   coordinate with TASK-039-D (WebSocket auth). All three move
   together.
5. TASK-039-E (WS expiry re-validation) once tokens are in cookies.

**Phase 3 — defence in depth (parallel):**
6. TASK-040-C (privilege drop / per-session token) — biggest agent
   change. Behaviour-flag it.
7. TASK-040-E + TASK-040-J (log redaction) — single edit.
8. TASK-040-F + TASK-040-H (file permissions) — single PR.
9. TASK-040-D (public IP discovery via cloud).
10. TASK-040-G (docker-exec policy).
11. TASK-040-I (path allowlist).
12. TASK-040-M + TASK-040-N (frontend hardening).

## What was checked and ruled out

- Agent `Command::new` / process spawn sites: enumerated, all use
  arg-form `args([...])` (no shell-string interpolation). Container
  IDs and shell paths are not concatenated into a string passed to
  `sh -c`.
- Agent gRPC client: uses `tonic::transport::Channel` with default
  webpki TLS, no `danger_*` flags. Cert validation is correct on the
  agent side as long as the cloud has TLS (TASK-039-C — currently it
  doesn't).
- Frontend: no `innerHTML` or `bypassSecurityTrust*` calls on
  attacker-controlled strings (rg for `innerHTML`, `bypassSecurity`
  came back clean against server-supplied content).
- Frontend uses `Authorization: Bearer` headers, not cookies, so CSRF
  is not currently exploitable. **But** if TASK-040-K migrates to
  cookies, the CSRF defence must land in the same change (SameSite
  alone is not enough for cross-subdomain layouts).
