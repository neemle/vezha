# TASK.md — Vezha v1 (Deterministic Build Spec for Codex/Claude)

This document is a fully-determined implementation task/spec for building **Vezha v1**, a real-time server monitoring + management SaaS with an on-host agent. It is written to be directly consumed by automated coding tools (Codex/Claude) with minimal ambiguity.

---

## 0) Glossary

- **Customer**: a paying tenant account.
- **Cluster**: customer-defined group of servers; access control is per cluster; cluster also holds metric configuration.
- **Server**: a registered machine instance with immutable `server_id` (UUID).
- **Agent**: installed daemon/service on a server. Connects to SaaS via one permanent gRPC stream.
- **License levels**:
  - `360`: host metrics (system-wide and per-dimension: core/iface/disk/mount)
  - `720`: `360` + process monitoring (TOPN host and docker, drill-down via watches)
  - `total`: `720` + management commands + VNC sessions (mac/windows) + SSH key ops (linux)
- **Ingest mode**:
  - `ACTIVE`: telemetry accepted (stored + live view)
  - `IGNORE`: telemetry dropped, management disabled, but **events** still accepted
- **Global (cluster) incidents**: visible to **all users in the cluster**, including Viewer.
- **Per-user alerts/incidents**: created from user-owned alert rules; viewers cannot create rules.

---

## 1) Target Platforms

### Agent OS support (MUST)
- Linux (including CentOS 7)
- Windows 10+
- macOS (x64 + aarch64)

### Agent packaging (MUST)
- Provide install/uninstall to register as a service/daemon:
  - Linux: systemd service
  - macOS: launchd LaunchDaemon
  - Windows: Windows Service
- Agent binary MUST support:
  - HTTP(S) proxy and SOCKS5 proxy for outbound connection
  - Custom CA certificate bundle append (enterprise TLS)

### Remote desktop (MUST)
- macOS: use OS built-in screen sharing/VNC (enabled only during session)
- Windows: agent-embedded VNC server (only during session)
- Remote desktop MUST be tunneled through the existing agent gRPC connection. Do not expose port 5900 publicly.

---

## 2) High-level System Architecture

### Services (MUST)
1. **Business API** (tenant/users/clusters/servers/rules/config)
2. **Enrollment Service** (OTP join and reconnect OTP; certificate minting)
3. **Ingress** (agent gRPC stream termination; session singleton enforcement; live view buffering; publish accepted events to RabbitMQ)
4. **LiveView Gateway** (web clients subscribe; routes/proxies to correct ingress owner via Redis)
5. **Alert Evaluator** (consumes telemetry from Rabbit; updates Redis sliding windows; evaluates per-user rules; creates incidents)
6. **Notification Service** (email + telegram)
7. **Audit Export Job** (exports audit rows to S3 daily; prunes DB retention)

### Data Stores (MUST)
- Business DB: PostgreSQL (non-timeseries business data)
- Metrics DB: TimescaleDB (hypertables; 1-day chunks; retention 30 days)
- Redis: session ownership leases + alert sliding window state + process watches + config cache
- RabbitMQ: event bus, ordered per `server_id`
- S3: audit exports (zipped CSV)

---

## 3) Roles and Access Control

### Cluster roles (MUST)
- Owner, Admin, Manager, Viewer (assigned per cluster membership).
- Platform Admin (SaaS operator, cross-customer): can manage license, block customers, manage geo blocks, manage per-customer policies.

### Permissions (MUST)
- Viewer: read-only; cannot create per-user rules; cannot run management/VNC/SSH commands.
- Manager: can create/edit/delete **own** per-user alert rules; cannot run management/VNC/SSH.
- Admin + Owner: can run management/VNC/SSH (subject to plan `total`) and view all cluster global incidents/events.
- All users in cluster can see **global incidents/events** (offline, removable storage, login events).

---

## 4) Enrollment and Identity

### OTP join (MUST)
- Customer invites server to a cluster -> system shows 6-digit OTP.
- OTP TTL: **10 minutes**, single-use.
- On first run, agent asks:
  - (A) New server -> OTP join
  - (B) Existing server -> reconnect OTP flow (see below)

### Reconnect OTP (MUST)
- For reinstall/migration: user obtains a **reconnect OTP** from UI for an existing `server_id`.
- Reconnect OTP TTL: **10 minutes**, single-use.
- Agent uses reconnect OTP to mint new credentials (cert).

### Agent auth (MUST)
- Permanent gRPC stream authentication is **mTLS** bound to `server_id`.
- Enrollment service mints a client certificate for the agent:
  - Cert subject/SAN includes `server_id`
- mTLS cert rotation:
  - Agent renews cert when `now > (not_after - 7 days)`.

---

## 5) Connection Model and Session Singleton

### Single active connection (MUST)
- Only one active gRPC stream per `server_id`.
- Enforced across ingress replicas using Redis lease.

### Policy for concurrent connections (MUST)
- “New wins”: when a new valid session connects, old session is closed.

### Redis lease (MUST)
- Key: `sess:owner:{server_id}` -> value `{ingress_instance_id}`
- TTL: 60 seconds
- Ingress renews TTL every 10 seconds while stream is healthy.

---

## 6) IP and Geo Policies

### IP discovery (MUST)
- IP discovery must NEVER be user-entered.
- Agent sends:
  - `proxy_in_use`, `proxy_type`
  - `agent_public_ip` (auto-discovered best-effort; may be empty)
  - `local_ips[]` (diagnostics)
- Ingress always records:
  - `observed_ip` from transport (after trusted proxy handling)
  - `agent_public_ip` (claimed; audit/display only)

### Effective identity IP (MUST)
Used for **Geo blocking** and **“server-id abuse detection”**:

- If `proxy_in_use=false`: `effective_ip = observed_ip`
- If `proxy_in_use=true` and `agent_public_ip` was discovered via direct reflector call: `effective_ip = agent_public_ip`
- Else: `effective_ip = observed_ip`

### IP mismatch policy (MUST)
- Configurable per customer by Platform Admin; default from ENV.
- Policies:
  - `REJECT`: reject stream if `effective_ip != pinned_ip`
  - `IGNORE`: accept stream but set ingest mode IGNORE with reason IP_MISMATCH
  - `ALLOW`: accept stream and keep ingest ACTIVE (still audit mismatch)
- Pinning:
  - On initial join, store `pinned_ip = effective_ip`.
  - Pinned IP can only change via **re-add (OTP join)**.

### GeoIP blocking (MUST)
- Use MaxMind GeoLite2 initially (free); later paid DB can replace with same interface.
- Platform Admin can block by continent/country/subdivision/city.
- If blocked -> ingest mode = IGNORE, reason `GEO_BLOCKED`.

---

## 7) License and Ingest Mode

### License expired behavior (MUST)
- If license expired: stream is **ADMITTED**, ingest mode = **IGNORE**, reason `LICENSE_EXPIRED`.
- While IGNORE:
  - Telemetry samples are dropped (no Timescale writes; no live view)
  - Management/VNC/SSH disabled
  - **Events are still accepted**: Heartbeat, login events, removable storage events

### Platform pause (MUST)
- Platform Admin can set `platform_paused=true` per server.
- If paused -> ingest mode IGNORE, reason `PLATFORM_PAUSED`.

---

## 8) Metrics Model

### Sampling cadence (MUST)
- 1 sample per second (`1 Hz`) when ingest mode ACTIVE.
- Agent sends Heartbeat every 10s when ingest mode IGNORE.

### Metric keys (MUST, v1)
All values are `double` (float64). Units are binary and explicit:

CPU:
- `cpu.total_pct` (0..100)
- `cpu.core_pct` label: `core=<int>`
- `cpu.core_iowait_pct` label: `core=<int>`

Network (per interface):
- `net.rx_kib_s` label: `iface=<string>`
- `net.tx_kib_s` label: `iface=<string>`

Disk (per device):
- `disk.read_iops` label: `device=<string>`
- `disk.write_iops` label: `device=<string>`
- `disk.read_kib_s` label: `device=<string>`
- `disk.write_kib_s` label: `device=<string>`

Memory:
- `mem.ram_used_mib`
- `mem.ram_total_mib`

Filesystem (per mount):
- `fs.free_mib` label: `mount=<string>`
- `fs.total_mib` label: `mount=<string>`

Process groups (only for license >= 720):
- `proc.cpu_pct`
- `proc.rss_mib`
- `proc.read_kib_s`
- `proc.write_kib_s`

Process group labels:
- `group_kind = host | docker`
- `group_id = <stable string>`
- For host groups:
  - `systemd_unit=<string>` OR `exe=<string>`
- For docker groups (best effort):
  - `stack=<string>` (if known)
  - `service=<string>` (if known)
  - `image=<string>` (if known)

### TOPN defaults (MUST)
- TOPN size is ENV: `VEZHA_TOPN_DEFAULT` (default = **50**).
- Agent maintains two leaderboards:
  - `topn_host` (host groups)
  - `topn_docker` (docker groups)

### Drill-down watches (MUST)
- When user selects a process/group in UI, platform creates a watch with TTL.
- Watch TTL default = 5 minutes.
- Watched groups are always included in telemetry even if not in TOPN.
- Optional detail includes child process aggregation.

---

## 9) Events (Non-metric)

### Login events (MUST)
Agent emits `UserSessionEvent`:
- `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `LOGOUT`
- includes username, method, source IP (if known), session/logon id.
  Visibility: all cluster users.

### Removable storage events (MUST)
Agent emits `RemovableStorageEvent`:
- `MOUNTED`, `UNMOUNTED`
- includes device id, mountpoint, fs type, total/free bytes.
- Include `free_delta_bytes` if computable:
  - `free_delta_bytes = free_at_mount - last_known_free_before_unmount`
- Incident type: `removable_storage_change` (cluster-global, visible to all cluster users).
  Notification text MUST use provable language: “free space changed by X bytes while mounted”.

---

## 10) gRPC Interfaces

### 10.1 Agent permanent stream (MUST)
- Single bidi stream per server: `AgentControl.Connect(stream AgentToServer) returns (stream ServerToAgent)`
- First message from agent MUST be `Hello`.
- First message from server MUST be `Welcome`.

Welcome includes:
- admission: ADMITTED/REJECTED (+ reason)
- ingest_mode: ACTIVE/IGNORE (+ ignore reasons)
- effective license level + expiration
- effective ip_mismatch_policy
- initial config snapshot (metric profile, TOPN, watches cap)

### 10.2 Live view subscription (MUST)
- Web clients call: `LiveView.Subscribe(...) returns (stream TelemetrySample)`
- Live view is sourced from ingress in-memory ring buffer:
  - Buffer length `M` minutes, ENV `LIVEVIEW_BUFFER_MINUTES` default 10
- When server ingest is IGNORE, live view returns:
  - status message with ignore reasons
  - no telemetry points.

### 10.3 Enrollment APIs (MUST)
Implement either gRPC unary or REST:
- `JoinWithOtp(otp, cluster_id)` -> returns `server_id`, bootstrap token, pinned_ip info
- `ReconnectWithOtp(server_id, reconnect_otp)` -> returns bootstrap token
- `MintCert(bootstrap_token)` -> returns client cert + key + ca chain

---

## 11) Alerting and Sliding Windows

### Alert rules (MUST)
- All non-global alerts are per-user rules.
- Viewer cannot create rules.
- Rule fields:
  - user_id, cluster_id
  - metric_key, dimension_filter (labels matchers)
  - comparator: ABOVE | BELOW
  - warn enabled + threshold
  - crit enabled + threshold
  - cooldown_seconds
  - channels: email/telegram

### Sliding window averaging (MUST)
- Window sizes are cluster-per-metric.
- Default window = 10 seconds if not configured.
- Decision value = average over last W seconds.
- Warmup: do not evaluate until `count >= min(3, W)`.
- Missing samples:
  - if telemetry `seq` is non-consecutive OR session_id changes, reset window state and warmup again.

### Redis window state (MUST)
- Config key: `cfg:win:{cluster_id}` hash `{metric_key => window_seconds}`
- Window key: `win:{cluster_id}:{server_id}:{metric_key}:{dim_hash}` stores:
  - w, sum, count, idx, last_session_id, last_seq, ring values

### Global incidents (MUST)
- `server_offline`:
  - triggered when no heartbeat/telemetry for `offline_threshold_seconds` (cluster setting, default 60)
- `removable_storage_change`:
  - triggered from removable storage events
- Global incidents visible to all cluster users.
- Notifications:
  - always notify cluster owners
  - others opt-in via notification preferences

---

## 12) Notifications

### Channels (MUST)
- Email
- Telegram (user links via bot)

### Telegram linking (MUST)
- User requests link token in UI.
- Bot command: `/link <token>`.
- SaaS binds telegram chat_id to user.

---

## 13) Data Persistence

### Business DB (Postgres) (MUST)
Tables (minimum):
- users, customers, clusters, servers
- cluster_access_grants (invitation+membership)
- alert_rules
- incidents, incident_events
- notification_channels, telegram_link_tokens
- audit_log (append-only)

Retention:
- audit_log kept 30 days in DB.

### Metrics DB (Timescale) (MUST)
- Hypertables for host metrics and process-group metrics.
- Chunk interval: 1 day
- Retention: 30 days (drop older)
- Compression: enabled after 2 days (policy)

### Live view buffer (MUST)
- Ingress keeps per-server ring buffer in memory for last `M` minutes.

---

## 14) Audit Logging and Export

### Audit (MUST)
All activities are audited, including:
- enroll/join/reconnect, connect/disconnect, policy changes
- config changes, rule CRUD, incident lifecycle
- management/VNC/SSH sessions (metadata only)

### Export to S3 (MUST)
- Daily job exports previous day audit rows per cluster to S3.
- Format: ZIP containing a single CSV file named `audit.csv`.
- Object key:
  `s3://<bucket>/audit/cluster_id=<cluster_id>/year=YYYY/month=MM/day=DD/audit.zip`
- After successful export, DB retention policy deletes audit rows older than 30 days.

---

## 15) Prometheus

### Internal (MUST)
Every service exposes `/metrics` for internal Prometheus:
- connected servers
- ingest ignored servers by reason
- telemetry throughput
- queue lag
- Timescale write latency/errors
- notifications sent/failed

### Customer pull export (MUST)
Expose a per-customer authenticated endpoint for Prometheus scrape.
- Export depends on customer plan:
  - 360: host metrics only
  - 720+: host + process-group TOPN summaries
- Do NOT export per-PID metrics by default (cardinality control).

---

## 16) Event Bus (RabbitMQ)

### Ordering guarantee (MUST)
- Use routing key = `server_id`.
- Ensure events for a given `server_id` are processed in order by a single consumer.
- Still enforce dedup using `(session_id, seq)`.

### Topics (logical) (MUST)
- `agent.session.connected`, `agent.session.disconnected`
- `agent.policy.changed`
- `telemetry.accepted` (only when ingest ACTIVE)
- `event.user_session` (login/logout)
- `event.removable_storage`
- `incident.started`, `incident.ended`
- `notification.request`, `notification.result`
- `audit.append`

---

## 17) Deliverables

### MUST deliver:
1. Final `.proto` file implementing:
  - AgentControl.Connect bidi stream with Hello/Welcome/Policy/Config/Commands
  - LiveView.Subscribe stream
  - Event messages: UserSessionEvent, RemovableStorageEvent
  - Process watch configuration
2. Agent (Rust) that:
  - installs/uninstalls service/daemon on Linux/mac/Windows
  - supports HTTP(S)/SOCKS5 proxy and custom CA
  - streams telemetry at 1Hz when ACTIVE
  - streams events always (even when IGNORE)
  - supports mac built-in screen sharing session and windows embedded VNC session tunneled
3. Ingress service:
  - Redis singleton session lease
  - accept/ignore/reject handshake logic
  - live view buffer
  - publishes accepted telemetry/events to Rabbit
4. Alert evaluator:
  - Redis sliding windows per cluster metric_key
  - per-user rules evaluation
  - creates incidents and triggers notifications
  - offline incident generation
5. Metrics persistence:
  - Timescale hypertables + 1-day chunks + 30-day retention policy
6. Notifications:
  - email + telegram linking and sending
7. Audit:
  - append-only audit_log
  - daily export to S3 as zip csv per cluster

---

## 18) Acceptance Tests (MUST)

### Enrollment
- OTP join succeeds; server receives server_id and mTLS cert minted.
- Reconnect OTP succeeds for existing server_id.

### Connection
- Only one stream active per server_id; “new wins” closes old.

### License expired
- Stream admitted, ingest IGNORE, telemetry dropped.
- Login/removable events still accepted and visible to cluster users.

### Proxy + IP discovery
- With proxy enabled, agent sends proxy flags and auto-discovered public IP when available.
- Geo blocking uses effective identity IP rules defined above.

### Live view
- Shows last 10 minutes when ingest ACTIVE.
- Shows “ignored” status and no data when ingest IGNORE.

### Alerting
- Sliding window average determines alert state.
- Missing samples reset warmup.
- Offline incident triggers after threshold (default 60s).
- Removable storage incident triggers on mount/unmount with delta in message.
- Global incidents visible to all cluster users.

### Audit
- All actions append audit row.
- Daily export produces S3 object per cluster/day.

---

## 19) Environment Variables (MUST defaults)

- `VEZHA_TOPN_DEFAULT=50`
- `LIVEVIEW_BUFFER_MINUTES=10`
- `DEFAULT_METRIC_WINDOW_SECONDS=10`
- `DEFAULT_OFFLINE_THRESHOLD_SECONDS=60`
- `DEFAULT_IP_MISMATCH_POLICY=REJECT`
- `AUDIT_DB_RETENTION_DAYS=30`
- `TIMESCALE_RETENTION_DAYS=30`
- `TIMESCALE_CHUNK_INTERVAL_DAYS=1`

---

## 20) Non-goals (v1)

- Full per-PID monitoring of all processes every second.
- Persistent VNC enablement.
- Long-term metrics retention in SaaS beyond 30 days (customers use Prometheus export).

---
