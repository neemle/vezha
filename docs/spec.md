# Vezha Specification

**Version:** 2026-04-13
**Source of truth:** Reconstructed from current Rust backend (`main.rs`, `alert_eval.rs`, `notify.rs`, `grpc_modes.rs`, `metrics.rs`), proto definitions (`proto/vezha/v1/`), Angular frontend (`app.routes.ts`, models, services), Docker Compose configuration, and CI/CD workflows.

---

## 1. System Overview

Vezha is a multi-tenant infrastructure monitoring and remote-operations platform. It solves the problem of real-time visibility into distributed server fleets by collecting 1 Hz telemetry from lightweight agents, evaluating alert rules against metric windows, and providing remote access (terminal, VNC, Docker exec) through a browser-based UI.

The platform enforces license-gated feature access (360 / 720 / Total), role-based cluster membership (Owner / Admin / Manager / Viewer), OIDC authentication via Keycloak, and geo-blocking at both per-user and global levels.

---

## 2. High-Level Architecture

```mermaid
flowchart LR
    subgraph Agents
        AG1[vezha-agent]
        AG2[vezha-agent]
    end

    subgraph "Backend Services (single binary, MODE-selected)"
        ENR[Enrollment<br/>gRPC]
        ING[Ingress<br/>gRPC bidi]
        BA[Business API<br/>REST + WS + SSE]
        LV[Live View<br/>SSE relay]
        AE[Alert Evaluator]
        NOT[Notifications]
        AEX[Audit Export]
        MIG[DB Migrator]
    end

    subgraph Infrastructure
        PG[(PostgreSQL 18<br/>Business DB)]
        TS[(TimescaleDB<br/>Metrics DB)]
        RD[(Redis 7)]
        NATS[NATS JetStream]
        KC[Keycloak 26.1]
        S3[MinIO / S3]
    end

    subgraph Browser
        SPA[Angular 21 SPA]
    end

    AG1 & AG2 -- "gRPC: JoinWithOtp / ReconnectWithOtp / MintCert" --> ENR
    AG1 & AG2 -- "gRPC bidi: AgentStream" --> ING
    ING -- "publish: vezha.telemetry.accepted" --> NATS
    NATS -- "subscribe: vezha.telemetry.accepted" --> AE
    NATS -- "subscribe: vezha.notification.request" --> NOT
    NATS -- "subscribe: telemetry relay" --> LV
    BA -- REST/WS/SSE --> SPA
    BA --> PG & TS & RD & NATS
    AE --> PG & TS & RD
    AEX --> PG & S3
    LV --> RD & NATS
    SPA -- "Traefik" --> BA
    KC -- OIDC --> BA
```

---

## 3. Service Modes

The `vezha-backend` binary is a single executable that operates in one of eight modes selected by the `MODE` environment variable.

| Mode | Description | Dependencies |
|---|---|---|
| `business-api` | HTTP REST API, WebSocket (admin dashboard), SSE (live telemetry, historical metrics), SPA static file serving, Keycloak user sync, Prometheus metrics endpoint, agent download serving | PostgreSQL, TimescaleDB, Redis, NATS, Keycloak |
| `enrollment` | gRPC service: `JoinWithOtp`, `ReconnectWithOtp`, `MintCert` for agent onboarding and certificate management | PostgreSQL, Redis, NATS |
| `ingress` | gRPC bidirectional streaming: `AgentStream` for telemetry ingestion, command dispatch, terminal/VNC tunnels. Publishes accepted telemetry to NATS | PostgreSQL, Redis, NATS |
| `live-view` | Subscribes to NATS telemetry and relays to browser SSE connections. gRPC service: `LiveView.Subscribe` | Redis, NATS |
| `alert-evaluator` | Subscribes to `vezha.telemetry.accepted` on NATS, evaluates alert rules against windowed metric averages, creates/resolves incidents, publishes notification requests. Runs hourly retention cleanup | PostgreSQL, TimescaleDB, Redis, NATS |
| `notifications` | Subscribes to `vezha.notification.request` on NATS, dispatches via SMTP (email) or Telegram Bot API. Polls Telegram for `/link` commands to complete channel linking | PostgreSQL, Redis, NATS |
| `audit-export` | Exports audit log entries to S3-compatible storage (MinIO) | PostgreSQL, Redis, NATS, MinIO |
| `db-migrator` | Runs database schema migrations against both business and metrics databases | PostgreSQL, TimescaleDB |

---

## 4. API Route Inventory

### 4.1 Infrastructure Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/healthz` | No | Liveness probe (returns 200) |
| GET | `/api/health` | No | Health check with dependency status |
| GET | `/metrics` | No | Prometheus metrics (connected_agents, total_servers, total_clusters, total_users) |
| GET | `/api/downloads/{filename}` | No | Agent binary download (SHA256 checksum provided in headers) |

### 4.2 Authentication Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/api/auth/register` | No | Register new user (delegates to Keycloak; returns 400 in production when provider-managed) |
| POST | `/api/auth/login` | No | Login via OIDC token endpoint (email + password) |
| POST | `/api/auth/refresh` | No | Refresh access token using refresh token |
| GET | `/api/auth/me` | Yes | Get current user profile (id, email, name, isPlatformAdmin) |
| GET | `/api/auth/oidc-config` | No | Get OIDC configuration (issuerUrl, clientId) for frontend redirect |

### 4.3 Cluster Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/api/clusters` | Yes | Create a new cluster |
| GET | `/api/clusters` | Yes | List clusters the user owns or is a member of |
| GET | `/api/clusters/{cluster_id}` | Yes | Get cluster details |
| PUT | `/api/clusters/{cluster_id}` | Yes | Update cluster (name, offlineThresholdSeconds, metricWindowConfigJson, selectedCharts, enabledCollectors) |
| DELETE | `/api/clusters/{cluster_id}` | Yes | Delete cluster (fails 409 if servers exist) |
| GET | `/api/clusters/{cluster_id}/my-role` | Yes | Get current user's role in cluster |
| GET | `/api/clusters/{cluster_id}/stats` | Yes | Get cluster stats (totalServers, onlineServers, unacknowledgedIncidents, activeIncidents) |

### 4.4 Cluster Member Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/clusters/{cluster_id}/members` | Yes | List cluster members (userId, email, name, role) |
| POST | `/api/clusters/{cluster_id}/members` | Yes | Invite/add member by email with role |
| PUT | `/api/clusters/{cluster_id}/members/{user_id}` | Yes | Update member role |
| DELETE | `/api/clusters/{cluster_id}/members/{user_id}` | Yes | Remove member from cluster |

### 4.5 Cluster Invitation Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/clusters/{cluster_id}/invitations` | Yes | List pending invitations |
| PUT | `/api/clusters/{cluster_id}/invitations/{invitation_id}` | Yes | Update invitation role |
| DELETE | `/api/clusters/{cluster_id}/invitations/{invitation_id}` | Yes | Cancel invitation |

### 4.6 Server Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/clusters/{cluster_id}/servers` | Yes | List servers in cluster |
| GET | `/api/clusters/{cluster_id}/servers/{server_id}` | Yes | Get server details |
| PUT | `/api/clusters/{cluster_id}/servers/{server_id}` | Yes | Update server (name, ingestMode, alias) |
| DELETE | `/api/clusters/{cluster_id}/servers/{server_id}` | Yes | Delete server |
| PUT | `/api/clusters/{cluster_id}/servers/{server_id}/pause` | Yes | Pause/unpause server (platformPaused) |
| POST | `/api/clusters/{cluster_id}/servers/{server_id}/upgrade` | Yes | Trigger agent self-upgrade (returns targetVersion, downloadUrl, expectedSha256, fileSize) |
| POST | `/api/clusters/{cluster_id}/servers/generate-otp` | Yes | Generate OTP for new server enrollment |
| POST | `/api/clusters/{cluster_id}/servers/{server_id}/reconnect-otp` | Yes | Generate reconnect OTP for existing server |

### 4.7 Server License Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/clusters/{cluster_id}/servers/{server_id}/license-assignments` | Yes | List license assignments for server |
| POST | `/api/clusters/{cluster_id}/servers/{server_id}/license-assignments` | Yes | Assign license to server |
| GET | `/api/clusters/{cluster_id}/servers/{server_id}/license-log` | Yes | Get daily license log for server |

### 4.8 Metrics Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/clusters/{cluster_id}/servers/{server_id}/metrics-range` | Yes | Get earliest/latest metric timestamps for server |
| GET | `/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics` | Yes | Get historical metrics (bucketed avg/min/max for host and process metrics) |
| GET | `/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics-stream` | Yes (token param) | SSE stream for progressive historical metric loading |
| GET | `/api/clusters/{cluster_id}/servers/{server_id}/live-telemetry` | Yes (token param) | SSE stream for real-time telemetry (1 Hz) |

### 4.9 Alert Rule Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/alert-rules` | Yes | List all alert rules for current user (across clusters) |
| POST | `/api/clusters/{cluster_id}/alert-rules` | Yes | Create alert rule |
| GET | `/api/clusters/{cluster_id}/alert-rules` | Yes | List alert rules for cluster |
| PUT | `/api/clusters/{cluster_id}/alert-rules/{rule_id}` | Yes | Update alert rule |
| DELETE | `/api/clusters/{cluster_id}/alert-rules/{rule_id}` | Yes | Delete alert rule |

### 4.10 Alert Rule Group Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/api/clusters/{cluster_id}/alert-rule-groups` | Yes | Create alert rule group |
| GET | `/api/clusters/{cluster_id}/alert-rule-groups` | Yes | List alert rule groups for cluster |
| GET | `/api/clusters/{cluster_id}/alert-rule-groups/{group_id}` | Yes | Get alert rule group with rules |
| PUT | `/api/clusters/{cluster_id}/alert-rule-groups/{group_id}` | Yes | Update alert rule group |
| DELETE | `/api/clusters/{cluster_id}/alert-rule-groups/{group_id}` | Yes | Delete alert rule group |

### 4.11 Process Favorite Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/api/clusters/{cluster_id}/process-favorites` | Yes | Create process favorite (cmdline pattern + display name) |
| GET | `/api/clusters/{cluster_id}/process-favorites` | Yes | List process favorites for cluster |
| DELETE | `/api/clusters/{cluster_id}/process-favorites/{favorite_id}` | Yes | Delete process favorite |

### 4.12 Incident Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/clusters/{cluster_id}/incidents` | Yes | List incidents (paginated: total, page, pageSize, items) |
| GET | `/api/clusters/{cluster_id}/incidents/{incident_id}` | Yes | Get incident detail |
| POST | `/api/clusters/{cluster_id}/incidents/{incident_id}/acknowledge` | Yes | Acknowledge incident |
| GET | `/api/clusters/{cluster_id}/incidents/{incident_id}/events` | Yes | Get incident event timeline |
| GET | `/api/clusters/{cluster_id}/incidents/{incident_id}/metrics` | Yes | Get metric snapshots at incident trigger time |

### 4.13 Notification Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/api/notifications/channels` | Yes | Create notification channel (type: Email or Telegram) |
| GET | `/api/notifications/channels` | Yes | List notification channels for current user |
| DELETE | `/api/notifications/channels/{channel_id}` | Yes | Delete notification channel |
| PUT | `/api/notifications/channels/{channel_id}/display-name` | Yes | Update channel display name |
| POST | `/api/notifications/telegram/link` | Yes | Create Telegram linking token (returns token + expiresAt) |
| POST | `/api/notifications/channels/{channel_id}/send-otp` | Yes | Send OTP to channel for verification |
| POST | `/api/notifications/channels/{channel_id}/verify-otp` | Yes | Verify OTP to confirm channel |

### 4.14 Audit Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/clusters/{cluster_id}/audit` | Yes | Get audit log entries for cluster (paginated) |

### 4.15 Platform Admin Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/platform-admin/users` | Admin | List all users with license/policy details |
| GET | `/api/platform-admin/clusters` | Admin | List all clusters with owner, customer, server details |
| GET | `/api/platform-admin/servers` | Admin | List all servers with cluster, license, session info |
| GET | `/api/platform-admin/customers` | Admin | List customers (paginated: total, page, pageSize, items) |
| GET | `/api/platform-admin/dashboard` | Admin | WebSocket: real-time admin dashboard (totalUsers, totalAdmins, totalCustomers, totalClusters, totalServers, onlineServers, serversByLicense, activeTerminalSessions, activeVncSessions) |
| GET | `/api/platform-admin/customers/{customer_id}/licenses` | Admin | List licenses for customer |
| POST | `/api/platform-admin/customers/{customer_id}/block` | Admin | Block customer |
| POST | `/api/platform-admin/customers/{customer_id}/unblock` | Admin | Unblock customer |
| DELETE | `/api/platform-admin/customers/{customer_id}` | Admin | Delete customer |
| GET | `/api/platform-admin/geo-blocks/user/{user_id}` | Admin | Get geo-blocks for user |
| POST | `/api/platform-admin/geo-blocks/by-user` | Admin | Create geo-block for user |
| DELETE | `/api/platform-admin/geo-blocks/{geo_block_id}` | Admin | Delete geo-block |
| GET | `/api/platform-admin/global-geo-blocks` | Admin | List global geo-blocks |
| POST | `/api/platform-admin/global-geo-blocks` | Admin | Create global geo-block |
| DELETE | `/api/platform-admin/global-geo-blocks/{id}` | Admin | Delete global geo-block |
| POST | `/api/platform-admin/licenses` | Admin | Create license (customerId, level, durationMonths, startDate) |
| PUT | `/api/platform-admin/licenses/{license_id}/pause` | Admin | Pause license (reason) |
| PUT | `/api/platform-admin/licenses/{license_id}/unpause` | Admin | Unpause license |
| DELETE | `/api/platform-admin/licenses/{license_id}` | Admin | Delete license |
| PUT | `/api/platform-admin/licenses/{license_id}/cancel` | Admin | Cancel license (reason, comment) |
| POST | `/api/platform-admin/servers/{server_id}/issue-license` | Admin | Issue license directly to server (level, startDate, endDate) |
| PUT | `/api/platform-admin/servers/{server_id}/block` | Admin | Block server |
| PUT | `/api/platform-admin/servers/{server_id}/unblock` | Admin | Unblock server |
| PUT | `/api/platform-admin/servers/{server_id}/ip-stick-mode` | Admin | Set IP stick mode for server |
| GET | `/api/platform-admin/servers/{server_id}/license-assignments` | Admin | List license assignments for server (admin view) |
| PUT | `/api/platform-admin/users/{user_id}/license` | Admin | Update user license level |
| PUT | `/api/platform-admin/users/{user_id}/pause` | Admin | Pause/unpause user |
| PUT | `/api/platform-admin/users/{user_id}/ip-policy` | Admin | Update user IP mismatch policy |
| PUT | `/api/platform-admin/users/{user_id}/role` | Admin | Update user platform admin role |
| GET | `/api/platform-admin/servers/disk-usage` | Admin | Get TimescaleDB disk usage per server (rowCount, actualBytes, estimatedBytes, retention) |
| POST | `/api/platform-admin/servers/{server_id}/clear-metrics` | Admin | Clear all metrics for a server |
| POST | `/api/platform-admin/vacuum-metrics` | Admin | Vacuum metrics database |

### 4.16 Prometheus Export Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/prometheus/user/{user_id}` | Yes | Prometheus-format metrics for all servers owned by user |
| GET | `/api/prometheus/server/{server_id}` | Yes | Prometheus-format metrics for a single server |

### 4.17 Docker Management Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/clusters/{cluster_id}/servers/{server_id}/docker/containers` | Yes | List Docker containers (with CPU, memory, I/O metrics) |
| POST | `/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/{container_id}/{action}` | Yes | Control container (start/stop/restart) |
| GET | `/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/{container_id}/logs` | Yes | Get container logs |
| GET | `/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/{container_id}/exec` | Yes | WebSocket: Docker exec into container |
| POST | `/api/clusters/{cluster_id}/servers/{server_id}/docker/images/prune` | Yes | Prune unused Docker images |

### 4.18 Service Management Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/clusters/{cluster_id}/servers/{server_id}/services` | Yes | List systemd/launchd services |
| POST | `/api/clusters/{cluster_id}/servers/{server_id}/services/{service_name}/{action}` | Yes | Control service (start/stop/restart) |

### 4.19 Remote Access Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/clusters/{cluster_id}/servers/{server_id}/terminal` | Yes | WebSocket: interactive terminal (PTY) |
| GET | `/api/clusters/{cluster_id}/servers/{server_id}/vnc` | Yes | WebSocket: VNC remote desktop |

### 4.20 Swagger Routes (non-production only)

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/swagger` | No | Swagger UI |
| GET | `/swagger/` | No | Swagger UI |
| GET | `/swagger/index.html` | No | Swagger UI |
| GET | `/swagger/v1/swagger.json` | No | Swagger/OpenAPI JSON spec |

### 4.21 gRPC Services

#### Enrollment Service (enrollment mode)

| RPC | Request | Response | Description |
|---|---|---|---|
| `JoinWithOtp` | `JoinWithOtpRequest` | `JoinWithOtpResponse` | Join new server to cluster using OTP; returns server_id, bootstrap_token, pinned_ip |
| `ReconnectWithOtp` | `ReconnectWithOtpRequest` | `ReconnectWithOtpResponse` | Reconnect existing server; returns new bootstrap_token |
| `MintCert` | `MintCertRequest` | `MintCertResponse` | Mint TLS client certificate using bootstrap token; returns PEM cert, key, CA chain |

#### AgentControl Service (ingress mode)

| RPC | Request | Response | Description |
|---|---|---|---|
| `AgentStream` | `stream AgentToServer` | `stream ServerToAgent` | Permanent bidirectional stream per agent |

AgentToServer messages: `Hello`, `TelemetrySample`, `HeartbeatEvent`, `UserSessionEvent`, `RemovableStorageEvent`, `CommandResult`, `VncData`, `TerminalData`

ServerToAgent messages: `Welcome`, `PolicyUpdate`, `ConfigUpdate`, `Command`, `SessionEvicted`, `VncData`, `TerminalData`

#### LiveView Service (live-view mode)

| RPC | Request | Response | Description |
|---|---|---|---|
| `Subscribe` | `LiveViewRequest` | `stream LiveViewResponse` | Subscribe to real-time telemetry for a server |

---

## 5. Use Cases

### UC-001 -- User Registration (OIDC Redirect)

**Summary:** User registers an account through the OIDC identity provider (Keycloak).

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant KC as Keycloak

    User->>SPA: Click Register
    SPA->>BA: GET /api/auth/oidc-config
    BA-->>SPA: {issuerUrl, clientId}
    SPA->>KC: Redirect to Keycloak registration
    KC-->>User: Registration form
    User->>KC: Submit registration
    KC-->>SPA: OIDC callback with code
    SPA->>BA: POST /api/auth/login (exchange code)
    BA->>KC: Token endpoint
    KC-->>BA: Access + refresh tokens
    BA->>BA: Upsert user in app_users
    BA-->>SPA: {accessToken, refreshToken, expiresAt}
```

### UC-002 -- User Login (OIDC Redirect)

**Summary:** User authenticates through the OIDC identity provider and receives access/refresh tokens.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant KC as Keycloak

    User->>SPA: Click Login
    SPA->>BA: GET /api/auth/oidc-config
    BA-->>SPA: {issuerUrl, clientId}
    SPA->>KC: Redirect to Keycloak login
    KC-->>SPA: OIDC callback with code
    SPA->>BA: POST /api/auth/login
    BA->>KC: Exchange at token endpoint
    KC-->>BA: Tokens
    BA->>BA: Validate via userinfo, upsert user
    BA-->>SPA: {accessToken, refreshToken, expiresAt}
```

### UC-003 -- Create Cluster

**Summary:** Authenticated user creates a new monitoring cluster to group servers.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant PG as PostgreSQL

    User->>SPA: Fill cluster name
    SPA->>BA: POST /api/clusters {name, offlineThresholdSeconds?}
    BA->>BA: Validate auth token
    BA->>PG: INSERT cluster + owner membership
    PG-->>BA: Cluster record
    BA-->>SPA: Cluster JSON (id, name, ownerId, createdAt)
    SPA-->>User: Cluster created, redirect to detail
```

### UC-004 -- Add Server (OTP Enrollment)

**Summary:** User generates an OTP, then an agent joins the cluster using that OTP via gRPC enrollment.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant Agent as vezha-agent
    participant ENR as Enrollment (gRPC)
    participant PG as PostgreSQL

    User->>SPA: Click "Add Server"
    SPA->>BA: POST /api/clusters/{id}/servers/generate-otp
    BA->>PG: Store OTP with expiry
    BA-->>SPA: {otp, expiresAt}
    SPA-->>User: Display OTP + join command

    User->>Agent: vezha-agent join --otp <otp> --cluster <id>
    Agent->>ENR: JoinWithOtp(otp, cluster_id, hostname, os, arch)
    ENR->>PG: Validate OTP, create server record
    PG-->>ENR: server_id, bootstrap_token
    ENR-->>Agent: JoinWithOtpResponse

    Agent->>ENR: MintCert(bootstrap_token)
    ENR-->>Agent: TLS client cert + key + CA chain

    Agent->>Agent: Store cert, connect to Ingress via mTLS
```

### UC-005 -- View Live Telemetry

**Summary:** User views real-time 1 Hz metrics for a server in the browser.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant NATS as NATS
    participant ING as Ingress
    participant Agent as vezha-agent

    Agent->>ING: AgentStream (TelemetrySample every 1s)
    ING->>NATS: Publish vezha.telemetry.accepted

    User->>SPA: Navigate to Live View
    SPA->>BA: GET /api/.../live-telemetry?token=<jwt>
    BA->>BA: Validate token, verify server access
    BA->>NATS: Subscribe to server telemetry
    loop Every 1 second
        NATS-->>BA: TelemetrySample
        BA-->>SPA: SSE event with metrics
    end
    SPA-->>User: Real-time charts (CPU, memory, disk, network, etc.)
```

### UC-006 -- View Historical Metrics

**Summary:** User views historical metrics with bucketed aggregations (avg/min/max) loaded progressively via SSE.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant TS as TimescaleDB

    User->>SPA: Navigate to Historical View, select time range
    SPA->>BA: GET /api/.../metrics-range
    BA->>TS: Query earliest/latest timestamps
    BA-->>SPA: {earliest, latest}

    SPA->>BA: GET /api/.../historical-metrics-stream?token=<jwt>&from=...&to=...
    BA->>TS: Query bucketed metrics (time_bucket)
    loop Progressive chunks
        BA-->>SPA: SSE events with HistoricalMetricsResponse
    end
    SPA-->>User: Rendered charts with avg/min/max bands
```

### UC-007 -- Create Alert Rule

**Summary:** User defines a threshold-based alert rule on a metric for a cluster.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant PG as PostgreSQL

    User->>SPA: Configure rule (metric, comparator, thresholds, cooldown, channels)
    SPA->>BA: POST /api/clusters/{id}/alert-rules
    BA->>BA: Validate auth, cluster access
    BA->>PG: INSERT alert_rules
    BA-->>SPA: AlertRule JSON
    SPA-->>User: Rule created
```

### UC-008 -- View and Acknowledge Incidents

**Summary:** User views incidents triggered by alert rules and acknowledges them.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant PG as PostgreSQL

    User->>SPA: Navigate to Incidents
    SPA->>BA: GET /api/clusters/{id}/incidents?page=1&pageSize=20
    BA->>PG: Query incidents with pagination
    BA-->>SPA: {total, page, pageSize, items[]}

    User->>SPA: Click incident
    SPA->>BA: GET /api/.../incidents/{id}
    BA-->>SPA: Incident detail

    SPA->>BA: GET /api/.../incidents/{id}/events
    BA-->>SPA: Event timeline

    SPA->>BA: GET /api/.../incidents/{id}/metrics
    BA-->>SPA: Metric snapshots at trigger time

    User->>SPA: Click Acknowledge
    SPA->>BA: POST /api/.../incidents/{id}/acknowledge
    BA->>PG: Set acknowledged_at, acknowledged_by
    BA-->>SPA: Updated incident
```

### UC-009 -- Terminal Access

**Summary:** User opens an interactive terminal session to a remote server through the browser.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant ING as Ingress
    participant Agent as vezha-agent

    User->>SPA: Navigate to Terminal
    SPA->>BA: WS /api/.../terminal?token=<jwt>
    BA->>BA: Validate token, verify access + license >= 720
    BA->>ING: Command(TERMINAL_START) via AgentHub
    ING->>Agent: ServerToAgent.Command(TERMINAL_START)
    Agent->>Agent: Spawn PTY
    Agent-->>ING: TerminalData(STARTED)

    loop Bidirectional
        User->>SPA: Keyboard input
        SPA->>BA: WS binary frame
        BA->>ING: TerminalData relay
        ING->>Agent: TerminalData
        Agent-->>ING: TerminalData (output)
        ING-->>BA: TerminalData relay
        BA-->>SPA: WS binary frame
        SPA-->>User: xterm.js renders output
    end
```

### UC-010 -- VNC Remote Desktop

**Summary:** User accesses a remote desktop session via VNC through the browser.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant ING as Ingress
    participant Agent as vezha-agent

    User->>SPA: Navigate to Remote Desktop
    SPA->>BA: WS /api/.../vnc?token=<jwt>
    BA->>BA: Validate token, verify access + license >= 720
    BA->>ING: Command(VNC_START) via AgentHub
    ING->>Agent: ServerToAgent.Command(VNC_START)
    Agent->>Agent: Start screen capture

    loop Bidirectional
        Agent-->>ING: VncData(FRAME) - JPEG frames
        ING-->>BA: VncData relay
        BA-->>SPA: WS binary frame
        SPA-->>User: Render frame

        User->>SPA: Mouse/keyboard input
        SPA->>BA: WS VncData(INPUT)
        BA->>ING: Relay to agent
        ING->>Agent: VncData(INPUT)
        Agent->>Agent: Inject input (enigo)
    end
```

### UC-011 -- Docker Container Management

**Summary:** User views, controls, and inspects Docker containers running on a server.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant ING as Ingress
    participant Agent as vezha-agent

    User->>SPA: Navigate to Containers
    SPA->>BA: GET /api/.../docker/containers
    BA->>ING: Command via AgentHub (or cached from telemetry)
    BA-->>SPA: ContainerInfo[] (id, name, image, state, CPU, memory, I/O)

    User->>SPA: Click Start/Stop/Restart
    SPA->>BA: POST /api/.../docker/containers/{id}/{action}
    BA->>ING: Command(DOCKER_CONTAINER_START|STOP|RESTART)
    ING->>Agent: Execute command
    Agent-->>ING: CommandResult
    BA-->>SPA: {success, output, error}

    User->>SPA: View Logs
    SPA->>BA: GET /api/.../docker/containers/{id}/logs
    BA->>ING: Command(DOCKER_CONTAINER_LOGS)
    Agent-->>BA: Log output
    BA-->>SPA: Container logs

    User->>SPA: Docker Exec
    SPA->>BA: WS /api/.../docker/containers/{id}/exec
    Note over BA,Agent: Same tunnel pattern as Terminal (UC-009)
```

### UC-012 -- Service Management

**Summary:** User views and controls systemd/launchd services on a server.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant ING as Ingress
    participant Agent as vezha-agent

    User->>SPA: Navigate to Services
    SPA->>BA: GET /api/.../services
    BA-->>SPA: ServiceInfo[] (name, status, enabled, description)

    User->>SPA: Click Start/Stop/Restart
    SPA->>BA: POST /api/.../services/{name}/{action}
    BA->>ING: Command(START_SERVICE|STOP_SERVICE|RESTART_SERVICE)
    ING->>Agent: Execute command
    Agent-->>BA: CommandResult
    BA-->>SPA: {success, output, error}
```

### UC-013 -- Process Monitoring

**Summary:** User views running processes grouped by application, with CPU and memory metrics.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant ING as Ingress

    User->>SPA: Navigate to Processes
    SPA->>BA: SSE /api/.../live-telemetry (include_processes=true)
    BA->>ING: Increment viewer count for PROCESSES feature
    ING->>ING: Push ConfigUpdate to agent (enable COLLECTION_FEATURE_PROCESSES)

    loop Every 1s
        BA-->>SPA: TelemetrySample with ProcessGroupSample[] + ProcessEntry[]
    end
    SPA-->>User: Process table (PID, name, CPU%, memory, I/O)

    Note over SPA,ING: On disconnect, viewer count decremented; 5s debounce before disabling collector
```

### UC-014 -- Web Stats (nginx/apache)

**Summary:** User views web server access log statistics (requests/min, status codes, response times, top URLs).

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API

    User->>SPA: Navigate to Web Stats
    SPA->>BA: SSE /api/.../live-telemetry (on-demand WEB_STATS feature)
    loop Every 1s
        BA-->>SPA: TelemetrySample with WebStatsEntry[]
    end
    SPA-->>User: Per-vhost stats (requests/min, 2xx/3xx/4xx/5xx, avg response time, top URLs)
```

### UC-015 -- Prometheus Export

**Summary:** External systems scrape Prometheus-format metrics for Vezha-monitored servers.

**Flow:**

```mermaid
sequenceDiagram
    participant Prom as Prometheus
    participant BA as Business API
    participant RD as Redis

    Prom->>BA: GET /api/prometheus/user/{user_id}
    BA->>BA: Validate bearer token
    BA->>RD: Read latest telemetry for all user's servers
    BA-->>Prom: Prometheus text format metrics

    Prom->>BA: GET /api/prometheus/server/{server_id}
    BA->>BA: Validate bearer token
    BA->>RD: Read latest telemetry for server
    BA-->>Prom: Prometheus text format metrics
```

### UC-016 -- Notification Channels (Email and Telegram)

**Summary:** User configures email and Telegram notification channels with OTP verification.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant NOT as Notifications
    participant TG as Telegram Bot API

    User->>SPA: Add Email Channel
    SPA->>BA: POST /api/notifications/channels {type: "Email", email: "..."}
    BA-->>SPA: Channel created (unverified)
    SPA->>BA: POST /api/.../send-otp
    BA->>NOT: NATS: notification request (OTP email)
    NOT->>NOT: Send OTP via SMTP
    User->>SPA: Enter OTP
    SPA->>BA: POST /api/.../verify-otp
    BA-->>SPA: Channel verified

    User->>SPA: Add Telegram Channel
    SPA->>BA: POST /api/notifications/telegram/link
    BA-->>SPA: {token, expiresAt}
    SPA-->>User: Display "Send /link <token> to bot"
    User->>TG: /link <token>
    TG->>NOT: Bot update (polling)
    NOT->>BA: Link chat_id to channel
    BA-->>SPA: Channel linked and verified
```

### UC-017 -- SSL Certificate Monitoring

**Summary:** Agent monitors SSL certificate expiry dates; displayed as chart data and available for alert rules.

**Flow:**

```mermaid
sequenceDiagram
    participant Agent as vezha-agent
    participant ING as Ingress
    participant SPA as Angular SPA

    Agent->>Agent: Scan SSL certificates (x509-parser)
    Agent->>ING: TelemetrySample with MetricPoint(ssl.days_until_expiry, label=domain)
    ING->>ING: Store + relay
    SPA->>SPA: Render SSL bar chart (days until expiry per domain)
    Note over Agent,SPA: Alert rules can trigger on ssl.days_until_expiry < threshold
```

### UC-018 -- Agent Self-Upgrade

**Summary:** Platform admin or cluster owner triggers an agent upgrade from the UI.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant ING as Ingress
    participant Agent as vezha-agent

    User->>SPA: Click Upgrade Agent
    SPA->>BA: POST /api/.../servers/{id}/upgrade
    BA->>BA: Verify access, check agent version != LATEST_AGENT_VERSION
    BA-->>SPA: {accepted, targetVersion, downloadUrl, expectedSha256, fileSize}

    BA->>ING: Command(UPGRADE_AGENT, params: {url, sha256, version})
    ING->>Agent: ServerToAgent.Command(UPGRADE_AGENT)
    Agent->>BA: Download binary from /api/downloads/{filename}
    Agent->>Agent: Verify SHA256 checksum
    Agent->>Agent: Replace binary, restart service
    Agent->>ING: Reconnect with new version in Hello.agent_version
```

### UC-019 -- Platform Admin Dashboard

**Summary:** Platform admin views a real-time dashboard with system-wide statistics via WebSocket.

**Flow:**

```mermaid
sequenceDiagram
    actor Admin
    participant SPA as Angular SPA
    participant BA as Business API
    participant PG as PostgreSQL

    Admin->>SPA: Navigate to Admin Dashboard
    SPA->>BA: WS /api/platform-admin/dashboard?token=<jwt>
    BA->>BA: Validate admin role

    loop Every interval
        BA->>PG: Query totals (users, admins, customers, clusters, servers, sessions)
        BA-->>SPA: AdminDashboardSnapshot JSON
    end
    SPA-->>Admin: Live counters + license distribution
```

### UC-020 -- User Block and Delete

**Summary:** Platform admin blocks or deletes a customer account.

**Flow:**

```mermaid
sequenceDiagram
    actor Admin
    participant SPA as Angular SPA
    participant BA as Business API
    participant PG as PostgreSQL

    Admin->>SPA: Select customer, click Block
    SPA->>BA: POST /api/platform-admin/customers/{id}/block
    BA->>PG: Set blocked_at timestamp
    BA-->>SPA: Success
    Note over BA: Blocked users receive 403 on token validation

    Admin->>SPA: Click Delete
    SPA->>BA: DELETE /api/platform-admin/customers/{id}
    BA->>PG: Set deleted_at timestamp (soft delete)
    BA-->>SPA: Success
    Note over BA: Deleted users receive 403 on token validation
```

### UC-021 -- Audit Log

**Summary:** Cluster members view the audit trail of actions performed within their cluster.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant PG as PostgreSQL

    User->>SPA: Navigate to Audit Log
    SPA->>BA: GET /api/clusters/{id}/audit?page=1&pageSize=50
    BA->>PG: Query audit_logs WHERE cluster_id = {id}
    BA-->>SPA: {total, page, pageSize, items: AuditLog[]}
    SPA-->>User: Table (actor, action, resource, IP, timestamp)
```

### UC-022 -- Geo-Blocking

**Summary:** Platform admin configures country-level access restrictions at global or per-user level.

**Flow:**

```mermaid
sequenceDiagram
    actor Admin
    participant SPA as Angular SPA
    participant BA as Business API
    participant PG as PostgreSQL

    Admin->>SPA: Navigate to Geo Blocks
    SPA->>BA: GET /api/platform-admin/global-geo-blocks
    BA-->>SPA: GlobalGeoBlock[] (id, level, code, blockType)

    Admin->>SPA: Add global block (country code, level)
    SPA->>BA: POST /api/platform-admin/global-geo-blocks
    BA->>PG: INSERT global_geo_blocks
    BA-->>SPA: Created

    Admin->>SPA: Add per-user block
    SPA->>BA: POST /api/platform-admin/geo-blocks/by-user {userId, level, code}
    BA->>PG: INSERT geo_blocks
    BA-->>SPA: Created

    Note over BA: Agent connections from blocked countries receive IGNORE_REASON_GEO_BLOCKED
```

### UC-023 -- Cluster Member Management

**Summary:** Cluster owner manages team access by inviting members with specific roles.

**Flow:**

```mermaid
sequenceDiagram
    actor Owner
    participant SPA as Angular SPA
    participant BA as Business API
    participant PG as PostgreSQL

    Owner->>SPA: Open cluster, go to Members tab
    SPA->>BA: GET /api/clusters/{id}/members
    BA-->>SPA: ClusterMember[] (userId, email, name, role)

    Owner->>SPA: Invite member
    SPA->>BA: POST /api/clusters/{id}/members {email, role}
    BA->>PG: Create invitation or direct membership
    BA-->>SPA: Success

    Owner->>SPA: Change member role
    SPA->>BA: PUT /api/clusters/{id}/members/{user_id} {role}
    BA->>PG: Update membership role
    BA-->>SPA: Success
```

### UC-024 -- License Management

**Summary:** Platform admin creates, pauses, cancels, and assigns licenses to customers and servers.

**Flow:**

```mermaid
sequenceDiagram
    actor Admin
    participant SPA as Angular SPA
    participant BA as Business API
    participant PG as PostgreSQL

    Admin->>SPA: Navigate to customer licenses
    SPA->>BA: GET /api/platform-admin/customers/{id}/licenses
    BA-->>SPA: LicenseResponse[]

    Admin->>SPA: Create license
    SPA->>BA: POST /api/platform-admin/licenses {customerId, level, durationMonths}
    BA->>PG: INSERT licenses
    BA-->>SPA: License created

    Admin->>SPA: Issue to server
    SPA->>BA: POST /api/platform-admin/servers/{id}/issue-license {level, startDate, endDate}
    BA->>PG: INSERT license + assignment
    BA-->>SPA: Assigned

    Admin->>SPA: Pause license
    SPA->>BA: PUT /api/platform-admin/licenses/{id}/pause {reason}
    BA->>PG: Set pausedAt + reason
    BA-->>SPA: Paused
```

**Mid-period tier change (upgrade / downgrade):** When the admin issues a new license for a server that already has an active assignment, the new license's `startDate` is the current day (UTC). The admin then cancels the previously-active license separately. The server's effective license tier reflects the new license starting that same day — there is no waiting for the old license's original `endDate`. The effective-license resolver returns the newest non-deactivated assignment whose linked license has `is_active = true` and a date range covering today.

### UC-025 -- Process Favorites

**Summary:** User saves command-line patterns as process favorites for persistent monitoring in telemetry.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant ING as Ingress
    participant Agent as vezha-agent

    User->>SPA: Add process favorite (cmdline pattern, display name)
    SPA->>BA: POST /api/clusters/{id}/process-favorites
    BA->>BA: Store favorite
    BA->>ING: Push ConfigUpdate with updated favorite_cmdlines
    ING->>Agent: ConfigUpdate (favorite_cmdlines added)
    Agent->>Agent: Include matching processes in telemetry
```

### UC-026 -- Alert Rule Groups

**Summary:** User organizes alert rules into groups with shared cooldown and notification channels.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant PG as PostgreSQL

    User->>SPA: Create alert rule group
    SPA->>BA: POST /api/clusters/{id}/alert-rule-groups {name, cooldownSeconds, channelsJson}
    BA->>PG: INSERT alert_rule_groups
    BA-->>SPA: AlertRuleGroup

    User->>SPA: Create rule in group
    SPA->>BA: POST /api/clusters/{id}/alert-rules {groupId: ..., metricKey, ...}
    BA->>PG: INSERT alert_rules with group_id
    BA-->>SPA: AlertRule (linked to group)
```

### UC-027 -- Settings and Language

**Summary:** User configures personal settings including UI language from 60 available languages.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA

    User->>SPA: Navigate to Settings
    SPA-->>User: Display language selector (60 languages)
    User->>SPA: Select language
    SPA->>SPA: LanguageService.setLanguage(code)
    SPA->>SPA: localStorage.setItem('vezha_language', code)
    SPA->>SPA: TranslateService.use(code)
    SPA-->>User: UI reloaded in selected language
```

### UC-028 -- Server Reconnect

**Summary:** Existing server that lost connectivity re-enrolls using a reconnect OTP.

**Flow:**

```mermaid
sequenceDiagram
    actor User
    participant SPA as Angular SPA
    participant BA as Business API
    participant Agent as vezha-agent
    participant ENR as Enrollment

    User->>SPA: Click "Reconnect" on offline server
    SPA->>BA: POST /api/.../servers/{id}/reconnect-otp
    BA-->>SPA: {otp, expiresAt}

    User->>Agent: vezha-agent reconnect --otp <otp>
    Agent->>ENR: ReconnectWithOtp(server_id, otp)
    ENR-->>Agent: {bootstrap_token}
    Agent->>ENR: MintCert(bootstrap_token)
    ENR-->>Agent: New TLS certificate
    Agent->>Agent: Reconnect to Ingress
```

---

## 6. Business Rules

### BR-001 -- Authentication Required for Protected Endpoints

Every API route except `/healthz`, `/api/health`, `/metrics`, `/api/auth/register`, `/api/auth/login`, `/api/auth/refresh`, `/api/auth/oidc-config`, `/api/downloads/{filename}`, and Swagger routes requires a valid access token. Token validation is performed via the OIDC userinfo endpoint. Blocked users receive `403`; deleted users receive `403`.

### BR-002 -- Platform Admin Authorization

All `/api/platform-admin/*` routes require `is_platform_admin = true`. Non-admin users receive `403`.

### BR-003 -- Cluster-Scoped Data Isolation

Cluster data (servers, members, alert rules, incidents, audit) is visible only to cluster owner, cluster members, or platform admins. Unauthorized access returns `403` or `404`.

### BR-004 -- License Level Feature Gating

| Level | Features |
|---|---|
| 360 | Host metrics (CPU, memory, disk, network, filesystem, SSL) |
| 720 | + process monitoring, container management, service management, web stats, terminal, VNC |
| Total | + management operations, SSH key management |

On-demand features (processes, containers, services, web stats) are only collected when the corresponding `CollectionFeature` is active.

Tier changes are immediate: see UC-024 "Mid-period tier change". A newly-issued license activates on its `startDate` (today, by SPA convention), and a cancelled license is excluded from the effective-license resolver via `is_active = false` regardless of its original `endDate`.

### BR-005 -- Alert Cooldown Prevents Duplicate Incidents

When an alert rule fires, the rule enters a cooldown period (`cooldownSeconds`). During cooldown, no new incidents are created for the same rule, even if the threshold remains breached. Alert rule groups share the group's `cooldownSeconds`.

### BR-006 -- Incident Auto-Resolution

After the cooldown expires with the metric value no longer breaching the threshold (0 triggers during cooldown), the incident is automatically resolved (ended_at set).

### BR-007 -- On-Demand Collection Lifecycle

On-demand collection features (PROCESSES, CONTAINERS, SERVICES, WEB_STATS) are activated when a viewer connects to the corresponding page. The viewer count is tracked per server per feature. When all viewers disconnect, a 5-second debounce timer starts. If no new viewer connects within 5 seconds, the collector is disabled via `ConfigUpdate` to the agent.

### BR-008 -- Metric Retention

TimescaleDB metrics are retained for a configurable period (default: 7 days, configured via `VEZHA_TIMESCALE_RETENTION_DAYS`). The alert-evaluator runs hourly cleanup: `DELETE FROM metric_samples WHERE recorded_at < NOW() - retention_interval`.

### BR-009 -- Keycloak User Sync

Business API synchronizes users from Keycloak every 5 minutes (`sync_keycloak_users_loop`, 5 * 60 seconds interval, 30-second startup delay). Sync aborts after 3 consecutive 404s or 3 errors.

### BR-010 -- Agent Binary SHA256 Verification

Before upgrading, the server pre-computes SHA256 checksums of all agent binaries in the downloads directory. The upgrade response includes `expectedSha256` and `fileSize`. The agent verifies the checksum after download before replacing its own binary.

### BR-011 -- Swagger UI Production Guard

Swagger UI routes (`/swagger`, `/swagger/`, `/swagger/index.html`, `/swagger/v1/swagger.json`) are only registered when the production flag is false. Production is detected via `PRODUCTION`, `PRODUNCTION`, or `produnction` environment variables.

### BR-012 -- Cluster Chart Configuration Validation

Cluster `selectedCharts` updates must use only supported chart IDs: `cpu`, `cpu_cores`, `cpu_iowait`, `mem`, `mem_pct`, `net`, `disk_throughput`, `disk_iops`, `fs`, `fs_pct`, `ssl`, `license`. Invalid IDs return `400`.

### BR-013 -- IP Mismatch Policy

Per-customer IP mismatch policy controls agent behavior when the connecting IP differs from the pinned IP:
- `REJECT` -- agent connection rejected
- `IGNORE` -- telemetry dropped, events still accepted
- `ALLOW` -- normal operation

### BR-014 -- Ingest Mode

Each server has an ingest mode:
- `ACTIVE` -- telemetry accepted (stored + live view)
- `IGNORE` -- telemetry dropped, events still accepted; agent sends heartbeats every 10 seconds

Ingest mode can be set to IGNORE for reasons: license expired, platform paused, geo-blocked, IP mismatch.

### BR-015 -- Cluster Deletion Constraint

A cluster cannot be deleted while it has servers. Attempting to delete returns `409 Conflict`.

### BR-016 -- OTP Expiry

Generated OTPs (join and reconnect) have an expiry timestamp. Expired OTPs are rejected by the enrollment service.

### BR-017 -- Role Hierarchy

Cluster roles in order of privilege: Owner > Admin > Manager > Viewer. The hierarchy determines which operations a member can perform within a cluster.

### BR-018 -- Notification Channel Verification

Notification channels must be verified (via OTP for email, via bot /link command for Telegram) before they can receive alert notifications.

### BR-019 -- Incident Types

The system supports three incident types:
- `SERVER_OFFLINE` -- server has not sent telemetry within the offline threshold
- `REMOVABLE_STORAGE_CHANGE` -- USB/removable storage mounted or unmounted
- `METRIC_ALERT` -- threshold-based metric alert triggered

### BR-020 -- Error Code Format

All API errors are returned as JSON with a hex error code: `{"error": "message", "code": "0xMMMMEEEE"}`. The upper 16 bits (MMMM) identify the module, the lower 16 bits (EEEE) identify the specific error.

### BR-021 -- GeoIP Access Control

Agent connections are checked against MaxMind GeoLite2 country database. Both global geo-blocks and per-user geo-blocks apply. Blocked agents receive `IGNORE_REASON_GEO_BLOCKED`.

### BR-022 -- Session Eviction

When an agent reconnects (e.g., after network recovery), the previous session receives a `SessionEvicted` message with a reason string, causing it to cleanly disconnect.

### BR-023 -- Live View Buffer

The live-view service maintains a configurable buffer (default: 10 minutes, `VEZHA_LIVEVIEW_BUFFER_MINUTES`) allowing clients to request replay from a `since` timestamp within the buffer window.

### BR-024 -- Audit Logging

Significant actions (cluster CRUD, server CRUD, member changes, alert rule changes, admin actions) are recorded in the audit log with actor type, actor ID, action, resource type, resource ID, metadata, and IP address. Audit logs can be exported to S3.

### BR-025 -- Agent Version Tracking

Each connected agent reports its version in the `Hello` message. The server compares against `LATEST_AGENT_VERSION` (currently `0.3.0`). When versions differ, the UI surfaces an upgrade affordance.

---

## 7. Frontend Route Map

| Path | Component | Auth | Admin | Description |
|---|---|---|---|---|
| `/` | redirect | -- | -- | Redirects to `/dashboard` |
| `/auth/login` | LoginComponent | No | No | OIDC login page |
| `/auth/register` | RegisterComponent | No | No | OIDC registration page |
| `/auth/callback` | AuthCallbackComponent | No | No | OIDC callback handler |
| `/dashboard` | DashboardComponent | Yes | No | User dashboard |
| `/clusters` | ClusterListComponent | Yes | No | Cluster list |
| `/clusters/:id` | ClusterDetailComponent | Yes | No | Cluster detail (members, settings) |
| `/clusters/:id/servers` | ServerListComponent | Yes | No | Server list for cluster |
| `/clusters/:clusterId/servers/:id` | ServerDetailComponent | Yes | No | Server detail |
| `/clusters/:clusterId/servers/:serverId/live-view` | LiveViewComponent | Yes | No | Real-time telemetry charts |
| `/clusters/:clusterId/servers/:serverId/historical` | HistoricalViewComponent | Yes | No | Historical metric charts |
| `/clusters/:clusterId/servers/:serverId/terminal` | TerminalComponent | Yes | No | Interactive terminal (xterm.js) |
| `/clusters/:clusterId/servers/:serverId/vnc` | VncComponent | Yes | No | VNC remote desktop |
| `/clusters/:clusterId/servers/:serverId/processes` | ProcessListComponent | Yes | No | Process list |
| `/clusters/:clusterId/servers/:serverId/services` | ServiceListComponent | Yes | No | Service management |
| `/clusters/:clusterId/servers/:serverId/containers` | ContainerListComponent | Yes | No | Docker container management |
| `/clusters/:clusterId/servers/:serverId/web-stats` | WebStatsComponent | Yes | No | Web server statistics |
| `/clusters/:clusterId/servers/:serverId/docker-exec/:containerId` | ContainerExecComponent | Yes | No | Docker exec terminal |
| `/alert-rules` | AlertRuleListComponent | Yes | No | Alert rule management (cross-cluster) |
| `/clusters/:id/incidents` | IncidentListComponent | Yes | No | Incident list for cluster |
| `/clusters/:clusterId/incidents/:id` | IncidentDetailComponent | Yes | No | Incident detail + events + metrics |
| `/notifications` | ChannelListComponent | Yes | No | Notification channel management |
| `/clusters/:id/audit` | AuditListComponent | Yes | No | Audit log for cluster |
| `/admin/dashboard` | AdminDashboardComponent | Yes | Yes | Platform admin real-time dashboard |
| `/admin/clusters` | AdminClustersComponent | Yes | Yes | Admin cluster oversight |
| `/admin/servers` | AdminServersComponent | Yes | Yes | Admin server management |
| `/admin/servers/:serverId/licenses` | AdminServerLicensesComponent | Yes | Yes | Server license assignments |
| `/admin/customers` | AdminCustomersComponent | Yes | Yes | Customer management (block/delete) |
| `/admin/geo-blocks` | GeoBlocksComponent | Yes | Yes | Geo-blocking configuration |
| `/prometheus` | PrometheusConfigComponent | Yes | No | Prometheus export configuration |
| `/agent` | AgentComponent | Yes | No | Agent download and installation info |
| `/settings` | SettingsComponent | Yes | No | User settings (language selection) |
| `**` | redirect | -- | -- | Wildcard redirects to `/dashboard` |

---

## 8. Telemetry Metrics Collected

### Host Metrics (always-on when enabled in cluster config)

| Metric Key | Labels | Description |
|---|---|---|
| `cpu.total_pct` | -- | Total CPU usage percentage |
| `cpu.core_pct` | `core` | Per-core CPU usage percentage |
| `cpu.iowait_pct` | -- | CPU I/O wait percentage |
| `mem.ram_used_mib` | -- | RAM used in MiB |
| `mem.free_mib` | -- | RAM free in MiB |
| `mem.free_pct` | -- | RAM free percentage |
| `net.rx_kib_s` | `iface` | Network receive KiB/s per interface |
| `net.tx_kib_s` | `iface` | Network transmit KiB/s per interface |
| `disk.read_kib_s` | `device` | Disk read throughput KiB/s |
| `disk.write_kib_s` | `device` | Disk write throughput KiB/s |
| `disk.read_iops` | `device` | Disk read IOPS |
| `disk.write_iops` | `device` | Disk write IOPS |
| `fs.total_mib` | `mount` | Filesystem total MiB |
| `fs.free_mib` | `mount` | Filesystem free MiB |
| `fs.free_pct` | `mount` | Filesystem free percentage |
| `ssl.days_until_expiry` | `domain` | SSL certificate days until expiry |
| `license.days_until_expiry` | -- | License days until expiry (server-side computed) |

### On-Demand Metrics (license >= 720, viewer-driven)

| Feature | Data | Description |
|---|---|---|
| PROCESSES | `ProcessGroupSample[]`, `ProcessEntry[]` | Process groups with CPU/memory; individual entries with PID, cmdline, user |
| CONTAINERS | `ContainerInfo[]` | Docker containers with state, CPU%, memory, I/O, ports, health |
| SERVICES | `ServiceInfo[]` | systemd/launchd services with status, enabled state |
| WEB_STATS | `WebStatsEntry[]` | nginx/apache per-vhost stats: requests/min, status codes, avg response time, top URLs |

---

## 9. Proto Message Reference

### Common Enums

| Enum | Values | Description |
|---|---|---|
| `LicenseLevel` | UNSPECIFIED, 360, 720, TOTAL | Feature access tier |
| `IngestMode` | UNSPECIFIED, ACTIVE, IGNORE | Telemetry handling mode |
| `IgnoreReason` | UNSPECIFIED, LICENSE_EXPIRED, PLATFORM_PAUSED, GEO_BLOCKED, IP_MISMATCH | Why ingest is IGNORE |
| `AdmissionStatus` | UNSPECIFIED, ADMITTED, REJECTED | Agent handshake result |
| `RejectionReason` | UNSPECIFIED, INVALID_CERT, SERVER_NOT_FOUND, IP_MISMATCH_REJECTED, CLUSTER_DISABLED | Why agent was rejected |
| `IpMismatchPolicy` | UNSPECIFIED, REJECT, IGNORE, ALLOW | How to handle IP changes |
| `AlertComparator` | UNSPECIFIED, ABOVE, BELOW | Alert threshold direction |
| `AlertSeverity` | UNSPECIFIED, WARN, CRIT | Alert severity level |
| `IncidentType` | UNSPECIFIED, SERVER_OFFLINE, REMOVABLE_STORAGE_CHANGE, METRIC_ALERT | Incident category |
| `ClusterRole` | UNSPECIFIED, OWNER, ADMIN, MANAGER, VIEWER | Cluster membership role |
| `CollectionFeature` | UNSPECIFIED, PROCESSES(1), CONTAINERS(2), SERVICES(3), CPU(10), MEMORY(11), DISK_IO(12), NETWORK(13), FILESYSTEM(14), SSL(15), WEB_STATS(16) | Selectable metric collectors |
| `CommandType` | 19 types: RESTART_SERVICE, EXEC_SHELL, VNC_START/STOP, SSH_KEY_ADD/REMOVE, CERT_RENEW, TERMINAL_START/STOP, SERVICE_START/STOP, DOCKER_CONTAINER_START/STOP/RESTART/LOGS, DOCKER_EXEC_START/STOP, DOCKER_IMAGE_PRUNE, UPGRADE_AGENT | Agent command types |
| `TerminalAction` | UNSPECIFIED, DATA, RESIZE, STARTED, EXITED | Terminal session lifecycle |
| `VncAction` | UNSPECIFIED, FRAME, INPUT, STARTED, STOPPED, ERROR | VNC session lifecycle |
| `ContainerState` | UNSPECIFIED, RUNNING, EXITED, PAUSED, RESTARTING, CREATED, REMOVING, DEAD | Docker container states |
| `UserSessionEventType` | UNSPECIFIED, LOGIN_SUCCESS, LOGIN_FAILURE, LOGOUT | OS user session events |
| `RemovableStorageEventType` | UNSPECIFIED, MOUNTED, UNMOUNTED | USB/removable storage events |
