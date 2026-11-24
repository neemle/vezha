# Vezha -- Real-time Server Monitoring Platform

Vezha is an infrastructure monitoring and remote-operations platform that collects 1 Hz telemetry from distributed servers, evaluates alert rules in real time, and delivers incidents through email and Telegram. It provides terminal, VNC, and Docker exec remote access alongside historical metric analysis backed by TimescaleDB.

## Architecture

```mermaid
flowchart LR
    subgraph Agents
        A1[vezha-agent]
        A2[vezha-agent]
    end

    subgraph Backend Services
        ENR[Enrollment<br/>gRPC]
        ING[Ingress<br/>gRPC]
        LV[Live View]
        AE[Alert Evaluator]
        NOT[Notifications]
        BA[Business API<br/>REST + WS]
    end

    subgraph Infrastructure
        PG[(PostgreSQL 18)]
        TS[(TimescaleDB<br/>pg18)]
        RD[(Redis 7)]
        NATS[NATS JetStream]
        KC[Keycloak 26.1]
        S3[MinIO / S3<br/>not used by the backend]
    end

    subgraph Frontend
        BR[Angular SPA]
    end

    A1 & A2 -- gRPC TLS --> ENR
    A1 & A2 -- gRPC bidi stream --> ING
    ING -- telemetry --> NATS
    NATS -- telemetry.accepted --> AE
    NATS -- notification.request --> NOT
    NATS -- live data --> LV
    BA -- REST/WS --> BR
    BA --> PG
    BA --> TS
    BA --> RD
    BA --> NATS
    AE --> PG
    AE --> TS
    AE --> RD
    KC -- OIDC --> BA
    BR -- Traefik --> BA
```

## Key Features

- **1 Hz real-time telemetry** -- CPU (total, per-core, I/O wait), memory, disk I/O (throughput + IOPS), network, filesystem, SSL certificate expiry
- **On-demand collection** -- processes, Docker containers, systemd/launchd services, web server stats (nginx/apache) -- starts when a viewer connects, stops 5 s after disconnect
- **Alert rules with incidents** -- threshold-based (above/below) with warn/crit severity, cooldown, auto-resolve, grouped rules, metric snapshots on trigger
- **Incident management** -- acknowledgement, event timeline, metric snapshots at trigger time
- **Notification channels** -- email (SMTP) and Telegram bot with OTP verification and linking flow
- **Remote access** -- interactive terminal (PTY over WebSocket), VNC remote desktop, Docker exec into containers
- **Historical metrics** -- TimescaleDB storage with streaming progressive load (SSE), configurable retention (default 7 days)
- **Multi-cluster, multi-server** -- role-based access (Owner / Admin / Manager / Viewer) per cluster, invitations, member management
- **License-gated features** -- Level 360 (host metrics), Level 720 (+ processes, containers, services, web stats, terminal, VNC), Level Total (+ management, SSH)
- **Agent self-upgrade from UI** -- SHA256 verification, xsfx-compressed binaries for Linux, macOS, and Windows
- **Internationalization** -- 60 languages via ngx-translate with browser language detection
- **OIDC authentication** -- Keycloak integration with service account for user sync (every 5 minutes)
- **Platform admin** -- real-time dashboard (WebSocket), user/customer/license/server governance, geo-blocking (per-user and global), metrics disk usage and vacuum
- **Prometheus export** -- `/api/prometheus/user/{user_id}` and `/api/prometheus/server/{server_id}` endpoints
- **Audit log** -- per-cluster audit trail in the business database. Rows older than `AUDIT_DB_RETENTION_DAYS` (default 30 when unset; `0`, an empty or an invalid value keeps them forever; `AUDIT_DB_RETENTION_DRY_RUN=true` only logs what would be deleted) are deleted by the backend, and a typed terminal command is stored in rows of at most 4096 characters (a longer line becomes several rows, 16 at most per line). There is no S3 export
- **Structured error codes** -- all API errors include hex codes `0x{MODULE}{ERROR}` (e.g., `0x00010014`) for debugging
- **GeoIP-based access control** -- MaxMind GeoLite2 database for country-level blocking

## Tech Stack

| Layer | Technology |
|---|---|
| Backend | Rust 1.100 (axum 0.8, tonic 0.12, tokio-postgres 0.7, async-nats 0.53) |
| Frontend | Angular 21 (standalone components, signals, ng-zorro-antd 21, Chart.js, xterm.js) |
| Time-series DB | TimescaleDB (PostgreSQL 18) |
| Business DB | PostgreSQL 18 |
| Cache | Redis 7 |
| Message bus | NATS with JetStream |
| Auth | Keycloak 26.1 (OIDC) |
| Object storage | MinIO (S3-compatible), provisioned but not used by the backend yet |
| Reverse proxy | Traefik (production) |
| Orchestration | Docker Swarm (production), Docker Compose (development) |
| Agent | Rust (sysinfo, tonic TLS, portable-pty, enigo/scrap for VNC) |
| CI/CD | GitHub Actions |

## Quick Start (Development)

```bash
# 1. Clone the repository
git clone <repo-url> && cd vezha

# 2. Create environment file
cp docker-compose.yml .  # environment variables are inline in docker-compose.yml
# Create a .env file with required variables (see docker-compose.yml environment sections)

# 3. Start all services
docker compose up --build

# Services will be available at:
#   Business API:    http://localhost:5100
#   Enrollment:      http://localhost:5101 (gRPC)
#   Ingress:         http://localhost:5102 (gRPC)
#   Live View:       http://localhost:5103
#   Alert Evaluator: http://localhost:5104
#   Notifications:   http://localhost:5105
#   Audit Export:    http://localhost:5106 (health checks only; exports nothing)
#   Keycloak:        http://localhost:5180
```

Required environment variables (`.env`):

```
POSTGRES_USER=vezha
POSTGRES_PASSWORD=<password>
POSTGRES_DB=vezha_business
BUSINESS_DB_CONNECTION=host=postgres port=5432 user=vezha password=<password> dbname=vezha_business
METRICS_DB_CONNECTION=host=timescaledb port=5432 user=vezha password=<password> dbname=vezha_metrics
JWT_SECRET=<at-least-32-chars>
KEYCLOAK_ADMIN=admin
KEYCLOAK_ADMIN_PASSWORD=<password>
OIDC_ISSUER_URL=http://keycloak:8080/realms/vezha
OIDC_CLIENT_ID=vezha-api
# The three S3_* values are read by the MinIO service of the compose file only. The backend does
# not use them: no audit export to S3 is implemented (the audit-export mode exports nothing).
S3_ACCESS_KEY=minioadmin
S3_SECRET_KEY=minioadmin
S3_AUDIT_BUCKET=vezha-audit
```

## Agent Installation

The agent binary is distributed through GitHub Releases for each platform:

- `vezha-agent-linux-musl-x86_64` (static musl, xsfx-compressed)
- `vezha-agent-macos-x86_64`
- `vezha-agent-macos-aarch64`
- `vezha-agent-windows-x86_64.exe`

```bash
# 1. Download the agent binary for your platform

# 2. Join a cluster (generates OTP from the UI first; a code lives 10 minutes, and if the
#    agent says "Invalid or expired code", ask an Admin for a new one)
./vezha-agent join --cluster-id <cluster-id> --otp <otp-code> \
  --endpoint https://<grpc-host> --ingress-endpoint https://<grpc-host>

# 3. Install as a system service
./vezha-agent install

# The agent will automatically connect via gRPC TLS, stream telemetry at 1 Hz,
# and respond to commands (terminal, VNC, service control, upgrades).
```

The agent can be upgraded directly from the UI. The server verifies the binary SHA256 checksum before the agent downloads and replaces itself.

## Production Deployment

Production deployment uses Docker Swarm with Traefik as the reverse proxy.

```bash
# 1. Configure stack.env (see stack/stack.env for template)
cp stack/stack.env /path/to/stack.env
# Edit values: domain, database credentials, OIDC settings, SMTP, Telegram bot token

# 2. Deploy the stack
docker stack deploy -c stack/stack.yml vezha
```

The stack exposes three Traefik-routed hosts:
- `app.vezha.io` -- Business API + Angular SPA
- `grpc.app.vezha.io` -- Ingress + Enrollment (gRPC, h2c)
- `auth.app.vezha.io` -- Keycloak

Docker image is published to `ghcr.io/neemle/vezha` with semantic version tags.

## Service Modes

The single `vezha-backend` binary runs in different modes controlled by the `MODE` environment variable:

| Mode | Purpose |
|---|---|
| `business-api` | REST API, WebSocket, SPA serving, Keycloak sync, Prometheus metrics |
| `enrollment` | gRPC service for OTP-based server join, reconnect, and certificate minting |
| `ingress` | gRPC bidirectional stream for agent telemetry, commands, terminal/VNC tunnels |
| `live-view` | Real-time telemetry relay from NATS to browser SSE streams |
| `alert-evaluator` | Subscribes to telemetry via NATS, evaluates rules, creates/resolves incidents |
| `notifications` | Dispatches email (SMTP) and Telegram notifications from NATS |
| `audit-export` | Placeholder: starts and answers health checks, exports nothing (no S3 export is implemented) |
| `db-migrator` | Runs database schema migrations |

## CI/CD

GitHub Actions pipelines:

**CI (every push):**
1. Backend tests (Rust, Docker-based) and frontend tests (Angular + Vitest) run in parallel
2. Build verification: services image (Rust backend + Angular frontend)
3. Agent builds: Linux musl x86_64, macOS (x86_64 + aarch64), Windows x86_64
4. Security audits: `cargo audit` (Rust) and `npm audit` (Node) -- non-blocking

**Release (on `v*` tag push to main):**
1. Tests run (backend + frontend in parallel)
2. Parallel artifact builds: server binary, frontend dist, agent binaries (4 platforms)
3. Agent binaries compressed with xsfx (self-extracting archive)
4. Docker image assembled from artifacts and pushed to GHCR (`ghcr.io/neemle/vezha`)
5. GitHub Release created with agent binaries attached

## Error Codes

All API error responses include a structured hex error code for debugging:

```json
{
  "error": "human-readable message",
  "code": "0xMMMMEEEE"
}
```

The upper 16 bits identify the module/subsystem, and the lower 16 bits identify the specific error within that module.

## License

MIT
