# Vezha

Real-time server monitoring and management SaaS platform. Vezha collects telemetry from on-host agents, provides live monitoring dashboards, evaluates alerting rules with sliding-window averaging, and supports server lifecycle management including enrollment, remote desktop, and audit export.

## Architecture

Backend runtime is a single Rust executable (`vezha-backend`) that starts in different service modes via `MODE`, plus
a cross-platform Rust agent:

| Mode (`MODE`) | Port | Description |
|---|---|---|
| **business-api** | 5100 | REST API for auth/clusters/servers/rules/incidents/notifications/admin plus static Angular SPA serving. |
| **enrollment** | 5101 | Enrollment service mode host with dependency preflight and health endpoints. |
| **ingress** | 5102 | Ingress service mode host with dependency preflight and health endpoints. |
| **live-view** | 5103 | Live-view service mode host with dependency preflight and health endpoints. |
| **alert-evaluator** | 5104 | Alert-evaluator service mode host with dependency preflight and health endpoints. |
| **notifications** | 5105 | Notifications service mode host with dependency preflight and health endpoints. |
| **audit-export** | 5106 | Audit-export service mode host with dependency preflight and health endpoints. |
| **db-migrator** | -- | Migration/seed CLI mode (`migrate up`, `seed`). |

The **Rust agent** (tokio + tonic) runs on Linux, macOS (x64/aarch64), and Windows 10+. It streams telemetry at 1 Hz, handles enrollment via OTP, installs as a system service, and tunnels remote desktop sessions through its gRPC connection.

## Tech Stack

- **Rust 1.89 + axum** -- unified backend host with mode-based startup
- **PostgreSQL 18** -- business data (users, clusters, servers, rules, audit)
- **TimescaleDB** -- time-series metrics (hypertables, 1-day chunks, 30-day retention)
- **Redis 7** -- session leases, alert sliding-window state, process watches, config cache
- **NATS JetStream** -- event bus with subject-based routing per message type
- **MinIO / S3** -- audit export storage
- **HTTP/JSON + health endpoints** -- backend API and service-mode runtime endpoints
- **Rust** (tokio + tonic) -- monitoring agent

## Project Structure

```
vezha/
├── proto/vezha/v1/            # gRPC proto definitions
├── rust-backend/              # Unified Rust backend host (mode-based)
├── frontend/                  # Angular frontend
├── agent/                     # Rust monitoring agent
├── tests/
│   └── curl-tests/
├── src/                       # Legacy .NET backend sources (inactive runtime path)
├── docker-compose.yml
├── Dockerfile.services
├── Dockerfile.production
├── Dockerfile.agent
└── .env
```

## Prerequisites

- Docker and Docker Compose
- Rust toolchain (for backend/agent development)
- Node.js (for frontend development)
- `jq` (for curl tests)

## Quick Start

```bash
# Clone and start all services + infrastructure
docker-compose up -d

# Wait for services to be healthy
docker-compose ps

# Business API is available at http://localhost:5100
# Swagger UI at http://localhost:5100/swagger
# Keycloak is available at http://localhost:5180 (admin/admin)
# Seeded login users:
# - admin@vezha.io / Admin12345
# - user@user.user / user@user.user
# - member@user.user / Member12345!
```

## Database Migrations

Database schema changes are managed by the `db-migrator` CLI tool instead of running automatically at service startup. Run it via Docker Compose:

```bash
# Apply all pending migrations
docker compose run --rm db-migrator migrate up

# Create platform admin from ADMIN_EMAIL / ADMIN_PASSWORD env vars
docker compose run --rm db-migrator seed
```

After cloning or pulling new migrations, run `migrate up` and `seed` before starting services.

## Development

```bash
# Run backend unit tests
cargo test --manifest-path rust-backend/Cargo.toml

# Run backend unit tests in container
docker compose --profile test run --rm test-runner

# Run curl tests (requires running docker-compose)
docker compose --profile test up --build --force-recreate --abort-on-container-exit --exit-code-from curl-tests curl-tests
```

Tests should run in fail-fast order: backend unit tests first, then curl tests.

## Building the Agent

```bash
cd agent
cargo build --release
```

The agent binary supports Linux, macOS (x64 and aarch64), and Windows.

## Agent Usage

```bash
# Join a new server to a cluster using a 6-digit OTP
vezha-agent join --otp 123456 --server-url https://enrollment.example.com

# Reconnect an existing server (reinstall / migration)
vezha-agent reconnect --otp 654321 --server-url https://enrollment.example.com

# Install as a system service (systemd / launchd / Windows Service)
sudo vezha-agent install

# Uninstall system service
sudo vezha-agent uninstall
```

The agent also supports HTTP(S) and SOCKS5 proxy configuration and custom CA certificate bundles for enterprise TLS environments.

## Environment Variables

All configuration is in `.env`. Key variables:

**Database**

| Variable | Description |
|---|---|
| `POSTGRES_USER` | PostgreSQL username |
| `POSTGRES_PASSWORD` | PostgreSQL password |
| `POSTGRES_DB` | Business database name |
| `BUSINESS_DB_CONNECTION` | Business DB connection string |
| `METRICS_DB_CONNECTION` | TimescaleDB connection string |

**Redis**

| Variable | Description |
|---|---|
| `REDIS_CONNECTION` | Redis connection string |

**NATS**

| Variable | Description |
|---|---|
| `NATS_URL` | NATS connection URL (e.g. `nats://localhost:4222`) |

**S3 / MinIO**

| Variable | Description |
|---|---|
| `S3_ENDPOINT` | S3-compatible endpoint URL |
| `S3_ACCESS_KEY` | S3 access key |
| `S3_SECRET_KEY` | S3 secret key |
| `S3_AUDIT_BUCKET` | Bucket name for audit exports |

**JWT**

| Variable | Description |
|---|---|
| `JWT_SECRET` | Legacy setting retained for compatibility; not used for user auth in Keycloak-only mode |
| `JWT_ISSUER` | Legacy setting retained for compatibility |
| `JWT_EXPIRY_MINUTES` | Legacy setting retained for compatibility |
| `JWT_REFRESH_EXPIRY_DAYS` | Legacy setting retained for compatibility |

**OIDC (Keycloak-compatible)**

| Variable | Description |
|---|---|
| `OIDC_ISSUER_URL` | Keycloak issuer URL (required, for example: `http://keycloak:8080/realms/vezha`) |
| `OIDC_CLIENT_ID` | OIDC client id (required) |
| `OIDC_CLIENT_SECRET` | OIDC client secret (optional for public clients) |
| `OIDC_TOKEN_URL` | Optional token endpoint override |
| `OIDC_USERINFO_URL` | Optional userinfo endpoint override |
| `OIDC_SCOPE` | Optional scope list (default: `openid profile email`) |

**SMTP**

| Variable | Description |
|---|---|
| `SMTP_HOST` | Mail server hostname |
| `SMTP_PORT` | Mail server port |
| `SMTP_USER` | SMTP username |
| `SMTP_PASS` | SMTP password |
| `SMTP_FROM` | Sender address |

**Telegram**

| Variable | Description |
|---|---|
| `TELEGRAM_BOT_TOKEN` | Telegram bot API token |

**Vezha Configuration**

| Variable | Default | Description |
|---|---|---|
| `MODE` | `business-api` | Runtime mode for unified backend host (`business-api`, `enrollment`, `ingress`, `live-view`, `alert-evaluator`, `notifications`, `audit-export`, `db-migrator`) |
| `PRODUCTION` | `false` | Swagger UI gate for `business-api`; truthy values disable `/swagger`. Legacy aliases `PRODUNCTION` and `produnction` are also accepted |
| `VEZHA_TOPN_DEFAULT` | 50 | Number of top processes tracked per leaderboard |
| `LIVEVIEW_BUFFER_MINUTES` | 10 | Minutes of telemetry buffered for live view |
| `DEFAULT_METRIC_WINDOW_SECONDS` | 10 | Default sliding-window size for alert evaluation |
| `DEFAULT_OFFLINE_THRESHOLD_SECONDS` | 60 | Seconds without heartbeat before offline incident |
| `DEFAULT_IP_MISMATCH_POLICY` | REJECT | Policy when effective IP differs from pinned IP |
| `AUDIT_DB_RETENTION_DAYS` | 30 | Days to keep audit rows in the database |
| `TIMESCALE_RETENTION_DAYS` | 30 | Days to keep metric data in TimescaleDB |
| `TIMESCALE_CHUNK_INTERVAL_DAYS` | 1 | TimescaleDB hypertable chunk interval |

## API Endpoints

Main REST API routes served by BusinessApi on port 5100:

**Authentication**

- `POST /api/auth/register` -- Disabled; user registration is managed by Keycloak
- `POST /api/auth/login` -- Login and receive tokens via Keycloak token endpoint delegation
- `POST /api/auth/refresh` -- Refresh token pair via Keycloak token endpoint delegation

**Customers**

- `GET /api/customers` -- List customers
- `POST /api/customers` -- Create a customer

**Clusters**

- `GET /api/clusters` -- List clusters
- `POST /api/clusters` -- Create a cluster
- `POST /api/clusters/{id}/members` -- Add a member to a cluster

**Servers**

- `GET /api/servers/cluster/{id}` -- List servers in a cluster
- `POST /api/servers/{id}/generate-otp` -- Generate a join or reconnect OTP

**Alert Rules**

- `GET /api/alert-rules` -- List alert rules
- `POST /api/alert-rules` -- Create an alert rule

**Incidents**

- `GET /api/incidents` -- List incidents

**Notification Channels**

- `GET /api/notifications` -- List notification channels
- `POST /api/notifications` -- Create a notification channel

## Docker Services

| Service | Port(s) | Description |
|---|---|---|
| `postgres` | 5432 | Business database (PostgreSQL 18) |
| `timescaledb` | 5433 | Metrics database (TimescaleDB) |
| `redis` | 6379 | Cache, session leases, alert windows |
| `nats` | 4222 | Message bus (NATS JetStream) |
| `minio` | 9000 / 9001 | S3-compatible object storage |
| `business-api` | 5100 | REST API |
| `enrollment` | 5101 | Enrollment gRPC service |
| `ingress` | 5102 | Agent ingress gRPC service |
| `live-view` | 5103 | Live monitoring gRPC gateway |
| `alert-evaluator` | 5104 | Alert evaluation worker |
| `notifications` | 5105 | Notification sender |
| `audit-export` | 5106 | Daily audit export job |
| `db-migrator` | -- | Database migration CLI (profiles: `tools`) |

## License

Private / Proprietary
