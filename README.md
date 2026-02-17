# Vezha

Real-time server monitoring and management SaaS platform. Vezha collects telemetry from on-host agents, provides live monitoring dashboards, evaluates alerting rules with sliding-window averaging, and supports server lifecycle management including enrollment, remote desktop, and audit export.

## Architecture

Seven backend services built with ASP.NET Core 8.0 (C#), plus a cross-platform Rust agent:

| Service | Port | Description |
|---|---|---|
| **BusinessApi** | 5100 | REST API for tenant, user, cluster, server, and rule management. JWT authentication. Swagger UI. |
| **Enrollment** | 5101 | OTP-based server enrollment and reconnect. Client certificate minting (gRPC). |
| **Ingress** | 5102 | Agent bidirectional gRPC stream termination. Session singleton enforcement via Redis lease. Telemetry forwarding to RabbitMQ. Live-view ring buffer. |
| **LiveView** | 5103 | Web client subscription gateway for live monitoring (gRPC server streaming). Routes to the correct Ingress instance via Redis. |
| **AlertEvaluator** | 5104 | Telemetry consumer. Redis sliding-window evaluation. Per-user rule matching. Incident creation and offline detection. |
| **Notifications** | 5105 | Email (SMTP) and Telegram notification delivery. |
| **AuditExport** | 5106 | Daily S3 export of audit logs (ZIP/CSV per cluster). DB retention pruning. |

The **Rust agent** (tokio + tonic) runs on Linux, macOS (x64/aarch64), and Windows 10+. It streams telemetry at 1 Hz, handles enrollment via OTP, installs as a system service, and tunnels remote desktop sessions through its gRPC connection.

## Tech Stack

- **ASP.NET Core 8.0** (C#) -- all backend services
- **PostgreSQL 18** (EF Core 8) -- business data (users, clusters, servers, rules, audit)
- **TimescaleDB** -- time-series metrics (hypertables, 1-day chunks, 30-day retention)
- **Redis 7** -- session leases, alert sliding-window state, process watches, config cache
- **RabbitMQ** -- event bus via MassTransit, ordered per `server_id`
- **MinIO / S3** -- audit export storage
- **gRPC** -- agent communication (mTLS), live-view streaming
- **Rust** (tokio + tonic) -- monitoring agent

## Project Structure

```
vezha/
├── proto/vezha/v1/            # gRPC proto definitions
├── src/
│   ├── Vezha.Proto/           # Generated C# gRPC code
│   ├── Vezha.Domain/          # Domain models, enums, interfaces
│   ├── Vezha.Infrastructure/  # EF Core, Redis, RabbitMQ, S3, GeoIP
│   ├── Vezha.BusinessApi/     # REST API
│   ├── Vezha.Enrollment/      # OTP enrollment + cert minting
│   ├── Vezha.Ingress/         # Agent gRPC stream handler
│   ├── Vezha.LiveView/        # Live monitoring gateway
│   ├── Vezha.AlertEvaluator/  # Alert evaluation worker
│   ├── Vezha.Notifications/   # Email + Telegram sender
│   └── Vezha.AuditExport/     # Daily audit export job
├── agent/                     # Rust monitoring agent
├── tests/
│   ├── Vezha.UnitTests/
│   ├── Vezha.IntegrationTests/
│   └── curl-tests/
├── docker-compose.yml
├── Dockerfile.services
├── Dockerfile.agent
└── .env
```

## Prerequisites

- .NET 8.0 SDK
- Docker and Docker Compose
- Rust toolchain (for agent development)
- `jq` (for curl tests)

## Quick Start

```bash
# Clone and start all services + infrastructure
docker-compose up -d

# Wait for services to be healthy
docker-compose ps

# Business API is available at http://localhost:5100
# Swagger UI at http://localhost:5100/swagger
```

## Development

```bash
# Build all .NET projects
dotnet build

# Run unit tests
dotnet test tests/Vezha.UnitTests

# Run integration tests (requires Docker infrastructure)
dotnet test tests/Vezha.IntegrationTests

# Run curl tests (requires running docker-compose)
cd tests/curl-tests && bash run-all.sh
```

Tests must be run in fail-fast order: unit tests first, then integration tests, then curl tests. CI stops at the first failing stage.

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

**RabbitMQ**

| Variable | Description |
|---|---|
| `RABBITMQ_HOST` | RabbitMQ hostname |
| `RABBITMQ_PORT` | RabbitMQ port |
| `RABBITMQ_USER` | RabbitMQ username |
| `RABBITMQ_PASS` | RabbitMQ password |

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
| `JWT_SECRET` | Signing secret (change in production) |
| `JWT_ISSUER` | Token issuer |
| `JWT_EXPIRY_MINUTES` | Access token TTL |
| `JWT_REFRESH_EXPIRY_DAYS` | Refresh token TTL |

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

- `POST /api/auth/register` -- Register a new user
- `POST /api/auth/login` -- Login and receive JWT
- `POST /api/auth/refresh` -- Refresh an expired token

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
| `rabbitmq` | 5672 / 15672 | Message bus (AMQP + management UI) |
| `minio` | 9000 / 9001 | S3-compatible object storage |
| `business-api` | 5100 | REST API |
| `enrollment` | 5101 | Enrollment gRPC service |
| `ingress` | 5102 | Agent ingress gRPC service |
| `live-view` | 5103 | Live monitoring gRPC gateway |
| `alert-evaluator` | 5104 | Alert evaluation worker |
| `notifications` | 5105 | Notification sender |
| `audit-export` | 5106 | Daily audit export job |

## License

Private / Proprietary
