# TASK-042-A - Lower TimescaleDB memory + worker footprint via compose config

**Type:** TASK
**Entry Mode:** CODE_FIRST
**User Mode:** EXPERT
**Guided Flow Stage:** PLAN_READY
**Status:** READY
**Complexity:** EASY
**Parent:** TASK-042
**Created:** 2026-05-15  **Updated:** 2026-05-15

## Raw Request
> (Sub-task of TASK-042) Lower shared_buffers, max_worker_processes, and timescaledb.max_background_workers so TSDB doesn't claim ~2 GB RAM on a shared 8 GB host.

## Refined Description

Current values on prod (verified live 2026-05-15):

| Setting | Current | Target |
|---|---|---|
| `shared_buffers` | 1937 MB | 256 MB |
| `effective_cache_size` | 5808 MB | 2 GB |
| `maintenance_work_mem` | 992 MB | 64 MB |
| `work_mem` | 4.8 MB | 4 MB |
| `max_worker_processes` | 23 | 4 |
| `timescaledb.max_background_workers` | 16 | 2 |

Applied as `command:` args on the `timescaledb` service in `docker-compose.yml` (lowest-friction). Restart picks them up. No data change.

**Acceptance:**
- AC-1: `docker stats` shows timescaledb RAM ≤ 600 MB at idle (down from ~2 GB).
- AC-2: `docker stats` shows timescaledb CPU < 15 % at idle on 3-server prod (down from ~43 %).
- AC-3: 1 Hz ingest still keeps up — no growing lag in NATS `vezha.telemetry.accepted` consumer.
- AC-4: Historical chart endpoint p95 latency unchanged or better (measured against last 24 h).

**Non-goals:** Schema changes; code changes; data migration.

## Lifecycle
| Stage | Status |
|---|---|
| CLARIFICATION | DONE |
| ESTIMATION | DONE — EASY |
| DESIGN | DONE — values picked from PG-tune for 1 GB DB share on 8 GB box |
| BACKEND | PENDING |
| TESTING | PENDING — manual prod measurement |
| POST_AUDIT | PENDING |

## Speck
Inline (no separate SDD needed for config tweak).

## Git Flow
**Branch:** task/TASK-042-A-postgres-tuning (planned)

## Notes
If applied as `command:` args fails (some flags need `postgresql.conf`), fall back to mounting a small `postgresql.conf` override into the container. Don't bake into the image.
