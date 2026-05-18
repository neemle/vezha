# TASK-041 - Alert evaluator: per-cluster in-memory ring buffer sized cooldown × 2

**Type:** TASK
**Entry Mode:** CODE_FIRST
**User Mode:** EXPERT
**Guided Flow Stage:** IDEA
**Status:** INTAKE
**Complexity:** TBD
**Audit Type:** N/A
**Scan Depth:** N/A
**Audit Scope:** N/A
**Business Rule Conflict Check:** NOT_CHECKED
**Conflict Resolution Reference:** N/A
**Created:** 2026-05-15  **Updated:** 2026-05-15

## Raw Request
> todo: alert-evaluator на in-memory ring buffer це дуже логічно при чому окремо під кожен кластер розміром у cooldown*2

## Clarification / Assumptions

Replace alert_eval's Redis-backed sliding window with an in-memory ring buffer **per cluster**, sized at `2 × max(rule.cooldown_seconds)` for that cluster (or per (cluster, metric_key) if simpler). Rationale:

- Removes one Redis round-trip per metric per telemetry sample. At 3 servers × ~30 metrics × 1Hz that's ~90 Redis ops/s saved. At 50 servers it becomes ~1500 ops/s.
- Locality: every alert rule in a cluster shares state already (BR-005 cooldown is per rule group within a cluster), so per-cluster sharding matches the access pattern.
- `cooldown × 2` is the right size:
  - You need `cooldown` worth of history to evaluate the windowed predicate.
  - Plus another `cooldown` worth for the auto-resolution path (BR-006: "after cooldown expires with metric no longer breaching") — the resolver needs to look back over the same window that triggered the incident.
- Restart cost: ring buffer is rebuilt from telemetry within `2 × cooldown` of process start. Alert eval grace already exists for cold start (TASK-001 grace period). Acceptable trade-off vs Redis persistence.

## Refined Description
**Scope:**
- New per-cluster ring buffer module (likely `alert_eval::window.rs` or similar) keyed by cluster_id → (server_id, metric_key, labels_hash) → ring buffer of (timestamp, value).
- Buffer size auto-sized from `MAX(cooldown_seconds)` across all rule groups in the cluster, capped at some sensible ceiling (e.g. 1 hour) to bound memory.
- Replace the Redis sliding window reads/writes in alert_eval.rs:513-608 with ring buffer ops.
- Concurrency: per-cluster lock (RwLock or DashMap shard) is enough; bursty writes from one cluster don't block another.
- On rule reload (currently cached 30s), if any rule's cooldown grows, resize the ring buffer accordingly.

**Non-goals:**
- Persisting buffer to disk across restarts (rebuild from telemetry stream).
- Removing Redis from the broader system (live-view buffer per BR-023 still uses it).
- Changing rule evaluation semantics (BR-004 / BR-005 / BR-006 unchanged).
- Re-architecting alert eval to be event-driven from telemetry — already is.

**Impacted UCs:** UC-008 (Alert rules), UC-009 (Incidents), UC-026 (Alert rule groups).
**Impacted BR/WF:** BR-005 (cooldown), BR-006 (incident auto-resolution). Semantics unchanged — implementation only.
**Architecture Decision:** Modular monolith — in-process state. No new service.
**Dependencies:** None. Independent from any TimescaleDB tuning / migration work.
**Risks / Open Questions:**
- Memory budget: at worst case `clusters × servers/cluster × metrics × cooldown_seconds × sample_size`. With 50 clusters × 10 servers × 30 metrics × 600s × ~16 bytes ≈ 144 MB. Bound with per-cluster cap.
- Rule reload race: if cooldown shrinks, do we drop old entries immediately or let them age out? Probably let age out — simpler.
- Multiple alert_eval replicas: if production ever scales horizontally, each replica needs its own buffer fed by its own NATS subscription. NATS already queue-groups, so this is fine but worth documenting.
- Cold-start window: first `2 × cooldown` seconds after restart, eval can only fire on partial windows. Already true with Redis if data lost.

**Expected Code Change:** YES
**Documentation Recovery Required:** NO

## Lifecycle Coverage Map

| Stage | Status | Notes |
|---|---|---|
| CLARIFICATION | PENDING | Confirm: per-cluster or per-(cluster, server, metric)? |
| ESTIMATION | PENDING | Likely ABOVE_EASY |
| DECOMPOSITION | PENDING | Possibly split into ring-buffer module + alert_eval cutover |
| DESIGN | PENDING | Pick lock granularity (DashMap vs RwLock<HashMap>) |
| FRONTEND | N/A | Backend-only |
| BACKEND | PENDING | rust-backend alert_eval module |
| TESTING | PENDING | Unit tests for ring buffer; integration test for trigger + auto-resolve flow |
| POST_AUDIT | PENDING | |

## Guided Flow Machine

**Current Guided Stage:** IDEA
**Next Guided Stage:** CLARIFICATION
**Current Blockers:** None — captured for later prioritisation

| From | To | Date | Evidence / Note |
|---|---|---|---|
| — | IDEA | 2026-05-15 | Captured during TimescaleDB load investigation; alert_eval at 31% CPU baseline confirmed Redis sliding-window is a hot path |

## Estimation
**Complexity:** TBD
**Justification:** Pending refinement.

## Speck Reference
(to be created at SPEC_READY)

## Git Flow
**Branch:** (planned: task/TASK-041-alert-eval-ring-buffer)
**Commits:** (planned)
**Merged:** NO

## Audit
**Audit Summary:** N/A
**User Reported:** YES
**Notes:** Logical companion to (and partially obviated by) any future Parquet+DuckDB migration of metric storage. Worth doing first regardless — the ring buffer is a win whether TSDB stays or leaves.
