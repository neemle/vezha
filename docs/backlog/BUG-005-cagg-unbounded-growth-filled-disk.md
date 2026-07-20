# BUG-005 - metric_samples_1m continuous aggregate grew unbounded and filled the disk

**Type:** BUG
**Entry Mode:** CODE_FIRST
**User Mode:** EXPERT
**Guided Flow Stage:** VERIFY
**Status:** IN PROGRESS
**Complexity:** EASY
**Business Rule Conflict Check:** NO_CONFLICT
**Created:** 2026-07-20  **Updated:** 2026-07-20

## Raw Request
> "it seems vezha is out of space" — прод-диск на 97%, згодом впав Postgres проєкту leasevibe.dev з `53100: could not extend file ... No space left on device`.

## Summary

Regression introduced by **TASK-042-C**. That task added the `metric_samples_1m` continuous aggregate to speed up historical charts, but gave it **only a refresh policy** — no compression and no retention.

A continuous aggregate is a *separate hypertable*. The policies on the raw `metric_samples` table do not apply to it:

| | raw `metric_samples` | CAGG `metric_samples_1m` |
|---|---|---|
| compression | ✅ `compress_after 1 day` (25× ratio) | ❌ none |
| retention | ✅ `drop_after 7 days` | ❌ none |

So while raw data was correctly pruned at 7 days, the aggregate accumulated 1-minute buckets from 2026-05-17 onward, uncompressed, forever.

**Measured on prod 2026-07-20:**
- `vezha_metrics` database: **21 GB**
- `metric_samples` (raw, 7-day retention, compressed): 8.9 GB
- `metric_samples_1m` (CAGG): **12 GB / 28.9M rows** — larger than the table it summarises
- Host disk: 97% used, 2.7 GB free

## Blast radius

Disk exhaustion is host-wide, so it took down an unrelated project: `leasevibe.dev`'s Postgres hit `53100 disk_full`, crashed mid-write, and came back only via automatic crash recovery. Any service on this box could have been hit — the metrics aggregate is a noisy neighbour.

## Root Cause

`METRICS_SCHEMA_SQL` created the CAGG + refresh policy but omitted `add_compression_policy` / `add_retention_policy` for it. Easy to miss because the raw table's policies look like they cover "metrics".

## Fix

In `METRICS_SCHEMA_SQL` (rust-backend/crates/vezha-backend/src/main.rs), after the refresh policy:

```sql
ALTER MATERIALIZED VIEW metric_samples_1m SET (timescaledb.compress = true);
SELECT add_compression_policy('metric_samples_1m', compress_after => INTERVAL '7 days', if_not_exists => TRUE);
SELECT add_retention_policy('metric_samples_1m', drop_after => INTERVAL '90 days', if_not_exists => TRUE);
```

**Why 90 days:** the aggregate exists precisely so history outlives the raw 7-day window. Compressed, 90 days of 1-minute buckets costs roughly 1 GB, so the longer window is affordable and is the feature's value.

Applied live on prod the same way (jobs 1003 compression / 1004 retention) plus a manual `run_job` to compress the existing backlog.

## Other disk consumers cleaned up in the same pass

Host was carrying a lot of unrelated garbage; reclaimed before touching the CAGG:
- Docker build cache — 7.76 GB
- Orphaned `GITEA-ACTIONS-TASK-*` CI volumes (23) — ~9 GB
- Stopped containers (163 → 44) — 1.06 GB

Result before the CAGG fix: 97% → 71%.

Note: 86 dangling anonymous Postgres volumes (~67 MB each) remain. They were NOT removed — a guard check found 3 anonymous volumes still attached to running containers, so a blanket prune was unsafe. Needs a targeted pass.

## Verification

- `hypertable_size('metric_samples_1m')` drops sharply after compression
- `timescaledb_information.continuous_aggregates.compression_enabled = true`
- jobs 1003/1004 present and succeeding
- disk usage stable across a few days (the real proof — growth was ~200 MB/day)

## Follow-ups

1. **Monitoring gap:** the existing `fs.free_mib` alert (warn 10 GB) fired during BUG-004 but this time the box went from healthy to 97% without anyone acting until a *different* project crashed. Worth re-checking that alert's channel wiring and considering a crit threshold with more headroom.
2. Clean up the 86 dangling anonymous volumes safely.
3. `materialized_only = true` on the CAGG — real-time aggregation is OFF, so historical charts lag by up to the 5-minute refresh interval. The TASK-042-C code comment claims the opposite. Harmless but the comment is wrong; fix or accept deliberately.

## Lifecycle Coverage Map

| Stage | Status | Notes |
|---|---|---|
| CLARIFICATION | DONE | Measured CAGG vs raw sizes on prod |
| ESTIMATION | DONE | EASY — three SQL statements |
| DESIGN | DONE | compress after 7d, retain 90d |
| BACKEND | DONE | METRICS_SCHEMA_SQL updated |
| TESTING | PENDING | Verify size drop + multi-day disk stability |
| POST_AUDIT | PENDING | |

## Git Flow
**Branch:** main (hotfix)
**Merged:** pending push
