# BUG-004 - TASK-042-A worker starvation froze the TimescaleDB job scheduler

**Type:** BUG
**Entry Mode:** CODE_FIRST
**User Mode:** EXPERT
**Guided Flow Stage:** VERIFY
**Status:** IN PROGRESS
**Complexity:** EASY
**Audit Type:** N/A
**Scan Depth:** N/A
**Audit Scope:** N/A
**Business Rule Conflict Check:** NO_CONFLICT
**Conflict Resolution Reference:** N/A
**Created:** 2026-06-07  **Updated:** 2026-06-07

## Raw Request
> (Recurring production incident, 3rd occurrence) "again fs is running out on server"

## Summary

A regression introduced by **TASK-042-A** (TimescaleDB shared-host tuning). The tuning correctly lowered `shared_buffers` 1.9GB → 256MB (the real RAM win), but it ALSO cut `max_worker_processes` to **4** and `timescaledb.max_background_workers` to **2**. That starved the TimescaleDB background-worker pool:

```
launcher (1) + per-database scheduler (1) + max_parallel_workers (2) = 4 slots
→ 0 free slots to launch a compression / retention / CAGG job-runner
```

Result: on the TASK-042-A deploy day (2026-05-18) all four TimescaleDB background jobs stopped firing and **did not run for 20 days**:

| Job | Effect of it being frozen |
|---|---|
| Columnstore Policy (compress_after 1d) | New 1-day chunks never auto-compressed (~5 GB each raw vs ~150 MB compressed) |
| Retention Policy (drop_after 7d) | Old chunks never dropped → 27 days of data retained (740M rows) |
| Refresh Continuous Aggregate (metric_samples_1m) | Historical view (TASK-042-C) served stale data since 2026-05-18; job stuck at `next_start = -infinity` |
| Job History Log Retention | (minor) |

`metric_samples` grew unbounded → the disk filled to 92% three times. Each prior "fix" was a manual `compress_chunk`, which is why it kept recurring — the scheduler itself was never restored.

## Expected vs Actual

- **Expected:** TimescaleDB compression + retention policies run on schedule; `metric_samples` stays at ~7 days of mostly-compressed data (~1–2 GB); disk stable.
- **Actual:** scheduler starved of worker slots since 2026-05-18; jobs' `next_start` frozen in the past; unbounded growth; repeated disk-full.

## Reproduction

1. Set `max_worker_processes` low enough that launcher + scheduler + parallel workers consume all slots (here: 4).
2. Observe `timescaledb_information.jobs.next_start` stop advancing and `job_stats.last_run_started_at` freeze.
3. `metric_samples` accumulates uncompressed chunks; disk climbs.

## Root Cause

`max_worker_processes=4` in TASK-042-A. Worker SLOTS are nearly free in RAM (only *active* workers consume up to `work_mem`); cutting them gained nothing and broke the scheduler. The RAM saving was 100% attributable to `shared_buffers`.

## Fix

`docker-compose.yml` timescaledb `command:` — raise worker caps, keep memory low:

| Setting | TASK-042-A (broken) | BUG-004 (fixed) |
|---|---|---|
| shared_buffers | 256MB | 256MB (unchanged — keeps RAM win) |
| max_worker_processes | 4 | **16** |
| max_parallel_workers | 2 | **4** |
| max_parallel_workers_per_gather | 1 | **2** |
| timescaledb.max_background_workers | 2 | **8** |

Required invariant: `max_worker_processes >= 1 (launcher) + (#databases) + timescaledb.max_background_workers + max_parallel_workers + headroom`.

## Live remediation performed on prod (2026-06-07)

1. `drop_chunks('metric_samples', older_than => INTERVAL '7 days')` — enforced the already-configured 7-day retention, dropped 19 chunks.
2. Compressed remaining eligible chunks.
3. `docker service update --args` raised worker caps (restart) → scheduler resumed, `next_start` advanced, jobs ran.
4. Reset the CAGG job's `-infinity` next_start to a concrete time.
5. Verified: disk 92% → **50% (37 GB free)**; timescale volume 42 GB → 12 GB; all eligible chunks compressed; CAGG fresh.

## Prevention (see BUG-004 follow-up / TASK from audit)

Add a recurrence safeguard so a frozen scheduler can't silently fill disk for 20 days again — see the audit workflow recommendation (disk-usage alert rule or `job_stats` last-run-age monitor). Tracked in the audit synthesis.

## Lifecycle Coverage Map

| Stage | Status | Notes |
|---|---|---|
| CLARIFICATION | DONE | Root cause confirmed via live job_stats + scheduler-resume-on-worker-raise |
| ESTIMATION | DONE | EASY — config-only |
| DECOMPOSITION | N/A | Single config change + safeguard follow-up |
| DESIGN | DONE | Worker-slot invariant; keep shared_buffers low |
| FRONTEND | N/A | |
| BACKEND | DONE | docker-compose.yml worker caps |
| TESTING | DONE | Live prod verification (jobs fire, disk recovered) |
| POST_AUDIT | IN_PROGRESS | Adversarial audit workflow for latent regressions + safeguard |

## Git Flow
**Branch:** main (config hotfix)
**Commits:** (this commit)
**Merged:** pending push

## Audit
**Audit Summary:** Live-verified PASS; adversarial audit workflow running for residual regressions.
**User Reported:** YES (3rd disk incident)
**Notes:** Prod stack (separate compose, Portainer-managed) ALSO needs the corrected `command:` block — provided to user separately. Runtime `docker service update --args` already applied so prod is correct until the next stack deploy.
