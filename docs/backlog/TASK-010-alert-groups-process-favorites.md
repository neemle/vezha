# TASK-010 — Alert Groups + Process Favorites for Alerts

**Status:** `DONE`
**Created:** 2026-02-22
**Updated:** 2026-02-22

## Raw Request

> i need to be able to group alerts into group alerts. E.G. cpu > 80% && net in > 100 && ... => alert. In the 720 license level i need to be able to select processes as favourites (remembered by cmd line) and then they should be visible in metrics for alerts, e.g. to set up mysql iowait. and note iowait is in ticks, nor '%'

## Refined Description

**Scope:**
- Compound alert rules: group multiple conditions with AND logic. All conditions must be true simultaneously to trigger an incident.
- Process favorites (720+ license): users bookmark processes by cmdline pattern. Favorites become persistent watches ensuring those processes always appear in telemetry.
- Favorite process metrics available as alert sources: `proc.cpu_pct`, `proc.rss_mib`, `proc.iowait_ticks`, `proc.read_kib_s`, `proc.write_kib_s` with dimension filter on exe/cmdline.
- Per-process iowait: new metric `proc.iowait_ticks` (delta ticks/sec from `/proc/<pid>/stat` field 42, Linux-only). Unit is ticks/s, NOT percentage.
- Alert evaluator extended to evaluate process group metrics (not just host metrics).

**Non-goals:**
- OR logic for alert groups (only AND)
- Changing existing standalone alert rule behavior
- Per-process iowait on macOS/Windows (kernel limitation)

**Impacted UCs:** Alert rules, process list, incidents
**Impacted BR/WF:** BR-license-720 (process favorites require 720+)
**Dependencies:** TASK-008 (process monitoring), TASK-009 (license gating)
**Risks / Open Questions:** None

## Estimation

**Level:** `HIGH`
**Justification:** Spans proto, agent (Rust), backend (entities + controllers + alert evaluator), and frontend (UI for groups + favorites + metric picker). Multiple new entities, new API endpoints, alert evaluator logic changes.

## Sub-tasks

| Sub-task ID | Title | Estimation | Status | Depends On |
|---|---|---|---|---|
| TASK-010-A | Domain entities + proto for groups and favorites | LOW | DONE | - |
| TASK-010-B | Agent per-process iowait + favorite cmdlines | LOW | DONE | TASK-010-A |
| TASK-010-C | Backend APIs for groups and favorites | LOW | DONE | TASK-010-A |
| TASK-010-D | Alert evaluator: process metrics + AND-group logic | LOW | DONE | TASK-010-A, TASK-010-C |
| TASK-010-E | Frontend: alert groups, process favorites, metric picker | LOW | DONE | TASK-010-C, TASK-010-D |

## Execution Order

1. TASK-010-A (no dependencies — entities + proto)
2. TASK-010-B + TASK-010-C (parallel — agent + backend APIs)
3. TASK-010-D (depends on A + C)
4. TASK-010-E (depends on C + D)

## Speck Reference

`docs/specks/SDD-010-alert-groups-process-favorites.md`
