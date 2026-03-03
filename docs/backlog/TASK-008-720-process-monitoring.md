# TASK-008 — 720-Level Process Monitoring (Real-time Process List + Details)

**Status:** `DONE`
**Created:** 2026-02-22
**Updated:** 2026-02-22

## Raw Request

> the 360 and total features are done. now i need the 720 features: see the list of processes in a tree view like in htop refreshed every second. and when user clicks on a process user can see process details. the list of processes are the sortable filterable table. process details: info about process + iops + iowait, cpu, ram usage

> on mac i don't see iowait and iops

## Refined Description

**Scope:** Add real-time individual process monitoring to the 720 license tier. Includes: proto changes for individual process entries, agent collection of per-process data, backend SSE extension with license gating, and frontend process list component with tree view, sorting, filtering, and detail panel.

**Non-goals:** System-wide iowait/IOPS (already in host metrics). Docker container process entries (out of scope for this task). Per-process I/O on macOS (OS limitation — shows 0).

**Impacted UCs:** UC-720-PROC (new UC required — process monitoring view)
**Impacted BR/WF:** BR-LICENSE-720 (license gating for process monitoring)
**Dependencies:** None (360 and Total features already done)
**Risks / Open Questions:**
- Per-process disk I/O returns 0 on macOS (sysinfo limitation) — handled gracefully in UI
- Process entry limit needed to avoid excessive data over the wire

## Estimation

**Level:** `HIGH` → Decomposed into 4 LOW sub-tasks
**Justification:** Multi-layer feature spanning proto, agent (Rust), backend (C#), and frontend (Angular). Each layer is well-scoped individually.

## Sub-tasks

| Sub-task ID | Title | Estimation | Status | Depends On |
|---|---|---|---|---|
| TASK-008-A | Proto + Agent — Individual Process Entries | LOW | IN PROGRESS | — |
| TASK-008-B | Backend — SSE Extension + License Gate | LOW | READY | TASK-008-A |
| TASK-008-C | Frontend — Process List Component | LOW | READY | TASK-008-B |
| TASK-008-D | Tests | LOW | READY | TASK-008-A, B, C |

## Execution Order

1. TASK-008-A (no dependencies)
2. TASK-008-B (depends on TASK-008-A)
3. TASK-008-C (depends on TASK-008-B)
4. TASK-008-D (depends on all above)

## Speck Reference

`docs/specks/SDD-008-720-process-monitoring.md`
