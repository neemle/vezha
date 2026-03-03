# SDD-010 — Alert Groups + Process Favorites for Alerts

**Impacted UCs:** Alert rule creation, process list, incident creation
**Impacted BR/WF:** BR-license-720 (process favorites), alert evaluation

## Scope / Non-goals

**Scope:** Compound alert rules (AND logic), process favorites (720+ license) as persistent watches, per-process iowait_ticks metric (Linux), alert evaluator evaluates process group metrics.

**Non-goals:** OR logic; iowait on macOS/Windows; changing standalone rule behavior.

## Acceptance Criteria

- AC-1: Users can create alert rule groups with a name; multiple rules assigned to one group
- AC-2: Grouped rules trigger incident only when ALL conditions are met simultaneously
- AC-3: Standalone rules (no group) continue to work as before
- AC-4: Users (720+ license) can favorite processes by cmdline pattern
- AC-5: Favorited processes appear as persistent watches in agent telemetry
- AC-6: Process group metrics (proc.cpu_pct, proc.rss_mib, proc.iowait_ticks, proc.read_kib_s, proc.write_kib_s) available in alert rule metric picker with dimension filtering
- AC-7: Agent emits proc.iowait_ticks (delta ticks/sec from /proc/<pid>/stat) per process group on Linux
- AC-8: Frontend metric picker shows process metrics with dimension filter for exe/cmdline
- AC-9: Process favorites gated behind 720+ license

## Security Acceptance Criteria (mandatory)

- SEC-1: Process favorites CRUD enforced via cluster RBAC (same as alert rules)
- SEC-2: License level for favorites checked server-side
- SEC-3: Alert group evaluation cannot be bypassed by removing individual rules

## Failure Modes / Error Mapping

- Create favorite without 720+ license -> 403
- Create favorite for non-existent cluster -> 404
- iowait_ticks on macOS/Windows -> metric not emitted (graceful absence)

## Test Matrix (mandatory)

| AC | Unit | Integration |
|---|---|---|
| AC-1 | - | - |
| AC-2 | - | - |
| AC-3 | - | - |
| AC-4 | - | - |
| AC-7 | - | - |
