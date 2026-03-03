# SDD-008 — 720-Level Process Monitoring

**Impacted UCs:** UC-720-PROC (new)
**Impacted BR/WF:** BR-LICENSE-720

## Scope / Non-goals

**Scope:**
- Add ProcessEntry proto message for individual process data
- Agent collects per-process: PID, PPID, name, exe, cmdline, status, user, CPU%, RSS, virt memory, disk I/O rates, start time
- Backend SSE endpoint extended with `?includeProcesses=true` query param
- License gate: requires Level720+ for process entries
- Frontend process list component with sortable/filterable table, tree view, and detail panel
- Navigation buttons added to server list and detail views

**Non-goals:**
- System-wide iowait/IOPS (already in host metrics)
- Docker container individual processes
- Per-process I/O on macOS (OS limitation)

## Acceptance Criteria

- AC-1: Proto defines ProcessEntry with all required fields; TelemetrySample includes repeated ProcessEntry
- AC-2: Agent collects individual process entries up to configurable limit, sorted by CPU desc
- AC-3: Agent computes per-process disk I/O rates (delta/elapsed); returns 0 on macOS
- AC-4: SSE endpoint includes process entries when `?includeProcesses=true`
- AC-5: SSE endpoint returns 403 when license < 720 and includeProcesses requested
- AC-6: Frontend shows sortable, filterable process table updated every second
- AC-7: Frontend supports tree view mode based on PPID→PID hierarchy
- AC-8: Frontend shows process detail panel on row click with CPU/RAM sparklines
- AC-9: Frontend shows I/O columns (0 on macOS, labeled appropriately)
- AC-10: Navigation to process list available from server list and detail views

## Security Acceptance Criteria (mandatory)

- SEC-1: License level enforced server-side; unauthorized access returns 403
- SEC-2: SSE token authentication required (same as existing live-telemetry)
- SEC-3: Cluster access RBAC enforced (same as existing live-telemetry)
- SEC-4: No process data leakage across server boundaries

## Failure Modes / Error Mapping

- License < 720 + includeProcesses=true → 403 with error message
- Server not found → 404
- No cluster access → 403
- SSE disconnection → frontend shows "Connecting..." status

## Test Matrix (mandatory)

| AC | Unit | Integration |
|---|---|---|
| AC-1 | ✅ proto compiles | ✅ |
| AC-2 | ✅ agent tests | ✅ |
| AC-3 | ✅ agent tests | ✅ |
| AC-4 | ✅ | ✅ |
| AC-5 | ✅ | ✅ |
| AC-6 | ✅ frontend tests | — |
| AC-7 | ✅ frontend tests | — |
| AC-8 | ✅ frontend tests | — |
| AC-9 | ✅ frontend tests | — |
| AC-10 | ✅ frontend tests | — |
| SEC-1 | ✅ | ✅ |
