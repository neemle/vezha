# SDD-016 — Historical Metrics View for Servers

**Impacted UCs:** New UC (Historical Metrics Viewing)
**Impacted BR/WF:** BR for license gating (Level720+ for process metrics)

## Scope / Non-goals

**Scope:**
- Backend: New `IMetricsReader` methods + implementation for time-bucketed historical queries
- Backend: New `HistoricalMetricsController` with auth, license gating, date range validation
- Frontend: New `HistoricalViewComponent` with date range picker, interval selector, Chart.js charts
- Frontend: Route and navigation from server detail page

**Non-goals:**
- No SSE/streaming — single HTTP GET
- No bar-type chart groups (ssl, license) historically
- No data export

## Acceptance Criteria

- AC-1: `GET /api/servers/{serverId}/historical-metrics` returns time-bucketed host metrics
- AC-2: Process metrics included only when license >= Level720
- AC-3: Date range validated: max 7 days span, from not older than 30 days
- AC-4: Interval clamped between 1 and 60 minutes, defaults to 5
- AC-5: Frontend displays Chart.js line charts from historical data
- AC-6: Date range picker and interval selector control the query
- AC-7: Server detail page has "Historical" navigation button
- AC-8: 404 returned when server not found
- AC-9: 403 returned when user has no cluster access (unless platform admin)

## Security Acceptance Criteria (mandatory)

- SEC-1: Auth required — unauthenticated requests rejected
- SEC-2: Cluster access grant checked — unauthorized users get 403
- SEC-3: Platform admin can access any server's historical metrics
- SEC-4: SQL injection not possible — parameterized queries used for all inputs

## Failure Modes / Error Mapping

| Condition | API Status | Message |
|-----------|-----------|---------|
| Server not found | 404 | Not Found |
| No cluster access | 403 | Forbid |
| Date range > 7 days | 400 | Date range must not exceed 7 days |
| From date > 30 days old | 400 | From date must be within last 30 days |
| Missing from/to params | 400 | Validation error |

## Test Matrix (mandatory)

| AC    | Unit |
|-------|------|
| AC-1  | pass |
| AC-2  | pass |
| AC-3  | pass |
| AC-4  | pass |
| AC-5  | N/A (UI) |
| AC-6  | N/A (UI) |
| AC-7  | N/A (UI) |
| AC-8  | pass |
| AC-9  | pass |
| SEC-1 | pass (via auth attribute) |
| SEC-2 | pass |
| SEC-3 | pass |
| SEC-4 | pass (parameterized queries) |
