# SDD-036 — Historical Metrics: MIN/MAX/AVG Aggregation & Date Range Constraints

**Impacted UCs:** UC from TASK-016 (historical metrics viewing)
**Impacted BR/WF:** None new

## Scope / Non-goals

**Scope:** Enhance historical metrics to return and display MIN/MAX/AVG per aggregation bucket. Add a metrics-range endpoint to constrain the date picker to dates that have data in the hypertable.

**Non-goals:** Process metrics remain empty. No chart group changes. No export.

## Acceptance Criteria

- AC-1: Backend historical-metrics endpoint returns `avg`, `min`, `max` per bucket instead of single `value`
- AC-2: Backend exposes `GET /api/servers/{server_id}/metrics-range` returning `{earliest, latest}` timestamps
- AC-3: Frontend date picker only allows selecting dates within the returned metrics range
- AC-4: Charts display AVG as a solid line with MIN/MAX as a shaded band

## Security Acceptance Criteria (mandatory)

- SEC-1: metrics-range endpoint requires authentication and server-cluster-admin authorization (same as historical-metrics)
- SEC-2: No SQL injection possible — parameterized queries only

## Failure Modes / Error Mapping

- No metrics in hypertable: metrics-range returns null earliest/latest; date picker remains unconstrained
- Invalid server_id: 400 (existing behavior)
- Unauthorized: 401/403 (existing behavior)

## Test Matrix (mandatory)

| AC    | Unit | Integration | Curl Dev | Base UI | UI | Curl Prod API | Prod Fullstack |
|-------|------|-------------|----------|---------|----|---------------|----------------|
| AC-1  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-2  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-3  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-4  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| SEC-1 | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| SEC-2 | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
