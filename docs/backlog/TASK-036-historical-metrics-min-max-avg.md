# TASK-036 — Historical Metrics: MIN/MAX/AVG Aggregation & Date Range Constraints

**Status:** `IN PROGRESS`
**Created:** 2026-03-06
**Updated:** 2026-03-06

## Raw Request

> next: historical view for server is not working. from ui i want to be able to select start and end and aggregation interval. by aggregation interval system should calculate min/max/avg value and per graphic dispay values in min/max/avg. user should be able select only diapazon that exists in metrics hypertable.

## Refined Description

**Scope:**
- Backend: Modify `GET /api/servers/{server_id}/historical-metrics` SQL to return `MIN(metric_value)`, `MAX(metric_value)`, `AVG(metric_value)` per bucket instead of just `AVG`
- Backend: Add new endpoint `GET /api/servers/{server_id}/metrics-range` returning `{earliest, latest}` timestamps from `metric_samples` for the given server
- Frontend model: Update `HistoricalHostMetricDto` to replace single `value` with `avg`, `min`, `max` fields
- Frontend service: Add `getMetricsRange()` API call
- Frontend component: Constrain `nz-range-picker` `nzDisabledDate` to only allow dates within the metrics hypertable range
- Frontend charts: Display AVG as a solid line, MIN/MAX as a shaded band behind it

**Non-goals:**
- No changes to process metrics (still unused/empty)
- No export/download functionality
- No changes to chart groups definitions

**Impacted UCs:** UC tied to TASK-016 (historical metrics viewing)
**Impacted BR/WF:** None new
**Dependencies:** TASK-016 (already DONE)
**Risks / Open Questions:** None

## Estimation

**Level:** `LOW`
**Justification:** Touches 5 files (1 backend handler + struct, 1 frontend model, 1 frontend service, 1 frontend component + template). Clear patterns to follow. No new infrastructure.

## Speck Reference

`docs/specks/SDD-036-historical-metrics-min-max-avg.md`
