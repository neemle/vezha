# TASK-016 — Historical Metrics View for Servers

**Status:** `DONE`
**Created:** 2026-02-24
**Updated:** 2026-02-24

## Raw Request

> Users need to view historical metrics data for their servers beyond what live view provides. The live view streams real-time data via SSE, but there's no way to look back at past metrics stored in TimescaleDB (host_metrics and process_metrics tables, 30-day retention). The user wants a view accessible from the server detail page that uses a date range picker to select a time window and displays Chart.js charts similar to live view, but populated with aggregated historical data from TimescaleDB using `time_bucket()`.

## Refined Description

**Scope:**
- New backend API endpoint `GET /api/servers/{serverId}/historical-metrics` returning time-bucketed aggregated metrics
- New `IMetricsReader` methods for historical host and process metrics using TimescaleDB `time_bucket()`
- New Angular component for historical view with date range picker, interval selector, and Chart.js charts
- Navigation from server detail page to historical view
- License gating: process metrics require Level720+
- Date range validation: max 7 days, max 30 days old

**Non-goals:**
- No streaming/SSE — single HTTP GET request
- No bar-type chart groups (ssl, license) in historical view
- No process-level historical charts (only host-level chart groups from chart-groups.ts)
- No export/download of historical data

**Impacted UCs:** New UC required (historical metrics viewing)
**Impacted BR/WF:** BR for license gating (Level720+ for process metrics)
**Dependencies:** None
**Risks / Open Questions:** None

## Estimation

**Level:** `LOW`
**Justification:** Well-scoped change touching ~11 files with clear patterns to follow from existing live-view and Prometheus controller implementations. No new infrastructure required.

## Speck Reference

`docs/specks/SDD-016-historical-metrics-view.md`
