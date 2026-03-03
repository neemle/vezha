# TASK-028-C — Cluster monitored metrics config parity

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> Monitored metrics - investigate in previous commits. previous implementation in .net was warking perfectly, but not optimal

## Refined Description

**Scope:**
- Port monitored-metrics cluster config from legacy .NET behavior into Rust customer API:
  - `metricWindowConfigJson`
  - `selectedCharts`
- Persist these values on clusters and expose them in cluster read/list responses.
- Validate chart IDs against legacy allow-list to avoid invalid config payloads.

**Non-goals:**
- No alert-rule logic rewrite.
- No server CRUD parity in this sub-task.

**Impacted UCs:** UC-002, UC-003  
**Impacted BR/WF:** BR-001, BR-003, WF-002, WF-003  
**Dependencies:** TASK-028-A  
**Risks / Open Questions:** Need compatibility for pre-existing rows where new columns are null.

## Estimation

**Level:** `LOW`  
**Justification:** Concentrated model/schema/API payload extension in Rust backend plus focused unit coverage.

## Speck Reference

`docs/specks/SDD-028-C-cluster-monitored-metrics-config-parity.md`

## Completion Notes

- Rust cluster update now accepts `metricWindowConfigJson` and `selectedCharts`.
- `selectedCharts` is validated against the legacy .NET chart allow-list; invalid values return `400`.
- Rust cluster list now supports `?search=` filtering to align with customer-zone UI expectations.
- Cluster list/get responses now include `selectedCharts`.
- Business DB schema migration now adds `clusters.metric_window_config_json` and `clusters.selected_charts_json` if missing.
- Rust unit test suite passed (`19/19`) including new chart-validation and selected-chart deserialization tests.
