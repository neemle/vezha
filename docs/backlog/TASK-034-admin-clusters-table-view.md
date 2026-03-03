# TASK-034 — Admin Clusters Table View with Customer Filtering

**Status:** `IN PROGRESS`
**Created:** 2026-02-26
**Updated:** 2026-02-26

## Raw Request

> The admin Customers page shows `clusterCount` and `serverCount` per customer as plain numbers. Admins need to click those numbers to navigate to a clusters table filtered by that customer. The existing admin-clusters component shows clusters with expandable rows but lacks columns for monitored metrics, license counts, alert counts, and last incident info. A new enriched endpoint and rewritten frontend component are needed.

## Refined Description

**Scope:**
- Enrich `GET /api/platform-admin/clusters` with optional `ownerId` query param filter
- Add fields: `selectedCharts`, `serverCount`, `activeLicenseCount`, `alertCount`, `lastIncidentTitle`, `lastIncidentStartedAt`, `lastIncidentEndedAt`
- Add `/admin/clusters` route with sidebar link
- Make customer cluster/server counts clickable links to `/admin/clusters?ownerId=X`
- Rewrite admin-clusters component as flat table with search + pagination

**Non-goals:**
- License management UI stays on existing per-cluster detail views
- No changes to non-admin cluster views
- No new API endpoints beyond enriching the existing one

**Impacted UCs:** UC-030 (Platform Admin Customers), new UC for admin clusters table
**Impacted BR/WF:** BR for platform admin authorization
**Dependencies:** None
**Risks / Open Questions:** None

## Estimation

**Level:** `LOW`
**Justification:** Enriching one existing endpoint with subquery counts, adding frontend route + rewriting one component. Touches ~10 files, clear acceptance criteria.

## Speck Reference

`docs/specks/SDD-034-admin-clusters-table-view.md`
