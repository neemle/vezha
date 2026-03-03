# SDD-034 — Admin Clusters Table View with Customer Filtering

**Impacted UCs:** UC-030 (Platform Admin Customers)
**Impacted BR/WF:** BR platform admin authorization

## Scope / Non-goals

**Scope:**
- Backend: enrich `GET /api/platform-admin/clusters` with `ownerId` query param and new aggregate fields
- Frontend: new route, sidebar link, clickable customer counts, rewritten clusters table component

**Non-goals:**
- License management UI (stays on per-cluster detail views)
- Changes to non-admin views
- New API endpoints

## Acceptance Criteria

- AC-1: `GET /api/platform-admin/clusters` returns enriched response with `selectedCharts`, `serverCount`, `activeLicenseCount`, `alertCount`, `lastIncidentTitle`, `lastIncidentStartedAt`, `lastIncidentEndedAt`
- AC-2: `GET /api/platform-admin/clusters?ownerId=<uuid>` filters clusters by owner
- AC-3: `/admin/clusters` route loads the admin clusters table component
- AC-4: Sidebar shows "Clusters" link under Admin section
- AC-5: Customer page cluster/server counts are clickable links to `/admin/clusters?ownerId=X`
- AC-6: Admin clusters table shows: name, monitored metrics (tags), servers, active licenses, alerts, last incident
- AC-7: Search by cluster name works
- AC-8: Pagination works via app-paginator

## Security Acceptance Criteria (mandatory)

- SEC-1: Endpoint requires platform admin authentication — non-admins get 403
- SEC-2: Invalid `ownerId` UUID format is handled gracefully (returns empty list, not crash)

## Failure Modes / Error Mapping

- Non-admin user → 403 Forbidden
- Invalid ownerId → empty cluster list
- DB error → 500 Internal Server Error

## Test Matrix (mandatory)

| AC    | Unit | Integration | Curl Dev | Base UI | UI | Curl Prod API | Prod Fullstack |
|-------|------|-------------|----------|---------|----|---------------|----------------|
| AC-1  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-2  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-3  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-4  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-5  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-6  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-7  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-8  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| SEC-1 | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| SEC-2 | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
