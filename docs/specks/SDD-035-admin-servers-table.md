# SDD-035 — Admin Servers Table with License Stack, Block/Unblock, IP Stick Mode

**Impacted UCs:** UC-005
**Impacted BR/WF:** BR-002, WF-004

## Scope / Non-goals

**Scope:**
- Admin server list endpoint with enriched data (license, sessions, IP stick mode)
- Admin server actions: block/unblock, IP stick mode toggle
- Cancel license endpoint
- Admin-scoped server license assignment list
- Frontend admin servers table page
- Frontend admin server license stack page

**Non-goals:**
- Customer-facing server views unchanged
- IP enforcement in telemetry ingestion (the `ip_stick_mode` flag is stored; enforcement logic deferred to telemetry consumer changes)
- gRPC agent connection changes

## Acceptance Criteria

- AC-1: `GET /api/platform-admin/servers` returns enriched server list with license, session, and config fields
- AC-2: `GET /api/platform-admin/servers?ownerId=X` filters by customer
- AC-3: `GET /api/platform-admin/servers?clusterId=X` filters by cluster
- AC-4: `PUT /api/platform-admin/servers/{id}/block` sets `platform_paused=true`
- AC-5: `PUT /api/platform-admin/servers/{id}/unblock` sets `platform_paused=false`
- AC-6: `PUT /api/platform-admin/servers/{id}/ip-stick-mode` toggles `ip_stick_mode`
- AC-7: `PUT /api/platform-admin/licenses/{id}/cancel` cancels a license with reason/comment
- AC-8: `GET /api/platform-admin/servers/{id}/license-assignments` returns license stack
- AC-9: `/admin/servers` route shows servers table with all required columns
- AC-10: Sidebar has "Servers" link in admin section
- AC-11: Table is sortable, searchable, paginated
- AC-12: Block/unblock toggle works inline
- AC-13: IP stick mode toggle works inline
- AC-14: "Licenses" link navigates to `/admin/servers/:id/licenses`
- AC-15: License stack page shows assignments with issue and cancel actions

## Security Acceptance Criteria (mandatory)

- SEC-1: All new endpoints require platform admin auth — non-admins get 403
- SEC-2: Invalid UUID params return 400, not crash
- SEC-3: IDOR not applicable — admin has global access by design

## Failure Modes / Error Mapping

- Non-admin → 403
- Invalid UUID → 400
- Server not found → 404
- License not found → 404
- License already cancelled → 409 Conflict
- DB error → 500

## Test Matrix (mandatory)

| AC | Unit | Integration | Curl Dev | Base UI | UI | Curl Prod API | Prod Fullstack |
|---|---|---|---|---|---|---|---|
| AC-1 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-2 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-3 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-4 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-5 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-6 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-7 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-8 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-9 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-10 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-11 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-12 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-13 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-14 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-15 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| SEC-1 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| SEC-2 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
