# TASK-035-B — Backend Admin Server Actions + Cancel License

**Status:** `READY`
**Created:** 2026-02-26
**Updated:** 2026-02-26

## Raw Request

> (Inherited from TASK-035) Block/unblock server, IP stick mode toggle, cancel license endpoint, admin-scoped license assignment list.

## Refined Description

**Scope:**
- `PUT /api/platform-admin/servers/{server_id}/block` — sets `platform_paused=true`
- `PUT /api/platform-admin/servers/{server_id}/unblock` — sets `platform_paused=false`
- `PUT /api/platform-admin/servers/{server_id}/ip-stick-mode` — body `{enabled: bool}`, updates `ip_stick_mode`; when set to false and IP changes, pause license + set `ingest_mode='Paused'`
- `PUT /api/platform-admin/licenses/{license_id}/cancel` — sets `cancelled_at=now()`, `cancel_reason`, `cancel_comment`; deactivates server assignment
- `GET /api/platform-admin/servers/{server_id}/license-assignments` — admin-scoped license stack list

**Non-goals:** Frontend, IP enforcement in telemetry path (deferred — only the toggle and DB state)

**Impacted UCs:** UC-005
**Impacted BR/WF:** BR-002
**Dependencies:** TASK-035-A

## Estimation

**Level:** `LOW`
**Justification:** Five small endpoint handlers following existing patterns. Touches 1 backend file.

## Speck Reference

`docs/specks/SDD-035-admin-servers-table.md`
