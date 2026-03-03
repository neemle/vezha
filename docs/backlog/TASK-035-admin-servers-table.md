# TASK-035 — Admin Servers Table with License Stack, Block/Unblock, IP Stick Mode

**Status:** `DECOMPOSED`
**Created:** 2026-02-26
**Updated:** 2026-02-26

## Raw Request

> in admin area i need a table of servers with ability to sort by customer and cluster, table should show server alias, server status, active license, days until license expires, flag of active ssh session, flag of active vnc session, actions: licenses/block|unblock server, ip stick mode (if allowed to change ip): yes, no. default -yes. on no if ip changes the license should be paused and ingress data should be ignored.. if admin clicks licenses admin see server license stack page. in this page admin can issue license, cancel license.

## Refined Description

**Scope:**
- New `GET /api/platform-admin/servers` enriched list endpoint with sort by customer/cluster
- Admin server table UI with columns: alias, status, active license, license days remaining, SSH flag, VNC flag
- Actions: block/unblock server (toggle `platform_paused`), IP stick mode toggle (new `ip_stick_mode` column)
- IP stick mode enforcement: when `ip_stick_mode=false` and server IP changes → pause license + set `ingest_mode` to ignore ingress
- Admin server license stack page: view assignments, issue license, cancel license
- New `PUT /api/platform-admin/licenses/{id}/cancel` endpoint

**Non-goals:**
- Changes to customer-facing server views
- Changes to gRPC agent connection logic (IP enforcement happens at telemetry acceptance level)

**Impacted UCs:** UC-005 (Platform Admin Cluster and License Oversight) — extends to server-level admin
**Impacted BR/WF:** BR-002, WF-004
**Dependencies:** TASK-034 (admin clusters table — completed pattern to follow)
**Risks / Open Questions:** None — all infrastructure primitives exist (`platform_paused`, `ingest_mode`, `pinned_ip`, license assignments)

## Estimation

**Level:** `HIGH`
**Justification:** Multiple new API endpoints (server list, block/unblock, IP stick mode, cancel license), new DB column, behavioral change in ingress path, two new frontend components with routes. Touches 15+ files across backend and frontend.

## Sub-tasks

| Sub-task ID | Title | Estimation | Status | Depends On |
|---|---|---|---|---|
| TASK-035-A | Backend admin servers enriched list endpoint | LOW | READY | — |
| TASK-035-B | Backend admin server actions + cancel license | LOW | READY | TASK-035-A |
| TASK-035-C | Frontend admin servers table page | LOW | READY | TASK-035-A, TASK-035-B |
| TASK-035-D | Frontend admin server license stack page | LOW | READY | TASK-035-B, TASK-035-C |

## Execution Order

1. TASK-035-A (no dependencies — schema + list endpoint)
2. TASK-035-B (depends on TASK-035-A — action endpoints)
3. TASK-035-C (depends on TASK-035-A, TASK-035-B — frontend table)
4. TASK-035-D (depends on TASK-035-B, TASK-035-C — frontend license stack)
