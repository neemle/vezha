# TASK-035-C — Frontend Admin Servers Table Page

**Status:** `READY`
**Created:** 2026-02-26
**Updated:** 2026-02-26

## Raw Request

> (Inherited from TASK-035) Admin servers table showing alias, status, license info, SSH/VNC flags, with block/unblock toggle, IP stick mode toggle, and licenses link.

## Refined Description

**Scope:**
- New `AdminServerRow` interface in `platform-admin.model.ts`
- New `getAdminServers(ownerId?, clusterId?)`, `blockServer(id)`, `unblockServer(id)`, `setIpStickMode(id, enabled)` methods in `platform-admin.service.ts`
- New route `admin/servers` in `app.routes.ts`
- New sidebar link "Servers" in admin section
- New `admin-servers.component.ts/.html/.scss`:
  - Table columns: Alias, Cluster, Customer, Status, Active License, Days Until Expiry, SSH, VNC, Actions
  - Sortable by customer and cluster
  - Search filter, pagination
  - Block/Unblock toggle button
  - IP stick mode toggle (nz-switch)
  - "Licenses" link → `/admin/servers/:id/licenses`
  - Read `ownerId`/`clusterId` from query params if present

**Non-goals:** Server license stack page (TASK-035-D)

**Impacted UCs:** UC-005
**Dependencies:** TASK-035-A, TASK-035-B

## Estimation

**Level:** `LOW`
**Justification:** Follows admin-clusters pattern exactly. Touches ~5 frontend files.

## Speck Reference

`docs/specks/SDD-035-admin-servers-table.md`
