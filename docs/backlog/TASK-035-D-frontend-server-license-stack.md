# TASK-035-D — Frontend Admin Server License Stack Page

**Status:** `READY`
**Created:** 2026-02-26
**Updated:** 2026-02-26

## Raw Request

> (Inherited from TASK-035) Admin clicks licenses → see server license stack page. In this page admin can issue license, cancel license.

## Refined Description

**Scope:**
- New `CancelLicenseDto` interface in `platform-admin.model.ts`
- New `getAdminServerLicenseAssignments(serverId)`, `cancelLicense(id, reason, comment)` methods in `platform-admin.service.ts`
- New route `admin/servers/:serverId/licenses` in `app.routes.ts`
- New `admin-server-licenses.component.ts/.html/.scss`:
  - Header showing server name
  - Table of license assignments: level, start date, end date, duration, status (active/paused/cancelled/inactive), deactivated date
  - "Issue License" button → modal with level + duration fields (reuse existing pattern)
  - "Cancel" button per active license → confirmation modal with reason + comment

**Non-goals:** License pause/unpause (already exists in admin clusters page)

**Impacted UCs:** UC-005
**Dependencies:** TASK-035-B, TASK-035-C

## Estimation

**Level:** `LOW`
**Justification:** Single component following existing license management patterns. Touches ~5 frontend files.

## Speck Reference

`docs/specks/SDD-035-admin-servers-table.md`
