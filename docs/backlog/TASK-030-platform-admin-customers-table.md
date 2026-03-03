# TASK-030 — Platform Admin Customers Table

**Status:** `IN PROGRESS`
**Created:** 2026-02-25
**Updated:** 2026-02-25

## Raw Request

> Add a server-side paginated "Customers" table to the platform admin area showing email, name, registration date, cluster/server/license counts, and active SSH/VNC session counts, with search, sort, and date range filtering.

## Refined Description

**Scope:** New read-only paginated endpoint and Angular component for platform admin to view a consolidated customer list with aggregate metrics.
**Non-goals:** Active SSH/VNC session tracking (hardcoded to 0 until session tracking is implemented). No CRUD operations on customers.
**Impacted UCs:** New UC (platform admin customer overview)
**Impacted BR/WF:** None modified; new read-only view
**Dependencies:** None
**Risks / Open Questions:** None — straightforward read-only list endpoint following existing patterns.

## Estimation

**Level:** `LOW`
**Justification:** Single new GET endpoint with aggregation query, one new Angular component following existing paginated list patterns. Touches ~6 files, no new infrastructure.

## Speck Reference

`docs/specks/SDD-030-platform-admin-customers-table.md`
