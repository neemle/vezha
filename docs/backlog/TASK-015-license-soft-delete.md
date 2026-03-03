# TASK-015 — License Soft Delete from UI

**Status:** `DONE`
**Created:** 2026-02-23
**Updated:** 2026-02-23

## Raw Request

> feature: platform admin should be able to delete license from ui (soft delete)

## Refined Description

**Scope:** Add soft-delete capability for licenses. Platform admins can delete a license from the admin clusters UI, which sets a `DeletedAt` timestamp, deactivates active server assignments, and hides the license from normal listing.

**Non-goals:** Physical deletion, restore/undelete UI, bulk delete.

**Impacted UCs:** License management admin UI
**Impacted BR/WF:** License lifecycle (cancel vs delete distinction)
**Dependencies:** None
**Risks / Open Questions:** None

## Estimation

**Level:** `LOW`
**Justification:** Adds one field to License entity, one API endpoint, one UI button, and corresponding tests. Follows existing cancel pattern closely.

## Speck Reference

`docs/specks/SDD-015-license-soft-delete.md`
