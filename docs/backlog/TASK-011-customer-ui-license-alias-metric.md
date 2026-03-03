# TASK-011 — Customer UI: License Duration, Server Alias, License Metric

**Status:** `DONE`
**Created:** 2026-02-23
**Updated:** 2026-02-23

## Raw Request

> now the customer ui interface. in the list of licenses add the license duration column. also on the same page add ability cluster admin to set/edit alias for the server. by default alias = server hostname. alias should be used in notifications. also add license metric for monitoring to ui (to track expiring licenses).

## Refined Description

**Scope:**
- Add license Level, DurationMonths, EndDate columns to customer-facing license assignments table (server detail page)
- Add server Alias field (nullable, defaults to hostname) — editable by cluster admins
- Use Alias in notification messages (OfflineDetectionService, AlertEvaluationService)
- Add `license.days_until_expiry` metric to monitoring pipeline and UI chart groups

**Non-goals:**
- Platform admin UI changes (already have pause/issue in TASK-010)
- Alert rule creation for license metric (users can already create rules for any metric key)

**Impacted UCs:** Server detail page, notifications, monitoring charts
**Impacted BR/WF:** License display, notification formatting
**Dependencies:** None
**Risks / Open Questions:** None

## Estimation

**Level:** `MEDIUM`
**Justification:** Touches backend entity + migration + 3 controllers/services + 4 frontend files. Well-scoped with clear acceptance criteria.
