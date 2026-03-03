# TASK-006 — Virtual Metrics, Alert Editing, Notification Email Config

**Status:** `DONE`
**Created:** 2026-02-22
**Updated:** 2026-02-22

## Raw Request

> you lost virtual calculatable metrics in metric list. also alerts should be editables via ui, also if users sets the email notification config like {"email":"..."} it should be used for notification, not the login email.

## Refined Description

**Scope:**
1. Agent does not emit virtual/calculated metrics (`cpu.iowait_pct`, `mem.free_mib`, `mem.free_pct`, `fs.free_pct`) that frontend charts and alert rules reference
2. Alert rules have no edit UI — backend PUT endpoint exists, service method exists, but component only supports create and delete
3. Email notifications always use `user.Email` (login email) and ignore configured email in `NotificationChannel.ConfigJson`

**Non-goals:** No new metrics beyond what charts/alerts reference. No changes to Telegram notification flow.

**Impacted UCs:** UC for live-view charts, UC for alert rule management, UC for notification channels
**Impacted BR/WF:** Alert evaluation matches on metricKey — virtual metrics must exist for alerts to fire
**Dependencies:** None
**Risks / Open Questions:** None

## Estimation

**Level:** `LOW`
**Justification:** Three focused, well-scoped changes: add 4 calculated metrics to agent collectors, add edit UI wiring to existing frontend form, fix email resolution in one consumer method. All backend infrastructure already exists.
