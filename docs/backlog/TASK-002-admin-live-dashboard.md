# TASK-002 — Platform Admin Live Dashboard (WebSocket)

**Status:** `DONE`
**Created:** 2026-02-21
**Updated:** 2026-02-21

## Raw Request

> Platform admin needs a real-time dashboard showing system-wide stats: total users, clusters, servers, servers grouped by license level, and active terminal/VNC sessions. Stats must update immediately via WebSocket (WSS). Currently no mechanism exists to track active terminal/VNC session counts — they are ephemeral WebSocket connections with audit logs only at start/end.

## Refined Description

**Scope:**
- New `IActiveSessionTracker` interface + Redis implementation for tracking active terminal/VNC sessions
- New WebSocket endpoint `api/platform-admin/dashboard` for real-time admin dashboard stats
- New frontend component displaying stats in card grid with auto-reconnect
- Sidebar navigation update

**Non-goals:**
- Historical session analytics
- Per-session detail tracking (only counts)
- Non-admin dashboard views

**Impacted UCs:** New UC required (admin dashboard)
**Impacted BR/WF:** BR related to platform admin capabilities
**Dependencies:** None
**Risks / Open Questions:** None

## Estimation

**Level:** `LOW`
**Justification:** Well-scoped change with clear acceptance criteria. Touches terminal/VNC controllers minimally (add tracker calls), adds new controller + frontend component following existing patterns. Predictable test surface.

## Speck Reference

`docs/specks/SDD-002-admin-live-dashboard.md`
