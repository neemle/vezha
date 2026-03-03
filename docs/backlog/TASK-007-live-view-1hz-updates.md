# TASK-007 — Live View 1 Hz Updates

**Status:** `DONE`
**Created:** 2026-02-22
**Updated:** 2026-02-22

## Raw Request

> live view should be updated every second
> in ui i have values for every 30 seconds, i need to see 1hz updates for N*offline ttl
> not fixed, when i visit http://localhost:4200/live-view/a276ce23-4449-4d48-ac20-cc6ef8d25b50 i see changes every 30 seconds, but live - means live, not every 30 seconds. the data should be updated asap

## Refined Description

**Scope:**
1. Agent telemetry loop blocked by `sys.refresh_all()` (refreshes all processes) — takes seconds, prevents 1 Hz metric emission
2. Ingress gRPC message loop sequentially awaits NATS publish + DB `LastSeenAt` update on every telemetry message — back-pressures gRPC stream
3. Angular dev proxy (`proxy.conf.json`) lacks SSE-specific configuration — may buffer `text/event-stream` responses

**Non-goals:** No changes to chart rendering, no changes to SSE controller logic, no changes to Redis pub/sub architecture.

**Impacted UCs:** UC for live-view telemetry streaming
**Impacted BR/WF:** BR for real-time telemetry delivery (1 Hz target)
**Dependencies:** None
**Risks / Open Questions:** None

## Estimation

**Level:** `LOW`
**Justification:** Three focused changes: decouple slow process collection from fast metrics in agent, fire-and-forget NATS+DB in Ingress, add SSE headers to dev proxy. All in existing code paths.
