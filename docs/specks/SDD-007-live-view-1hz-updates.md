# SDD-007 — Live View 1 Hz Updates

**Impacted UCs:** UC for live-view telemetry streaming
**Impacted BR/WF:** BR for real-time telemetry delivery

## Scope / Non-goals

**Scope:** Fix three bottlenecks preventing 1 Hz live view updates:
1. Agent: move process collection to background thread, telemetry loop only collects fast metrics + reads cached process data
2. Ingress: fire-and-forget NATS publish + debounce DB LastSeenAt update
3. Dev proxy: ensure SSE streams are not buffered

**Non-goals:** No SSE controller changes, no Redis architecture changes, no chart rendering changes.

## Acceptance Criteria

- AC-1: Agent emits telemetry samples at 1 Hz regardless of process collection speed
- AC-2: Ingress gRPC message loop processes telemetry without blocking on NATS or DB
- AC-3: Frontend live-view receives updates at ~1 Hz through Angular dev proxy

## Security Acceptance Criteria

- SEC-1: Fire-and-forget tasks in Ingress catch exceptions to prevent unobserved task failures
- SEC-2: No resource leaks from background process collection thread

## Failure Modes / Error Mapping

- Process collection thread panics: process groups are empty but fast metrics still flow at 1 Hz
- NATS publish failure: logged as warning, does not affect live view (Redis pub/sub is separate path)
- DB update failure: logged as warning, LastSeenAt slightly stale but within acceptable bounds

## Test Matrix

| AC    | Unit | Integration |
|-------|------|-------------|
| AC-1  | N/A  | Manual      |
| AC-2  | N/A  | Manual      |
| AC-3  | N/A  | Manual      |
| SEC-1 | N/A  | Manual      |
