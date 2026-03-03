# SDD-020-D — Rust worker mode parity for non-business modes

**Impacted UCs:** Code-derived service-mode startup workflows (`enrollment`, `ingress`, `live-view`, `alert-evaluator`, `notifications`, `audit-export`)  
**Impacted BR/WF:** `MODE`/`SERVICE_NAME` resolution invariants and worker readiness requirements

## Scope / Non-goals

**Scope:**
- Replace generic auxiliary mode placeholder host behavior with mode-specific runtime metadata and dependency preflight.
- Add compatibility aliases for mode resolution (`businessapi`, `liveview`, `vezha.<mode>`) and legacy `SERVICE_NAME` fallback.
- Expose startup status via auxiliary mode root endpoint for operational visibility.

**Non-goals:**
- No new business-api route behavior.
- No implementation of the old .NET gRPC/worker logic internals in this slice.

## Acceptance Criteria

- AC-1: Non-business modes execute mode-specific startup preflight instead of generic no-op startup.
- AC-2: `MODE` parsing supports documented aliases and `SERVICE_NAME` fallback parity.
- AC-3: Auxiliary mode root endpoint returns structured mode metadata and startup check statuses.
- AC-4: Startup fails fast when required env/configuration for a mode is missing.

## Security Acceptance Criteria (mandatory)

- SEC-1: Auxiliary mode metadata endpoint does not leak secret values; only key names/status.
- SEC-2: Unknown/invalid mode values are rejected with explicit startup failure.
- SEC-3: Existing unauthenticated health endpoints remain minimal and non-sensitive.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Unsupported mode alias/value | process startup error |
| Required env var missing/empty | process startup error |
| Required DB connection string missing | process startup error |
| DB preflight migration/connect fails | process startup error |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit | Integration | Curl Dev | Curl Prod |
|---|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| AC-2 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| AC-3 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| AC-4 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| SEC-1 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| SEC-2 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| SEC-3 | ✅ | ✅ | ⬜ | ✅ | ✅ |
