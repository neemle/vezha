# SDD-020-C — Rust persistence for rules, incidents, notifications, admin, and audit

**Impacted UCs:** Code-derived alert-rule, incident, notification, audit, and platform-admin flows  
**Impacted BR/WF:** Cluster access authorization, admin-only actions, persistent audit/query behavior

## Scope / Non-goals

**Scope:**
- Move remaining business-api domains from in-memory handlers to Postgres-backed persistence when business DB is configured:
  - alert-rules
  - incidents (read paths)
  - notification channels
  - audit listing
  - platform-admin geo-block/user settings
- Keep in-memory fallback behavior for environments without DB configuration.
- Preserve current endpoint contracts and status behaviors used by curl suites.

**Non-goals:**
- No worker-mode parity changes.
- No UI changes.

## Acceptance Criteria

- AC-1: Alert-rule CRUD/list endpoints use Postgres in DB mode and preserve status/body contracts.
- AC-2: Incident and audit endpoints read from Postgres in DB mode while preserving contract behavior.
- AC-3: Notification channel CRUD/list endpoints use Postgres in DB mode and preserve contracts.
- AC-4: Platform-admin geo-block and user settings endpoints persist changes in Postgres in DB mode.
- AC-5: Existing curl suites remain green against dev/runtime and optimized production images.

## Security Acceptance Criteria (mandatory)

- SEC-1: SQL access remains parameterized for all new DB handlers.
- SEC-2: Cluster ownership/membership and admin authorization checks remain enforced (no access widening).
- SEC-3: Invalid IDs/inputs are rejected with existing error codes/messages.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Missing/invalid bearer token | `401` |
| Non-admin calling platform-admin endpoints | `403` |
| Non-member/non-owner cluster access | `403` |
| Missing resources (rule/channel/geo block/etc.) | `404` |
| Invalid enum-like values (role/channel/geo/ip-policy/license) | `400` |
| DB failure in DB mode | `500` with existing API error body shape |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit | Integration | Curl Dev | Curl Prod |
|---|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ✅ | ✅ | ✅ |
| AC-2 | ✅ | ✅ | ✅ | ✅ | ✅ |
| AC-3 | ✅ | ✅ | ✅ | ✅ | ✅ |
| AC-4 | ✅ | ✅ | ✅ | ✅ | ✅ |
| AC-5 | ✅ | ⬜ | ⬜ | ✅ | ✅ |
| SEC-1 | ✅ | ✅ | ✅ | ✅ | ✅ |
| SEC-2 | ✅ | ✅ | ✅ | ✅ | ✅ |
| SEC-3 | ✅ | ✅ | ✅ | ✅ | ✅ |
