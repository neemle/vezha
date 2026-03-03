# SDD-020-B — Rust persistence for auth, clusters, and servers

**Impacted UCs:** Code-derived auth, cluster membership, server lookup, OTP flows  
**Impacted BR/WF:** JWT auth validation, ownership/membership authorization, refresh-token lifecycle

## Scope / Non-goals

**Scope:**
- Move `auth`, `clusters`, `servers`, and OTP endpoints to Postgres-backed persistence when business DB is configured.
- Preserve existing HTTP contracts and status behavior used by curl suites.
- Keep temporary in-memory compatibility for not-yet-migrated domains by synchronizing required user/cluster/server state.

**Non-goals:**
- No persistence migration for alert-rules/incidents/notifications/platform-admin in this slice.
- No API shape changes.

## Acceptance Criteria

- AC-1: `/api/auth/register|login|refresh` use Postgres for user and refresh-token data when business DB is configured.
- AC-2: `/api/clusters*` and `/api/servers*` endpoints use Postgres for authoritative reads/writes when business DB is configured.
- AC-3: Cluster/server OTP generation persists OTP records in Postgres.
- AC-4: Existing curl contracts for all current endpoints remain green.
- AC-5: Non-migrated endpoints that still depend on in-memory state continue functioning in the same process.

## Security Acceptance Criteria (mandatory)

- SEC-1: All DB writes/reads are parameterized queries; no SQL built from user input.
- SEC-2: Auth checks still reject missing/invalid/expired tokens and non-member/non-owner access attempts.
- SEC-3: Refresh token rotation invalidates the old token and refuses unknown/expired tokens.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Duplicate registration email | `409` conflict |
| Missing/invalid bearer token | `401` unauthorized |
| Refresh token missing/expired/unknown | `401` unauthorized |
| Cluster exists but caller lacks access | `403` forbidden |
| Cluster/server/member does not exist for requested operation | `404` or existing contract-specific code path |
| DB unavailable and no fallback configured | startup or endpoint failure with explicit `500` |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit | Integration | Curl Dev | Curl Prod |
|---|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ✅ | ✅ | ✅ |
| AC-2 | ✅ | ✅ | ✅ | ✅ | ✅ |
| AC-3 | ✅ | ✅ | ✅ | ✅ | ✅ |
| AC-4 | ✅ | ⬜ | ⬜ | ✅ | ✅ |
| AC-5 | ✅ | ✅ | ✅ | ✅ | ✅ |
| SEC-1 | ✅ | ✅ | ✅ | ✅ | ✅ |
| SEC-2 | ✅ | ✅ | ✅ | ✅ | ✅ |
| SEC-3 | ✅ | ✅ | ✅ | ✅ | ✅ |
