# SDD-024 — Legacy user/cluster visibility parity after Rust migration

**Impacted UCs:** UC-001, UC-002  
**Impacted BR/WF:** BR-001, BR-003 / WF-001, WF-002

## Scope / Non-goals

**Scope:**
- Synchronize missing legacy users (`users` + `customers`) into `app_users` during Rust startup in DB mode.
- Support legacy password verification format used by prior .NET implementation for imported users.
- Keep existing cluster access rules, but restore visibility by ensuring cluster owners can authenticate again.

**Non-goals:**
- No frontend updates.
- No broad schema rewrite beyond parity bridge behavior.

## Acceptance Criteria

- AC-1: Existing legacy users missing in `app_users` are imported without overwriting existing `app_users` rows.
- AC-2: Imported legacy users can authenticate with prior credentials (legacy hash compatibility).
- AC-3: Pre-existing clusters owned by imported users become visible again under normal cluster access rules.
- AC-4: Existing curl/auth/cluster test suites remain green.

## Security Acceptance Criteria (mandatory)

- SEC-1: Password verification remains constant-time where applicable and rejects malformed legacy hashes safely.
- SEC-2: Import process does not elevate privilege (maps `is_platform_admin` faithfully from legacy user row).
- SEC-3: Unauthorized access behavior for clusters is unchanged (`401/403` semantics preserved).

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Legacy tables absent | Sync step is skipped safely |
| Legacy row malformed/unmappable | Row skipped or rejected without crashing startup |
| Invalid credentials | `401` |
| Non-member/non-owner cluster access | `403` |
| DB sync failure | startup fails with explicit error |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit | Curl Dev | Manual DB Probe |
|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ✅ | ✅ |
| AC-2 | ✅ | ✅ | ✅ | ✅ |
| AC-3 | ✅ | ✅ | ✅ | ✅ |
| AC-4 | ✅ | ✅ | ✅ | ✅ |
| SEC-1 | ✅ | ✅ | ✅ | ✅ |
| SEC-2 | ✅ | ✅ | ✅ | ✅ |
| SEC-3 | ✅ | ✅ | ✅ | ✅ |
