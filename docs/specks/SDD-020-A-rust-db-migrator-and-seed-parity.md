# SDD-020-A — Rust db-migrator and seed parity

**Impacted UCs:** Code-derived migrator/seed operational flow  
**Impacted BR/WF:** Mode-driven startup (`MODE=db-migrator`), admin bootstrap workflow

## Scope / Non-goals

**Scope:**
- Implement real `migrate` command behavior in Rust using configured Postgres connections.
- Implement real `seed` command behavior for platform admin user.
- Ensure `MODE=db-migrator` executes migration behavior instead of a no-op.

**Non-goals:**
- No endpoint persistence migration in this slice.
- No schema parity with every historical .NET table; only minimum required bootstrap schema.

## Acceptance Criteria

- AC-1: Running `vezha-backend migrate up` applies idempotent SQL schema setup to configured DB(s).
- AC-2: Running `vezha-backend seed` inserts or updates platform admin user idempotently.
- AC-3: `MODE=db-migrator` no longer exits as a no-op.
- AC-4: Existing business-api curl contract remains green.

## Security Acceptance Criteria (mandatory)

- SEC-1: SQL statements are static migration DDL and seeded values are parameterized (no string-concatenated SQL injection path).
- SEC-2: Missing/invalid DB configuration returns explicit startup/command errors (no silent success).

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Missing business DB connection string | `migrate`/`seed` exits with explicit error |
| Invalid DB connection string | `migrate`/`seed` exits with explicit parse/connect error |
| Existing seeded admin email | Admin record is updated idempotently; command succeeds |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit | Integration | Curl Dev | Curl Prod |
|---|---|---|---|---|---|
| AC-1 | ✅ | ⬜ | ✅ | ⬜ | ✅ |
| AC-2 | ✅ | ⬜ | ✅ | ⬜ | ✅ |
| AC-3 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-4 | ✅ | ⬜ | ⬜ | ✅ | ✅ |
| SEC-1 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| SEC-2 | ✅ | ✅ | ✅ | ⬜ | ✅ |
