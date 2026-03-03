# SDD-012 — Database Migrator CLI Tool

**Impacted UCs:** None (infrastructure tooling)
**Impacted BR/WF:** WF-001 (database initialization)

## Scope / Non-goals

**Scope:** CLI tool for explicit database migration management, admin seeding, and TimescaleDB initialization.

**Non-goals:** No GUI, no rollback automation, no AOT publishing.

## Acceptance Criteria

- AC-1: `migrate up` applies all pending EF Core migrations to BusinessDb
- AC-2: `migrate up --target <name>` applies up to a specific migration
- AC-3: `migrate down <target>` reverts to target ("0" = revert all)
- AC-4: `migrate list` shows all migrations with applied/pending status
- AC-5: `seed` creates platform admin from ADMIN_EMAIL/ADMIN_PASSWORD env vars
- AC-6: `init-metrics` initializes TimescaleDB hypertables + compression policies
- AC-7: Exit code 0 on success, 1 on error
- AC-8: Auto-migration removed from BusinessApi startup
- AC-9: Docker compose service with profiles: [tools]

## Security Acceptance Criteria (mandatory)

- SEC-1: Password hashing uses same PBKDF2-SHA256 algorithm as BusinessApi (100k iterations, 16-byte salt, 32-byte hash)
- SEC-2: No secrets hardcoded — all from env vars
- SEC-3: Tool runs with same DB credentials as business-api (no privilege escalation)

## Failure Modes / Error Mapping

- Missing connection string → error message + exit 1
- Missing ADMIN_EMAIL/ADMIN_PASSWORD for seed → error message + exit 1
- Admin already exists → success message + exit 0
- DB unreachable → exception message + exit 1

## Test Matrix (mandatory)

| AC    | Unit | Integration | Curl Dev | Base UI | UI | Curl Prod API | Prod Fullstack |
|-------|------|-------------|----------|---------|----|---------------|----------------|
| AC-1  | N/A  | N/A         | N/A      | N/A     | N/A| N/A           | N/A            |
| AC-8  | N/A  | N/A         | N/A      | N/A     | N/A| N/A           | N/A            |

Notes: This is an infrastructure CLI tool. Verification is via `dotnet build` + Docker compose commands.
