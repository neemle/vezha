# SDD-017 — Merge executable .NET services into one project with MODE startup

**Impacted UCs:** Code-derived service execution flows (API, Enrollment, Ingress, Live View, Alert Evaluation,
Notifications, Audit Export, DB migration)
**Impacted BR/WF:** Code-derived startup routing and service mode selection

## Scope / Non-goals

**Scope:**
- Merge executable backend projects into one executable project.
- Add runtime mode selection via environment variable `MODE`.
- Preserve behavior by mapping each previous service startup path to a mode branch.
- Preserve db-migrator commands under `MODE=db-migrator`.
- Update solution, tests, Dockerfile, and docker-compose to use the unified executable.

**Non-goals:**
- No API schema changes.
- No domain model or storage model changes.
- No service-to-service protocol redesign.

## Acceptance Criteria

- AC-1: Solution builds with a single executable backend project.
- AC-2: `MODE=business-api` starts the REST API path with auth, swagger, metrics, and controllers.
- AC-3: gRPC modes start correctly:
  - `MODE=enrollment`
  - `MODE=ingress`
  - `MODE=live-view`
- AC-4: Worker modes start correctly:
  - `MODE=alert-evaluator`
  - `MODE=notifications`
  - `MODE=audit-export`
- AC-5: `MODE=db-migrator` supports existing CLI commands (`migrate`, `seed`, `init-metrics`).
- AC-6: docker-compose sets `MODE` per service instead of selecting project name at build time.
- AC-7: Tests reference the unified executable project and compile.

## Security Acceptance Criteria (mandatory)

- SEC-1: Unknown or invalid `MODE` fails fast at startup with explicit error.
- SEC-2: `MODE=business-api` preserves JWT validation configuration and auth enforcement behavior.
- SEC-3: `MODE=db-migrator` requires existing env-based credentials and does not bypass current validation.

## Failure Modes / Error Mapping

| Condition | Outcome |
|-----------|---------|
| Missing `MODE` | Defaults to `business-api` for backward compatibility |
| Invalid `MODE` | Startup exception with allowed mode list |
| `db-migrator` missing required env (`ADMIN_EMAIL` / `ADMIN_PASSWORD` for seed) | Non-zero exit code with error output |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit tests |
|--------|-------|------------|
| AC-1   | pass  | pass       |
| AC-2   | pass  | pass       |
| AC-3   | pass  | pass       |
| AC-4   | pass  | pass       |
| AC-5   | pass  | pass       |
| AC-6   | pass  | N/A        |
| AC-7   | pass  | pass       |
| SEC-1  | pass  | pass       |
| SEC-2  | pass  | pass       |
| SEC-3  | pass  | pass       |
