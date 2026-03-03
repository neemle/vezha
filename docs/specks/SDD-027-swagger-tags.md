# SDD-027 — Swagger operation tagging and grouping

**Impacted UCs:** UC-001, UC-002, UC-003, UC-004, UC-005, UC-006  
**Impacted BR/WF:** BR-007 / WF-001, WF-002, WF-003, WF-004

## Scope / Non-goals

**Scope:**
- Add top-level OpenAPI `tags` metadata to the Rust Swagger specification payload.
- Add per-operation `tags` in `paths` so Swagger UI groups endpoints by domain.
- Add unit assertions to keep tag metadata present across future refactors.

**Non-goals:**
- No API handler/auth/authorization behavior changes.
- No expansion of route inventory beyond currently documented paths.
- No Swagger route gate changes (`PRODUCTION` behavior remains unchanged).

## Acceptance Criteria

- AC-1: `/swagger/v1/swagger.json` includes a top-level `tags` array with stable domain group names.
- AC-2: Every documented operation in `paths` contains at least one tag.
- AC-3: Existing documented path summaries remain available after tagging changes.

## Security Acceptance Criteria (mandatory)

- SEC-1: Swagger route exposure gate remains unchanged (`PRODUCTION=true` still hides Swagger).
- SEC-2: Tagging changes do not expose new endpoints or relax auth checks.
- SEC-3: Swagger metadata does not include secrets or sensitive runtime values.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Top-level tags removed in future edit | Unit test failure |
| Operation tag omitted for a path/method | Unit test failure |
| Swagger gating logic changed unexpectedly | Existing gate tests fail |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit | Curl Dev | Curl Prod | Manual |
|---|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ⬜ | ⬜ | ✅ |
| AC-2 | ✅ | ✅ | ⬜ | ⬜ | ✅ |
| AC-3 | ✅ | ✅ | ⬜ | ⬜ | ✅ |
| SEC-1 | ✅ | ✅ | ✅ | ✅ | ✅ |
| SEC-2 | ✅ | ✅ | ✅ | ✅ | ✅ |
| SEC-3 | ✅ | ✅ | ⬜ | ⬜ | ✅ |
