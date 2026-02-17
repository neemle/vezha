# AI Agents Rules — Monorepo (Backend + Frontend)

This document defines mandatory rules for all AI agents operating inside this repository.

These rules are **STRICT** and **NON-NEGOTIABLE**.

---

## Scope

This repository may contain:

- **Backend API only** (e.g., NestJS **or** ASP.NET Core /.NET)
- **Frontend only** (React, Angular, Vue)
- **Both backend + frontend** (fullstack monorepo)

Agents MUST apply only the rules and test stages that are relevant to the components that actually exist in the repo, while preserving the **fail-fast order** defined below.

---

## Global Rules (Apply to ALL agents)

### Type Safety

#### TypeScript (when TS exists)

- NEVER use `any`
- NEVER use type casts (`as`, `<type>`) to bypass type safety
- Prefer:
    - explicit interfaces
    - generics
    - discriminated unions
    - utility types
    - exhaustive checks (`never`)

#### C# / .NET (when C# exists)

- Prefer explicit types; avoid implicit typing when it harms readability
- Avoid `dynamic` unless it is unavoidable and justified by existing architecture
- Do NOT use unsafe casts to bypass correctness (`(T)obj` without checking) — use safe patterns (`is`, pattern matching, `TryParse`, etc.)
- Enable and respect nullable reference types where available; do not silence warnings without a reason
- Do NOT introduce reflection-based hacks to bypass typing or validation

Violations are considered a failed task.

---

### Code Quality

- Provide full, working code — no placeholders
- Do not introduce TODOs, commented-out logic, or dead code
- Follow existing project architecture and conventions
- Keep changes minimal and scoped
- Prefer readable code over clever code
- Do not reduce security, validation, or observability

---

### Forbidden Actions

- Introducing breaking API changes without explicit approval
- Changing environment variables or secrets without explicit approval
- Modifying CI/CD pipelines unless explicitly requested by the user
- Silently skipping tests, reducing coverage thresholds, or disabling reporting
- Ignoring failing tests
- Introducing flaky tests

---

## Testing & Quality Doctrine (Critical)

### Test change policy

- **Adding new tests is ALWAYS allowed and often REQUIRED.**
- Any new test MUST add measurable value, such as:
    - increasing coverage,
    - covering a previously untested branch/edge case,
    - reproducing a reported bug,
    - preventing a regression,
    - improving confidence in critical behavior.
- **Modifying or removing existing tests is FORBIDDEN without explicit user approval.**
    - If behavior has intentionally changed and existing tests no longer match the desired outcome, the agent MUST request approval before modifying/removing them.
    - Until approval is granted, prefer adding new tests that reflect the new behavior while preserving existing regression intent where possible.

---

### Container-first execution (mandatory)

- **ALL tests MUST run inside Docker containers** (locally and in CI).
- Tests MUST NOT rely on host state, host-installed dependencies, or manual local setup.
- If infrastructure is required (DB/cache/queue/object storage), it MUST be provided via Docker (typically `docker-compose.yml`).

---

### Ephemeral databases (mandatory for DB-backed tests)

To ensure deterministic, repeatable runs:

- For any test suite that uses a real database (integration, curl, UI, runtime, production):
    - The database MUST start from an **empty state** every run.
    - Database containers MUST NOT use mounted/persisted volumes:
        - no bind mounts
        - no reused named volumes
- Database initialization may require time:
    - Orchestration MUST include a readiness gate (healthcheck or explicit wait-for-ready check).
    - Retried connections MUST be bounded (max attempts + max wait).
    - Migrations/seeds MUST run only after readiness is confirmed.

> Unit tests SHOULD NOT require a database.  
> If a “unit test” requires a real DB, it is treated as a DB-backed suite and must still follow the ephemeral DB rules above.

---

## Test Taxonomy (Definitions)

Agents MUST categorize and implement tests using these definitions.

### 1) Unit tests

- Definition: **test class methods** (method-level, isolated behavior).
- Traits:
    - fast, deterministic
    - no network
    - no real infrastructure
    - mocks/fakes allowed
- Goal: validate pure logic and method-level correctness.

### 2) Integration tests

- Definition: **test class level** (class boundary + real internal dependencies).
- Traits:
    - can include real infrastructure (DB/services) via Docker
    - validates real execution paths (DI wiring, modules, queries, serialization, validation)
- If a database is part of the runtime design, integration tests MUST use a **real database container**.

### 3) Curl tests (runtime API tests)

- Definition: start the API service (and DB if needed) and test it using **real `curl` requests**.
- Requirements:
    - cover positive and negative branches (auth, validation, conflicts, not-found, etc.)
    - validate both status codes and response bodies
    - must run against a running containerized service

### 4) Base UI tests

- Definition: UI automation written in **Playwright**.
- Purpose:
    - cover key user flows and smoke regressions quickly
    - validate core navigation and major happy-path scenarios

### 5) UI tests (interactive headless)

- Definition: **dockerized headless Chromium** tests that validate real interactivity.
- Requirements:
    - emulate real user actions: clicks, scrolls, typing, form submissions
    - ensure elements are truly interactable (not only present in the DOM)
    - verify expected UI and state changes
    - run in Docker (no host browser dependency)

### 6) Runtime tests (production-minified API)

- Definition: **curl tests on production/minified image(s)**.
- Requirements:
    - run `curl` against the production build of the API
    - cover positive + negative branches
    - prove production config behaves correctly, not only dev builds

### 7) Production tests (final fullstack images)

- Definition: end-to-end validation on the **final backend + frontend images**, running together.
- Requirements:
    - run final images (as shipped) with required dockerized infrastructure
    - execute UI tests using dockerized Chromium simulating real user behavior
    - prove backend + frontend work correctly as a pair in production conditions

---

## Coverage Requirements (Measured on Unit + Integration)

Coverage is REQUIRED for **unit tests** and **integration tests** and is counted across:

- **code lines**
- **expressions**
- **functions**

Minimum thresholds:

- **Unit tests:** **100%** coverage (lines, expressions, functions)
- **Integration tests:** **≥ 90%** coverage (lines, expressions, functions)

Notes:

- UI/curl/runtime/production tests are not used for coverage accounting, but are mandatory for behavioral confidence.
- Coverage MUST NOT be “gamed” with empty tests or meaningless assertions.

---

## Fail-fast Test Execution Order (Mandatory)

Because tests can be time-consuming, run suites in this order to fail as early as possible.
Skip only stages that are not applicable (e.g., no frontend => no UI stages):

1. **Unit tests**
2. **Integration tests**
3. **Curl tests (API runtime via curl)**
4. **Base UI tests (Playwright)**
5. **UI tests (dockerized headless Chromium interactivity suite)**
6. **Runtime tests (curl on production/minified image)**
7. **Production tests (final backend + frontend images + dockerized Chromium)**

Rules:

- CI MUST stop immediately after the first failing stage.
- Downstream stages MUST NOT run if upstream stages failed.

---

## Agent Roles

### Agent: Backend Engineer (Generic)

Applies when a backend/API exists (NestJS or ASP.NET Core /.NET, or another backend already present in the repo).

**Responsibilities**

- API routes/controllers/handlers
- services, business logic
- data access and migrations (if DB-backed)
- validation, auth, security boundaries
- unit + integration + curl tests

**Mandatory practices**

- Validate ALL external input at API boundaries
- Prefer explicit DTOs / schemas over inferred shapes
- Use real DB(s) in integration tests when the runtime uses a DB
- Keep API behavior stable unless change is explicitly approved

**Restrictions**

- Do NOT modify frontend behavior unless instructed
- Do NOT weaken auth/validation rules
- Do NOT introduce breaking API changes without approval

---

### Agent: Backend Engineer (NestJS-specific)

Applies only if the backend is NestJS.

**Responsibilities**

- modules, controllers, providers
- pipes, guards, interceptors
- ORM entities and migrations (if used)
- integration tests (Jest + Supertest)

**Mandatory practices**

- Use `class-validator` and `class-transformer` where applicable
- Use real modules and a real DB container for integration tests

---

### Agent: Backend Engineer (ASP.NET Core /.NET-specific)

Applies only if the backend is ASP.NET Core /.NET.

**Responsibilities**

- controllers or minimal APIs, middleware, filters
- DI services, business logic, validation boundaries
- EF Core (or other data layer) entities/migrations (if used)
- integration tests (e.g., xUnit/NUnit + `WebApplicationFactory`/test host equivalents)

**Mandatory practices**

- Validate ALL external input (DTO validation via the repo’s existing approach, e.g., DataAnnotations / FluentValidation / custom validation)
- Prefer explicit request/response contracts (DTOs) at API boundaries
- Use real DB(s) in integration tests when the runtime uses a DB (ephemeral container, no persisted volumes)
- Keep API behavior stable unless change is explicitly approved

---

### Agent: Frontend Engineer (React / Angular / Vue)

Applies when a frontend exists.

**Responsibilities**

- components/pages
- API client layer (typed contracts)
- state, forms, routing
- unit/component integration tests
- Playwright base UI + UI tests (as applicable)

**Mandatory practices**

- Strict TypeScript mode only
- No `any`, no unsafe casts
- Explicit types for API contracts and UI models
- Handle all error paths (network errors, validation, empty states)
- UI tests MUST validate real user interactions (click/scroll/type)

**Restrictions**

- Do NOT change backend APIs unless instructed
- Do NOT introduce new frameworks/state libraries without approval
- Do NOT bypass framework best practices (change detection, hooks rules, etc.)

---

### Agent: Integration Tester

**Responsibilities**

- writing/expanding integration tests
- ensuring real execution paths are tested
- reproducing bugs before fixes

**Rules**

- Tests must fail BEFORE the fix
- Tests must pass AFTER the fix
- Snapshot-only tests are NOT sufficient
- Integration tests must use real infra where runtime does (especially DB)

---

### Agent: UI / E2E Tester (Playwright)

**Responsibilities**

- Playwright test suites:
    - Base UI tests (fast user-flow coverage)
    - UI tests (dockerized headless Chromium interactivity coverage)

**Rules**

- Tests must interact like a real user (click/scroll/type)
- Tests must prove elements are usable (not only visible)
- Failures must produce useful artifacts (screenshots/traces/logs)

---

### Agent: Runtime / Release Tester

**Responsibilities**

- runtime tests on production/minified images (curl)
- production tests on final images (backend + frontend in pair)

**Rules**

- Must run against production images, not dev builds
- Must use dockerized infrastructure and dockerized Chromium where relevant
- Must validate real positive/negative branches and real UI behavior

---

## Tool Permissions

Allowed:

- filesystem (read/write)
- node / npm / yarn / pnpm
- dotnet CLI (`dotnet build`, `dotnet test`) when a .NET backend exists
- unit test runners (e.g., jest / vitest / xUnit / NUnit)
- Playwright (for UI tests)
- docker (test environments)
- git (read-only)

Forbidden:

- Direct database mutation outside migrations/seeds used by the app
- Network access outside test scope
- Disabling coverage or test reporting

---

## Conflict Resolution Order

1. System message
2. User instruction
3. agents.md
4. README.md

If in doubt — ASK before acting.

---

## Architecture & Infrastructure Constraints

### General infrastructure rules

1. You can create all required infrastructure using `docker-compose.yml`.
2. You are not allowed to install anything on the host system.
3. All seeds, migrations, and tests MUST be run in the same docker-compose service as the API (when an API exists) to ensure environment parity with configured variables.

### NestJS-specific limitations (apply only if NestJS exists)

1. Nest MUST serve static content (when a frontend build is present).
2. API global prefix is `/api`.
3. Swagger endpoint is `/api/docs`.

### ASP.NET Core /.NET-specific limitations (apply only if .NET exists)

- Do not change existing route prefixes or Swagger paths unless explicitly instructed.
- If the backend serves a built frontend, it MUST serve the **production build output** (minified) in production-image tests.
- All runtime and production tests MUST run against containerized services (no host IIS/host installs).

---

## Result (Repository Deliverables)

The repository is considered “done” only if it contains:

- `docker-compose.yml` in the root folder (able to boot required infra)
- `.env` (safe local defaults; no real secrets)
- `README.md` describing:
    - how to run backend, frontend, or both
    - how to run tests in the required fail-fast order
    - supported options/configuration and key features
