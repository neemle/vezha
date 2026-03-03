# SDD-020-F — Final migration gates and documentation sync

**Impacted UCs:** Code-derived backend operational flows validated by curl and startup checks  
**Impacted BR/WF:** Release readiness workflow and migration completion tracking

## Scope / Non-goals

**Scope:**
- Execute final build/test/image gates for Rust backend migration completion.
- Run curl suites against the optimized production image stack.
- Update backlog and parent migration task statuses to reflect completion.

**Non-goals:**
- No new backend feature work.
- No additional UI feature refactor in this slice.

## Acceptance Criteria

- AC-1: Rust backend unit tests pass (`cargo test`).
- AC-2: Dev/runtime compose curl suite passes.
- AC-3: Optimized production image is built and production compose curl suite passes against it.
- AC-4: TASK-020 D/E/F and parent task statuses are synchronized to `DONE` with completion notes.

## Security Acceptance Criteria (mandatory)

- SEC-1: Curl suite still validates auth/authorization/security-negative paths without regression.
- SEC-2: Production image retains scratch runtime with non-root user and healthcheck.
- SEC-3: Final compose test runs do not require privileged/non-standard host access.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Rust unit test failure | migration completion blocked |
| Dev/prod curl failure | migration completion blocked |
| Production image build failure | migration completion blocked |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit | Integration | Curl Dev | Curl Prod |
|---|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ⬜ | ⬜ | ⬜ |
| AC-2 | ✅ | ⬜ | ⬜ | ✅ | ⬜ |
| AC-3 | ✅ | ⬜ | ⬜ | ⬜ | ✅ |
| AC-4 | ✅ | ⬜ | ⬜ | ✅ | ✅ |
| SEC-1 | ✅ | ⬜ | ⬜ | ✅ | ✅ |
| SEC-2 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| SEC-3 | ✅ | ✅ | ⬜ | ✅ | ✅ |
