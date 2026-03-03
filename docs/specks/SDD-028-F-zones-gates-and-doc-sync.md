# SDD-028-F — Customer/admin zones final gates and docs sync

**Impacted UCs:** UC-001, UC-002, UC-004, UC-005
**Impacted BR/WF:** BR-001, BR-002, BR-003, BR-006, WF-001, WF-002, WF-004

## Scope / Non-goals

**Scope:**
- Verify all customer-zone and admin-zone endpoints have correct Swagger/OpenAPI documentation.
- Update Swagger spec to reflect role hierarchy enforcement added in TASK-028-D and TASK-028-E.
- Update parent TASK-028 status to DONE.
- Verify cargo check passes.

**Non-goals:**
- No new feature expansion.
- No frontend changes.

## Acceptance Criteria

- AC-1: Swagger spec reflects all membership endpoints with correct auth descriptions.
- AC-2: Swagger spec reflects server CRUD auth changes.
- AC-3: All TASK-028 sub-tasks are DONE and parent marked DONE.
- AC-4: Compilation passes cleanly.

## Security Acceptance Criteria (mandatory)

- SEC-1: Swagger docs do not expose internal implementation details.

## Failure Modes / Error Mapping

N/A — documentation task.

## Test Matrix (mandatory)

| AC/SEC | Unit | Integration | Curl Dev | Manual |
|---|---|---|---|---|
| AC-1 | ⬜ | ⬜ | ⬜ | ✅ |
| AC-2 | ⬜ | ⬜ | ⬜ | ✅ |
| AC-3 | ⬜ | ⬜ | ⬜ | ✅ |
| AC-4 | ⬜ | ⬜ | ⬜ | ✅ |
