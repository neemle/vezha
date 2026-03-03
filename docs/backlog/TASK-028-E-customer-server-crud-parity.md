# TASK-028-E — Customer server CRUD parity

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> ... crud servers

## Refined Description

**Scope:**
- Add missing customer-zone server management endpoints to Rust parity set (update/delete and related auth checks).
- Preserve existing server list/get and OTP behavior.
- Enforce cluster-role-based authorization on server mutation operations.

**Non-goals:**
- No cluster invitation workflow changes.
- No platform-admin licensing model redesign.

**Impacted UCs:** UC-002  
**Impacted BR/WF:** BR-001, BR-003, WF-002  
**Dependencies:** TASK-028-D  
**Risks / Open Questions:** Deleting servers requires cleanup of related dependent rows.

## Estimation

**Level:** `LOW`  
**Justification:** Bounded to server handlers with predictable persistence and authorization checks.

## Speck Reference

`docs/specks/SDD-028-E-customer-server-crud-parity.md`
