# TASK-028-D — Customer membership invite and role parity

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> ... invite/remove/change role members ...

## Refined Description

**Scope:**
- Add invitation flow parity for cluster membership (invite/list/update role/cancel).
- Add explicit member role change path where existing membership role updates are required.
- Preserve owner/admin role hierarchy constraints.

**Non-goals:**
- No server CRUD additions.
- No platform-admin feature changes.

**Impacted UCs:** UC-002  
**Impacted BR/WF:** BR-001, BR-003, WF-002  
**Dependencies:** TASK-028-B  
**Risks / Open Questions:** Role-escalation checks must block privilege abuse paths.

## Estimation

**Level:** `LOW`  
**Justification:** API additions centered in cluster-membership domain with bounded persistence updates.

## Speck Reference

`docs/specks/SDD-028-D-customer-membership-invite-role-parity.md`
