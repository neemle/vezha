# TASK-028-B — Customer cluster delete parity

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> system should have in business api 2 zones: customer zone and admin zone. customer can ... crud+ search clusters ...

## Refined Description

**Scope:**
- Add customer-zone cluster delete endpoint with ownership checks and conflict behavior parity.
- Keep existing owner/member/admin access boundaries.

**Non-goals:**
- No additional cluster search changes in this sub-task.
- No invitation/member-role workflow changes in this sub-task.
- No server CRUD changes in this sub-task.

**Impacted UCs:** UC-002  
**Impacted BR/WF:** BR-001, BR-003, WF-002  
**Dependencies:** TASK-028-C  
**Risks / Open Questions:** Delete conflict behavior must be explicit for clusters that still contain servers.

## Estimation

**Level:** `LOW`  
**Justification:** Focused changes in Rust cluster handlers + schema-safe checks + targeted tests.

## Speck Reference

`docs/specks/SDD-028-B-customer-cluster-search-delete-parity.md`

## Completion Notes

- Added `DELETE /api/clusters/{clusterId}` to Rust customer-zone router.
- Deletion requires cluster ownership; non-owners receive `403`.
- Deleting a cluster with servers now returns `409` with explicit conflict message.
- Empty owner-owned clusters are deleted with `204`, with in-memory cache cleanup mirrored.
- Rust unit tests passed (`19/19`) after route and Swagger metadata updates.
