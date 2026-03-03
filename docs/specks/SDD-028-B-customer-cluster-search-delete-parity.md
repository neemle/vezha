# SDD-028-B — Customer cluster delete parity in Rust

**Impacted UCs:** UC-002  
**Impacted BR/WF:** BR-001, BR-003, WF-002

## Scope / Non-goals

**Scope:**
- Add `DELETE /api/clusters/{clusterId}` in Rust customer zone.
- Enforce owner-only deletion semantics.
- Return conflict when cluster still has servers.
- Keep list-search behavior already added in TASK-028-C.

**Non-goals:**
- No invitation/member-role workflow changes.
- No server CRUD additions in this sub-task.

## Acceptance Criteria

- AC-1: Owner can delete an empty cluster and receive `204`.
- AC-2: Deleting a cluster with servers returns `409`.
- AC-3: Non-owner caller gets `403`.
- AC-4: Deleting missing cluster returns `404`.

## Security Acceptance Criteria (mandatory)

- SEC-1: Cluster delete remains unauthorized without valid bearer (`401`).
- SEC-2: Ownership checks prevent IDOR delete attempts (`403`).
- SEC-3: Delete operation does not expose data from other clusters in error responses.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Missing/invalid auth token | `401` |
| Cluster not found | `404` |
| Caller is not cluster owner | `403` |
| Cluster contains servers | `409` |

## Test Matrix (mandatory)

| AC/SEC | Unit | Integration | Curl Dev | Curl Prod API | Manual |
|---|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-2 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-3 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-4 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| SEC-1 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| SEC-2 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| SEC-3 | ✅ | ✅ | ✅ | ⬜ | ✅ |
