# SDD-028-D — Customer membership invite and role parity

**Impacted UCs:** UC-002
**Impacted BR/WF:** BR-001, BR-003, WF-002

## Scope / Non-goals

**Scope:**
- Implement role-based authorization for membership operations (Owner and Admin can manage, not just owner_id check).
- Add `PUT /api/clusters/{cluster_id}/members/{user_id}` endpoint to change an existing member's role.
- Fix `add_cluster_member` to create an invitation when the target email doesn't exist in the system (instead of returning 404).
- Enforce role hierarchy: callers cannot grant/assign/remove roles higher than their own.
- Allow cluster Admins (not just owner) to list/update/cancel invitations.
- Prevent owner from being removed or having their role changed.

**Non-goals:**
- No server CRUD changes.
- No platform-admin endpoint changes.
- No frontend changes in this sub-task.

## Acceptance Criteria

- AC-1: Cluster Owner and Admin can add members; Manager/Viewer cannot.
- AC-2: When adding a member by email and user doesn't exist, an invitation is created (returns `{ "invited": true }`).
- AC-3: When adding a member by email and user exists, a direct membership grant is created.
- AC-4: Callers cannot grant a role higher than their own (Admin can't grant Owner).
- AC-5: `PUT /api/clusters/{cluster_id}/members/{user_id}` changes an existing member's role.
- AC-6: Role change respects hierarchy (can't set role higher than caller's own role).
- AC-7: Owner's role cannot be changed via the update endpoint.
- AC-8: `DELETE /api/clusters/{cluster_id}/members/{user_id}` enforces role hierarchy.
- AC-9: Owner cannot remove themselves.
- AC-10: Cluster Admins can list, update, and cancel invitations (not just owner).
- AC-11: Invitation role update respects hierarchy (can't set role higher than caller's own).

## Security Acceptance Criteria (mandatory)

- SEC-1: Role escalation blocked — a Manager cannot grant Admin or Owner roles.
- SEC-2: IDOR blocked — members of cluster A cannot manage cluster B memberships.
- SEC-3: Owner immutability — owner role cannot be changed or removed through any membership endpoint.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Missing/invalid auth token | `401` |
| Caller lacks sufficient role | `403` |
| Cluster not found | `404` |
| User not found (add member, user exists path) | creates invitation instead |
| Member already exists | `409` |
| Invitation already pending | `409` |
| Attempt to change owner role | `403` |
| Attempt to remove owner | `403` |
| Member not found (update/remove) | `404` |
| Invalid role string | `400` |

## Test Matrix (mandatory)

| AC/SEC | Unit | Integration | Curl Dev | Curl Prod API | Manual |
|---|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-2 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-3 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-4 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-5 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-6 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-7 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-8 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-9 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-10 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-11 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| SEC-1 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| SEC-2 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| SEC-3 | ✅ | ✅ | ✅ | ⬜ | ✅ |
