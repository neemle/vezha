# SDD-028-E — Customer server CRUD parity

**Impacted UCs:** UC-002
**Impacted BR/WF:** BR-001, BR-003, WF-002

## Scope / Non-goals

**Scope:**
- Fix authorization model on `update_server`, `pause_server`, `delete_server` to use cluster role-based checks (Owner/Admin allowed, Manager/Viewer blocked).
- Add cascade delete for server-dependent rows (incidents, incident_events, enrollment_otps, server_certificates).
- Validate `ingest_mode` enum on update (Active, Ignore).
- Handle empty alias string as null.

**Non-goals:**
- Watch API endpoints (TASK-029 scope).
- License assignment/log endpoints (TASK-029 scope).
- License level in ServerResponse (TASK-029 scope).
- Audit logging for server mutations (separate concern).

## Acceptance Criteria

- AC-1: Cluster Owner and Admin can update/pause/delete servers; Manager/Viewer cannot.
- AC-2: Platform admin can still manage any server.
- AC-3: Invalid ingest_mode values are rejected with 400.
- AC-4: Empty alias string is stored as null.
- AC-5: Server delete cascades to incident_events, incidents, and enrollment OTPs.
- AC-6: Non-member of cluster cannot modify servers (403).

## Security Acceptance Criteria (mandatory)

- SEC-1: IDOR blocked — users from cluster A cannot modify servers in cluster B.
- SEC-2: Privilege escalation blocked — Viewer/Manager cannot delete servers.
- SEC-3: Cascade delete does not leave orphan records.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Missing/invalid auth token | `401` |
| Caller lacks Owner/Admin role | `403` |
| Server not found | `404` |
| Invalid ingest_mode | `400` |

## Test Matrix (mandatory)

| AC/SEC | Unit | Integration | Curl Dev | Curl Prod API | Manual |
|---|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-2 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-3 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-4 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-5 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-6 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| SEC-1 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| SEC-2 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| SEC-3 | ✅ | ✅ | ✅ | ⬜ | ✅ |
