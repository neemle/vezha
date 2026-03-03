# TASK-029 — Rust API Full Parity, Endpoint Unification & Frontend Alignment

**Status:** `DONE`
**Created:** 2026-02-25
**Updated:** 2026-02-25

## Raw Request

> your task is to verify the migration to rust api check if everything works as it should:
> the api description: platform_admin - global auth role customer - global auth role customer can register customer can login customer can create a cluster (customer who creates a cluster is owner of the cluster) for cluster customer can set metrics that would be monitored for cluster customer can set alert rules (simple and complex (simple grouped by AND)) for cluster customer can invite by email another customer with one of roles viewer/manager/admin viewer/manager/admin/owner - business roles for customer area owner has also admin rights viewer can see live view and get global alerts manager can set/update/delete alerts for him for metrics depending minimum license level for cluster (e.g. 360, 720 -> 360 wins) - per all instances in cluster manager can set/update/delete alerts for him for metrics depending license level per instance admin can set/update/delete alerts for any member except viewer admin can change roles of any member except owner. if the member role is downgraded the alerts that cannot be used anymore are disabled any member of cluster can set separate notification channels for him (telegram and or email). for email user can set default email or use custom (in config {"email":"..."}) alerts are aggregated in incidents (incident = alert[]) incidents have cooldown (seconds) - the interval between alerts when incident is treated as separate. alert: metric_id (<|<=|=|!=|>=|>) value for two levels WARN and CRIT; each level can be set separately. members can see incidents and alerts in incidents by cluster / instance if license allows members can see live view (360+), tasks monitoring (720+), manage instance remotely (ssh, vnc, services, containers)
> platform admin can view all information that any customer has platform admin can set server license which cannot overlap. platform admin can remove license platform admin can set global ingest restrictions based on customer IPs (country/region/city) platform admin can set per customer ingest restrictions based on customer IPs (country/region/city)
> that these is not broken. improve (unify) rest endpoints and update UI part

## Refined Description

**Scope:**
Verify the Rust backend migration has full API parity with the .NET backend, implement ~50 missing endpoints, unify REST endpoint patterns (drop legacy customer-centric duplicates), update the OpenAPI/Swagger spec, and align the Angular frontend services.

**Non-goals:**
- gRPC agent protocol changes (already at parity)
- Worker mode internals (alert-evaluator, notifications, audit-export logic)
- E2E Playwright tests (separate task)
- Full security/adversarial curl test expansion (separate task)

**Impacted UCs:** UC-001, UC-002, UC-003, UC-004, UC-005, UC-006
**Impacted BR/WF:** BR-001..BR-006, WF-001..WF-003
**Dependencies:** None (TASK-019, TASK-020 are DONE)
**Risks / Open Questions:**
- Real-time endpoints (SSE, WebSocket) require Redis/NATS infrastructure — need to proxy through to agents
- License management requires `licenses` and `customers` DB tables (legacy .NET schema) — RESOLVED
- Docker/service/terminal/VNC commands require agent gRPC connectivity
- ~~BLOCKER for H/J:~~ RESOLVED — Embedded gRPC ingress server in business API process with shared AgentHub for in-process command routing (no Redis/NATS needed).

## Estimation

**Level:** `HIGH`
**Justification:** ~50 missing API endpoints across 8 domains, DB schema additions, real-time proxy implementations, frontend service updates, and swagger spec completion. Touches all UCs.

## Sub-tasks

| Sub-task ID | Title | Estimation | Status | Depends On |
|---|---|---|---|---|
| TASK-029-A | Cluster membership parity (my-role, get-members, invitations CRUD) | LOW | DONE | — |
| TASK-029-B | Server CRUD parity (update, pause, delete) | LOW | DONE | — |
| TASK-029-C | Server license management (assignments, log) + DB schema | LOW | DONE | TASK-029-B |
| TASK-029-D | Alert rule groups CRUD + process favorites CRUD | LOW | DONE | — |
| TASK-029-E | Notification channel display-name update | VERY LOW | DONE | — |
| TASK-029-F | Platform admin license lifecycle (create, pause, unpause, cancel, delete, issue-to-server) | MEDIUM | DONE | TASK-029-C |
| TASK-029-G | Platform admin clusters endpoint | VERY LOW | DONE | — |
| TASK-029-H | Server operational commands (services, docker, watches) | MEDIUM | DONE | TASK-029-B |
| TASK-029-I | Historical metrics endpoint | LOW | DONE | — |
| TASK-029-J | Server real-time endpoints (live-telemetry SSE, terminal WS, VNC WS, docker-exec WS) | MEDIUM | DONE | TASK-029-H |
| TASK-029-K | Swagger/OpenAPI spec completion | LOW | DONE | TASK-029-A..J |
| TASK-029-L | Frontend service alignment + UI updates | LOW | DONE | TASK-029-A..J |

## Execution Order

1. TASK-029-A, TASK-029-B, TASK-029-D, TASK-029-E, TASK-029-G, TASK-029-I (no dependencies — parallel)
2. TASK-029-C (depends on B)
3. TASK-029-F (depends on C)
4. TASK-029-H (depends on B)
5. TASK-029-J (depends on H)
6. TASK-029-K (depends on A–J)
7. TASK-029-L (depends on A–J)

## Speck Reference

`docs/specks/SDD-029-rust-api-full-parity-and-unification.md` (created when sub-tasks reach READY)
