# SDD-014 — Docker/Container Monitoring & Management

**Impacted UCs:** New UC for Docker container monitoring and management
**Impacted BR/WF:** BR for Total license gating on container features

## Scope / Non-goals

**Scope:** Rich container info in telemetry, lifecycle management (start/stop/restart), log viewing, interactive exec sessions, image cleanup, host process filtering, Podman support.

**Non-goals:** Docker Compose stack management, container creation/deletion, volume/network management, integration/curl/UI tests.

## Acceptance Criteria

- AC-1: Proto defines ContainerState, ContainerPort, ContainerInfo messages and TelemetrySample field 9
- AC-2: Proto defines 7 new CommandType values for Docker operations (12-18)
- AC-3: Agent collects rich container info (state, ports, compose labels, health, CPU/mem) including stopped containers
- AC-4: Agent handles all 7 Docker command types via socket API
- AC-5: Agent supports docker exec via PTY sessions
- AC-6: Agent filters containerized processes from host process list on Linux
- AC-7: Agent supports Podman socket paths
- AC-8: DockerController provides REST endpoints for container listing, lifecycle actions, logs, and image prune
- AC-9: DockerExecController provides WebSocket relay for docker exec sessions
- AC-10: LiveTelemetryController supports includeContainers parameter with Total license gate
- AC-11: 7 new AuditAction values for Docker operations
- AC-12: Frontend container model, list (grouped by stack), logs drawer, exec terminal
- AC-13: Frontend routes and server detail Containers button with Total license gating
- AC-14: Container ID validation prevents injection (regex: ^[a-f0-9]{12,64}$)

## Security Acceptance Criteria (mandatory)

- SEC-1: Container ID validation rejects injection attempts (non-hex, too short/long)
- SEC-2: Total license required for all Docker endpoints (403 for lower licenses)
- SEC-3: RBAC enforced on all Docker endpoints (admin+ or cluster owner)

## Failure Modes / Error Mapping

| Failure | API Response | UI Behavior |
|---------|-------------|-------------|
| No Total license | 403 | License required screen |
| Server not found | 404 | Error message |
| Command timeout | 504 | Error toast |
| Invalid container ID | 400 | Error toast |
| Non-admin user | 403 Forbid | Redirect to login |

## Test Matrix (mandatory)

| AC    | Unit | Integration | Curl Dev | Base UI | UI | Curl Prod API | Prod Fullstack |
|-------|------|-------------|----------|---------|----|---------------|----------------|
| AC-1  | ✅    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-2  | ✅    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-8  | ✅    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-9  | ✅    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-10 | ✅    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-11 | ✅    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| SEC-1 | ✅    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| SEC-2 | ✅    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| SEC-3 | ✅    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
