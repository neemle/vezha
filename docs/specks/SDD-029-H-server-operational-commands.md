# SDD-029-H — Server Operational Commands (Services, Docker, Watches)

**Impacted UCs:** UC-005 (server management), UC-006 (container management)
**Impacted BR/WF:** BR-LICENSE-720 (services require 720+), BR-LICENSE-TOTAL (containers require Total)

## Scope / Non-goals

**Scope:**
- Agent command routing infrastructure: shared AgentHub with connection registry, telemetry store, command waiters, and tunnel channels
- Embed gRPC ingress server in the business API process (eliminates need for Redis/NATS cross-process IPC)
- REST endpoints: list services, control service (start/stop/restart), list containers, control container (start/stop/restart), container logs, Docker image prune
- All endpoints use role-based auth and verify cluster membership

**Non-goals:**
- Agent-side implementation (agent already handles commands)
- Redis/NATS infrastructure (avoided by embedding gRPC in same process)
- Docker Compose stack management
- Container creation/deletion

## Acceptance Criteria

- AC-1: AgentHub stores connected agent channels and routes commands bidirectionally
- AC-2: Business API process runs embedded gRPC ingress server on configurable port
- AC-3: GET /api/servers/{serverId}/services returns services from latest telemetry
- AC-4: POST /api/servers/{serverId}/services/{serviceName}/{action} sends command and returns result
- AC-5: GET /api/servers/{serverId}/docker/containers returns containers from latest telemetry
- AC-6: POST /api/servers/{serverId}/docker/containers/{containerId}/{action} sends command and returns result
- AC-7: GET /api/servers/{serverId}/docker/containers/{containerId}/logs returns log output
- AC-8: POST /api/servers/{serverId}/docker/images/prune sends prune command and returns result
- AC-9: Self-protection: cannot stop/restart the agent's own service (is_agent flag)

## Security Acceptance Criteria (mandatory)

- SEC-1: All endpoints require valid JWT authentication
- SEC-2: All endpoints verify caller has cluster membership for the server
- SEC-3: Agent self-protection prevents stopping the vezha-agent service
- SEC-4: Command timeouts prevent resource exhaustion (30s max wait)

## Failure Modes / Error Mapping

| Condition | Status | Message |
|-----------|--------|---------|
| Missing/invalid token | 401 | Unauthorized |
| No cluster access | 403 | Forbidden |
| Server not found | 404 | Server not found |
| Agent not connected | 502 | Agent not connected |
| Command timeout | 504 | Command timed out |
| Self-protection | 403 | Cannot control agent service |

## Test Matrix (mandatory)

| AC | Unit | Integration | Curl Dev | Base UI | UI | Curl Prod API | Prod Fullstack |
|----|------|-------------|----------|---------|----|---------------|----------------|
| AC-1 | ✅ | ✅ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-2 | ✅ | ✅ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-3..AC-9 | ✅ | ✅ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| SEC-1..SEC-4 | ✅ | ✅ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |

Note: Curl/UI tests deferred to separate testing task.
