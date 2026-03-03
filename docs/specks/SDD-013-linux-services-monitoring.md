# SDD-013 — Linux Services Monitoring & Control

**Impacted UCs:** New UC for service management
**Impacted BR/WF:** New BR for agent self-protection

## Scope / Non-goals

**Scope:** Proto changes, CommandResult store, ServiceController, LiveTelemetry services, frontend service-list component, unit tests.

**Non-goals:** Agent-side service collection, integration tests, Playwright tests.

## Acceptance Criteria

- AC-1: ServiceInfo proto message added; TelemetrySample includes services field 8
- AC-2: START_SERVICE=10, STOP_SERVICE=11 command types added
- AC-3: CommandResult stored in Redis and retrievable with timeout
- AC-4: GET /api/servers/{id}/services returns service list from telemetry
- AC-5: POST start/stop/restart sends command and returns result
- AC-6: Stop blocked for agent's own service (is_agent=true)
- AC-7: LiveTelemetry SSE supports includeServices param
- AC-8: Frontend service-list component with SSE, table, actions
- AC-9: Server detail shows Services button with license gate
- AC-10: AuditAction entries ServiceStart=42, ServiceStop=43, ServiceRestart=44

## Security Acceptance Criteria (mandatory)

- SEC-1: Service actions require Level720+ license and Admin+ role
- SEC-2: Agent service cannot be stopped via API (self-protection)
- SEC-3: Service name validated (non-empty) before sending commands

## Failure Modes / Error Mapping

- No telemetry: GET services returns empty array
- No license: 403 with error message
- No access: 403 Forbid
- Agent stop attempt: 400 "Cannot stop the Vezha agent service"
- Command timeout: 504 Gateway Timeout

## Test Matrix (mandatory)

| AC     | Unit |
|--------|------|
| AC-1   | N/A (proto) |
| AC-2   | N/A (proto) |
| AC-3   | RedisCommandResultStoreTests |
| AC-4   | ServiceControllerTests |
| AC-5   | ServiceControllerTests |
| AC-6   | ServiceControllerTests |
| AC-7   | N/A (integration) |
| AC-8   | N/A (frontend) |
| AC-9   | N/A (frontend) |
| AC-10  | EnumTests |
| SEC-1  | ServiceControllerTests |
| SEC-2  | ServiceControllerTests |
| SEC-3  | ServiceControllerTests |
