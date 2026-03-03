# SDD-029-J — Server Real-time Endpoints (Live Telemetry SSE, Terminal WS, VNC WS, Docker-exec WS)

**Impacted UCs:** UC-004 (live view), UC-005 (server management)
**Impacted BR/WF:** BR-LICENSE-360 (live view requires 360+), BR-LICENSE-TOTAL (VNC/terminal/docker-exec require Total)

## Scope / Non-goals

**Scope:**
- SSE endpoint: GET /api/servers/{serverId}/live-telemetry — streams telemetry at 1Hz with optional services/containers/processes
- WebSocket endpoint: GET /api/servers/{serverId}/terminal — bidirectional terminal tunnel
- WebSocket endpoint: GET /api/servers/{serverId}/vnc — bidirectional VNC tunnel
- WebSocket endpoint: GET /api/servers/{serverId}/docker/containers/{containerId}/exec — bidirectional docker exec tunnel
- All endpoints authenticate via token query parameter (EventSource/WebSocket limitation)

**Non-goals:**
- Agent-side implementation (agent already handles these protocols)
- Process group drill-down / watch management (existing feature)
- Live view buffering / replay (future enhancement)

## Acceptance Criteria

- AC-1: SSE endpoint streams JSON telemetry events at 1Hz while agent is connected
- AC-2: SSE endpoint supports ?includeServices=true and ?includeContainers=true query params
- AC-3: Terminal WS endpoint relays data bidirectionally between browser and agent
- AC-4: Terminal WS sends resize commands when browser sends JSON resize messages
- AC-5: VNC WS endpoint relays binary frame data and JSON input events
- AC-6: Docker-exec WS endpoint works identically to terminal WS for the specified container
- AC-7: All endpoints clean up resources (deregister tunnels) on disconnect

## Security Acceptance Criteria (mandatory)

- SEC-1: All endpoints require valid JWT token (via query param for WS/SSE compatibility)
- SEC-2: All endpoints verify caller has cluster membership for the server
- SEC-3: WebSocket tunnels are properly cleaned up on disconnect (no resource leaks)

## Failure Modes / Error Mapping

| Condition | Status | Message |
|-----------|--------|---------|
| Missing/invalid token | 401 | Unauthorized |
| No cluster access | 403 | Forbidden |
| Server not found | 404 | Server not found |
| Agent not connected | SSE: empty events / WS: close | N/A |

## Test Matrix (mandatory)

| AC | Unit | Integration | Curl Dev | Base UI | UI | Curl Prod API | Prod Fullstack |
|----|------|-------------|----------|---------|----|---------------|----------------|
| AC-1..AC-7 | ✅ | ✅ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| SEC-1..SEC-3 | ✅ | ✅ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |

Note: Curl/UI tests deferred to separate testing task.
