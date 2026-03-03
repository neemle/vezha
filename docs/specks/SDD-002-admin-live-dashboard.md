# SDD-002 — Platform Admin Live Dashboard (WebSocket)

**Impacted UCs:** New UC (admin live dashboard)
**Impacted BR/WF:** Platform admin capabilities

## Scope / Non-goals

**Scope:**
- `IActiveSessionTracker` interface + Redis SET-based implementation
- Terminal/VNC controllers call tracker on session start/end
- WebSocket endpoint polling DB + Redis every 3s, pushing JSON snapshots to admin clients
- Frontend component with stat cards, auto-reconnect

**Non-goals:**
- Historical analytics, per-session details, non-admin views

## Acceptance Criteria

- AC-1: Active terminal/VNC sessions are tracked in Redis (SADD on start, SREM on end, SCARD for count)
- AC-2: WebSocket endpoint at `api/platform-admin/dashboard` requires platform admin JWT
- AC-3: Endpoint pushes JSON snapshot every 3 seconds with: totalUsers, totalCustomers, totalClusters, totalServers, onlineServers, serversByLicense, activeTerminalSessions, activeVncSessions
- AC-4: Frontend component displays all stats in card grid
- AC-5: Frontend auto-reconnects on WebSocket disconnect with 3-second delay
- AC-6: Sidebar shows "Dashboard" link under Admin section for platform admins

## Security Acceptance Criteria (mandatory)

- SEC-1: Non-admin users cannot connect to the dashboard WebSocket (rejected before upgrade)
- SEC-2: Missing/invalid/expired JWT tokens are rejected
- SEC-3: Session tracker operations are isolated per session type (terminal vs vnc)

## Failure Modes / Error Mapping

- No JWT or invalid JWT on WebSocket connect: connection rejected (401/403)
- Non-admin JWT: connection rejected (403)
- Redis unavailable: dashboard endpoint returns error / no data for session counts
- DB unavailable: dashboard endpoint fails gracefully

## Test Matrix (mandatory)

| AC    | Unit | Integration |
|-------|------|-------------|
| AC-1  | yes  | yes         |
| AC-2  | yes  | yes         |
| AC-3  | yes  | yes         |
| AC-4  | yes  | -           |
| AC-5  | yes  | -           |
| AC-6  | yes  | -           |
| SEC-1 | yes  | yes         |
| SEC-2 | yes  | yes         |
| SEC-3 | yes  | -           |
