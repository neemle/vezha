# Vezha Specification (Code-Derived)

**Version:** 2026-02-25  
**Source of truth:** Reconstructed from current Rust backend and Angular frontend behavior.

## System Purpose

Vezha is an infrastructure monitoring and remote-operations platform. It provides:
- authenticated multi-tenant access to clusters and servers
- alert rules, incidents, and notifications
- platform-admin operations for licensing, geo restrictions, and global oversight
- real-time operational dashboards and telemetry endpoints

## Business Value

- Enables teams to monitor server fleets and respond to incidents quickly.
- Enforces license and access controls at both tenant and platform-admin levels.
- Provides auditable operational history and role-based administration.

## High-Level Architecture

- Angular SPA served by backend static-file fallback.
- Rust backend (`MODE=business-api`) serves REST APIs and platform-admin websocket.
- PostgreSQL-backed persistence (with in-memory fallback in specific dev setups).

## Business Rules

- `BR-001`: Every protected API requires a valid access token.
- `BR-002`: Platform-admin endpoints require platform-admin role.
- `BR-003`: Cluster data is visible only to owner, members, or platform-admin.
- `BR-004`: License and IP policy updates must validate enum-like values.
- `BR-005`: Admin dashboard websocket must reject non-admin or unauthenticated clients.
- `BR-006`: Authentication is delegated to OIDC (Keycloak-compatible) provider; local password auth is not supported.
- `BR-007`: Swagger UI routes are available only when production flag is false (`PRODUCTION=false`, legacy `PRODUNCTION=false`, or `produnction=false`).
- `BR-008`: Cluster monitored-metrics chart configuration must use only supported chart IDs.

## Workflows

- `WF-001`: OIDC login/refresh token delegation flow with provider-managed registration.
- `WF-002`: Cluster ownership and membership management.
- `WF-003`: Alert evaluation lifecycle (rules -> incidents -> events).
- `WF-004`: Platform-admin governance (users, clusters, licenses, geo blocks, dashboard).

## Use Cases

### UC-001 — Authentication and Session Start

**Summary:** User authenticates and receives access/refresh tokens.  
**Description:** User authenticates through OIDC provider credentials. Backend delegates login/refresh to provider token endpoints and maps authenticated identity by email into `app_users`. Registration is provider-managed.  
**Related BR/WF:** BR-001, BR-006, WF-001

```mermaid
flowchart TD
  A[Open Login] --> B[Submit credentials to backend]
  B --> C[Backend delegates to OIDC token endpoint]
  C --> D{Valid credentials/token?}
  D -- No --> E[401 Unauthorized]
  D -- Yes --> F[Return provider access + refresh tokens]
  F --> G[Protected API validates bearer via OIDC userinfo]
  G --> H[Open authenticated UI]
```

**Baseline screenshots (planned paths):**
- `docs/ui-baselines/UC-001/chromium/01-start.png`
- `docs/ui-baselines/UC-001/chromium/02-filled.png`
- `docs/ui-baselines/UC-001/chromium/03-success.png`

**Failure modes:**
- Validation: malformed payload -> `400`
- Auth: bad credentials/missing token -> `401`
- Register endpoint is disabled and returns `400` (provider-managed registration)

### UC-002 — Cluster and Server Management

**Summary:** Authenticated users manage clusters, members, and servers.  
**Description:** Owner/member operations include cluster CRUD-related actions, `?search=` filtering, monitored-metrics cluster configuration updates (`selectedCharts` and metric window config), membership updates, and server listing/detail access according to policy.  
**Related BR/WF:** BR-001, BR-003, BR-008, WF-002

```mermaid
flowchart TD
  A[List Clusters] --> B[Open Cluster]
  B --> C[Manage Members/Servers]
  C --> D{Authorized?}
  D -- No --> E[Forbidden/Not Found]
  D -- Yes --> F[Persist and Return Updated Data]
```

**Baseline screenshots (planned paths):**
- `docs/ui-baselines/UC-002/chromium/01-start.png`
- `docs/ui-baselines/UC-002/chromium/02-cluster-list.png`
- `docs/ui-baselines/UC-002/chromium/03-cluster-detail.png`

**Failure modes:**
- Auth: `401`
- Authorization: `403`
- Not found: `404`
- Validation: unsupported chart IDs in `selectedCharts` -> `400`
- Conflict: deleting cluster with existing servers -> `409`

### UC-003 — Alerts, Incidents, Notifications

**Summary:** Users configure rules, review incidents, and manage notification channels.  
**Description:** Alert-rules and incident/event APIs support monitoring workflows; channels configure delivery options such as email/telegram.  
**Related BR/WF:** BR-001, BR-003, WF-003

```mermaid
flowchart TD
  A[Define Alert Rule] --> B[Store Rule]
  B --> C[Incident Triggered]
  C --> D[Read Incident + Events]
  D --> E[Configure Notification Channels]
```

**Baseline screenshots (planned paths):**
- `docs/ui-baselines/UC-003/chromium/01-rules.png`
- `docs/ui-baselines/UC-003/chromium/02-incidents.png`
- `docs/ui-baselines/UC-003/chromium/03-notifications.png`

**Failure modes:**
- Invalid enums/threshold payload -> `400`
- Unauthorized access -> `401/403`

### UC-004 — Platform Admin User Governance

**Summary:** Platform-admin manages user-level governance settings.  
**Description:** Admin lists users, modifies license level, pause state, IP policy, and geo-block rules per user.  
**Related BR/WF:** BR-002, BR-004, WF-004

```mermaid
flowchart TD
  A[Admin Opens Users] --> B[List Users]
  B --> C[Apply License/Pause/IP Policy/Geo Block]
  C --> D{Valid + Authorized?}
  D -- No --> E[400/403/404]
  D -- Yes --> F[Persist and Return Updated User Data]
```

**Baseline screenshots (planned paths):**
- `docs/ui-baselines/UC-004/chromium/01-admin-users.png`
- `docs/ui-baselines/UC-004/chromium/02-edit-user-policy.png`
- `docs/ui-baselines/UC-004/chromium/03-success.png`

**Failure modes:**
- Invalid policy/license level -> `400`
- Not admin -> `403`
- Unknown user -> `404`

### UC-005 — Platform Admin Cluster and License Oversight

**Summary:** Platform-admin views cluster inventory and license state across customers.  
**Description:** Admin retrieves cluster details (owners/customers/servers) and operates license endpoints used by cluster admin pages.  
**Related BR/WF:** BR-002, BR-004, WF-004

```mermaid
flowchart TD
  A[Admin Opens Cluster Oversight] --> B[List Admin Clusters]
  B --> C[Inspect Customer Licenses]
  C --> D[Issue/Pause/Delete as Needed]
  D --> E[Updated Cluster/License State]
```

**Baseline screenshots (planned paths):**
- `docs/ui-baselines/UC-005/chromium/01-admin-clusters.png`
- `docs/ui-baselines/UC-005/chromium/02-cluster-expanded.png`
- `docs/ui-baselines/UC-005/chromium/03-license-action.png`

**Failure modes:**
- Not admin -> `403`
- Missing resources -> `404`
- Invalid license payload -> `400`

### UC-006 — Platform Admin Live Dashboard (WebSocket)

**Summary:** Platform-admin receives real-time system snapshot over websocket.  
**Description:** Admin dashboard opens websocket at `/api/platform-admin/dashboard` and receives periodic snapshot updates for totals and active sessions.  
**Related BR/WF:** BR-002, BR-005, WF-004

```mermaid
flowchart TD
  A[Admin Opens Dashboard] --> B[Open WS with Token]
  B --> C{Admin + WS Upgrade Valid?}
  C -- No --> D[Reject Upgrade / Close]
  C -- Yes --> E[Push Snapshot Every Interval]
```

**Baseline screenshots (planned paths):**
- `docs/ui-baselines/UC-006/chromium/01-admin-dashboard-loading.png`
- `docs/ui-baselines/UC-006/chromium/02-admin-dashboard-live.png`

**Failure modes:**
- Missing/invalid token -> `401`
- Non-admin token -> `403`
- Non-WS request to endpoint -> `400`

## Baseline Availability Note

UI baseline files referenced above are currently planned targets and are not fully present in the repository yet. This indicates the UI baseline gate is not fully complete at this moment.
