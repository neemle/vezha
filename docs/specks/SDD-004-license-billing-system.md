# SDD-004 — License Billing System

**Impacted UCs:** Admin License Management, Server Detail, Server List
**Impacted BR/WF:** License enforcement (VNC/Terminal checks), grace period logic

## Scope / Non-goals

**Scope:**
- New domain entities: License, ServerLicenseAssignment, DailyLicenseLog
- Admin API: create/list/pause/unpause licenses, cluster drill-down
- User API: assign license to server, view assignments and daily log
- Midnight UTC background job: activate pending assignments, deactivate expired, write daily logs
- License enforcement: per-server assignment with fallback to customer level
- Admin frontend: cluster drill-down with server list and license management
- User frontend: license assignments and billing log on server detail page

**Non-goals:**
- Payment gateway integration (Stripe, etc.)
- Invoice generation
- Usage metering beyond license assignment tracking

## Acceptance Criteria

- AC-1: Admin can create a license for a customer with level, duration, and start date (default: next day)
- AC-2: Admin can pause a license with a mandatory reason
- AC-3: Admin can unpause a license
- AC-4: Admin sees all clusters with their servers and active license levels
- AC-5: User can assign a license to a server (activates next day UTC)
- AC-6: Pending assignments override previous pending assignments
- AC-7: Midnight job activates pending assignments and deactivates expired ones
- AC-8: Daily license log records which license was active per server per day
- AC-9: VNC/Terminal enforce license via per-server assignment, falling back to customer level
- AC-10: Admin and user can view license assignments and billing log per server
- AC-11: Start date cannot be in the past
- AC-12: License level "Unspecified" is rejected when creating

## Security Acceptance Criteria (mandatory)

- SEC-1: All license management endpoints require platform admin role
- SEC-2: License assignment requires Admin+ cluster role
- SEC-3: Non-admin users cannot pause/unpause/create licenses
- SEC-4: Users can only assign licenses belonging to their customer

## Failure Modes / Error Mapping

| Scenario | API Response |
|---|---|
| Create license with invalid level | 400 Bad Request |
| Create license with past start date | 400 Bad Request |
| Create license for non-existent customer | 400 Bad Request |
| Pause already-paused license | 400 Bad Request |
| Unpause non-paused license | 400 Bad Request |
| Assign license from wrong customer | 400 Bad Request |
| Non-admin access to license endpoints | 403 Forbidden |

## Test Matrix (mandatory)

| AC | Unit | Integration |
|---|---|---|
| AC-1 | CreateLicense_WithValidData_ReturnsCreated, DefaultsToNextDay | - |
| AC-2 | PauseLicense_SetsReasonAndTimestamp | - |
| AC-3 | UnpauseLicense_ClearsReasonAndTimestamp | - |
| AC-4 | GetClusters_ReturnsClusterWithServers | - |
| AC-5 | AssignLicense (in ServersController) | - |
| AC-7 | ActivatesPendingAssignments, DeactivatesExpired | - |
| AC-8 | WritesDailyLogs, NoLicense_UsesUnspecified, NoDuplicates | - |
| AC-9 | GetEffectiveLicenseLevelAsync in VNC/Terminal | - |
| AC-11 | PastStartDate_ReturnsBadRequest | - |
| AC-12 | UnspecifiedLevel_ReturnsBadRequest, InvalidLevel_ReturnsBadRequest | - |
| SEC-1 | CreateLicense_NonAdmin_ReturnsForbid, GetLicenses_NonAdmin_ReturnsForbid | - |
| SEC-2 | Cluster role checks in ServersController | - |
