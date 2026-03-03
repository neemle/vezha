# SDD-005 — Billing System Refinements

**Impacted UCs:** Admin License Management, Server Detail
**Impacted BR/WF:** License enforcement, server enrollment

## Scope / Non-goals

**Scope:**
- Admin billing UI: sortable, filterable, paginatable tables for clusters → servers
- Issue license to server endpoint (create + assign in one step)
- Auto 30-day free license on server enrollment
- Cluster owner sees license history per server (already works)

**Non-goals:**
- Payment gateway, invoice generation

## Acceptance Criteria

- AC-1: Admin billing page shows clusters in a sortable, paginatable table
- AC-2: Expanding a cluster row shows its servers in a sub-table
- AC-3: Admin can issue a license to a specific server (level, start date, end date)
- AC-4: Free 30-day Total-level license is auto-created when a server enrolls
- AC-5: Admin can pause/unpause licenses with reason (already works)
- AC-6: Cluster owner can see license history on server detail (already works)

## Security Acceptance Criteria (mandatory)

- SEC-1: Issue license to server requires platform admin role
- SEC-2: Auto-license uses cluster owner as creator (no system ghost user)

## Failure Modes / Error Mapping

| Scenario | API Response |
|---|---|
| Issue license to non-existent server | 404 Not Found |
| Issue license with invalid level | 400 Bad Request |
| Issue license with end date before start date | 400 Bad Request |
| Non-admin access | 403 Forbidden |

## Test Matrix (mandatory)

| AC | Unit |
|---|---|
| AC-1 | Frontend component test |
| AC-3 | IssueLicenseToServer_CreatesAndAssigns |
| AC-4 | JoinWithOtp_CreatesFreeLicense |
| SEC-1 | IssueLicense_NonAdmin_ReturnsForbid |
