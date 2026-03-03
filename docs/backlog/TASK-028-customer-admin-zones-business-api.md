# TASK-028 — Business API customer/admin zones and customer cluster management scope

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> ok, let's start. system should have in business api 2 zones: customer zone and admin zone. customer can register, crud+ search clusters, foe each cluster customer can set the monitored metrics, invite/remove/change role members, crud servers

## Refined Description

**Scope:**
- Formalize two Business API zones:
  - customer zone: authenticated customer-owned cluster/server operations
  - admin zone: platform-admin governance endpoints
- Keep authentication delegated to Keycloak/OIDC only (no local password auth).
- Ensure customer zone supports:
  - cluster CRUD + search
  - per-cluster monitored metrics configuration
  - membership management (invite/remove/change role)
  - server CRUD

**Non-goals:**
- No frontend redesign in this task file.
- No unrelated platform-admin feature expansion beyond zone boundary and parity checks.

**Impacted UCs:** UC-001, UC-002, UC-004, UC-005  
**Impacted BR/WF:** BR-001, BR-002, BR-003, BR-006, WF-001, WF-002, WF-004  
**Dependencies:** TASK-026, TASK-023, TASK-020-B  
**Risks / Open Questions:**
- Current system enforces OIDC-only authentication (BR-006) and `/api/auth/register` returns `400` ("registration is managed by identity provider"); customer registration must be IdP-managed.
- Current customer cluster API is partial relative to request:
  - member role update endpoint not implemented (only add/remove)
  - server CRUD endpoints are not implemented in customer REST API (only list/get + OTP operations)
- "Set monitored metrics" maps to legacy .NET cluster config behavior (`MetricWindowConfigJson` + `SelectedCharts`) and needs Rust parity.

## Estimation

**Level:** `HIGH`  
**Justification:** Scope spans auth-zone policy confirmation, cluster API contract expansion, membership workflow parity, server CRUD parity, and regression coverage across customer/admin boundaries.

## Sub-tasks (if DECOMPOSED)

| Sub-task ID | Title | Estimation | Status | Depends On |
|---|---|---|---|---|
| TASK-028-A-keycloak-only-customer-auth-zone.md | Confirm and enforce Keycloak-only customer auth zone contract | LOW | DONE | — |
| TASK-028-B-customer-cluster-search-delete-parity.md | Add cluster delete parity in Rust customer zone | LOW | DONE | TASK-028-C |
| TASK-028-C-cluster-monitored-metrics-config-parity.md | Port cluster monitored metrics config (`MetricWindowConfigJson` + `SelectedCharts`) from .NET | LOW | DONE | TASK-028-A |
| TASK-028-D-customer-membership-invite-role-parity.md | Port invite/remove/change-role membership workflow parity | LOW | DONE | TASK-028-B |
| TASK-028-E-customer-server-crud-parity.md | Port customer-zone server CRUD endpoints and authorization parity | LOW | DONE | TASK-028-D |
| TASK-028-F-zones-gates-and-doc-sync.md | Final customer/admin zone verification, tests, and docs sync | LOW | DONE | TASK-028-E |

## Execution Order

1. TASK-028-A-keycloak-only-customer-auth-zone.md
2. TASK-028-C-cluster-monitored-metrics-config-parity.md
3. TASK-028-B-customer-cluster-search-delete-parity.md
4. TASK-028-D-customer-membership-invite-role-parity.md
5. TASK-028-E-customer-server-crud-parity.md
6. TASK-028-F-zones-gates-and-doc-sync.md

## Speck Reference

Will be set per sub-task (`SDD-028-A` … `SDD-028-F`).
