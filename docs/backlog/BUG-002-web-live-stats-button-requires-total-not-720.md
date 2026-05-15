# BUG-002 - Web live stats button hidden from 720 license, should be visible per BR-004

**Type:** BUG
**Entry Mode:** CODE_FIRST
**User Mode:** EXPERT
**Guided Flow Stage:** POST_AUDIT
**Status:** MERGED
**Complexity:** EASY
**Audit Type:** N/A
**Scan Depth:** N/A
**Audit Scope:** N/A
**Business Rule Conflict Check:** NOT_CHECKED
**Conflict Resolution Reference:** N/A
**Created:** 2026-05-15  **Updated:** 2026-05-15

## Raw Request
> And also client with 720 license in ui does not see the web live stats button, but he should. Only pdf report requires total license

## Clarification / Assumptions

User intent (from raw request):
- A user whose effective license tier is `720` does not see the "web live stats" button in the SPA.
- Per the user's intent (and matching spec BR-004 at `docs/spec.md:1093`), web stats is a **720+** feature.
- The Total tier should gate ONE specific extra: the PDF report feature. PDF report is not mentioned in spec.md yet — this is a documentation gap to recover alongside the fix.

Spec evidence:
- `docs/spec.md:1098` — BR-004 lists 720 features explicitly: "+ process monitoring, container management, service management, **web stats**, terminal, VNC".
- `docs/spec.md:1099` — Total adds "management operations, SSH key management" (no PDF report listed).
- `docs/spec.md:1263` — "On-Demand Metrics (license >= 720, viewer-driven)" reinforces 720 as the floor for on-demand collection.
- `docs/spec.md:714` — flow refers to "on-demand WEB_STATS feature" gated by license >= 720.

Conclusion: existing spec already supports the user's expectation. The frontend (and/or a backend gate) is currently requiring Total for the web-stats button — that is the defect.

Verified state (2026-05-15, including live production check on vezha.io):

The licence portion of the gate has a string-contract bug between FE and BE that hides the menu for all 720-licensed servers.

- `frontend/src/app/features/servers/server-detail.component.ts:85-86` — `hasLicense720()` returns true only when `effectiveLicenseLevel === 'Level720'` or `=== 'Total'`. Same comparison in `server-list.component.ts:102-103`.
- Production API actually serializes `effectiveLicenseLevel` as the bare DB string from `licenses.level` — `"720"` / `"Total"` / `"360"` (verified by hitting `GET /api/clusters/{id}/servers/{id}` against vezha.io). Spec at `docs/spec.md:1280` documents the canonical strings as `360 / 720 / TOTAL` (LicenseLevel enum) and BR-004 uses bare numbers too.
- Result: `"720" === 'Level720'` is false → `hasLicense720()` is false for every 720-licensed server in production → the entire Web/Access dropdown is hidden, the "Web Stats" item never gets a chance to render, regardless of `webNativeDetected`.
- Total servers escape the bug because the DB literal `'Total'` happens to match the FE literal `'Total'`.

Independent finding (DB users.license_level uses different naming):

- `licenses.level` (server-side licence) stores bare `'720' / '360' / 'Total'`.
- `app_users.license_level` (user-side licence) uses prefixed `'Level720' / 'Level360' / 'Total' / 'Free'` per backend validator `is_valid_license_level` at `rust-backend/.../main.rs:12389`.
- `admin-dashboard.serversByLicense` map keys come from `users.license_level`, so its keys are prefixed.
- So the FE must use bare strings against server-licence fields (`effectiveLicenseLevel`, `activeLicenseLevel`, `ServerLicenseAssignment.level`) but prefixed strings for user-licence fields. Two coexisting naming schemes are an architectural smell but out of scope for this BUG fix.

Test mocks are silently lying about the contract:

- `server-detail.component.spec.ts`, `server-list.component.spec.ts`, `live-view.component.spec.ts`, `admin-clusters.component.spec.ts`, `prometheus-config.component.spec.ts`, `server.service.spec.ts`, `platform-admin.service.spec.ts:24` all mock `effectiveLicenseLevel` (or `activeLicenseLevel`, or `assignment.level`) as `'Level720'`/`'Level360'`. Unit tests pass against these mocks, so the broken contract slipped through.
- `platform-admin.service.spec.ts:18` mocks `licenseLevel` on a user object — that one is correct (prefixed) and stays.

PDF report: out of scope here. PDF button is already Total-gated correctly at `web-stats.component.html:24`. BR-004 spec text could be amended later to mention PDF; tracked separately if needed.

Production data note: on the live vezha.io instance, the `bitrix` server's licence state was repaired directly in the DB to undo the BUG-001 fallout (un-cancel the 720 active period, soft-delete the two 2027 future licences created by the buggy `computedStartDate`). After the FE fix lands, `effectiveLicenseLevel = "720"` on bitrix will satisfy `hasLicense720()` and the Web/Access dropdown will render.

## Refined Description
**Scope:** Align the FE licence-tier string comparisons (server-detail.component.ts and server-list.component.ts) with what the production API actually serializes for server licences: bare `'360' / '720' / 'Total'`. Also update existing mocks in the affected spec files to use the same canonical strings, so the unit-test contract reflects reality. User mode (`platform-admin.service.spec.ts:18 licenseLevel: 'Level360'`) stays untouched — that field is for the user object whose canonical values are prefixed.
**Non-goals:** Backend changes; collapsing the two licence-naming schemes (server vs user); adding a typed LicenseLevel enum across the codebase; PDF report gating; spec rewrites beyond BR-004 / UC-005.
**Impacted UCs:** UC-005 (Live Telemetry), UC-024 (License Management). No new UC required.
**Impacted BR/WF:** BR-004 (License Level Feature Gating). No rule change — fix is contract alignment.
**Architecture Decision:** N/A (single-layer FE fix; no topology change)
**Architecture Alternatives Considered:** Backend remap to prefixed forms (rejected — breaks spec canonical strings, larger blast radius); shared typed enum (rejected — separate TASK).
**Load / Request Profile:** N/A
**Dependencies:** independent of BUG-001 in code, but its symptom on `bitrix` was masking this. With BUG-001 fixed and bitrix licence repaired, this fix completes the chain.
**Risks / Open Questions:**
- Existing test mocks were the only thing keeping the broken contract from breaking unit-test runs. Updating mocks is a §6.1-approved change (user authorised 2026-05-15).
- The user-side `Level720/Level360` strings remain a smell. Captured as a future TASK if needed, not handled here.
**Expected Code Change:** YES
**Documentation Recovery Required:** NO (spec already states canonical values at line 1280)

## Lifecycle Coverage Map

| Stage | Status | Notes |
|---|---|---|
| CLARIFICATION | DONE | Real root cause confirmed via live production API: `effectiveLicenseLevel = "720"` vs FE expecting `'Level720'` |
| ESTIMATION | DONE | EASY — two FE source files, ten test mocks |
| DECOMPOSITION | N/A | Single-area change |
| DESIGN | DONE | Match spec canonical strings ('360' / '720' / 'Total'); user-licence field stays prefixed |
| FRONTEND | IN_PROGRESS | Editing server-detail.component.ts + server-list.component.ts + 8 spec files |
| BACKEND | N/A | No backend change |
| TESTING | PENDING | Existing tests updated to true contract; container-run after edits |
| POST_AUDIT | PENDING | |

## Guided Flow Machine

**Current Guided Stage:** PLAN_READY
**Next Guided Stage:** BUILD
**Current Blockers:** none — user authorised modifying existing test mocks (§6.1)

| From | To | Date | Evidence / Note |
|---|---|---|---|
| IDEA | CLARIFICATION | 2026-05-15 | backlog intake created from user bug report |
| CLARIFICATION | SPEC_READY | 2026-05-15 | Live production API call against vezha.io confirmed `effectiveLicenseLevel` returns bare `"720"`, not `"Level720"`; cross-checked with DB column `licenses.level` |
| SPEC_READY | PLAN_READY | 2026-05-15 | Spec already canonical (docs/spec.md:1280); user chose FE-side fix matching spec |

## Estimation
**Complexity:** EASY
**Justification:** Two string-literal edits in production code paths (`server-detail.component.ts`, `server-list.component.ts`) plus mechanical mock updates in eight existing spec files. No backend change, no schema change, no migration. Documentation already canonical.

## Speck Reference
docs/specks/SDD-BUG-002-web-live-stats-button-requires-total-not-720.md (to be created when REFINED)

## Git Flow
**Branch:** bug/BUG-002-fe-license-tier-string-mismatch (deleted post-merge)
**Commits:** 49a4e42e (BUG-002 fix), b6324ff3 (BUG-003 follow-on)
**Merged:** YES (fast-forward into local main — not pushed to origin yet)

## Audit
**Audit Summary:** N/A
**Pre-Merge Security Audit Gate:** N/A
**Pre-Merge Dependency Security Gate:** N/A
**Pre-Merge Memory Leak Gate:** N/A
**Critical Findings:** 0
**Major Findings:** 0
**Minor Findings:** 0
**Audit Report Artifact:** N/A
**User Reported:** YES
**Notes:** Independent from BUG-001. Both can ship as separate fixes.
