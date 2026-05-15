# BUG-002 - Web live stats button hidden from 720 license, should be visible per BR-004

**Type:** BUG
**Entry Mode:** CODE_FIRST
**User Mode:** EXPERT
**Guided Flow Stage:** CLARIFICATION
**Status:** CLARIFICATION
**Complexity:** TBD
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

Verified state of the code (2026-05-15):

- `frontend/src/app/features/servers/server-detail.component.ts:113-114` — `showWebStatsLink()` returns `hasLicense720() && server.webNativeDetected === true`. The licence portion of the gate is **already correct** (`hasLicense720()` at line 82-87 returns true for both `'Level720'` and `'Total'`).
- `frontend/src/app/features/web-stats/web-stats.component.ts:93-95` — Inside the web-stats page itself, `hasTotalLicense` is computed for the PDF report button only (template `web-stats.component.html:24`). This is correct per BR-004.
- Backend `rust-backend/.../main.rs:12524 enrich_web_discovery` populates `webNativeDetected` from the most recent telemetry sample's `web_discovery.native_detected`. When no recent sample contains web_discovery, the field stays `None` → JSON `null` → strict `=== true` check in the FE returns false → button hidden.

Likely real root cause: the user's 720-test server has `webNativeDetected !== true` (either `false` or absent), even though a web server is running on it. This is most likely a **collection-side bug** — `web_discovery` either isn't being reported by the agent, isn't being persisted into the telemetry sample, or is reported but with `native_detected=false`. The licence-tier comparison itself is innocent.

Pending confirmation with the user:
1. On the same test server, does a Total-licensed user see the button? If yes → it's definitely not a licence-tier code issue but a `webNativeDetected` propagation bug specific to 720-license servers (e.g. agent skips web discovery when on-demand WEB_STATS isn't activated, and WEB_STATS activation might be gated to 720+ — but the gate that activates the collector might check a wrong feature, or check Total when it should check 720+).
2. Or the user's test server genuinely has `webNativeDetected=false` and the user expects the button regardless, i.e. wants the button visible for 720+ users even without web-server detection (different design decision).

PDF report (mentioned in raw request): the user says PDF report SHOULD be the only Total-gated feature. Code confirms PDF report is already Total-gated at `web-stats.component.html:24`. So PDF gating is correct; the BR-004 spec text needs to mention PDF report as a Total-tier feature (documentation recovery).

## Refined Description
**Scope:** Restore "web live stats" button visibility (and any related route guard) for users with effective license `720` or higher. Add an explicit entry for PDF report (Total-only) if/where it is gated, and reconcile spec.md (BR-004) to mention the PDF report feature.
**Non-goals:** Changing what data the live web-stats collector reports; redesigning the licence model; back-end overall licence resolver behaviour (out of scope unless it is also wrongly requiring Total).
**Impacted UCs:** UC-005 (View Live Telemetry) and whichever UC introduces web-stats (UC needs identification during clarification).
**Impacted BR/WF:** BR-004 (License Level Feature Gating). Documentation recovery required to also list PDF report under Total.
**Architecture Decision:** N/A
**Architecture Alternatives Considered:** N/A
**Load / Request Profile:** N/A
**Dependencies:** none (independent from BUG-001; both touch licence behaviour but in different layers)
**Risks / Open Questions:**
- If the gate is duplicated in SPA + backend, a one-sided fix would leave the button visible but the endpoint still 403. Fix MUST cover both layers.
- Need to confirm with user whether PDF report exists today or is planned; that determines whether this BUG also creates a new entry in BR-004 or just keeps existing mappings.
**Expected Code Change:** YES
**Documentation Recovery Required:** YES (BR-004 / UC list — add PDF report as Total-only)

## Lifecycle Coverage Map

| Stage | Status | Notes |
|---|---|---|
| CLARIFICATION | IN_PROGRESS | Locating frontend gate + any backend gate |
| ESTIMATION | PENDING | After gate location known |
| DECOMPOSITION | PENDING | Likely N/A — small change |
| DESIGN | PENDING | Decide single source of truth for tier→feature map |
| FRONTEND | PENDING | Primary fix surface |
| BACKEND | PENDING | Verify no stale Total-gate exists for web-stats endpoints |
| TESTING | PENDING | UI test [UC-###]: 720 user sees button; 360 user does not; Total user still does |
| POST_AUDIT | PENDING | |

## Guided Flow Machine

**Current Guided Stage:** CLARIFICATION
**Next Guided Stage:** SPEC_READY
**Current Blockers:** Locating the gate code + confirming PDF report status with user

| From | To | Date | Evidence / Note |
|---|---|---|---|
| IDEA | CLARIFICATION | 2026-05-15 | backlog intake created from user bug report |

## Estimation
**Complexity:** TBD
**Justification:** Pending gate-location.

## Speck Reference
docs/specks/SDD-BUG-002-web-live-stats-button-requires-total-not-720.md (to be created when REFINED)

## Git Flow
**Branch:** bug/BUG-002-web-live-stats-button-requires-total-not-720 (planned)
**Commits:** (planned)
**Merged:** NO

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
