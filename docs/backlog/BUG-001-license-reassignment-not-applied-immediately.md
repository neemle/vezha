# BUG-001 - License reassignment not applied immediately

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
> if i add a license and deactivate another thr new license does not apply emmidiately

## Clarification / Assumptions

User clarifications (2026-05-15):

- Reproduces from BOTH the platform-admin "issue license" path AND the cluster-owner "license-assignments" path.
- Order of operations: admin adds the new license FIRST, then deactivates the old one.
- Observed symptom (real one, not a UI cache miss): the system requires the admin to "wait until the end of the disabled license to start the new" — i.e. the new license's effective start is bound to the old license's original end date rather than the moment the old one was deactivated. Result: admin cannot upgrade/downgrade a server's license tier mid-period.
- Expected behaviour: when an active license is deactivated/cancelled, that assignment's effective end MUST collapse to "now" (the deactivation moment). A newly-issued or newly-assigned license MUST take effect immediately when no other active assignment overlaps the new one's range, enabling mid-period tier change.

Verified root causes (2026-05-15):

1. **FE (primary):** `frontend/src/app/features/admin/admin-server-licenses.component.ts:72-82` — `computedStartDate()` proposes the new license's `startDate = max(active.endDate) + 1 day`. So when the admin opens the "issue license" form while an old license is still active, the form populates startDate FAR IN THE FUTURE (the old license's original `endDate + 1`). Even if the admin then cancels the old license, the new license has already been submitted with that future startDate and will only activate then. The filter at line 73 is `!a.deactivatedAt`, which won't help across this submit→cancel race anyway.

   Note: there is already a special-case "1-day filler" path (line 137 `if (!hasActive)`) that issues a same-day 1-day license + the main license — but it ONLY fires when there are no active assignments, i.e. exactly the opposite of the user's scenario.

2. **BE (secondary):** `rust-backend/crates/vezha-backend/src/main.rs:10932` — `assign_license_to_server` (the cluster-owner path) hardcodes the new assignment's `activates_at = tomorrow` (computed at line ~10974 as `Utc::now() + 1 day`). So even with a sane startDate the cluster-owner reassignment doesn't take effect for 24 hours.

3. **BE (corollary):** `rust-backend/.../main.rs:7875` `cancel_license` sets `licenses.is_active=false`, `cancelled_at=NOW()`, and bulk `server_license_assignments.deactivated_at=CURRENT_DATE`, but never updates `licenses.end_date`. The `resolve_effective_license_level` ([main.rs:12472](rust-backend/crates/vezha-backend/src/main.rs:12472)) filters on `is_active=true` so this isn't a resolver bug — but it does mean the FE's "max(active.endDate)" computation in (1) reads the ORIGINAL endDate, not an effective cancellation date, which is exactly what produces "wait until end of disabled license to start the new" semantics.

NOT a cause: there is NO server-side overlap-rejection error message ("wait until …") in the codebase. The text the user perceived as an error is actually the form's auto-computed `startDate` value (a future date), not a validator failure.

## Refined Description
**Scope:** Fix the license-assignment lifecycle so that deactivating an active license collapses its effective end to the deactivation moment, and a newly-issued/assigned license takes effect immediately when no overlapping active assignment remains. Covers both `/api/platform-admin/servers/{id}/issue-license` and `/api/clusters/{cluster_id}/servers/{server_id}/license-assignments`. Includes whatever pause/cancel/delete paths drive "deactivate".
**Non-goals:** Redesign of license entity; SPA caching changes; agent ConfigUpdate plumbing changes.
**Impacted UCs:** UC-024 (License Management) — needs an explicit "mid-period upgrade/downgrade" flow added.
**Impacted BR/WF:** BR-004 (License Level Feature Gating). New rule needed: "effective end of a cancelled/deactivated assignment = cancellation/deactivation timestamp; overlap checks MUST use effective end."
**Architecture Decision:** N/A (bug fix; no topology change)
**Architecture Alternatives Considered:** N/A
**Load / Request Profile:** N/A
**Dependencies:** none
**Risks / Open Questions:**
- Whether existing customers depend on the current "wait until expiry" behaviour for billing/proration.
- Whether the fix is purely a query change (overlap predicate uses effective end) or also requires updating the assignment row's `end_date` on deactivation.
- Coordination with TASK-015 (license soft delete) — soft-delete semantics may already imply an effective-end timestamp we should re-use.
**Expected Code Change:** YES
**Documentation Recovery Required:** YES (UC-024 and BR-004 must explicitly describe the deactivate→effective-end rule and mid-period reassignment behaviour)

## Lifecycle Coverage Map

| Stage | Status | Notes |
|---|---|---|
| CLARIFICATION | DONE | Root cause located in `admin-server-licenses.component.ts:72-82` (computedStartDate) and submitIssueLicense filler path |
| ESTIMATION | DONE | EASY — small FE-only change |
| DECOMPOSITION | N/A | Single-file fix; no sub-tasks. Reason: scope is one component + one unit test + spec text update. |
| DESIGN | DONE | "Always today" — new license starts today regardless of prior assignment end date; admin cancels old license separately via existing Cancel modal |
| FRONTEND | DONE | Edited admin-server-licenses.component.ts: formatStartDate=today, dropped computedStartDate signal, dropped two-license forkJoin filler path, dropped now-unused tomorrowUTC + forkJoin import |
| BACKEND | N/A | User chose FE-only option. Cluster-owner BE path `assign_license_to_server` (hardcoded `activates_at = tomorrow`) is NOT a resolver-blocker (resolver ignores `activates_at`); flagged as separate concern, not addressed here. |
| TESTING | DONE | New Vitest unit-test file admin-server-licenses.component.spec.ts with 5 tests (AC-1..AC-3, AC-6). All 505 frontend tests pass in containerized run. |
| POST_AUDIT | PENDING | After merge |

## Guided Flow Machine

**Current Guided Stage:** PLAN_READY
**Next Guided Stage:** BUILD
**Current Blockers:** none

| From | To | Date | Evidence / Note |
|---|---|---|---|
| IDEA | CLARIFICATION | 2026-05-15 | backlog intake created from user bug report |
| CLARIFICATION | SPEC_READY | 2026-05-15 | user clarification + Explore agent + direct code reads confirmed root cause at admin-server-licenses.component.ts:72-82 |
| SPEC_READY | ARCH_READY | 2026-05-15 | no architecture change required (single-file FE fix) |
| ARCH_READY | PLAN_READY | 2026-05-15 | SDD-BUG-001 written; user picked "Always today" approach |

## Estimation
**Complexity:** EASY
**Justification:** Single-component change in `admin-server-licenses.component.ts`. Replace `formatStartDate()` body with `this.todayUTC()`, drop the `if (!hasActive)` forkJoin filler branch in `submitIssueLicense()`, delete now-dead `computedStartDate` signal. Plus one new unit-test file and a small spec.md text update for UC-024 + BR-004. No backend changes, no schema changes, no migrations.

## Speck Reference
docs/specks/SDD-BUG-001-license-reassignment-not-applied-immediately.md (to be created when REFINED)

## Git Flow
**Branch:** bug/BUG-001-license-reassignment-not-applied-immediately (deleted post-merge)
**Commits:** 16787b6f (fix), dd227f84 (BUG-002 intake — incidental)
**Merged:** YES (fast-forward into main, local only — no remote push yet)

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
**Notes:** —
