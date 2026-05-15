# BUG-003 - Expired license assignment renders as "active" in admin list

**Type:** BUG
**Entry Mode:** CODE_FIRST
**User Mode:** EXPERT
**Guided Flow Stage:** POST_AUDIT
**Status:** MERGED
**Complexity:** EASY
**Audit Type:** N/A
**Scan Depth:** N/A
**Audit Scope:** N/A
**Business Rule Conflict Check:** NO_CONFLICT
**Conflict Resolution Reference:** N/A
**Created:** 2026-05-15  **Updated:** 2026-05-15

## Raw Request
> now i see 2 active licenses for server

## Clarification / Assumptions

Surfaced after the BUG-001 + BUG-002 fixes plus the production data repair for `bitrix`. The admin-server-licenses table now shows two rows with "active" status for the same server:

- Total 2026-04-10..2026-05-10 — naturally expired on 2026-05-10, but `is_active=true` and `assignment.deactivated_at=NULL` because the row was never cancelled, and natural expiry is not auto-applied anywhere in the codebase.
- 720 2026-05-11..2027-05-11 — un-cancelled today, genuinely the active licence.

Root cause: `assignmentStatus()` in `frontend/src/app/features/admin/admin-server-licenses.component.ts` returns `'active'` whenever the row is neither deactivated nor pending — it never checks `endDate < today`. `hasActiveAssignment()` has the same gap.

`resolve_effective_license_level` on the backend already excludes expired licences (`l.end_date >= CURRENT_DATE`), so this is strictly a list-rendering / chip-labelling bug. No data integrity issue.

## Refined Description
**Scope:** Add an `'expired'` branch to `assignmentStatus()` when `endDate < today (UTC)` and the row is otherwise undeactivated and non-pending. Update `hasActiveAssignment()` to also exclude expired. Give the expired chip a non-green colour in `statusColor()`.
**Non-goals:** Backend changes (`licenses.is_active` auto-flip, scheduled expiry job, etc.); filtering expired rows out of the assignments list (history is useful); other tier-display surfaces (server-list, cluster-detail) — those rely on `effectiveLicenseLevel` which is already correctly null for expired-only servers.
**Impacted UCs:** UC-024 (License Management) — list rendering.
**Impacted BR/WF:** None changed.
**Architecture Decision:** N/A
**Dependencies:** Lives on the BUG-002 fix branch as a follow-on commit per user direction.
**Risks / Open Questions:** None.
**Expected Code Change:** YES
**Documentation Recovery Required:** NO

## Lifecycle Coverage Map

| Stage | Status | Notes |
|---|---|---|
| CLARIFICATION | DONE | Found while verifying BUG-001/BUG-002 fixes against production |
| ESTIMATION | DONE | EASY |
| DECOMPOSITION | N/A | Single-component change |
| DESIGN | DONE | UTC date string comparison; reuse existing `todayUTC()` helper |
| FRONTEND | IN_PROGRESS | Editing admin-server-licenses.component.ts |
| BACKEND | N/A | |
| TESTING | PENDING | Append cases to admin-server-licenses.component.spec.ts |
| POST_AUDIT | PENDING | After merge |

## Estimation
**Complexity:** EASY
**Justification:** Three line additions in one component + a few new unit-test cases. Single component, single branch.

## Speck Reference
Bundled with SDD-BUG-002 — no separate speck created. See section "Bundled BUG-003 follow-on" inside `docs/specks/SDD-BUG-002-fe-license-tier-string-mismatch.md` (added now).

## Git Flow
**Branch:** bug/BUG-002-fe-license-tier-string-mismatch (shared with BUG-002, deleted post-merge)
**Commits:** b6324ff3
**Merged:** YES (fast-forward into local main — not pushed to origin yet)

## Audit
**Audit Summary:** N/A
**Notes:** Bundling decision: user-directed on 2026-05-15 to ship together with BUG-002 rather than open a separate branch.
