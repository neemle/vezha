# SDD-BUG-001 — License reassignment applies immediately

**Impacted UCs:** UC-024 (License Management)
**Impacted BR/WF:** BR-004 (License Level Feature Gating)

## Scope / Non-goals

**Scope:**
- When the platform admin opens the "Issue License" modal on the server-licenses admin page, the new license's `startDate` is always today (UTC). It does not roll forward to "day after the previously-active assignment's endDate" anymore.
- The legacy two-license forkJoin filler path (which issued a same-day 1-day license alongside the main one) is removed; a single `issueLicenseToServer` call is made with `startDate = today`, `endDate = today + duration_months`.
- The displayed start-date label on the modal reflects the same "today" value.
- The admin cancels the previous active license separately via the existing Cancel modal — same flow as today.

**Non-goals:**
- Auto-cancelling the previous active license when a new one is issued (admin still does it explicitly).
- Backend changes to `assign_license_to_server` (cluster-owner path). The hardcoded `activates_at = tomorrow` there does NOT block the effective-license resolver (resolver does not filter on `activates_at`), so it is not addressed in this BUG. Flagged for separate follow-up if user wants cleaner labelling.
- Backend changes to `cancel_license` to also update `licenses.end_date`. The resolver already filters on `is_active = true`, so cancelled licenses are excluded regardless of `end_date`.
- UI for admin to pick a custom start date (covered by an alternative option the user declined).

## Acceptance Criteria

- AC-1: With at least one active assignment present, opening the issue-license modal shows today (UTC, `YYYY-MM-DD`) as the displayed start date.
- AC-2: With NO active assignment present, opening the issue-license modal also shows today as the displayed start date (replaces the prior `tomorrowUTC()` default in this branch).
- AC-3: Submitting the issue-license form sends exactly ONE `POST /api/platform-admin/servers/{server_id}/issue-license` with `startDate = today` and `endDate = today + selected duration months`.
- AC-4: After submitting a new license while the old license is still active, then cancelling the old license, the server's `effectiveLicenseLevel` (via `GET /api/platform-admin/servers/{server_id}` or via `resolve_effective_license_level`) is the NEW license's level on the same day — no waiting until the old license's original `endDate`.
- AC-5: The dead `computedStartDate` signal is removed from the component.
- AC-6: `hasActiveAssignment` signal and the `admin.noActiveLicense` hint behaviour are preserved (hint still shows only when there is no active assignment).

## Failure Modes / Error Mapping

| Scenario | API Status | Message |
|----------|-----------|---------|
| Backend rejects issue-license (5xx / 4xx) | as backend returns | `Failed to issue license: <message>` (existing path) |
| User cancels modal | n/a | No request fired |

No new error paths are introduced — error handling is the existing `HttpErrorResponse` block.

## Test Matrix (mandatory)

| AC | Unit (Karma) |
|----|--------------|
| AC-1 | yes |
| AC-2 | yes |
| AC-3 | yes |
| AC-4 | covered by integration / manual (no rust-backend test added here; resolver path is unchanged) |
| AC-5 | covered by typecheck (signal removal compiles) |
| AC-6 | yes |

Integration / Playwright UI coverage of UC-024 stays the responsibility of the existing UC-024 suite; this BUG does not introduce a new UC.

## Implementation Notes

- File: `frontend/src/app/features/admin/admin-server-licenses.component.ts`
  - `formatStartDate()` returns `this.todayUTC()` always.
  - `submitIssueLicense()` always sends a single `mainDto` with `startDate = formatStartDate()` and `endDate = addMonths(startDate, months)`. The `if (!hasActive)` two-call `forkJoin` branch is removed.
  - Delete `computedStartDate` signal (no remaining consumers after these edits).
  - Keep `hasActiveAssignment` (used by the template's hint).
- New file: `frontend/src/app/features/admin/admin-server-licenses.component.spec.ts` (unit tests for the three acceptance criteria above).
- Docs: amend `docs/spec.md` UC-024 to state that a newly-issued license activates today; add a sentence to BR-004 cross-referencing UC-024 for mid-period upgrade/downgrade.

## Risks

- Existing users who relied on the auto-roll-forward behaviour for non-overlapping back-to-back tenure will see the new license start today instead. Mitigation: admin can still cancel the new license and recreate with intended dates; no data loss. Documented in `BR-004` update.
