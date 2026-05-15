# SDD-BUG-002 — Align FE licence-tier comparisons with backend canonical strings

**Impacted UCs:** UC-005 (Live Telemetry), UC-024 (License Management)
**Impacted BR/WF:** BR-004 (License Level Feature Gating)

## Scope / Non-goals

**Scope:**
- Replace `'Level720'` with `'720'` and `'Level360'` with `'360'` in every frontend production source file that compares against `server.effectiveLicenseLevel`, `server.activeLicenseLevel`, or `ServerLicenseAssignment.level`.
- Update existing unit-test mocks that fabricate these fields so they match the real backend serialization (verified by live production call to vezha.io).
- `'Total'` literals are correct and stay untouched.
- The user-object `licenseLevel` field uses prefixed forms (`'Level720'`/`'Level360'`/`'Total'`/`'Free'`) — that field is NOT in scope.

**Non-goals:**
- Backend changes.
- Collapsing the two licence-naming schemes (server vs user) into one.
- Introducing a shared typed enum / `LicenseLevel` union.
- PDF report gating.
- Spec text rewrites (canonical strings already at `docs/spec.md:1280`).

## Acceptance Criteria

- AC-1: `hasLicense720()` in `server-detail.component.ts` and `server-list.component.ts` returns true when `effectiveLicenseLevel === '720'` or `'Total'`.
- AC-2: `hasLicenseTotal()` (and equivalent equality comparisons against `'Total'`) is unchanged.
- AC-3: A live `GET /api/clusters/{cluster_id}/servers/{server_id}` whose response contains `"effectiveLicenseLevel": "720"` results in `showWebStatsLink()` returning true when `webNativeDetected === true`.
- AC-4: Updated unit-test mocks use real backend strings: `effectiveLicenseLevel: '360'` (not `'Level360'`), `effectiveLicenseLevel: '720'` (not `'Level720'`), `activeLicenseLevel: '720'`, `ServerLicenseAssignment.level: '720'`.
- AC-5: `platform-admin.service.spec.ts:18 licenseLevel: 'Level360'` (user object) remains unchanged.
- AC-6: All Vitest tests pass against the updated mocks.

## Failure Modes / Error Mapping

No new error paths. The fix is a string-equality alignment; the runtime behaviour reverts to what BR-004 already specifies.

## Test Matrix

| AC | Existing tests | New tests |
|----|----------------|-----------|
| AC-1 | server-list/server-detail spec coverage of `hasLicense720` already exists | Updated mocks make existing tests honest |
| AC-2 | covered | none |
| AC-3 | covered by production verification post-merge | none in this BUG |
| AC-4 | covered by mock updates | none |
| AC-5 | covered (file untouched in this area) | none |
| AC-6 | full container Vitest run | none |

## Files touched

Production:
- `frontend/src/app/features/servers/server-detail.component.ts` (lines 85)
- `frontend/src/app/features/servers/server-list.component.ts` (line 102)

Tests (mock-only, no behaviour change):
- `frontend/src/app/core/api/server.service.spec.ts`
- `frontend/src/app/core/api/platform-admin.service.spec.ts` (line 24 only — line 18 stays)
- `frontend/src/app/features/admin/admin-clusters.component.spec.ts`
- `frontend/src/app/features/live-view/live-view.component.spec.ts`
- `frontend/src/app/features/prometheus/prometheus-config.component.spec.ts`
- `frontend/src/app/features/servers/server-list.component.spec.ts`
- `frontend/src/app/features/servers/server-detail.component.spec.ts`

## Risks

- If any cluster-customer hits a non-vezha.io deployment with older agent or older backend version that returned `'Level720'`, the fix would invert the bug (Total works, 720 hidden again). Probability low — backend serialization is in tree at this version. If observed in the wild, add an OR for both forms transiently.

## Bundled BUG-003 follow-on

Per user direction on 2026-05-15, BUG-003 (`expired licence row renders as "active"`) ships as a separate commit on the same branch.

- `assignmentStatus()` gets an `'expired'` branch when `endDate < today (UTC)`.
- `statusColor()` returns a non-green colour for expired.
- `hasActiveAssignment()` also excludes expired rows.

Acceptance:
- AC-7: Row with `endDate` strictly less than today, no `deactivatedAt`, not pending → status `'expired'` and chip not green.
- AC-8: `hasActiveAssignment()` returns false when only expired/cancelled/pending rows exist.
- AC-9: Existing "active" / "cancelled" / "pending" branches unchanged.

Tests appended to `admin-server-licenses.component.spec.ts`.
