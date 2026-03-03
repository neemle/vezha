# SDD-015 — License Soft Delete

**Impacted UCs:** License management (admin clusters page)
**Impacted BR/WF:** License lifecycle

## Scope / Non-goals

**Scope:**
- Add `DeletedAt` field to License entity
- Add `DELETE /api/platform-admin/licenses/{licenseId}` endpoint
- Filter deleted licenses from listing
- Add Delete button to admin clusters license table
- Audit log the deletion

**Non-goals:**
- Physical deletion of license records
- Restore/undelete functionality
- Bulk delete operations

## Acceptance Criteria

- AC-1: License entity has `DeletedAt` nullable DateTime field
- AC-2: `DELETE /api/platform-admin/licenses/{licenseId}` sets `DeletedAt` and deactivates assignments
- AC-3: `GetLicenses` endpoint filters out deleted licenses (where `DeletedAt != null`)
- AC-4: Already-deleted license returns 400 on repeat delete
- AC-5: Non-admin gets 403 on delete attempt
- AC-6: Non-existent license returns 404 on delete
- AC-7: `LicenseResponse` includes `deletedAt` field
- AC-8: Frontend shows Delete button in license actions column
- AC-9: Delete action shows confirmation modal before proceeding
- AC-10: `AuditAction.LicenseDelete` is logged

## Security Acceptance Criteria (mandatory)

- SEC-1: Only platform admins can delete licenses (403 for non-admins)
- SEC-2: Non-existent license IDs return 404, not 500

## Failure Modes / Error Mapping

| Scenario | API Status | Message |
|----------|-----------|---------|
| Not platform admin | 403 | Forbid |
| License not found | 404 | Not found |
| Already deleted | 400 | "License is already deleted" |

## Test Matrix (mandatory)

| AC    | Unit |
|-------|------|
| AC-1  | N/A  |
| AC-2  | yes  |
| AC-3  | yes  |
| AC-4  | yes  |
| AC-5  | yes  |
| AC-6  | yes  |
| AC-7  | yes  |
| AC-10 | yes  |
| SEC-1 | yes  |
| SEC-2 | yes  |
