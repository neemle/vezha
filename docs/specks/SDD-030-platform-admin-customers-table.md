# SDD-030 — Platform Admin Customers Table

**Impacted UCs:** New (platform admin customer list view)
**Impacted BR/WF:** None modified

## Scope / Non-goals

**Scope:**
- New `GET /api/platform-admin/customers` endpoint with server-side pagination, search, sort, and date range filtering
- New Angular component at `/admin/customers` with table, paginator, search input, date range picker, and sortable columns
- New sidebar entry in admin navigation

**Non-goals:**
- Active SSH/VNC session tracking (hardcoded to 0)
- Customer CRUD operations
- Customer detail view

## Acceptance Criteria

- AC-1: Platform admin can view paginated customer list at `/admin/customers`
- AC-2: Search filters customers by email or name (server-side)
- AC-3: Date range picker filters customers by registration date
- AC-4: Column headers sort results server-side
- AC-5: Paginator navigates between pages
- AC-6: Non-admin users cannot access the endpoint (403)
- AC-7: SSH/VNC session columns show 0

## Security Acceptance Criteria (mandatory)

- SEC-1: Endpoint requires platform admin role; non-admin users receive 403
- SEC-2: Sort column and direction are whitelisted; SQL injection via sort params is prevented
- SEC-3: Search parameter uses parameterized ILIKE; no SQL injection possible
- SEC-4: Date range parameters are typed as TIMESTAMPTZ; no injection vector

## Failure Modes / Error Mapping

- 401: Missing or invalid auth token
- 403: Non-admin user
- 500: Database error (logged server-side, generic error to client)

## Test Matrix (mandatory)

| AC    | Unit | Integration | Curl Dev | Base UI | UI | Curl Prod API | Prod Fullstack |
|-------|------|-------------|----------|---------|----|---------------|----------------|
| AC-1  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-2  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-3  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-4  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-5  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| AC-6  | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| SEC-1 | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |
| SEC-2 | ⬜    | ⬜           | ⬜        | ⬜       | ⬜  | ⬜             | ⬜              |

Notes:
- Tests to be added in follow-up tasks per rules.md test doctrine
