# SDD-032 — Global Geo-Blocks with MaxMind GeoLite2

**Impacted UCs:** New UC (global geo-block management)
**Impacted BR/WF:** New BR (geo-block enforcement modes: Ingress, Total)

## Scope / Non-goals

**Scope:**
- New `global_geo_blocks` table with `level` (Continent/Country), `code`, `block_type` (Ingress/Total)
- MaxMind GeoLite2-Country database bundled in Docker image
- `maxminddb::Reader` loaded in AppState for IP geo-lookup
- 3 new platform-admin API endpoints (list, create, delete)
- Frontend rewrite: checkbox-based continent/country table with Ingress/Total columns
- Static country data (7 continents, ~250 countries)

**Non-goals:**
- Enforcement middleware (plumbing only; deferred to future task)
- Per-user geo-block changes
- Auto-update of GeoIP database

## Acceptance Criteria

- AC-1: `global_geo_blocks` table created with unique constraint on (level, code, block_type)
- AC-2: MaxMind reader loads at startup from GEOIP_DB_PATH env var (graceful fallback if missing)
- AC-3: GET `/api/platform-admin/global-geo-blocks` returns paginated list
- AC-4: POST `/api/platform-admin/global-geo-blocks` creates a block
- AC-5: DELETE `/api/platform-admin/global-geo-blocks/{id}` removes a block
- AC-6: Frontend shows continent/country table with Ingress + Total checkbox columns
- AC-7: Checking a continent checkbox creates blocks for all its countries
- AC-8: Search filters by name or code
- AC-9: Pagination works across 250+ rows
- AC-10: `is_valid_geo_level` accepts "Continent"

## Security Acceptance Criteria (mandatory)

- SEC-1: All global geo-block endpoints require platform admin auth
- SEC-2: Invalid level/code values rejected with 400
- SEC-3: Non-admin users receive 403 on all endpoints

## Failure Modes / Error Mapping

- Invalid level → 400 "invalid geo block level"
- Duplicate block → 409 or DB unique constraint error
- Non-admin access → 403
- Missing GeoIP DB → startup warning, reader set to None

## Test Matrix (mandatory)

| AC    | Unit | Integration | Curl Dev | Base UI | UI | Curl Prod API | Prod Fullstack |
|-------|------|-------------|----------|---------|----|---------------|----------------|
| AC-1  | n/a  | n/a         | n/a      | n/a     | n/a| n/a           | n/a            |
| AC-2  | n/a  | n/a         | n/a      | n/a     | n/a| n/a           | n/a            |
| AC-3  | n/a  | n/a         | n/a      | n/a     | n/a| n/a           | n/a            |
| AC-4  | n/a  | n/a         | n/a      | n/a     | n/a| n/a           | n/a            |
| AC-5  | n/a  | n/a         | n/a      | n/a     | n/a| n/a           | n/a            |
| AC-6  | n/a  | n/a         | n/a      | n/a     | n/a| n/a           | n/a            |

Notes:
- Test coverage deferred to separate testing task per project convention
