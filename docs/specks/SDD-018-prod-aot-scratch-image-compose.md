# SDD-018 — Production optimized scratch image with Angular static hosting

**Impacted UCs:** Code-derived business-api delivery flow, auth/API flows, and service-mode startup flows  
**Impacted BR/WF:** Startup mode routing (`MODE`) and production packaging behavior

## Scope / Non-goals

**Scope:**
- Add production image build path with:
  - Angular production build artifacts included
  - self-contained single-file ReadyToRun publish targeting Linux musl
  - final runtime image based on `scratch`
- Ensure `MODE=business-api` can serve frontend static assets from backend runtime.
- Add `docker-compose.prod.yml` wired to optimized image.
- Verify curl tests run against the production compose stack.

**Non-goals:**
- No API behavior redesign.
- No separate frontend runtime container in production compose.

## Acceptance Criteria

- AC-1: A shell script builds a production image tag via a production Dockerfile.
- AC-2: Production Docker image is `scratch`-based and starts via self-contained musl single-file ReadyToRun binary.
- AC-3: Angular production assets are embedded in image and served by backend in `MODE=business-api`.
- AC-4: `docker-compose.prod.yml` uses the optimized image for service modes.
- AC-5: Existing curl test suite passes against production compose stack.

## Security Acceptance Criteria

- SEC-1: Runtime image contains minimal surface (`scratch`, no package manager/shell).
- SEC-2: Invalid `MODE` still fails fast with explicit error under production image.
- SEC-3: Auth-protected API endpoints preserve JWT enforcement under production image.

## Failure Modes / Error Mapping

| Condition | Outcome |
|-----------|---------|
| Optimized publish fails | Script exits non-zero and surfaces publish error |
| Frontend bundle missing from image | `GET /` does not return SPA index (verification failure) |
| Invalid `MODE` | Startup exception with supported mode list |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit | Integration | Curl Dev | Curl Prod |
|--------|-------|------|-------------|----------|-----------|
| AC-1   | ✅    | ⬜   | ⬜          | ⬜       | ✅        |
| AC-2   | ✅    | ⬜   | ⬜          | ⬜       | ✅        |
| AC-3   | ✅    | ⬜   | ⬜          | ⬜       | ✅        |
| AC-4   | ✅    | ⬜   | ⬜          | ⬜       | ✅        |
| AC-5   | ⬜    | ⬜   | ⬜          | ⬜       | ✅        |
| SEC-1  | ✅    | ⬜   | ⬜          | ⬜       | ✅        |
| SEC-2  | ✅    | ⬜   | ⬜          | ⬜       | ✅        |
| SEC-3  | ⬜    | ⬜   | ⬜          | ⬜       | ✅        |
