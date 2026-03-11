# SDD-037 — CI/CD GitHub Actions Workflows

**Impacted UCs:** None (infrastructure)
**Impacted BR/WF:** None

## Scope / Non-goals

**Scope:**
- `.github/workflows/ci.yml` — CI on push (any branch) and PR
- `.github/workflows/release.yml` — release on version tag push

**Non-goals:**
- Full test-stage pipeline (curl, Playwright, production gate)
- Custom registry support (GHCR only)
- Windows ARM64 agent build

## Acceptance Criteria

- AC-1: Push to any branch triggers backend tests, frontend tests, and build verification
- AC-2: Pull request additionally builds production Docker image (Dockerfile.production)
- AC-3: Tag push (`v*`) builds agents for Linux musl (x86_64/aarch64), macOS (x86_64/aarch64), Windows (x86_64)
- AC-4: Tag push builds and pushes multi-arch production Docker image to GHCR
- AC-5: Tag push creates GitHub release with all agent binaries attached
- AC-6: All workflows use caching for Docker layers and Rust/Node dependencies

## Security Acceptance Criteria (mandatory)

- SEC-1: No secrets hardcoded in workflow files; only `GITHUB_TOKEN` (built-in) used
- SEC-2: Third-party actions pinned to specific versions
- SEC-3: Production Docker image runs as non-root (already enforced by Dockerfile.production)

## Failure Modes / Error Mapping

- Backend test failure → CI fails, PR blocked
- Frontend test failure → CI fails, PR blocked
- Docker build failure → CI/release fails with build error
- Agent cross-compile failure → release job fails, release not created
- GHCR push failure → release job fails (permissions issue)

## Test Matrix (mandatory)

| AC    | Unit | Integration | Curl Dev | Base UI | UI | Curl Prod API | Prod Fullstack |
|-------|------|-------------|----------|---------|----|---------------|----------------|
| AC-1  | N/A  | N/A         | N/A      | N/A     | N/A| N/A           | N/A            |
| AC-2  | N/A  | N/A         | N/A      | N/A     | N/A| N/A           | N/A            |
| AC-3  | N/A  | N/A         | N/A      | N/A     | N/A| N/A           | N/A            |
| AC-4  | N/A  | N/A         | N/A      | N/A     | N/A| N/A           | N/A            |
| AC-5  | N/A  | N/A         | N/A      | N/A     | N/A| N/A           | N/A            |
| AC-6  | N/A  | N/A         | N/A      | N/A     | N/A| N/A           | N/A            |

Notes: Infrastructure-only task — CI/CD workflows are verified by successful execution, not by unit/integration tests.
