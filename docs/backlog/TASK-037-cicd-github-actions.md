# TASK-037 — CI/CD GitHub Actions Workflows

**Status:** `DONE`
**Created:** 2026-03-11
**Updated:** 2026-03-11

## Raw Request

> I need you to prepare the CI/CD scripts that should run tests and build agent+server+UI on any commit of any branch, on pull request create a production docker image, on tag of main branch - create a release (build agents for mac, windows, linux musl), create and push docker image that should be used for production.

## Refined Description

**Scope:**
- Create GitHub Actions CI workflow triggered on push to any branch and on pull requests
- Create GitHub Actions release workflow triggered on version tags (`v*`) on main branch
- CI: run backend tests (Docker-based), frontend tests, build agent (Linux musl) + server + UI
- PR: additionally build production Docker image (Dockerfile.production) to verify it works
- Release: build agents for Linux musl (x86_64 + aarch64), macOS (x86_64 + aarch64), Windows (x86_64); build and push production Docker image to GHCR; create GitHub release with agent binaries

**Non-goals:**
- Curl/integration/UI/Playwright test stages (infrastructure not yet set up in CI)
- macOS universal binary (separate per-arch binaries)
- Windows aarch64 agent (no GitHub-hosted ARM64 Windows runners)
- Custom container registry (uses GHCR by default)

**Impacted UCs:** None (infrastructure-only change)
**Impacted BR/WF:** None
**Dependencies:** None
**Risks / Open Questions:** macOS agent build on GitHub runners requires protoc installation; agent `scrap` crate needs X11 headers on Linux but not on macOS

## Estimation

**Level:** `LOW`
**Justification:** Well-scoped infrastructure task creating two workflow files. No business logic changes. Build steps are well-understood from existing Dockerfiles and scripts.

## Speck Reference

`docs/specks/SDD-037-cicd-github-actions.md`
