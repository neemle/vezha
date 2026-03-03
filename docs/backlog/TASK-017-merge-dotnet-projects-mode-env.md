# TASK-017 — Merge .NET projects with MODE selection

**Status:** `DONE`  
**Created:** 2026-02-24  
**Updated:** 2026-02-24

## Raw Request

> you have to make a refactor to the project: 1. you have to merge all .net projects into one and the mode should be selected via the env MODE, e.g. MODE=business-api

## Refined Description

**Scope:**
- Merge executable backend services into one executable project.
- Use `MODE` environment variable to choose startup behavior at runtime:
  - `business-api`
  - `enrollment`
  - `ingress`
  - `live-view`
  - `alert-evaluator`
  - `notifications`
  - `audit-export`
  - `db-migrator`
- Keep existing service namespaces and behavior so tests and consumers remain compatible.
- Update Docker build/runtime wiring to publish one project and set per-service `MODE`.

**Non-goals:**
- No business logic or API contract redesign.
- No frontend changes.
- No protocol/port redesign in docker-compose.

**Impacted UCs:** Spec file is missing; impacted flows are code-derived and include API, enrollment, ingress, live-view,
alert evaluation, notifications, audit export, and migration workflows.
**Impacted BR/WF:** Spec file is missing; treat all service startup/workflow routing as impacted.
**Dependencies:** None
**Risks / Open Questions:** Startup misconfiguration risk if `MODE` mapping is incomplete or invalid.

## Estimation

**Level:** `MEDIUM`  
**Justification:** Cross-cutting refactor across startup, project files, docker, and tests with moderate regression risk,
but contained to composition/bootstrap code.

## Speck Reference

`docs/specks/SDD-017-merge-dotnet-projects-mode-env.md`
