# TASK-027 — Add Swagger tags for API grouping

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> for swagger add tags as now it is a mess

## Refined Description

**Scope:**
- Add top-level OpenAPI tags and operation-level tags in Rust `SWAGGER_SPEC_JSON` so Swagger UI groups endpoints by domain.
- Keep existing route list and summaries intact; only improve documentation structure/readability.
- Add unit tests that fail when tag metadata is removed from the Swagger JSON.

**Non-goals:**
- No API behavior change.
- No endpoint additions/removals.
- No frontend auth/UI redesign.

**Impacted UCs:** UC-001, UC-002, UC-003, UC-004, UC-005, UC-006  
**Impacted BR/WF:** BR-007 / WF-001, WF-002, WF-003, WF-004  
**Dependencies:** TASK-026  
**Risks / Open Questions:** Swagger spec is a static JSON constant, so tags can drift if new routes are added without updating the constant.

## Estimation

**Level:** `LOW`  
**Justification:** Single backend file change plus small tests and docs updates; no runtime auth/data behavior changes.

## Speck Reference

`docs/specks/SDD-027-swagger-tags.md`

## Completion Notes

- Added OpenAPI tag groups (`Auth`, `Clusters`, `Servers`, `Alert Rules`, `Incidents`, `Notifications`, `Platform Admin`, `Prometheus`).
- Added operation-level `tags` for every existing documented path operation in Swagger JSON.
- Added unit tests validating top-level tags and per-operation tag presence.
