# TASK-018 — Production optimized scratch image and prod compose

**Status:** `DONE`  
**Created:** 2026-02-24  
**Updated:** 2026-02-24

## Raw Request

> i want you to create a sh file that creates a production image (image that serves angular code itself, has musl aot built size optimized binary based on scratch image). i also need a docker-compose.prod.yml that will use this optimized image. also last curl tests should be executed against that image.

## Refined Description

**Scope:**
- Add a production Docker image build flow that:
  - builds Angular frontend artifacts
  - builds a musl self-contained size-optimized backend binary (single-file + ReadyToRun)
  - packages runtime in a `scratch` image
  - serves Angular static assets from the backend process itself
- Add a `docker-compose.prod.yml` that uses this optimized image for runtime modes.
- Run existing curl tests against the production stack using the optimized image.

**Non-goals:**
- No API contract changes.
- No UI feature changes.
- No test contract rewrites.

**Impacted UCs:** Code-derived API and frontend delivery flows in `MODE=business-api` plus worker/grpc startup flows.
**Impacted BR/WF:** Code-derived startup routing and runtime packaging behavior.
**Dependencies:** TASK-017 (single executable with MODE routing).
**Risks / Open Questions:** NativeAOT compatibility with MVC metadata is currently not stable in this codebase; ReadyToRun is used to keep production runtime functional.

## Estimation

**Level:** `LOW`  
**Justification:** Packaging/infrastructure-focused change with constrained code touchpoints and direct verification via existing build + curl test suites.

## Speck Reference

`docs/specks/SDD-018-prod-aot-scratch-image-compose.md`
