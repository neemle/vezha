# TASK-020-E — Remove .NET backend runtime path

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> create a task (if not done) to finish migration and follow it

## Refined Description

**Scope:**
- Remove obsolete .NET backend runtime/service project path and references from solution/build/runtime docs.
- Keep any non-backend tooling that is still required outside migration scope.

**Non-goals:**
- No behavior changes to Rust backend APIs.

**Impacted UCs:** Code-derived backend startup/build workflow.  
**Impacted BR/WF:** Single-runtime backend invariant after migration.
**Dependencies:** TASK-020-D

## Estimation

**Level:** `LOW`  
**Justification:** Controlled cleanup and wiring updates after runtime parity is reached.

## Speck Reference

`docs/specks/SDD-020-E-remove-dotnet-backend-path.md`

## Completion Notes

- Cleared `.NET` backend project references from `Vezha.slnx` (solution now carries no active backend projects).
- Switched `Dockerfile.tests` from .NET solution test execution to Rust backend test execution (`cargo test`).
- Updated `README.md` to describe Rust backend runtime as the active mode-host implementation.
- Removed active `.NET` build/test command references from primary runtime/build documentation sections.
- Confirmed compose runtime path remains Rust image-based for both dev and production compose files.
