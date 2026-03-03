# TASK-021 — Restore agent gRPC connectivity after Rust backend migration

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> after migration from .net to rust agent cannot connect

## Refined Description

**Scope:**
- Restore agent compatibility with backend `enrollment` and `ingress` service modes by implementing required gRPC services in Rust mode host.
- Ensure agent join/reconnect/mint-cert and runtime stream handshake can complete without transport-level failures.
- Preserve current business-api HTTP contracts.

**Non-goals:**
- No UI changes.
- No full feature parity for all historical ingress command relay flows in this slice.

**Impacted UCs:** Code-derived agent enrollment and persistent stream workflows.  
**Impacted BR/WF:** Mode-specific protocol compatibility (`MODE=enrollment`, `MODE=ingress`) and agent admission/handshake workflow.  
**Dependencies:** TASK-020  
**Risks / Open Questions:** Need to keep implementation minimal but protocol-compatible to unblock agent connectivity quickly.

## Estimation

**Level:** `LOW`  
**Justification:** Focused backend runtime fix scoped to protocol endpoints and handshake path.

## Speck Reference

`docs/specks/SDD-021-rust-agent-grpc-connectivity-regression.md`

## Completion Notes

- Rust `enrollment` and `ingress` modes now run tonic gRPC servers and no longer start in HTTP aux placeholder mode.
- Protobuf generation/build now works in local and Docker builds (`prost` dependency added; `proto/` copied in Dockerfiles).
- Enrollment server insert logic now supports both minimal Rust schema and legacy expanded `servers` schema.
- Verified with real agent commands:
  - `vezha-agent join` succeeds with OTP and cert mint.
  - `vezha-agent run` receives `Welcome` and reaches connected stream state.
- Verified API stability with curl suites:
  - Dev stack curl tests: 159 passed.
  - Production image curl tests (`docker-compose.prod.yml`): 159 passed.
