# SDD-020-E — Remove obsolete .NET backend runtime/build path

**Impacted UCs:** Code-derived backend build/test/startup workflows  
**Impacted BR/WF:** Single-runtime backend invariant (Rust backend executable as active path)

## Scope / Non-goals

**Scope:**
- Remove active .NET backend runtime/build references from primary build/test entrypoints.
- Update docs to describe Rust backend runtime as authoritative implementation.
- Keep legacy .NET source/tests in-tree for historical reference only (not active runtime path).

**Non-goals:**
- No deletion of all historical .NET source files in this slice.
- No API contract behavior changes.

## Acceptance Criteria

- AC-1: Test runner image no longer relies on `dotnet`/`Vezha.slnx` backend build path.
- AC-2: Runtime/build documentation no longer describes ASP.NET/.NET as active backend runtime.
- AC-3: Main compose/runtime paths keep using Rust backend executable with `MODE` selection.

## Security Acceptance Criteria (mandatory)

- SEC-1: Cleanup does not remove existing runtime health checks or non-root runtime hardening.
- SEC-2: No downgrade of dependency/runtime pinning posture in Dockerfiles.
- SEC-3: Cleanup does not widen exposed network surface in compose files.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Legacy .NET command run from updated docs | user-visible mismatch avoided by doc cleanup |
| Rust test image build fails | test stage fails fast |
| Compose runtime wiring drift | detected by curl gate failures |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit | Integration | Curl Dev | Curl Prod |
|---|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| AC-2 | ✅ | ⬜ | ⬜ | ✅ | ✅ |
| AC-3 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| SEC-1 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| SEC-2 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| SEC-3 | ✅ | ✅ | ⬜ | ✅ | ✅ |
