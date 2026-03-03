# SDD-021 — Restore Rust gRPC compatibility for agent enrollment/stream

**Impacted UCs:** Code-derived agent join/reconnect/mint-cert and ingress stream handshake  
**Impacted BR/WF:** Agent protocol compatibility in `enrollment` and `ingress` modes

## Scope / Non-goals

**Scope:**
- Add Rust gRPC servers for:
  - `vezha.v1.Enrollment` (`JoinWithOtp`, `ReconnectWithOtp`, `MintCert`)
  - `vezha.v1.AgentControl` (`AgentStream` welcome handshake)
- Wire Rust mode host so `MODE=enrollment` and `MODE=ingress` run gRPC servers instead of placeholder HTTP-only aux mode.
- Keep OTP checks backed by current business DB schema.

**Non-goals:**
- No full reimplementation of all historical ingress command/control subflows.
- No changes to business-api REST routes.

## Acceptance Criteria

- AC-1: Agent enrollment RPCs no longer fail at transport level in `MODE=enrollment`.
- AC-2: Agent stream RPC no longer fails at transport level in `MODE=ingress`, and first server message is `Welcome`.
- AC-3: OTP validation is enforced for join/reconnect based on current business DB records.
- AC-4: Existing API curl suites remain green.

## Security Acceptance Criteria (mandatory)

- SEC-1: Invalid/expired/missing OTPs are rejected without creating/reconnecting server sessions.
- SEC-2: Bootstrap token must be validated before minting credentials.
- SEC-3: Stream admission rejects unknown server IDs with explicit rejected welcome.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Invalid/expired OTP | gRPC `NotFound` |
| Invalid cluster/server id in request | gRPC `InvalidArgument` |
| Invalid bootstrap token | gRPC `Unauthenticated` |
| Unknown server in stream hello | `Welcome` with `ADMISSION_STATUS_REJECTED` |
| DB query failure | gRPC `Internal` |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit | Integration | Curl Dev | Curl Prod |
|---|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| AC-2 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| AC-3 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| AC-4 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| SEC-1 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| SEC-2 | ✅ | ✅ | ⬜ | ✅ | ✅ |
| SEC-3 | ✅ | ✅ | ⬜ | ✅ | ✅ |
