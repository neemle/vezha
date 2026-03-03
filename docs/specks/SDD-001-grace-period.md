# SDD-001 — 30-Day Grace Period for New Customers

**Impacted UCs:** License-gated feature access (terminal, VNC, process metrics, agent ingest level)
**Impacted BR/WF:** License level gating

## Scope / Non-goals

**Scope:** Add `EffectiveLicenseLevel` computed property on `Customer`. Replace license checks in terminal, VNC, Prometheus, and agent control. Expose in platform admin DTO.

**Non-goals:** No UI changes. No migration. No purchase flow changes.

## Acceptance Criteria

- AC-1: `Customer.EffectiveLicenseLevel` returns `Total` when `CreatedAt` is within 30 days of `DateTime.UtcNow`
- AC-2: `Customer.EffectiveLicenseLevel` returns stored `LicenseLevel` when `CreatedAt` is older than 30 days
- AC-3: Terminal controller uses `EffectiveLicenseLevel` for license gating
- AC-4: VNC controller uses `EffectiveLicenseLevel` for license gating
- AC-5: Prometheus controller uses `EffectiveLicenseLevel` for process metrics gating
- AC-6: Agent control service uses `EffectiveLicenseLevel` for license level switch
- AC-7: Platform admin `CustomerResponse` includes `IsInGracePeriod` and `EffectiveLicenseLevel`

## Security Acceptance Criteria (mandatory)

- SEC-1: Grace period cannot be exploited by manipulating `CreatedAt` (field is set server-side, not user-controllable)
- SEC-2: No privilege escalation — grace period only affects new customers, existing behavior preserved after 30 days

## Failure Modes / Error Mapping

No new failure modes. Existing 403 responses for license-gated features remain unchanged.

## Test Matrix (mandatory)

| AC    | Unit |
|-------|------|
| AC-1  | yes  |
| AC-2  | yes  |
| AC-3  | yes  |
| AC-4  | yes  |
| AC-5  | yes  |
| AC-6  | yes  |
| AC-7  | yes  |
| SEC-1 | yes  |
| SEC-2 | yes  |
