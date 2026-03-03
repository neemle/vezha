# TASK-033 — Auto-issue 30-day Total trial license on server enrollment

**Status:** `IN PROGRESS`
**Created:** 2026-02-26
**Updated:** 2026-02-26

## Raw Request

> Every new server should get a free N=30 days total license (for setup purposes).

## Refined Description

**Scope:**
- After a server joins a cluster via OTP enrollment, automatically create a 30-day Total license and assign it to the server
- The license is owned by the cluster owner (customer_id = cluster.owner_id)
- created_by_user_id also set to cluster owner (system-issued)

**Non-goals:**
- Changing the manual license issuance flow
- UI changes (license will appear in existing license views)

**Impacted UCs:** Enrollment UC (server join)
**Impacted BR/WF:** New BR: every enrolled server gets a 30-day Total trial license
**Dependencies:** None
**Risks / Open Questions:** None

## Estimation

**Level:** `VERY LOW`
**Justification:** Single function addition in grpc_modes.rs, called from existing enrollment handler. Follows existing license creation pattern from issue_license_to_server.

## Speck Reference

`docs/specks/SDD-033-auto-trial-license-on-enroll.md`
