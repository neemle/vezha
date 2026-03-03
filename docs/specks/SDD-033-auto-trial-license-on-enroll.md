# SDD-033 — Auto-issue 30-day Total trial license on server enrollment

**Impacted UCs:** Server enrollment (join_with_otp)
**Impacted BR/WF:** New BR: automatic trial license on enrollment

## Scope / Non-goals

**Scope:** After `create_server_record` in enrollment, create a Total license for 30 days and assign it to the new server.

**Non-goals:** UI changes, modifying manual license issuance.

## Acceptance Criteria

- AC-1: After OTP enrollment, a license with level "Total", start_date = today, end_date = today + 30 days is created
- AC-2: The license is assigned to the newly created server via server_license_assignments
- AC-3: customer_id and created_by_user_id are set to the cluster owner

## Security Acceptance Criteria (mandatory)

- SEC-1: Trial license cannot be re-issued by replaying enrollment (OTP is consumed)

## Failure Modes / Error Mapping

- License creation failure logs warning but does not block enrollment (best-effort)

## Test Matrix (mandatory)

| AC    | Unit | Integration | Curl Dev | Base UI | UI | Curl Prod API | Prod Fullstack |
|-------|------|-------------|----------|---------|----|---------------|----------------|
| AC-1  | n/a  | n/a         | n/a      | n/a     | n/a| n/a           | n/a            |
