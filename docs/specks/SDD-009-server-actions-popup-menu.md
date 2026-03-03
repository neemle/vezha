# SDD-009 — Server Actions Popup Menu with License Gating

**Impacted UCs:** Server list, server detail
**Impacted BR/WF:** BR-license-720 (720+ required for processes, terminal, VNC)

## Scope / Non-goals

**Scope:** Replace inline server action buttons with dropdown menu; add license level to API response; gate 720+ features with warning icon and modal.

**Non-goals:** Changing license logic; new license tiers; mobile-specific dropdown styling.

## Acceptance Criteria

- AC-1: Server list actions column shows a single dropdown trigger button instead of 7 inline buttons
- AC-2: Dropdown menu lists all actions: Pause/Unpause, Live View, Processes, Terminal, Remote Desktop, Reconnect OTP, Delete
- AC-3: Actions requiring 720+ license (Processes, Terminal, Remote Desktop) show a warning icon when server license < 720
- AC-4: Clicking a license-gated action when license < 720 shows a modal explaining the requirement instead of navigating
- AC-5: Server API response includes `effectiveLicenseLevel` field
- AC-6: Server detail page header actions use same license gating pattern

## Security Acceptance Criteria (mandatory)

- SEC-1: License level is determined server-side; frontend only displays based on API response (no client-side bypass possible)
- SEC-2: Actual feature endpoints (SSE, terminal, VNC) still enforce license server-side regardless of frontend display

## Failure Modes / Error Mapping

- License < 720 + click gated action → modal with upgrade message (frontend only, no API call)
- API fails to determine license → defaults to customer level (existing fallback)

## Test Matrix (mandatory)

| AC    | Unit | Integration | Curl Dev | Base UI | UI | Curl Prod API | Prod Fullstack |
|-------|------|-------------|----------|---------|----|---------------|----------------|
| AC-1  | -    | -           | -        | -       | -  | -             | -              |
| AC-5  | -    | -           | -        | -       | -  | -             | -              |
