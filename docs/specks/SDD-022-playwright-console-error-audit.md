# SDD-022 — Playwright console error audit for frontend runtime

**Impacted UCs:** Code-derived login and post-login navigation flows  
**Impacted BR/WF:** UI runtime stability (no unhandled browser-side errors during normal flows)

## Scope / Non-goals

**Scope:**
- Run Playwright against the running app and capture browser `console.error` output plus uncaught page exceptions.
- Cover at least login page and one authenticated route.
- Report exact errors with URL/source context.

**Non-goals:**
- Broad refactors unrelated to concrete reproduced console errors.

## Acceptance Criteria

- AC-1: Playwright run captures all `console.error` and `pageerror` events for audited routes.
- AC-2: Findings are reported with reproducible route/step context.
- AC-3: If a deterministic application bug is fixed, rerun shows no recurrence for that route.

## Security Acceptance Criteria (mandatory)

- SEC-1: No sensitive tokens/passwords are printed in audit output.
- SEC-2: Auth flow used for audit does not bypass guards or modify authorization behavior.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Route fails to load | Record navigation failure with route and status |
| JS exception thrown | Capture as `pageerror` with message and stack |
| Console error emitted | Capture as `console.error` with text and route |

## Test Matrix (mandatory)

| AC/SEC | Playwright Audit |
|---|---|
| AC-1 | ✅ |
| AC-2 | ✅ |
| AC-3 | ✅ |
| SEC-1 | ✅ |
| SEC-2 | ✅ |
