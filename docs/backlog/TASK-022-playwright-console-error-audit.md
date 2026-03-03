# TASK-022 — Playwright browser console error audit

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> many errors in js console. check with playwrite

## Refined Description

**Scope:**
- Reproduce frontend browser-console errors using Playwright against the currently running stack.
- Capture and report `console.error` and unhandled page exceptions with route context.
- If errors are deterministic and low-risk to fix, patch and re-check.

**Non-goals:**
- No broad UI redesign/refactor in this task.
- No backend feature changes beyond what is required to load pages for the audit.

**Impacted UCs:** Code-derived UI auth/navigation flows (`/auth/login`, `/dashboard`, `/clusters`).  
**Impacted BR/WF:** Frontend runtime stability and error-free route rendering during normal user flows.  
**Dependencies:** TASK-020, TASK-021  
**Risks / Open Questions:** Console noise from browser extensions or third-party assets must be filtered from app-owned errors.

## Estimation

**Level:** `LOW`  
**Justification:** Focused diagnosis task with a narrow runtime surface and Playwright-based reproduction.

## Speck Reference

`docs/specks/SDD-022-playwright-console-error-audit.md`

## Completion Notes

- Playwright console audit executed against `http://localhost:5100` (Chromium) for:
  - user flow: `/auth/login` -> `/dashboard` -> `/clusters` -> `/alert-rules` -> `/notifications`
  - admin flow: `/auth/login` -> `/admin/dashboard` -> `/admin/clusters` -> `/admin/geo-blocks`
- Findings from this audit were split:
  - Backend compatibility gaps (admin 404 endpoints and websocket auth contract mismatch) were implemented in TASK-023.
  - Frontend icon runtime errors (`<svg> tag not found`) were identified but left unchanged per later user instruction to avoid frontend modifications.
