# TASK-009 — Server Actions Popup Menu with License Gating

**Status:** `DONE`
**Created:** 2026-02-22
**Updated:** 2026-02-22

## Raw Request

> server actions make a popup menu (too many options), if option requires higher license the icon should be with warning sign and on click open popup that tells that another license is required for that feature

## Refined Description

**Scope:**
- Replace the inline action buttons in the server list table with a single "more" dropdown menu
- License-gated features (Processes, Terminal, Remote Desktop requiring 720+) show a warning icon when the server's effective license level is below 720
- Clicking a license-gated item without sufficient license opens a modal explaining the license requirement
- Add `effectiveLicenseLevel` to the server API response so the frontend can determine license gating
- Apply same treatment to server detail page header actions

**Non-goals:**
- Changing the license level determination logic itself
- Adding new license tiers or features
- Modifying the dropdown on mobile/responsive (follow existing patterns)

**Impacted UCs:** Server list, server detail views
**Impacted BR/WF:** License gating (720+ for process monitoring, terminal, VNC)
**Dependencies:** TASK-008 (720-level features exist)
**Risks / Open Questions:** None

## Estimation

**Level:** `LOW`
**Justification:** Touches 4-5 files (1 backend DTO + controller, 2-3 frontend components), well-scoped UI change with clear acceptance criteria. Backend change is a simple field addition to an existing DTO.

## Speck Reference

`docs/specks/SDD-009-server-actions-popup-menu.md`
