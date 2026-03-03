# TASK-003 — Bugs and Telegram Improvements

**Status:** `DONE`
**Created:** 2026-02-22
**Updated:** 2026-02-22

## Raw Request

> bug owner cannot change list of Live View Charts; bug: live view does not work (shows nothig); bug vnc video is distored (on desctop see last screenshot of macbook); ssh tunneling works OK; UI issue: when user links telegram the text to past (/link ....) should disappear online when user connects telegram. user can connect mant telegram accounts. user should see all connected tg accounts and be able to create display alias for them and unlink from the ui (improvement of telegram connection)

> i think you can also add breadcrumps for user

## Refined Description

**Scope:** Fix 3 bugs (Live View charts, Live View data, VNC distortion), improve Telegram workflow (auto-dismiss token, multiple accounts, aliases, unlink), add breadcrumb navigation.

**Non-goals:** SSH tunneling (confirmed working), complete Telegram bot rewrite.

**Impacted UCs:** Live View, VNC, Notifications/Telegram, Navigation

**Dependencies:** None

**Risks / Open Questions:** None — all root causes identified.

### Root Cause Analysis

1. **Owner cannot change Live View charts:** Backend `ValidChartIds` (ClustersController.cs:18-21) is missing `mem_pct` and `fs_pct` that exist in frontend `CHART_GROUPS`. When user selects these, save returns 400 "Invalid chart ids."

2. **Live View shows nothing:** `chartsReady` flag (live-view.component.ts:143) blocks telemetry processing. `initCharts()` is called via `setTimeout(0)` after setting `activeGroups`, but in zoneless Angular, DOM update may not have completed yet, leaving `chartCanvases()` empty and `chartsReady=false` permanently.

3. **VNC video distorted:** Frontend canvas CSS uses `width: 100%` with `max-height` constraint, which stretches the canvas without preserving aspect ratio. Canvas internal dimensions match the frame (e.g. 2880x1800 on Retina), but CSS display squishes it.

4. **Telegram token persists:** After generating a link token, the card only dismisses on manual click. No polling to detect when the bot has processed the `/link` command.

5. **Only one Telegram account:** `TelegramLinkHandler` (line 51-52) finds existing Telegram channel by UserId and overwrites its config. Should create new channel each time.

6. **No display alias / unlink:** `NotificationChannel` entity has no `DisplayName` field. No update endpoint. Frontend shows raw configJson. Delete button exists but labeled "Delete" not "Unlink."

7. **No breadcrumbs:** Layout has no breadcrumb component. Routes have no data/title properties.

## Estimation

**Level:** `HIGH`
**Justification:** 7 distinct issues across backend (C#), frontend (Angular), and agent (Rust). Multiple files impacted per issue. Requires decomposition.

## Sub-tasks

| Sub-task ID | Title | Estimation | Status | Depends On |
|---|---|---|---|---|
| TASK-003-A | Fix ValidChartIds missing mem_pct and fs_pct | VERY LOW | DONE | — |
| TASK-003-B | Fix Live View chartsReady timing | LOW | DONE | — |
| TASK-003-C | Fix VNC canvas aspect ratio | LOW | DONE | — |
| TASK-003-D | Telegram token auto-dismiss on link | LOW | DONE | — |
| TASK-003-E | Support multiple Telegram accounts | LOW | DONE | — |
| TASK-003-F | Telegram display alias and unlink UI | LOW | DONE | TASK-003-E |
| TASK-003-G | Add breadcrumbs navigation | LOW | DONE | — |

## Execution Order

1. TASK-003-A (no dependencies, VERY LOW)
2. TASK-003-B (no dependencies)
3. TASK-003-C (no dependencies)
4. TASK-003-D (no dependencies)
5. TASK-003-E (no dependencies)
6. TASK-003-F (depends on TASK-003-E)
7. TASK-003-G (no dependencies)

A, B, C, D, E can run in parallel. F depends on E. G is independent.
