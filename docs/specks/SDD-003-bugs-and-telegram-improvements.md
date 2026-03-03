# SDD-003 — Bugs and Telegram Improvements

**Impacted UCs:** Live View, VNC, Notifications/Telegram, Navigation
**Impacted BR/WF:** Chart validation, Telegram linking, Navigation breadcrumbs

## Scope / Non-goals

**Scope:**
- Fix backend ValidChartIds to include mem_pct and fs_pct
- Fix Live View chartsReady timing issue with zoneless Angular
- Fix VNC canvas CSS to preserve aspect ratio
- Add Telegram token auto-dismiss polling
- Support multiple Telegram accounts (always create new channel on link)
- Add display alias field to NotificationChannel + update endpoint + frontend UI
- Add breadcrumb navigation to all routes

**Non-goals:**
- SSH tunneling (confirmed working)
- Telegram bot rewrite
- Playwright/E2E tests (infrastructure not available)

## Acceptance Criteria

- AC-1: Saving chart selection with mem_pct or fs_pct succeeds (no 400 error)
- AC-2: Live View displays telemetry data when SSE connected
- AC-3: VNC canvas maintains aspect ratio regardless of container size
- AC-4: Telegram token card auto-dismisses when bot processes /link command
- AC-5: Multiple Telegram accounts can be linked to same user
- AC-6: Users can set display alias for Telegram channels
- AC-7: Telegram channels show "Unlink" instead of "Delete"
- AC-8: All pages show breadcrumb navigation (Home > Parent > Current)

## Security Acceptance Criteria

- SEC-1: Display name update endpoint validates ownership (NotFound for wrong user)
- SEC-2: No XSS via display name (stored in DB, rendered with Angular text interpolation)

## Failure Modes / Error Mapping

- Invalid chart IDs → 400 with error message
- Display name update for non-owned channel → 404
- Polling failures → silently ignored (non-critical)

## Test Matrix

| AC | Unit | Integration |
|----|------|-------------|
| AC-1 | Existing ClustersController tests | N/A |
| AC-2 | LiveView component effect test | N/A |
| AC-3 | VNC component CSS review | N/A |
| AC-4 | ChannelList polling test | N/A |
| AC-5 | TelegramLinkHandler creates second channel | N/A |
| AC-6 | NotificationsController UpdateDisplayName tests | N/A |
| AC-7 | ChannelList editAlias test | N/A |
| AC-8 | Breadcrumb component tests (6 tests) | N/A |
| SEC-1 | UpdateDisplayName_NotFound_WhenWrongUser | N/A |

## Changes Made

### Backend
- `ClustersController.cs:18-21`: Added `mem_pct`, `fs_pct` to ValidChartIds
- `NotificationChannel.cs`: Added `DisplayName` property
- `BusinessDbContext.cs`: Added DisplayName column mapping
- `NotificationDtos.cs`: Added DisplayName to response, new UpdateChannelDisplayNameRequest
- `NotificationsController.cs`: Added UpdateDisplayName endpoint, updated response constructors
- `TelegramLinkHandler.cs`: Always create new channel (removed find-and-update logic)
- New migration: `20240104000000_AddChannelDisplayName.cs`

### Frontend
- `live-view.component.ts`: Added effect() watching chartCanvases, fixed chartsReady condition
- `vnc.component.ts`: Changed CSS from `width: 100%` to `max-width: 100%`
- `channel-list.component.ts`: Added OnDestroy, link polling, editAlias, display name UI
- `notification.model.ts`: Added displayName field
- `notification.service.ts`: Added updateDisplayName method
- `app.routes.ts`: Added data.breadcrumb and data.parent to all routes
- New: `breadcrumb.component.ts` and `breadcrumb.component.spec.ts`
- `layout.component.ts`: Added BreadcrumbComponent to imports and template
