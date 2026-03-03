# TASK-004 — License Billing System

**Status:** `DONE`
**Created:** 2026-02-22
**Updated:** 2026-02-22

## Raw Request

> for license management: for each cluster on the platform admin should be able to see the servers. admin cannot directly change license. admin can add license for XX months and select the first date of the license (default-next day). the active license (free 30 day setup period) is paused. If user have 2 licenses for server user can change which to use, the license update is done staring at 00:00 next day (UTC), for each server it should be visible in report for admin and user which license was in use at what day (correct billing system). If admin is pausing the licanse admin should add a description: What is the cause

## Refined Description

**Scope:** Rework the licensing system from a simple customer-level flag to a per-server, time-bounded license billing system with daily tracking.

**Current state:**
- `Customer` entity has `LicenseLevel` (enum: Level360/Level720/Total), `LicenseExpiresAt`, `PlatformPaused`
- License is per-customer (all servers under a customer share one license)
- 30-day grace period on new customers gives `Total` effective level
- Admin can directly change license level and pause the customer

**New requirements:**
1. **Admin sees servers per cluster** — admin cluster/server drill-down view
2. **Admin cannot directly change license level** — removed direct level assignment
3. **Admin creates licenses** — a License has: level, duration (months), start date (default: next day), linked to customer
4. **Grace period pauses** — when a paid license is created, the free 30-day setup period ends
5. **Multiple licenses per server** — user can assign licenses to servers; if server has 2+ licenses, user picks which is active
6. **Next-day UTC activation** — license changes take effect at 00:00 UTC the following day
7. **Daily license log** — for each server, track which license was in use each day (for billing reports)
8. **Pause reason** — when admin pauses a license, must provide a description

**Non-goals:**
- Payment gateway integration (Stripe, etc.)
- Invoice generation (future task)
- Usage metering beyond license assignment tracking

**Impacted UCs:** Admin License Management, Server Detail, Server List
**Impacted BR/WF:** License enforcement (VNC/Terminal checks), grace period logic
**Dependencies:** None
**Risks / Open Questions:**
- How does license expiration interact with the daily activation job?
- Should expired licenses auto-pause or just stop being selectable?

## Estimation

**Level:** `HIGH`
**Justification:** New domain entities (License, ServerLicenseAssignment, DailyLicenseLog), new background job for midnight UTC activation, changes to admin UI (cluster drill-down), user UI (license selection per server), billing report views. Touches backend entities, migrations, multiple controllers, and multiple frontend components.

## Sub-tasks

| Sub-task ID | Title | Estimation | Status | Depends On |
|---|---|---|---|---|
| TASK-004-A | Domain entities and migrations | LOW | DONE | — |
| TASK-004-B | Admin license management API | LOW | DONE | TASK-004-A |
| TASK-004-C | Server license assignment API (user) | LOW | DONE | TASK-004-A |
| TASK-004-D | Midnight UTC license activation job | LOW | DONE | TASK-004-A |
| TASK-004-E | Daily license log and billing report API | LOW | DONE | TASK-004-D |
| TASK-004-F | Update license enforcement (VNC/Terminal) | LOW | DONE | TASK-004-A |
| TASK-004-G | Admin frontend: cluster drill-down + license creation | LOW | DONE | TASK-004-B |
| TASK-004-H | User frontend: server license selection | LOW | DONE | TASK-004-C |
| TASK-004-I | Billing report frontend (admin + user views) | LOW | DONE | TASK-004-E |
| TASK-004-J | Pause with reason (admin) | LOW | DONE | TASK-004-A |

## Execution Order

1. TASK-004-A — Domain entities and migrations (foundation)
2. TASK-004-B — Admin license API (depends on A)
3. TASK-004-C — Server license assignment API (depends on A)
4. TASK-004-D — Midnight job (depends on A)
5. TASK-004-E — Daily log + report API (depends on D)
6. TASK-004-F — Update enforcement (depends on A)
7. TASK-004-G — Admin frontend (depends on B)
8. TASK-004-H — User frontend (depends on C)
9. TASK-004-I — Billing report frontend (depends on E)
10. TASK-004-J — Pause with reason (depends on A)

B, C, D, F, J can run in parallel after A. E depends on D. G/H/I depend on their respective APIs.

## Architecture

### New Entities

```
License
  Id: Guid
  CustomerId: Guid (FK → Customer)
  Level: LicenseLevel (Level360/Level720/Total)
  StartDate: DateOnly (when license becomes active)
  DurationMonths: int
  EndDate: DateOnly (computed: StartDate + DurationMonths)
  PausedAt: DateTime? (null = active)
  PauseReason: string? (required when paused)
  CreatedByUserId: Guid (admin who created it)
  CreatedAt: DateTime

ServerLicenseAssignment
  Id: Guid
  ServerId: Guid (FK → Server)
  LicenseId: Guid (FK → License)
  ActivatesAt: DateOnly (00:00 UTC on this date)
  DeactivatedAt: DateOnly? (null = currently assigned)
  IsPending: bool (true until midnight job activates it)

DailyLicenseLog
  Id: Guid
  ServerId: Guid (FK → Server)
  LicenseId: Guid? (FK → License, null = no license that day)
  Date: DateOnly
  Level: LicenseLevel (snapshot of license level at that time)
```

### Background Job (Midnight UTC)

Runs at 00:00 UTC daily:
1. Activate pending ServerLicenseAssignments where `ActivatesAt <= today`
2. Deactivate assignments where license has expired
3. Create DailyLicenseLog entry for every server with its active license
4. If a license's start date is today and customer is in grace period, update customer's grace period end

### License Enforcement Change

Current: `server.Cluster.Owner.Customer.EffectiveLicenseLevel`
New: Look up the active `ServerLicenseAssignment` for the server → `License.Level`
Fallback: If no active assignment, use customer's `EffectiveLicenseLevel` (preserves grace period behavior)

## Speck Reference

`docs/specks/SDD-004-license-billing-system.md` (created when implementation starts)
