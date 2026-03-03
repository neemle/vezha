# TASK-035-A — Backend Admin Servers Enriched List Endpoint

**Status:** `IN PROGRESS`
**Created:** 2026-02-26
**Updated:** 2026-02-26

## Raw Request

> (Inherited from TASK-035) Admin server table endpoint with sort by customer/cluster, columns for alias, status, active license, license days remaining, SSH/VNC flags, IP stick mode.

## Refined Description

**Scope:**
- Add `ip_stick_mode BOOLEAN NOT NULL DEFAULT TRUE` column to servers table
- Add `ip_stick_mode` field to `Server` struct and `server_from_row`
- New `GET /api/platform-admin/servers` endpoint with optional `ownerId` and `clusterId` query params
- Response struct `AdminServerRow` with: id, name, alias, hostname, os, clusterId, clusterName, ownerId, ownerEmail, platformPaused, ipStickMode, activeLicenseLevel, activeLicenseId, licenseDaysRemaining, activeSshSession, activeVncSession, createdAt
- DB query joins clusters, users, license assignments; computes days remaining
- In-memory fallback with equivalent logic

**Non-goals:** Frontend, block/unblock actions, IP enforcement logic

**Impacted UCs:** UC-005
**Impacted BR/WF:** BR-002
**Dependencies:** None

## Estimation

**Level:** `LOW`
**Justification:** Single new endpoint, one new DB column, follows existing admin list patterns (TASK-034). Touches 1 backend file.

## Speck Reference

`docs/specks/SDD-035-admin-servers-table.md`
