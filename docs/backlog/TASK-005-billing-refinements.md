# TASK-005 — Billing System Refinements

**Status:** `DONE`
**Created:** 2026-02-22
**Updated:** 2026-02-22

## Raw Request

> billing: platform admin should be able to navigate between clusters, servers in a sortable filterable paginatable table view; for each server platform admin should be able to add license (issue license to server), each license has start date and end date and level. free 30 days license is issued automatically by system on server adding. admin can also pause licene with comment. cluster owner shouls see history of issued licenses to the server.

## Refined Description

**Scope:**
- Rework admin billing UI from collapse-panel layout to proper sortable/filterable/paginatable nz-table
- Add "Issue License to Server" combined API endpoint (create + assign)
- Auto-create 30-day free license on server enrollment
- Cluster owner sees license history on server detail (already works)
- Pause with comment (already works)

**Non-goals:**
- Payment gateway
- Invoice generation

**Impacted UCs:** Admin License Management, Server Detail
**Impacted BR/WF:** License enforcement, server enrollment
**Dependencies:** TASK-004

## Estimation

**Level:** `LOW`
**Justification:** Mostly UI rework of existing admin component plus one new API endpoint and small enrollment change. All entities already exist.

## Speck Reference

`docs/specks/SDD-005-billing-refinements.md`
