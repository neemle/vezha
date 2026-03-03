# TASK-001 — 30-Day Grace Period for New Customers

**Status:** `DONE`
**Created:** 2026-02-21
**Updated:** 2026-02-21

## Raw Request

> New customers register with Level360 (basic). Terminal, VNC, and process metrics require Level720+. New users can't try premium features. Adding a 30-day grace period where all new customers get Total (full) license automatically, falling back to their actual level after.

## Refined Description

**Scope:** Add a computed `EffectiveLicenseLevel` property on `Customer` entity that returns `LicenseLevel.Total` during the first 30 days after `CreatedAt`, otherwise returns the stored `LicenseLevel`. Replace all 4 license-gating sites (terminal, VNC, Prometheus process metrics, agent control license switch) to use `EffectiveLicenseLevel`. Expose grace period info in platform admin API.

**Non-goals:** No UI changes. No migration. No changes to license assignment or purchase flow.

**Impacted UCs:** License-gated feature access (terminal, VNC, process metrics, agent ingest level).

**Impacted BR/WF:** License level gating logic.

**Dependencies:** None.

**Risks / Open Questions:** None — purely additive computed property, no schema migration needed.

## Estimation

**Level:** `LOW`
**Justification:** Adds a computed property to one entity, changes 4 call sites from `.LicenseLevel` to `.EffectiveLicenseLevel`, updates one DTO + one controller mapping, and adds unit tests. Touches ~8 files, all well-scoped.

## Speck Reference

`docs/specks/SDD-001-grace-period.md`
