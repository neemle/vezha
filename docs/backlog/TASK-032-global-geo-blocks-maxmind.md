# TASK-032 — Global Geo-Blocks with MaxMind GeoLite2 + Continent/Country Checkboxes

**Status:** `IN PROGRESS`
**Created:** 2026-02-26
**Updated:** 2026-02-26

## Raw Request

> Implement global geo-blocks: platform admins can block continents/countries via checkboxes with two blocking modes ("ingress" for agent data only, "total" for all access). Bundle free MaxMind GeoLite2-Country database. Rewrite the geo-blocks admin page to show a flat continent/country table with Ingress and Total checkbox columns.

## Refined Description

**Scope:**
- Add `global_geo_blocks` DB table alongside existing per-user `geo_blocks`
- Bundle MaxMind GeoLite2-Country `.mmdb` file
- Add `maxminddb` crate to Rust backend for IP-to-country lookup
- Load MaxMind reader into AppState at startup
- New admin API endpoints for CRUD on global geo-blocks
- Rewrite frontend geo-blocks page with continent/country checkbox table
- Static country data file with ISO 3166-1 alpha-2 codes and MaxMind continent codes

**Non-goals:**
- Actual geo-block enforcement at ingress/auth middleware (deferred)
- Per-user geo-blocks removal (existing feature stays)
- GeoIP database auto-update mechanism

**Impacted UCs:** New UC required for global geo-block management
**Impacted BR/WF:** New BR for geo-block enforcement modes (Ingress vs Total)
**Dependencies:** None
**Risks / Open Questions:** None

## Estimation

**Level:** `LOW`
**Justification:** Well-scoped CRUD feature touching backend (table + 3 endpoints + MaxMind reader), frontend (component rewrite + static data + service methods), and infra (Dockerfile + env). All changes follow existing patterns.

## Speck Reference

`docs/specks/SDD-032-global-geo-blocks-maxmind.md`
