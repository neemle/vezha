# TASK-012 — Database Migrator CLI Tool

**Status:** `DONE`
**Created:** 2026-02-23
**Updated:** 2026-02-23

## Raw Request

> Implement a dedicated CLI tool (Vezha.DbMigrator) for database migrations. Only business-api calls InitializeDatabasesAsync() (which runs MigrateAsync()). Other services crash if schema is out of date. A dedicated migration CLI gives explicit control over when and how schema changes are applied. Commands: migrate up/down/list, seed, init-metrics. Runs as a Docker service with profiles: [tools].

## Refined Description

**Scope:** New console app `src/Vezha.DbMigrator/` that provides explicit database migration control via CLI commands. Registers `BusinessDbContext` directly (no `AddVezhaInfrastructure()` to avoid Redis/NATS/S3/GeoIP deps). Reads connection strings from env vars. Added to docker-compose with `profiles: [tools]`. Auto-migration removed from `BusinessApi/Program.cs`.

**Non-goals:** No AOT publishing (EF Core migration runner incompatible). No rollback automation beyond the `migrate down` command.

**Impacted UCs:** None directly (infrastructure tooling)
**Impacted BR/WF:** WF-001 (database initialization workflow changes from automatic to explicit)
**Dependencies:** None
**Risks / Open Questions:** None — straightforward infrastructure change.

## Estimation

**Level:** `LOW`
**Justification:** Console app with well-defined commands, duplicates existing seed logic, references existing infrastructure. Touches 4 existing files with minimal changes.

## Speck Reference

`docs/specks/SDD-012-db-migrator-cli.md`
