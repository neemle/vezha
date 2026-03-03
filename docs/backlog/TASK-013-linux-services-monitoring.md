# TASK-013 — Linux Services Monitoring & Control

**Status:** `DONE`
**Created:** 2026-02-23
**Updated:** 2026-02-23

## Raw Request

> Users with Level 720+ licenses need to view and manage Linux services (init.d / systemd daemons) on monitored servers. The agent should report services as part of telemetry, and users should be able to start/stop/restart services from the web UI. The agent's own service must not be stoppable from the UI (self-protection).

## Refined Description

**Scope:**
- Proto: Add ServiceInfo message, services field to TelemetrySample, new command types
- Backend: CommandResult delivery infrastructure (ICommandResultStore + Redis), ServiceController, LiveTelemetry services streaming
- Frontend: Service list component with SSE, start/stop/restart actions, self-protection
- Tests: Unit tests for all new backend code

**Non-goals:**
- Agent-side implementation (agent already sends telemetry; this is server+UI only)
- Integration/curl/UI Playwright tests (separate task)

**Impacted UCs:** New UC required for service management
**Impacted BR/WF:** New BR for self-protection (cannot stop agent service)
**Dependencies:** None
**Risks / Open Questions:** None

## Estimation

**Level:** `MEDIUM`
**Justification:** Multi-file change across proto, backend, and frontend. New infrastructure (CommandResultStore). Touches ~16 files. Predictable patterns exist in codebase.

## Speck Reference

`docs/specks/SDD-013-linux-services-monitoring.md`
