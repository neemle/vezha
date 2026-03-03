# TASK-014 — Docker/Container Monitoring & Management

**Status:** `DONE`
**Created:** 2026-02-23
**Updated:** 2026-02-23

## Raw Request

> Users with Total licenses need full Docker/Podman container visibility and control. The agent already collects basic Docker container metrics via socket API (`agent/src/process/docker.rs`), returning `ProcessGroupSample` with `group_kind=Docker`. This plan extends that to provide rich container info, lifecycle management, log viewing, interactive exec sessions, image cleanup, and proper separation of containerized processes from the host process list. Cross-platform: Linux/macOS/Windows.

## Refined Description

**Scope:**
- Proto: Add ContainerState, ContainerPort, ContainerInfo messages; extend TelemetrySample; add 7 new CommandType values
- Agent (Rust): Extend docker.rs with rich container info collection, socket API actions (start/stop/restart/logs/prune), Podman support, docker exec via PTY, cgroup-based process filtering on Linux
- Backend (C#): DockerController (CRUD + command-and-wait), DockerExecController (WebSocket relay), LiveTelemetry containers support, 7 new AuditAction values
- Frontend (Angular): Container model, list (grouped by stack), logs drawer, exec terminal, routes, server detail button
- Tests: DockerControllerTests, DockerExecControllerTests, EnumTests updates

**Non-goals:**
- Integration/curl/UI tests (out of scope for this task)
- Docker Compose stack management (start/stop whole stacks)
- Container creation/deletion
- Volume management
- Network management

**Impacted UCs:** New UC required for Docker container monitoring
**Impacted BR/WF:** New BR for Total license gating
**Dependencies:** TASK-013 (services monitoring pattern, IN PROGRESS)
**Risks / Open Questions:** None

## Estimation

**Level:** `MEDIUM`
**Justification:** Multi-file change across all layers (proto, agent, backend, frontend, tests). Follows established patterns from TASK-013 services monitoring. Well-scoped with clear acceptance criteria.

## Speck Reference

`docs/specks/SDD-014-docker-container-monitoring.md`
