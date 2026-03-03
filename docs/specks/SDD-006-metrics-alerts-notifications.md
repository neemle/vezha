# SDD-006 — Virtual Metrics, Alert Editing, Notification Email Config

**Impacted UCs:** Live-view charts, alert rule CRUD, notification delivery
**Impacted BR/WF:** Alert evaluation metric matching, notification email resolution

## Scope / Non-goals

**Scope:**
- Add calculated metrics to agent: `cpu.iowait_pct`, `mem.free_mib`, `mem.free_pct`, `fs.free_pct`
- Add these virtual metrics to frontend alert-rule metric picker
- Add edit functionality to alert-rule-list component (pre-fill form, call PUT)
- Use configured email from `NotificationChannel.ConfigJson` when available for Email channels

**Non-goals:**
- No changes to Telegram notification flow
- No new agent metric collectors
- No backend alert-rule API changes (PUT already exists)

## Acceptance Criteria

- AC-1: Agent emits `cpu.iowait_pct` (average iowait across all cores)
- AC-2: Agent emits `mem.free_mib` (total - used) and `mem.free_pct` ((total - used) / total * 100)
- AC-3: Agent emits `fs.free_pct` per mount (free / total * 100)
- AC-4: Frontend alert-rule metric picker includes all virtual metrics
- AC-5: Alert rules can be edited via UI (Edit button, pre-filled form, PUT call)
- AC-6: Email notification uses `configJson.email` if present, falls back to `user.Email`

## Security Acceptance Criteria (mandatory)

- SEC-1: Email from configJson is used as-is (already validated at channel creation)
- SEC-2: Alert rule edit RBAC enforced by existing backend (Owner/Admin any rule, Manager own rules only)

## Test Matrix (mandatory)

| AC    | Unit |
|-------|------|
| AC-1  | N/A (agent Rust) |
| AC-2  | N/A (agent Rust) |
| AC-3  | N/A (agent Rust) |
| AC-4  | frontend spec |
| AC-5  | frontend spec |
| AC-6  | .NET unit test |
