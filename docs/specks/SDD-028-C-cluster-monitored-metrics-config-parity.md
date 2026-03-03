# SDD-028-C — Cluster monitored metrics config parity in Rust

**Impacted UCs:** UC-002, UC-003  
**Impacted BR/WF:** BR-001, BR-003, WF-002, WF-003

## Scope / Non-goals

**Scope:**
- Add `metricWindowConfigJson` and `selectedCharts` support to Rust cluster contract.
- Persist the fields in business DB and in-memory fallback store.
- Include fields in cluster read/list responses.
- Validate selected chart IDs against legacy allow-list:
  - `cpu`, `cpu_cores`, `cpu_iowait`, `mem`, `mem_pct`, `net`, `disk_throughput`, `disk_iops`, `fs`, `fs_pct`, `ssl`, `license`.

**Non-goals:**
- No alert-evaluator logic rewrite.
- No membership invitation workflow changes.
- No server CRUD additions.

## Acceptance Criteria

- AC-1: `PUT /api/clusters/{clusterId}` accepts `metricWindowConfigJson` and persists value.
- AC-2: `PUT /api/clusters/{clusterId}` accepts `selectedCharts` and persists valid values.
- AC-3: Invalid chart ID in `selectedCharts` is rejected with `400` and clear error text.
- AC-4: `GET /api/clusters` and `GET /api/clusters/{clusterId}` return `selectedCharts` in response payload.
- AC-5: `GET /api/clusters?search=...` filters clusters by name for authorized customer/admin context.

## Security Acceptance Criteria (mandatory)

- SEC-1: Cluster update authorization remains owner/admin only; unauthorized callers still get `403`.
- SEC-2: Input validation blocks invalid chart identifiers (prevents unchecked config injection surface).
- SEC-3: Changes do not expose platform-admin-only data in customer-zone cluster responses.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Caller lacks cluster update permission | `403` |
| Cluster not found | `404` |
| `selectedCharts` contains unsupported value | `400` with invalid chart list |
| DB migration not yet applied | startup migration adds missing columns safely |

## Test Matrix (mandatory)

| AC/SEC | Unit | Integration | Curl Dev | Curl Prod API | Manual |
|---|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-2 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-3 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-4 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| AC-5 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| SEC-1 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| SEC-2 | ✅ | ✅ | ✅ | ⬜ | ✅ |
| SEC-3 | ✅ | ✅ | ✅ | ⬜ | ✅ |
