# TASK-042-E - Remove broken hourly retention DELETE from alert_eval

**Type:** TASK
**Entry Mode:** CODE_FIRST
**User Mode:** EXPERT
**Guided Flow Stage:** VERIFY
**Status:** IN PROGRESS
**Complexity:** EASY
**Parent:** TASK-042
**Created:** 2026-05-15  **Updated:** 2026-05-15

## Raw Request
> (Sub-task of TASK-042) Drop the duplicate retention DELETE in alert_eval that fails every hour with "error serializing parameter 0". TimescaleDB native retention policy already covers it.

## Refined Description

`alert_eval.rs:144-158` runs hourly:

```rust
let cutoff = format!("{} days", retention_days);
match client.execute(
    "DELETE FROM metric_samples WHERE recorded_at < NOW() - $1::INTERVAL",
    &[&cutoff],
).await {
    Ok(_) => {},
    Err(e) => tracing::warn!(e = ?e, "retention cleanup failed"),
}
```

tokio-postgres can't serialize `String` → `INTERVAL`. Every run fails. Log spam:

```
WARN vezha_backend::alert_eval: retention cleanup failed e=error serializing parameter 0
```

Meanwhile the hypertable already has:
```sql
SELECT add_retention_policy('metric_samples', INTERVAL '7 days');  -- main.rs:2282
```

TSDB's policy drops whole chunks (fast, doesn't bloat WAL). The Rust DELETE path is row-by-row (slow, generates WAL). It's wrong on both axes.

**Change:** delete lines 144-158 from `alert_eval.rs`. Remove the `retention_days` field if it's no longer used elsewhere. Update any tests that reference the retention task.

**Acceptance:**
- AC-1: No more `retention cleanup failed` warnings in alert-evaluator logs after deploy.
- AC-2: `select count(*) from metric_samples where recorded_at < NOW() - INTERVAL '7 days'` stays ~0 (proof TSDB native policy still works — should already be true).
- AC-3: alert-evaluator background task list is one task shorter; no tests reference the removed function.

**Non-goals:** Tweaking retention duration; making the alert_eval retention path actually work (it shouldn't exist).

## Lifecycle
| Stage | Status |
|---|---|
| CLARIFICATION | DONE |
| ESTIMATION | DONE — EASY |
| DESIGN | DONE |
| BACKEND | PENDING |
| TESTING | PENDING — log check on prod after deploy |
| POST_AUDIT | PENDING |

## Speck
Inline.

## Git Flow
**Branch:** task/TASK-042-E-remove-broken-retention-delete (planned)
