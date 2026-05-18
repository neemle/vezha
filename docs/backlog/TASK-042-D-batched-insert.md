# TASK-042-D - Batch metric_samples INSERTs per telemetry message

**Type:** TASK
**Entry Mode:** CODE_FIRST
**User Mode:** EXPERT
**Guided Flow Stage:** VERIFY
**Status:** IN PROGRESS
**Complexity:** ABOVE_EASY
**Parent:** TASK-042
**Created:** 2026-05-15  **Updated:** 2026-05-15

## Raw Request
> (Sub-task of TASK-042) Batch the per-metric INSERTs in alert_eval::write_metrics into a single multi-row INSERT per telemetry message. Suspected biggest CPU win on alert-evaluator (31% baseline).

## Refined Description

`rust-backend/crates/vezha-backend/src/alert_eval.rs:344-367` currently:

```rust
for sample in samples {
    let labels_json = serde_json::to_string(&sample.labels)?;
    client.execute(
        "INSERT INTO metric_samples (server_id, metric_key, metric_value, labels_json)
         VALUES ($1, $2, $3, $4)",
        &[&server_id, &sample.metric_key, &sample.metric_value, &labels_json],
    ).await?;
}
```

On 1 Hz × ~30 metrics × 3 servers this fires ~90 separate prepared-statement executions per second through the single-client "pool" (`main.rs:106-169`). Each one is a network round-trip + WAL append + parser pass.

**Change:** build one multi-row INSERT per telemetry message:

```rust
// rough sketch
let mut placeholders = Vec::with_capacity(samples.len());
let mut params: Vec<&(dyn ToSql + Sync)> = Vec::with_capacity(samples.len() * 4);
for (i, s) in samples.iter().enumerate() {
    let base = i * 4;
    placeholders.push(format!("(${},${},${},${})", base+1, base+2, base+3, base+4));
    params.extend([&server_id as &(dyn ToSql + Sync), &s.metric_key, &s.metric_value, &labels_json[i]]);
}
let stmt = format!("INSERT INTO metric_samples (server_id, metric_key, metric_value, labels_json) VALUES {}", placeholders.join(","));
client.execute(&stmt, &params).await?;
```

Or use `tokio_postgres::Client::copy_in()` for the largest messages — overkill for ~30 rows but a clean alternative.

Pre-serialise `labels_json` into a `Vec<String>` outside the borrow set so `&labels_json[i]` references are stable.

**Acceptance:**
- AC-1: `alert-evaluator` container CPU at idle (3 servers, no incidents firing) drops to < 10 % (from ~31 %).
- AC-2: Telemetry round-trip latency (NATS publish → row visible in `metric_samples`) unchanged or better.
- AC-3: No correlated incident-trigger regression — all existing rule-fire / auto-resolve paths still pass an integration test.
- AC-4: No silent dropping of samples — row count after a 1-minute window equals (sample count from NATS).

**Non-goals:** Replacing the single-client pool with deadpool (separate item); rewriting alert_eval to use a true bulk loader (`COPY`).

**Risks:**
- Parameter-binding limit: tokio-postgres caps at 65535 parameters per statement. Worst case: a future agent sends >16k metrics in one message. Add a guard that splits batches above N rows.
- If write fails mid-batch, all rows in the batch are lost (was true before too — single failure dropped one metric).

## Lifecycle
| Stage | Status |
|---|---|
| CLARIFICATION | DONE |
| ESTIMATION | DONE — ABOVE_EASY |
| DESIGN | DONE |
| BACKEND | PENDING |
| TESTING | PENDING — unit test for the SQL-build helper, integration test for end-to-end |
| POST_AUDIT | PENDING |

## Speck
SDD-TASK-042-D-batched-insert.md (to be written before BUILD)

## Git Flow
**Branch:** task/TASK-042-D-batched-insert (planned)
