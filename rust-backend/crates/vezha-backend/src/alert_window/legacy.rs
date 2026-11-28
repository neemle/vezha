//! TEST-ONLY: the Redis sliding window the evaluator used before VEZHA-21, kept VERBATIM (the
//! body of `update_window_and_get_avg` as it was in `alert_eval.rs` at 02254453, only the
//! sequence rule moved to `super::window_continues`) as the ORACLE of the differential tests:
//! the in-memory window must answer what this answers, on the Redis stub.
//!
//! Redis expired the hash 600 s after its last write (`EXPIRE`); the stub never expires
//! anything, so the tests that cross the retention move to a fresh key at that point.

use vezha_domain::alerting_window::window_continues;

pub(crate) async fn update_window_and_get_avg(
    redis: &mut redis::aio::ConnectionManager,
    key: &str,
    value: f64,
    window_size: usize,
    session_id: &str,
    seq: u64,
) -> Result<Option<f64>, Box<dyn std::error::Error + Send + Sync>> {
    // Read current state
    let vals: Vec<Option<String>> = redis::cmd("HMGET")
        .arg(key)
        .arg("sum")
        .arg("count")
        .arg("idx")
        .arg("ring")
        .arg("last_session_id")
        .arg("last_seq")
        .query_async(redis)
        .await?;

    let stored_session = vals[4].as_deref().unwrap_or("");
    // `None`: the hash never stored a sequence (no history to continue)
    let stored_seq: Option<u64> = vals[5].as_deref().and_then(|s| s.parse().ok());

    // Reset if session changed or sequence gap (see `window_continues`)
    let mut sum: f64 = vals[0]
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);
    let mut count: usize = vals[1].as_deref().and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut idx: usize = vals[2].as_deref().and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut ring: Vec<f64> = vals[3]
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    let need_reset = !window_continues(stored_session, stored_seq, session_id, seq);

    if need_reset || ring.len() != window_size {
        ring = vec![0.0; window_size];
        idx = 0;
        count = 0;
        sum = 0.0;
    }

    // Update ring buffer
    if count >= window_size {
        sum -= ring[idx];
    } else {
        count += 1;
    }
    ring[idx] = value;
    sum += value;
    idx = (idx + 1) % window_size;

    // Write back
    let ring_json = serde_json::to_string(&ring)?;
    redis::cmd("HSET")
        .arg(key)
        .arg("sum")
        .arg(format!("{sum:.17}"))
        .arg("count")
        .arg(count.to_string())
        .arg("idx")
        .arg(idx.to_string())
        .arg("ring")
        .arg(&ring_json)
        .arg("last_session_id")
        .arg(session_id)
        .arg("last_seq")
        .arg(seq.to_string())
        .query_async::<()>(redis)
        .await?;
    redis::cmd("EXPIRE")
        .arg(key)
        .arg(600_u32)
        .query_async::<()>(redis)
        .await?;

    // Warmup: require at least 3 samples
    let warmup = window_size.min(3);
    if count < warmup {
        return Ok(None);
    }

    Ok(Some(sum / count as f64))
}
