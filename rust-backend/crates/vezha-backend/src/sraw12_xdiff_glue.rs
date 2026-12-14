//! VEZHA-29 S-RAW-12: the ONLY part of the differential (`notifications_sraw12_xdiff_tests.rs`) that is not the same file on the tree
//! before the move and the tree after it. The notification worker takes its database as the thing the tree has: an in-tree `PgPool`
//! before the slice, the `PersonalChannels` port after it. This file builds that argument from a database URL and calls the worker's
//! entry points; nothing else of the differential names a database type.
//!
//! BEFORE (this file, as recorded on `17ee4c99`): the in-tree pool.

use std::time::Duration;

use uuid::Uuid;

use crate::PgPool;
use crate::notify::PollLimits;
use crate::notify::retry::{self, DeadLetter};

/// Short bounds: the poller is aborted by the test, never waited for.
pub(crate) fn poll_limits() -> PollLimits {
    PollLimits {
        connect: Duration::from_secs(5),
        total: Duration::from_secs(5),
        retry_pause: Duration::from_millis(50),
    }
}

/// Starts `telegram_poll_with` on the database at `url`.
pub(crate) async fn spawn_poller(url: &str, token: String) -> tokio::task::JoinHandle<()> {
    let pool = PgPool::new(url, "sraw12-xdiff-poller")
        .await
        .expect("the poller's pool");
    tokio::spawn(crate::notify::telegram_poll_with(
        poll_limits(),
        pool,
        Some(token),
    ))
}

/// `retry::record_dead_letter` on the database at `url`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dead_letter(
    url: &str,
    user_id: Uuid,
    config_json: &str,
    channel_type: &'static str,
    kind: &'static str,
    incident_id: Option<Uuid>,
    attempts: u32,
    error_class: &'static str,
) -> Result<(), String> {
    let pool = PgPool::new(url, "sraw12-xdiff-dead-letter")
        .await
        .map_err(|e| format!("pool: {e}"))?;
    retry::record_dead_letter(
        &pool,
        user_id,
        config_json,
        &DeadLetter {
            incident_id,
            kind,
            channel_type,
            attempts,
            error_class,
        },
    )
    .await
}
