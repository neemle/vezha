//! What the evaluator makes of the text an event carries before the engine and the store see it (VEZHA-208 S9b-2,
//! S9b QA F-5). A NUL character in a label (the stored body is `jsonb`, which refuses `\u0000`) or in the dimension,
//! and a row key above 2 000 bytes (a `CHECK` of the store), made EVERY event of that alert fail with an opaque
//! internal error: the alert could never be stored. The rules are deterministic and stable, so the key an alert is
//! stored under is the key its clear and its acknowledgement are found under, and they are PERSISTED (a stored row
//! key), so a change is a data migration, never a refactor (`sanitize_tests.rs` pins golden values):
//!
//! * a label name or value: every NUL becomes U+FFFD (the replacement character); nothing else changes, whatever the
//!   length (a label value of 4 096 bytes is stored as it is; a group key built from long values is bounded elsewhere);
//! * the dimension: a dimension that holds a NUL or is longer than [`MAX_DIM_BYTES`] bytes becomes `sha256:` and the
//!   64 hex digits of the SHA-256 of its ORIGINAL bytes (71 bytes: two different long dimensions stay two alerts, and
//!   a hashed form is never longer than the limit); every other dimension is untouched.
//!
//! The dimension the evaluator makes itself is a 16 digit hash, so no real alert meets either rule; they exist so
//! that text an agent controls cannot make one alert unstorable. The two replacement rules are not injective on
//! purpose (a label that already holds U+FFFD merges with the one that held a NUL): they trade that for a key that is
//! always storable.

use std::collections::BTreeMap;

use super::identity::sha256_hex;
use super::types::{Alert, AlertKey, Event};

/// The longest dimension, in bytes, an alert key keeps as it is. A key is `cluster/server/rule/dim`: 111 bytes and the
/// dimension, far under the 2 000 bytes the store allows.
pub const MAX_DIM_BYTES: usize = 512;

/// The prefix of a hashed dimension.
pub const HASHED_DIM_PREFIX: &str = "sha256:";

/// `text` with every NUL replaced by U+FFFD.
pub fn clean_text(text: &str) -> String {
    text.replace('\0', "\u{FFFD}")
}

/// The dimension an alert is stored under: the dimension itself, or its hash when it holds a NUL or is too long.
pub fn clean_dim(dim: &str) -> String {
    if dim.len() > MAX_DIM_BYTES || dim.contains('\0') {
        format!("{HASHED_DIM_PREFIX}{}", sha256_hex(dim))
    } else {
        dim.to_string()
    }
}

/// `key` with its dimension cleaned; the three ids are untouched.
pub fn clean_key(key: &AlertKey) -> AlertKey {
    AlertKey {
        dim: clean_dim(&key.dim),
        ..key.clone()
    }
}

fn clean_labels(labels: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let pair = |(name, value): (&String, &String)| (clean_text(name), clean_text(value));
    labels.iter().map(pair).collect()
}

/// `alert` with its key and its labels cleaned.
pub fn clean_alert(alert: Alert) -> Alert {
    Alert {
        key: clean_key(&alert.key),
        labels: clean_labels(&alert.labels),
        ..alert
    }
}

/// `event` with every key and label it carries cleaned (a `Tick` carries none).
pub fn clean_event(event: Event) -> Event {
    match event {
        Event::Breach(alert) => Event::Breach(clean_alert(alert)),
        Event::Clear(key) => Event::Clear(clean_key(&key)),
        Event::Ack { key, by } => Event::Ack {
            key: clean_key(&key),
            by,
        },
        Event::Tick => Event::Tick,
    }
}
