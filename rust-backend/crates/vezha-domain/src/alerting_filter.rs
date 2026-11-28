//! The dimension hash and the dimension filter of the alerting rules (VEZHA-34 D3a2): `compute_dim_hash` (the stored,
//! persisted dimension of an incident), the rule that selects a label set (`matches_dimension_filter`) and the check
//! the routes make before a filter is stored (`validate_dimension_filter`). Moved out of `vezha-backend/src/alert_eval.rs`
//! with the one edit the logging needs; see `rust-backend/TESTING.md`, `## VEZHA-34 D3a2`.
use serde::Deserialize;
use std::collections::HashMap;
use uuid::Uuid;

/// The dimension of a label set: `default` for none, else the first 8 bytes of the SHA-256 of the `key=value` pairs sorted
/// by key and joined by `,`, as 16 lower-case hex digits. PERSISTED (`incidents.metadata_json`, `dim_hash`) and compared
/// across replicas: the algorithm, the field order, the separator and the encoding are a data migration, never a refactor
/// (the golden values, computed outside the code: `qa_d3a_the_dimension_hash_golden_values` in the backend and
/// `d3a2_the_stored_dimension_hash_golden_values` in `alerting_filter_tests`).
pub fn compute_dim_hash(labels: &HashMap<String, String>) -> String {
    if labels.is_empty() {
        return "default".to_string();
    }
    use sha2::{Digest, Sha256};
    let mut sorted: Vec<_> = labels.iter().collect();
    sorted.sort_by_key(|(k, _)| *k);
    let input: String = sorted
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",");
    let hash = Sha256::digest(input.as_bytes());
    hex::encode(&hash[..8])
}

/// Whether a metric's label set is selected by a rule's dimension filter.
///
/// No filter and `{}` select everything. A filter that does not parse as a JSON object of
/// string keys to string values selects NOTHING (VEZHA-109: it used to select everything,
/// so a rule meant for one mount or interface alerted on all of them). The create and
/// update routes reject such a filter ([`validate_dimension_filter`]); one that was stored
/// before that stays in the table, and its rule goes quiet with a single log line per rule
/// id per process (`note_malformed_filter` in the evaluator).
///
/// The logging seam (VEZHA-34 D3a2, the ONE edit of the move): the domain does not log, so the call
/// the evaluator made at this point, `note_malformed_filter(rule_id)`, is `on_malformed_filter(rule_id)`
/// here, called at the same point, once per evaluation of a filter that does not parse, with the id of the
/// rule; the once-per-rule-id memory and the `warn!` stay in the evaluator, whose function is passed in.
pub fn matches_dimension_filter(
    rule_id: Uuid,
    filter_json: Option<&str>,
    labels: &HashMap<String, String>,
    on_malformed_filter: impl FnOnce(Uuid),
) -> bool {
    let Some(json) = filter_json else {
        return true;
    };
    let filter: HashMap<String, String> = match serde_json::from_str(json) {
        Ok(f) => f,
        Err(_) => {
            on_malformed_filter(rule_id);
            return false;
        }
    };
    filter
        .iter()
        .all(|(k, v)| labels.get(k).map(|lv| lv == v).unwrap_or(false))
}

/// The largest filter text, key and value (bytes) and the most keys the routes accept. The
/// evaluator itself accepts any size; these bound what a client can store.
pub const MAX_FILTER_JSON_BYTES: usize = 4096;
pub const MAX_FILTER_KEYS: usize = 16;
pub const MAX_FILTER_KEY_BYTES: usize = 128;
pub const MAX_FILTER_VALUE_BYTES: usize = 1024;

/// The key/value pairs of a filter in document order, so that a repeated key is visible (a
/// `HashMap` keeps the last one silently).
pub struct FilterPairs(pub Vec<(String, String)>);

impl<'de> Deserialize<'de> for FilterPairs {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PairsVisitor;
        impl<'de> serde::de::Visitor<'de> for PairsVisitor {
            type Value = FilterPairs;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object of string keys to string values")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut pairs = Vec::new();
                while let Some(pair) = map.next_entry::<String, String>()? {
                    pairs.push(pair);
                }
                Ok(FilterPairs(pairs))
            }
        }
        deserializer.deserialize_map(PairsVisitor)
    }
}

/// Check a `dimensionFilterJson` before it is stored (VEZHA-109). `Ok` means the evaluator
/// will parse it (it is stricter than the evaluator, never looser); `Err` is a fixed reason
/// that does not echo the input.
///
/// Valid: a JSON object of string keys to string values; `{}` (no restriction) is valid.
/// Rejected: anything the evaluator would not parse (not JSON, not an object, a non-string
/// value, trailing text, blank text); a repeated key; an empty or whitespace-padded key; an
/// empty or whitespace-only value; a control character (NUL among them) in a key or value;
/// and a filter over the size limits.
pub fn validate_dimension_filter(filter_json: &str) -> Result<(), &'static str> {
    if filter_json.len() > MAX_FILTER_JSON_BYTES {
        return Err("is too long");
    }
    // the evaluator's own parse first: whatever it rejects is rejected here
    if serde_json::from_str::<HashMap<String, String>>(filter_json).is_err() {
        return Err("must be a JSON object of string keys to string values");
    }
    let FilterPairs(pairs) = serde_json::from_str(filter_json)
        .map_err(|_| "must be a JSON object of string keys to string values")?;
    if pairs.len() > MAX_FILTER_KEYS {
        return Err("has too many keys");
    }
    let mut seen = std::collections::HashSet::new();
    for (key, value) in &pairs {
        if key.trim().is_empty() {
            return Err("has an empty key");
        }
        if key.trim() != key {
            return Err("has a key with leading or trailing whitespace");
        }
        if value.trim().is_empty() {
            return Err("has an empty value");
        }
        if key.chars().chain(value.chars()).any(char::is_control) {
            return Err("has a control character in a key or value");
        }
        if key.len() > MAX_FILTER_KEY_BYTES || value.len() > MAX_FILTER_VALUE_BYTES {
            return Err("has a key or value that is too long");
        }
        if !seen.insert(key.as_str()) {
            return Err("repeats a key");
        }
    }
    Ok(())
}

// hex encoding helper (avoid adding hex crate dependency)
mod hex {
    pub fn encode(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }
}
