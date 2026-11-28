//! QA of VEZHA-34 D3a2: a differential test of everything that moved. The first part of this file is the ORACLE: the old code,
//! copied by line range, unedited, from `vezha-backend/src/alert_eval.rs` and `alert_window.rs` at commit 9889d0f7 (the tree
//! before D3a2; the only additions are the imports and the shims named in the second part). The second part generates corpora
//! (a fixed seed, no clock, no random source) and compares every answer of the oracle with the code that moved: filter
//! validation, filter matching and the seam, the dimension hash (a persisted value), the wire shape of a metric point, the
//! verdict logic of `judge_message`, the readers of the stored metadata, and the window rules at every edge.
#![allow(dead_code)]

use crate::alerting::{
    CooldownKey, EvaluatorRule, RuleTrigger, evaluate_threshold, keep_worst_breach,
};
use serde::Deserialize;
use std::collections::{HashMap, HashSet, VecDeque};
use uuid::Uuid;

// ---- ORACLE: alert_eval.rs @ 9889d0f7, lines 81-88 (MetricPoint)
#[derive(Deserialize, Clone)]
pub struct MetricPoint {
    pub metric_key: String,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    pub value: f64,
}

// ---- ORACLE: alert_eval.rs lines 110-184 (Verdicts, RuleVerdict)
#[derive(Default)]
struct Verdicts {
    rules: HashMap<Uuid, RuleVerdict>,
}

#[derive(Default)]
struct RuleVerdict {
    /// Dimension hashes evaluated and breaching.
    breaching: HashSet<String>,
    /// Dimension hashes evaluated and not breaching.
    clear: HashSet<String>,
}

impl Verdicts {
    /// The rule's condition was evaluated for this dimension on this message.
    fn record(&mut self, rule_id: Uuid, dim_hash: &str, breached: bool) {
        let verdict = self.rules.entry(rule_id).or_default();
        let side = if breached {
            &mut verdict.breaching
        } else {
            &mut verdict.clear
        };
        side.insert(dim_hash.to_string());
    }

    /// This dimension of the rule was evaluated and does not breach.
    fn dimension_is_clear(&self, rule_id: Uuid, dim_hash: &str) -> bool {
        self.rules
            .get(&rule_id)
            .is_some_and(|v| v.clear.contains(dim_hash) && !v.breaching.contains(dim_hash))
    }

    /// The rule was evaluated on at least one dimension and none of them breaches.
    fn rule_is_clear(&self, rule_id: Uuid) -> bool {
        self.rules
            .get(&rule_id)
            .is_some_and(|v| v.breaching.is_empty() && !v.clear.is_empty())
    }

    /// The AND-group condition of a group incident is false on this message: at least one of its
    /// `rules` (still members of the group) was evaluated and does not breach. A group whose rules
    /// all breach is still triggering; one with a rule this message could not evaluate and no
    /// rule found clear is indeterminate: either way it stays open (VEZHA-111, as VEZHA-133 for a
    /// rule). An empty `rules` is decided by the caller (`group_condition_is_clear`).
    fn group_is_clear(&self, rules: &[Uuid]) -> bool {
        rules.iter().any(|rule_id| self.rule_is_clear(*rule_id))
    }

    /// May the incident described by `metadata_json` (of the rule `rule_id`, when the rule still
    /// exists) be auto-resolved on this message?
    ///
    /// * a rule incident: when its dimension (the `dim_hash` of its metadata) is clear; an
    ///   incident from before VEZHA-110 has no dimension and needs the whole rule clear;
    /// * an incident with no rule to evaluate (a deleted rule, VEZHA-113; no readable metadata;
    ///   a group incident stored before VEZHA-111, which carries no rule id): there is no
    ///   condition to be indeterminate about, so it is resolved once it is past
    ///   `ORPHAN_GRACE_SECS`. (A group incident of VEZHA-111 or later is decided by
    ///   `group_is_clear` instead, in `resolve_stale_incidents`.)
    fn may_resolve(&self, rule_id: Option<Uuid>, metadata_json: Option<&str>) -> bool {
        let Some(rule_id) = rule_id else {
            return true;
        };
        let dim_hash = metadata_json
            .and_then(|m| serde_json::from_str::<serde_json::Value>(m).ok())
            .and_then(|m| {
                m.get("dim_hash")
                    .and_then(|d| d.as_str())
                    .map(str::to_owned)
            });
        match dim_hash {
            Some(dim_hash) => self.dimension_is_clear(rule_id, &dim_hash),
            None => self.rule_is_clear(rule_id),
        }
    }
}

// ---- ORACLE: alert_eval.rs lines 216-258 (GroupIncidentRef)
#[derive(Debug, PartialEq)]
struct GroupIncidentRef {
    group_id: Uuid,
    rule_ids: Vec<Uuid>,
    metric_keys: Vec<String>,
}

impl GroupIncidentRef {
    /// `None` for anything that is not a VEZHA-111 group incident: no metadata, metadata that is
    /// not JSON, a rule incident (it has a `rule_id`; whatever else it carries), an incident that
    /// stores the group id alone (stored before VEZHA-111: no backfill, it keeps the orphan
    /// grace), or a group id or rule id that is not a UUID.
    fn parse(metadata_json: Option<&str>) -> Option<Self> {
        let meta = serde_json::from_str::<serde_json::Value>(metadata_json?).ok()?;
        if meta.get("rule_id").is_some() {
            return None;
        }
        let group_id = meta.get("group_id")?.as_str()?.parse().ok()?;
        let rule_ids = meta
            .get("rule_ids")?
            .as_array()?
            .iter()
            .map(|v| v.as_str()?.parse().ok())
            .collect::<Option<Vec<Uuid>>>()?;
        if rule_ids.is_empty() {
            return None;
        }
        let metric_keys = meta
            .get("metric_keys")
            .and_then(|v| v.as_array())
            .map(|keys| {
                keys.iter()
                    .filter_map(|k| k.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        Some(Self {
            group_id,
            rule_ids,
            metric_keys,
        })
    }
}

// ---- ORACLE: alert_eval.rs lines 268-281 (incident_holds_cooldown)
fn incident_holds_cooldown(metadata_json: Option<&str>, key: &CooldownKey<'_>) -> bool {
    let Some(meta) = metadata_json.and_then(|m| serde_json::from_str::<serde_json::Value>(m).ok())
    else {
        return false;
    };
    let text = |field: &str| meta.get(field).and_then(|v| v.as_str());
    match key {
        CooldownKey::Rule { rule_id, dim_hash } => {
            text("rule_id") == Some(rule_id.to_string().as_str())
                && text("dim_hash").is_none_or(|d| d == *dim_hash)
        }
        CooldownKey::Group { group_id } => text("group_id") == Some(group_id.to_string().as_str()),
    }
}

// ---- ORACLE: alert_eval.rs lines 863-910 (judge_message)
fn judge_message(
    rules: &[EvaluatorRule],
    telemetry: &TelemetryAccepted,
    mut average: impl FnMut(&MetricPoint, &str) -> Option<f64>,
) -> (HashMap<Uuid, RuleTrigger>, Verdicts) {
    let mut triggers: HashMap<Uuid, RuleTrigger> = HashMap::new();
    let mut verdicts = Verdicts::default();
    // the metric keys some rule names, built once per message: a message carries tens of metrics
    // and a cluster tens of rules, so asking `rules.iter().any(..)` per metric is a scan each
    let referenced: HashSet<&str> = rules.iter().map(|r| r.metric_key.as_str()).collect();

    for metric in &telemetry.metrics {
        if !referenced.contains(metric.metric_key.as_str()) {
            continue;
        }
        let dim_hash = compute_dim_hash(&metric.labels);
        let Some(avg) = average(metric, &dim_hash) else {
            continue;
        };

        for rule in rules {
            if rule.metric_key != metric.metric_key {
                continue;
            }
            if !matches_dimension_filter(
                rule.id,
                rule.dimension_filter_json.as_deref(),
                &metric.labels,
            ) {
                continue;
            }
            let breach = evaluate_threshold(rule, avg);
            verdicts.record(rule.id, &dim_hash, breach.is_some());
            if let Some(severity) = breach {
                keep_worst_breach(
                    &mut triggers,
                    RuleTrigger {
                        rule: rule.clone(),
                        severity,
                        avg_value: avg,
                        dim_hash: dim_hash.clone(),
                    },
                );
            }
        }
    }
    (triggers, verdicts)
}

// ---- ORACLE: alert_eval.rs lines 2118-2132 (compute_dim_hash)
fn compute_dim_hash(labels: &HashMap<String, String>) -> String {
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

// ---- ORACLE: alert_eval.rs lines 2142-2160 (matches_dimension_filter)
fn matches_dimension_filter(
    rule_id: Uuid,
    filter_json: Option<&str>,
    labels: &HashMap<String, String>,
) -> bool {
    let Some(json) = filter_json else {
        return true;
    };
    let filter: HashMap<String, String> = match serde_json::from_str(json) {
        Ok(f) => f,
        Err(_) => {
            note_malformed_filter(rule_id);
            return false;
        }
    };
    filter
        .iter()
        .all(|(k, v)| labels.get(k).map(|lv| lv == v).unwrap_or(false))
}

// ---- ORACLE: alert_eval.rs lines 2222-2255 (the limits, FilterPairs)

/// The largest filter text, key and value (bytes) and the most keys the routes accept. The
/// evaluator itself accepts any size; these bound what a client can store.
const MAX_FILTER_JSON_BYTES: usize = 4096;
const MAX_FILTER_KEYS: usize = 16;
const MAX_FILTER_KEY_BYTES: usize = 128;
const MAX_FILTER_VALUE_BYTES: usize = 1024;

/// The key/value pairs of a filter in document order, so that a repeated key is visible (a
/// `HashMap` keeps the last one silently).
struct FilterPairs(Vec<(String, String)>);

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

// ---- ORACLE: alert_eval.rs lines 2266-2301 (validate_dimension_filter)
pub(crate) fn validate_dimension_filter(filter_json: &str) -> Result<(), &'static str> {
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

// ---- ORACLE: alert_eval.rs lines 2309-2313 (hex)
mod hex {
    pub fn encode(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }
}

// ---- ORACLE: alert_window.rs @ 9889d0f7, lines 177-218 (the constants, server_quota, is_expired)
pub(crate) const DEFAULT_WINDOW_SAMPLES: usize = 10;

/// How long an idle series is kept: the `EXPIRE` of the Redis hash it replaces, in seconds.
pub(crate) const RETENTION_SECS: i64 = 600;

/// [`RETENTION_SECS`] in milliseconds. A series idle for MORE than this is gone (strict, as in
/// Redis).
pub(crate) const RETENTION_MS: i64 = RETENTION_SECS * 1000;

/// The hard memory cap of one cluster shard: the most series it holds.
pub(crate) const MAX_SERIES_PER_CLUSTER: usize = 20_000;

/// The share of the cluster cap ONE server may hold: `max_series / SERVER_QUOTA_DIVISOR`. A flood
/// from one agent (it can invent label sets of a referenced metric) fills its own quota and no
/// more, so it cannot take the whole cap and starve the new series of the other servers.
pub(crate) const SERVER_QUOTA_DIVISOR: usize = 4;

/// The most series one server may hold in a shard whose cap is `max_series` (at least one).
pub(crate) fn server_quota(max_series: usize) -> usize {
    (max_series / SERVER_QUOTA_DIVISOR).max(1)
}

/// The most samples one series may be asked to hold (a bound on a caller's `window_size`).
pub(crate) const MAX_WINDOW_SAMPLES: usize = 1024;

/// How often a push may sweep the idle series of its shard, in milliseconds.
pub(crate) const SWEEP_INTERVAL_MS: i64 = 30_000;

/// How often a push at the memory cap may sweep the idle series to make room, in milliseconds.
pub(crate) const CAP_SWEEP_INTERVAL_MS: i64 = 1_000;

/// How often the evaluator loop sweeps the idle series of every shard, in milliseconds.
pub(crate) const RUN_SWEEP_INTERVAL_MS: i64 = 60_000;

/// How often a shard may log that the memory cap refused series, in milliseconds.
const REFUSAL_LOG_INTERVAL_MS: i64 = 60_000;

/// Whether a series last written at `last_ms` is gone at `now_ms` (a clock that went backwards
/// never expires anything). Strict: idle exactly [`RETENTION_MS`] is still alive.
pub(crate) fn is_expired(last_ms: i64, now_ms: i64) -> bool {
    now_ms.saturating_sub(last_ms) > RETENTION_MS
}

// ---- ORACLE: alert_window.rs lines 243-252 (window_continues)
pub(crate) fn window_continues(
    stored_session: &str,
    stored_seq: Option<u64>,
    session_id: &str,
    seq: u64,
) -> bool {
    stored_session == session_id
        && seq != 0
        && stored_seq.and_then(|stored| stored.checked_add(1)) == Some(seq)
}

// ---- ORACLE: alert_window.rs lines 254-340 (Series, Refusal, release)
/// The ring of one series: the last values, their running sum and the sample that was stored
/// last (`session`, `seq`).
struct Series {
    /// The size the ring was built for; a different `window_size` starts the window over (as a
    /// stored Redis ring of another size was discarded).
    window_size: usize,
    /// The values, oldest first, at most `window_size`.
    ring: VecDeque<f64>,
    sum: f64,
    last_session: String,
    last_seq: u64,
    /// Whether the newest value is a finite number (see "Known differences", 2).
    last_was_finite: bool,
    /// When the series was last written, in ms on the window clock (the idle clock).
    last_ms: i64,
}

impl Series {
    fn fresh(window_size: usize) -> Self {
        Series {
            window_size,
            ring: VecDeque::with_capacity(window_size),
            sum: 0.0,
            last_session: String::new(),
            last_seq: 0,
            last_was_finite: true,
            last_ms: 0,
        }
    }

    /// Stores a sample and answers the windowed average, or `None` while the window is warming
    /// up. `self` is a series that is alive (an expired one is replaced by a fresh one first).
    fn push(&mut self, now_ms: i64, value: f64, session_id: &str, seq: u64) -> Option<f64> {
        let continues = !self.ring.is_empty()
            && self.last_was_finite
            && window_continues(&self.last_session, Some(self.last_seq), session_id, seq);
        if !continues {
            self.ring.clear();
            self.sum = 0.0;
        }
        // the window is full: the oldest sample leaves the sum before the new one joins it
        if self.ring.len() >= self.window_size
            && let Some(oldest) = self.ring.pop_front()
        {
            self.sum -= oldest;
        }
        self.ring.push_back(value);
        self.sum += value;
        if self.last_session != session_id {
            self.last_session.clear();
            self.last_session.push_str(session_id);
        }
        self.last_seq = seq;
        self.last_was_finite = value.is_finite();
        self.last_ms = now_ms;

        let count = self.ring.len();
        let warmup = self.window_size.min(3);
        if count < warmup {
            return None;
        }
        Some(self.sum / count as f64)
    }
}

/// `server_id -> metric_key -> labels_hash -> series`: three levels so that a lookup by
/// `&str` allocates nothing.
type SeriesMap = HashMap<Uuid, HashMap<String, HashMap<String, Series>>>;

/// Why a new series was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The shard holds `max_series` series.
    ClusterCap,
    /// The server holds its quota of series ([`server_quota`]).
    ServerQuota,
}

/// Gives back `n` series of `server` to its quota.
fn release(per_server: &mut HashMap<Uuid, usize>, server: Uuid, n: usize) {
    if let Some(held) = per_server.get_mut(&server) {
        *held = held.saturating_sub(n);
        if *held == 0 {
            per_server.remove(&server);
        }
    }
}

// ---- ORACLE: alert_window.rs lines 808-811 (the presence constants)
const PEER_ALIVE_MS: i64 = 30_000;

/// How often the "another evaluator" error is repeated while the peer keeps beating, in ms.
const PEER_LOG_INTERVAL_MS: i64 = 60_000;

// ---- ORACLE: alert_window.rs lines 824-881 (PresenceTracker, the beat)
/// Tracks the beats of other evaluators (pure: the caller supplies the time).
pub(crate) struct PresenceTracker {
    own: Uuid,
    peers: HashMap<Uuid, i64>,
    last_logged_ms: Option<i64>,
}

impl PresenceTracker {
    pub(crate) fn new(own: Uuid) -> Self {
        PresenceTracker {
            own,
            peers: HashMap::new(),
            last_logged_ms: None,
        }
    }

    /// A beat of `instance` was heard at `now_ms`. Returns the number of OTHER live evaluators
    /// when the caller should log the error now (the first sighting, then once a minute),
    /// otherwise `None`. A beat of our own id (the subject echoes it back) counts for nothing.
    pub(crate) fn heard(&mut self, instance: Uuid, now_ms: i64) -> Option<usize> {
        if instance == self.own {
            return None;
        }
        self.peers.insert(instance, now_ms);
        // a bound on what a forged stream of ids can make us hold
        self.peers
            .retain(|_, at| now_ms.saturating_sub(*at) < PEER_ALIVE_MS);
        if self.peers.len() > 64
            && let Some(oldest) = self
                .peers
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(k, _)| *k)
        {
            self.peers.remove(&oldest);
        }
        let due = self
            .last_logged_ms
            .is_none_or(|at| now_ms.saturating_sub(at) >= PEER_LOG_INTERVAL_MS);
        if due {
            self.last_logged_ms = Some(now_ms);
            Some(self.peers.len())
        } else {
            None
        }
    }
}

/// The text of the beat of `instance`.
pub(crate) fn presence_beat(instance: Uuid) -> Vec<u8> {
    format!("{{\"instance\":\"{instance}\"}}").into_bytes()
}

/// The instance id inside a beat, if the payload is one.
pub(crate) fn parse_presence_beat(payload: &[u8]) -> Option<Uuid> {
    let value: serde_json::Value = serde_json::from_slice(payload).ok()?;
    value.get("instance")?.as_str()?.parse().ok()
}

// ===========================================================================================================================
// QA D3a2: the differential tests. Everything ABOVE this line is the OLD code, copied from `vezha-backend/src/alert_eval.rs`
// and `alert_window.rs` at 9889d0f7 (the commit before the move) by line range, with `pub(crate)` left as it was: the oracle.
// The tests below run generated corpora through the oracle and through the code that moved, and compare every answer.
// ===========================================================================================================================

use std::cell::RefCell;

thread_local! {
    static MALFORMED: RefCell<Vec<Uuid>> = const { RefCell::new(Vec::new()) };
}

/// The old code called the evaluator's logger here; the oracle records the call instead (the new code is handed a closure).
fn note_malformed_filter(rule_id: Uuid) {
    MALFORMED.with(|m| m.borrow_mut().push(rule_id));
}

fn take_malformed() -> Vec<Uuid> {
    MALFORMED.with(|m| std::mem::take(&mut *m.borrow_mut()))
}

/// The old `judge_message` took the whole payload and read only `.metrics`.
struct TelemetryAccepted {
    metrics: Vec<MetricPoint>,
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }
}

const PIECES: &[&str] = &[
    "a",
    "b",
    "mount",
    "/",
    "/data",
    "cpu",
    " ",
    "\t",
    "\u{e9}",
    "\u{65e5}\u{672c}",
    "\u{1f600}",
    "\u{0}",
    "\u{7f}",
    "\u{85}",
    "\u{200b}",
    "=",
    ",",
    "\"",
    "\\",
    "{",
    "}",
    ":",
    "-",
    "\u{df}",
    "\u{feff}",
    "0",
    "null",
    "\n",
];

fn rand_string(rng: &mut Rng, max_pieces: usize) -> String {
    (0..rng.below(max_pieces + 1))
        .map(|_| *rng.pick(PIECES))
        .collect()
}

/// A string of exactly `bytes` UTF-8 bytes (one of three shapes: ASCII, two-byte characters, a four-byte tail).
fn string_of_len(rng: &mut Rng, bytes: usize) -> String {
    match rng.below(3) {
        0 => "a".repeat(bytes),
        1 => format!("{}{}", "\u{e9}".repeat(bytes / 2), "a".repeat(bytes % 2)),
        _ if bytes >= 4 => format!("{}{}", "a".repeat(bytes - 4), "\u{1f600}"),
        _ => "a".repeat(bytes),
    }
}

fn string_of_len_from(rng: &mut Rng, lengths: &[usize]) -> String {
    let bytes = *rng.pick(lengths);
    string_of_len(rng, bytes)
}

fn js(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

/// The same string with every non-ASCII character spelled as `\uXXXX` (a surrogate pair above the BMP).
fn js_ascii(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn js_any(rng: &mut Rng, s: &str) -> String {
    if rng.chance(3) { js_ascii(s) } else { js(s) }
}

const FIXED_FILTERS: &[&str] = &[
    "",
    " ",
    "{}",
    " {} ",
    "{ }",
    "[]",
    "null",
    "true",
    "12",
    "\"x\"",
    "{} x",
    "{}{}",
    "{\"a\":\"b\"} {\"c\":\"d\"}",
    "{\"a\":\"b\",}",
    "{'a':'b'}",
    "\u{feff}{}",
    "{\"a\":\"b\"}\n",
    "{\"a\":\"b\"",
    "{\"a\":}",
    "mount=/data",
    "{\"a\":1}",
    "{\"a\":null}",
    "{\"a\":[\"b\"]}",
    "{\"a\":{\"b\":\"c\"}}",
    "{\"a\":\"b\",\"a\":\"c\"}",
    "{\"a\":\"b\", \"A\":\"b\"}",
    "{\"\":\"b\"}",
    "{\" a\":\"b\"}",
    "{\"a \":\"b\"}",
    "{\"a\":\"\"}",
    "{\"a\":\" \"}",
    "{\"a\":\"\\u0000\"}",
    "{\"a\":\"\\ud800\"}",
    "{\"a\":\"\\ud83d\\ude00\"}",
    "{\"a\":\"b\\u000a\"}",
    "{\"a\":\"line\nbreak\"}",
    "{\"a\":\"\t\"}",
    "{\"a\":\"\u{7f}\"}",
    "{\"a\":\"\u{85}\"}",
    "{\"a\":\"\\u0085\"}",
    "{\"a\":\"\u{a0}\"}",
    "{\"\\u0000\":\"b\"}",
    "{\"a\":\"\\/\"}",
    "{\"a\":\"b\" }",
    "\t{\"a\":\"b\"}\r\n",
    "{\"a\":\"b\"} //",
    "/* */{}",
    "{\"a\":01}",
    "{\"a\":\"b\"}}",
    "{{\"a\":\"b\"}}",
    "{\"a\":\"b\"\0}",
    "{\"mount\":\"/\"}",
    "{\"mount\":\"/data\"}",
    "{\"iface\":\"eth0\",\"mount\":\"/\"}",
    "{\"\u{e9}\":\"\u{e9}\"}",
];

/// One filter text: a mix of well-formed, nearly well-formed and broken, with the size limits at their edges.
fn gen_filter(rng: &mut Rng) -> String {
    match rng.below(12) {
        0 => rng.pick(FIXED_FILTERS).to_string(),
        1..=4 => {
            let n = *rng.pick(&[0usize, 1, 1, 2, 3, 15, 16, 17, 18]);
            let mut parts = Vec::new();
            for i in 0..n {
                let key = match rng.below(6) {
                    0 => string_of_len_from(rng, &[0usize, 1, 127, 128, 129]),
                    1 => format!("k{i}"),
                    _ => rand_string(rng, 3),
                };
                let value = match rng.below(6) {
                    0 => string_of_len_from(rng, &[0usize, 1, 1023, 1024, 1025]),
                    1 => format!("v{i}"),
                    _ => rand_string(rng, 3),
                };
                parts.push(format!("{}:{}", js_any(rng, &key), js_any(rng, &value)));
            }
            format!("{{{}}}", parts.join(","))
        }
        5 => {
            let value = *rng.pick(&[
                "1",
                "1.5",
                "-0",
                "1e3",
                "1e999",
                "0.1",
                "99999999999999999999",
                "null",
                "true",
                "false",
                "[]",
                "[\"x\"]",
                "{}",
                "{\"x\":\"y\"}",
                "\"\"",
            ]);
            format!("{{\"a\":\"b\",\"c\":{value},\"d\":\"e\"}}")
        }
        6 => {
            let key = rand_string(rng, 2);
            let (v1, v2) = (rand_string(rng, 2), rand_string(rng, 2));
            format!(
                "{{{}:{},\"x\":\"y\",{}:{}}}",
                js(&key),
                js(&v1),
                js(&key),
                js(&v2)
            )
        }
        7 => {
            let key = string_of_len_from(rng, &[1usize, 127, 128, 129]);
            let value = string_of_len_from(rng, &[1usize, 1023, 1024, 1025]);
            format!("{{{}:{}}}", js(&key), js(&value))
        }
        8 => {
            // the text itself at 4095 / 4096 / 4097 bytes: 16 pairs of 100-byte keys and values, padded with spaces
            let want = *rng.pick(&[4094usize, 4095, 4096, 4097, 4098]);
            let mut text = String::from("{");
            for i in 0..16 {
                if i > 0 {
                    text.push(',');
                }
                text.push_str(&format!("\"{:0>100}\":\"{:x<100}\"", i, "v"));
            }
            text.push('}');
            let pad = want.saturating_sub(text.len());
            let (left, right) = (pad / 2, pad - pad / 2);
            format!("{}{}{}", " ".repeat(left), text, " ".repeat(right))
        }
        9 => {
            let base = gen_filter_wellformed(rng);
            let chars: Vec<(usize, char)> = base.char_indices().collect();
            if chars.is_empty() {
                return base;
            }
            let (at, c) = chars[rng.below(chars.len())];
            let junk = *rng.pick(&[
                '{', '}', '"', ',', ':', '\\', '\u{0}', ' ', '[', ']', 'x', '\n', '\u{e9}',
            ]);
            match rng.below(3) {
                0 => format!("{}{}", &base[..at], &base[at + c.len_utf8()..]),
                1 => format!("{}{}{}", &base[..at], junk, &base[at + c.len_utf8()..]),
                _ => format!("{}{}{}", &base[..at], junk, &base[at..]),
            }
        }
        10 => {
            let ws = ["", " ", "\n", "\t", "\r\n", "  \t "];
            let w = |rng: &mut Rng| *rng.pick(&ws);
            let (a, b, c, d, e) = (w(rng), w(rng), w(rng), w(rng), w(rng));
            format!("{a}{{{b}\"k\"{c}:{d}\"v\"{b}}}{e}")
        }
        _ => {
            let key = rand_string(rng, 3);
            let value = rand_string(rng, 3);
            format!("{{{}:{}}}", js_ascii(&key), js_ascii(&value))
        }
    }
}

fn gen_filter_wellformed(rng: &mut Rng) -> String {
    let n = rng.below(4);
    let parts: Vec<String> = (0..n)
        .map(|i| format!("{}:{}", js(&format!("k{i}")), js(&rand_string(rng, 2))))
        .collect();
    format!("{{{}}}", parts.join(","))
}

fn gen_labels(rng: &mut Rng) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for _ in 0..rng.below(7) {
        let key = match rng.below(4) {
            0 => "mount".to_string(),
            1 => "a".to_string(),
            _ => rand_string(rng, 2),
        };
        let value = match rng.below(4) {
            0 => "/data".to_string(),
            1 => "b".to_string(),
            _ => rand_string(rng, 3),
        };
        map.insert(key, value);
    }
    map
}

fn rule_id(n: usize) -> Uuid {
    Uuid::from_u128(0xD3A2_0000_0000_0000_0000_0000_0000_0000 + n as u128)
}

// ---------------------------------------------------------------------------------------------------------------------------
// validate_dimension_filter: the same accept / reject set and the same reason
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn qa_d3a2_validate_dimension_filter_is_the_same_function_as_before_over_a_generated_corpus() {
    let mut rng = Rng(0xD3A2_0001);
    let mut reasons: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut accepted = 0usize;
    for round in 0..30_000 {
        let text = gen_filter(&mut rng);
        let old = validate_dimension_filter(&text);
        let new = crate::alerting_filter::validate_dimension_filter(&text);
        assert_eq!(old, new, "round {round}: {text:?}");
        match old {
            Ok(()) => accepted += 1,
            Err(reason) => *reasons.entry(reason.to_string()).or_default() += 1,
        }
    }
    // the corpus must reach every outcome, or the comparison above proves nothing about the ones it misses
    for reason in [
        "is too long",
        "must be a JSON object of string keys to string values",
        "has too many keys",
        "has an empty key",
        "has a key with leading or trailing whitespace",
        "has an empty value",
        "has a control character in a key or value",
        "has a key or value that is too long",
        "repeats a key",
    ] {
        assert!(
            reasons.get(reason).copied().unwrap_or(0) >= 20,
            "the corpus reaches {reason:?} too rarely: {reasons:?}"
        );
    }
    assert!(
        accepted >= 1500,
        "the corpus accepts too few filters: {accepted}"
    );
}

#[test]
fn qa_d3a2_validate_dimension_filter_at_the_edge_of_each_limit_matches_the_old_answer() {
    let obj = |key: &str, value: &str| format!("{{{}:{}}}", js(key), js(value));
    let mut rows: Vec<String> = Vec::new();
    for key_len in [1usize, 127, 128, 129] {
        for value_len in [1usize, 1023, 1024, 1025] {
            rows.push(obj(&"k".repeat(key_len), &"v".repeat(value_len)));
            // the limits count BYTES, not characters
            rows.push(obj(
                &"\u{e9}".repeat(key_len / 2),
                &"\u{e9}".repeat(value_len / 2),
            ));
        }
    }
    for keys in [0usize, 1, 15, 16, 17, 100] {
        let pairs: Vec<String> = (0..keys).map(|i| format!("\"k{i}\":\"v\"")).collect();
        rows.push(format!("{{{}}}", pairs.join(",")));
    }
    for pad in [0usize, 1, 4000, 4090, 4094, 4095, 4096, 4097, 5000] {
        rows.push(format!("{{\"a\":\"b\"}}{}", " ".repeat(pad)));
    }
    let mut verdicts = Vec::new();
    for row in &rows {
        let old = validate_dimension_filter(row);
        assert_eq!(
            old,
            crate::alerting_filter::validate_dimension_filter(row),
            "{}",
            &row[..row.len().min(80)]
        );
        verdicts.push(old);
    }
    // literal anchors, computed by hand: key 128 / value 1024 pass, 129 / 1025 do not; 16 keys pass, 17 do not; 4096 passes
    assert_eq!(
        validate_dimension_filter(&obj(&"k".repeat(128), &"v".repeat(1024))),
        Ok(())
    );
    assert_eq!(
        validate_dimension_filter(&obj(&"k".repeat(129), "v")),
        Err("has a key or value that is too long")
    );
    assert_eq!(
        validate_dimension_filter(&obj("k", &"v".repeat(1025))),
        Err("has a key or value that is too long")
    );
    assert!(verdicts.iter().any(Result::is_ok) && verdicts.iter().any(Result::is_err));
}

// ---------------------------------------------------------------------------------------------------------------------------
// matches_dimension_filter: the same selection, and the logging seam is called exactly where the old code logged
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn qa_d3a2_matches_dimension_filter_selects_and_calls_the_seam_exactly_as_the_old_code_logged() {
    let mut rng = Rng(0xD3A2_0002);
    let (mut selected, mut not_selected, mut seam_calls) = (0usize, 0usize, 0usize);
    for round in 0..30_000 {
        let filter = if rng.chance(8) {
            None
        } else {
            Some(gen_filter(&mut rng))
        };
        // label sets built from the filter's own keys when it parses, so that selection is exercised and not only rejection
        let mut labels = gen_labels(&mut rng);
        if let Some(Ok(pairs)) = filter
            .as_deref()
            .map(serde_json::from_str::<HashMap<String, String>>)
            && rng.chance(2)
        {
            for (k, v) in pairs {
                if rng.chance(5) {
                    labels.insert(k, format!("{v}x"));
                } else if !rng.chance(8) {
                    labels.insert(k, v);
                }
            }
        }
        let id = rule_id(round);
        take_malformed();
        let old = matches_dimension_filter(id, filter.as_deref(), &labels);
        let old_calls = take_malformed();
        let mut new_calls = Vec::new();
        let new = crate::alerting_filter::matches_dimension_filter(
            id,
            filter.as_deref(),
            &labels,
            |rule| new_calls.push(rule),
        );
        assert_eq!(
            (old, &old_calls),
            (new, &new_calls),
            "round {round}: {filter:?} {labels:?}"
        );
        assert!(old_calls.len() <= 1 && old_calls.iter().all(|c| *c == id));
        seam_calls += old_calls.len();
        if old {
            selected += 1;
        } else {
            not_selected += 1;
        }
    }
    assert!(
        selected >= 3000 && not_selected >= 3000 && seam_calls >= 2000,
        "{selected} {not_selected} {seam_calls}"
    );
}

#[test]
fn qa_d3a2_matches_dimension_filter_literals_case_missing_keys_and_non_strings() {
    let id = rule_id(1);
    let labels: HashMap<String, String> = [("mount", "/Data"), ("iface", "eth0")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let calls = RefCell::new(0usize);
    let m = |filter: Option<&str>| {
        crate::alerting_filter::matches_dimension_filter(id, filter, &labels, |_| {
            *calls.borrow_mut() += 1
        })
    };
    assert!(m(None) && m(Some("{}")));
    assert!(m(Some(r#"{"mount":"/Data"}"#)));
    assert!(
        !m(Some(r#"{"mount":"/data"}"#)),
        "values are case sensitive"
    );
    assert!(!m(Some(r#"{"Mount":"/Data"}"#)), "keys are case sensitive");
    assert!(
        !m(Some(r#"{"mount":"/Data","missing":"x"}"#)),
        "a key the label set lacks selects nothing"
    );
    assert!(!m(Some(r#"{"mount":"/Data "}"#)), "no trimming");
    assert!(m(Some(r#"{"mount":"/Data","iface":"eth0"}"#)));
    // the LAST of a repeated key wins in the evaluator (a HashMap): the routes refuse such a filter, a stored one still evaluates
    assert!(m(Some(r#"{"mount":"/data","mount":"/Data"}"#)));
    assert!(!m(Some(r#"{"mount":"/Data","mount":"/data"}"#)));
    assert_eq!(*calls.borrow(), 0, "none of the above is malformed");
    for malformed in [
        r#"{"mount":1}"#,
        r#"{"mount":null}"#,
        "[]",
        "null",
        "",
        "mount=/Data",
        r#"{"a":["b"]}"#,
        r#"{"a":{}}"#,
    ] {
        assert!(!m(Some(malformed)), "{malformed}");
    }
    assert_eq!(
        *calls.borrow(),
        8,
        "one call per evaluation of a filter that does not parse"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------
// compute_dim_hash: the persisted value
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn qa_d3a2_compute_dim_hash_is_the_old_function_over_random_label_sets() {
    let mut rng = Rng(0xD3A2_0003);
    let mut seen = std::collections::HashSet::new();
    for round in 0..40_000 {
        let labels = gen_labels(&mut rng);
        let old = compute_dim_hash(&labels);
        assert_eq!(
            old,
            crate::alerting_filter::compute_dim_hash(&labels),
            "round {round}: {labels:?}"
        );
        if labels.is_empty() {
            assert_eq!(old, "default");
        } else {
            assert!(
                old.len() == 16
                    && old
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{old}"
            );
        }
        seen.insert(old);
    }
    assert!(
        seen.len() > 5000,
        "the corpus produces too few distinct hashes: {}",
        seen.len()
    );
    // the maps are built in random insertion order; the hash must not depend on it
    let a: HashMap<String, String> = [("a", "1"), ("b", "2"), ("c", "3")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let b: HashMap<String, String> = [("c", "3"), ("a", "1"), ("b", "2")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert_eq!(
        crate::alerting_filter::compute_dim_hash(&a),
        crate::alerting_filter::compute_dim_hash(&b)
    );
}

// ---------------------------------------------------------------------------------------------------------------------------
// the wire shape of a metric point
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn qa_d3a2_a_metric_point_deserializes_exactly_as_it_did_in_the_evaluator() {
    let mut rng = Rng(0xD3A2_0004);
    let numbers = [
        "1",
        "-0",
        "1.5",
        "1e2",
        "1E+2",
        "1e-400",
        "1e400",
        "99999999999999999999",
        "0.1",
        "-1",
        "\"1\"",
        "null",
        "true",
        "",
        "NaN",
        "Infinity",
        ".5",
        "1.",
        "01",
        "+1",
        "0x10",
        "1e308",
        "1.7976931348623157e308",
        "5e-324",
        "0.30000000000000004",
        "123456789012345678",
    ];
    let mut ok = 0usize;
    for round in 0..6000 {
        let key = match rng.below(8) {
            0 => "\"metric_key\":null".to_string(),
            1 => "\"metric_key\":1".to_string(),
            _ => format!("\"metric_key\":{}", js(&rand_string(&mut rng, 3))),
        };
        let labels = match rng.below(8) {
            0 => String::new(),
            1 => ",\"labels\":null".to_string(),
            2 => ",\"labels\":{\"a\":1}".to_string(),
            3 => ",\"labels\":[]".to_string(),
            4 => ",\"labels\":{\"a\":\"b\",\"a\":\"c\"}".to_string(),
            _ => {
                let pairs: Vec<String> = gen_labels(&mut rng)
                    .iter()
                    .map(|(k, v)| format!("{}:{}", js(k), js(v)))
                    .collect();
                format!(",\"labels\":{{{}}}", pairs.join(","))
            }
        };
        let value = match rng.below(10) {
            0 => String::new(),
            _ => format!(",\"value\":{}", rng.pick(&numbers)),
        };
        let extra = if rng.chance(4) {
            ",\"extra\":{\"x\":[1,2]}"
        } else {
            ""
        };
        let mut fields = vec![
            key,
            labels.trim_start_matches(',').to_string(),
            value.trim_start_matches(',').to_string(),
            extra.trim_start_matches(',').to_string(),
        ];
        fields.retain(|f| !f.is_empty());
        if rng.chance(3) {
            fields.reverse();
        }
        let text = format!("{{{}}}", fields.join(","));
        let old = serde_json::from_str::<MetricPoint>(&text);
        let new = serde_json::from_str::<crate::alerting_judge::MetricPoint>(&text);
        match (&old, &new) {
            (Ok(o), Ok(n)) => {
                ok += 1;
                assert_eq!(
                    (&o.metric_key, &o.labels, o.value.to_bits()),
                    (&n.metric_key, &n.labels, n.value.to_bits()),
                    "round {round}: {text}"
                );
            }
            (Err(o), Err(n)) => assert_eq!(o.to_string(), n.to_string(), "round {round}: {text}"),
            _ => panic!(
                "round {round}: the two disagree on {text}: old {:?} new {:?}",
                old.is_ok(),
                new.is_ok()
            ),
        }
        // the payload as the evaluator reads it: an array of points
        let array = format!("[{text},{text}]");
        assert_eq!(
            serde_json::from_str::<Vec<MetricPoint>>(&array).is_ok(),
            serde_json::from_str::<Vec<crate::alerting_judge::MetricPoint>>(&array).is_ok(),
            "{array}"
        );
    }
    assert!(ok >= 1000, "{ok}");
    // the shape in literal terms: `labels` defaults to empty, an unknown field is ignored, `value` is required
    let p: crate::alerting_judge::MetricPoint =
        serde_json::from_str(r#"{"metric_key":"m","value":2,"zzz":true}"#).unwrap();
    assert_eq!(
        (p.metric_key.as_str(), p.labels.len(), p.value),
        ("m", 0, 2.0)
    );
    assert!(
        serde_json::from_str::<crate::alerting_judge::MetricPoint>(r#"{"metric_key":"m"}"#)
            .is_err()
    );
    assert!(serde_json::from_str::<crate::alerting_judge::MetricPoint>(r#"{"value":1}"#).is_err());
}

// ---------------------------------------------------------------------------------------------------------------------------
// judge_message: the verdict logic over the points
// ---------------------------------------------------------------------------------------------------------------------------

fn answer(salt: u64, call: usize, value: f64) -> Option<f64> {
    let mut r = Rng(salt ^ (call as u64).wrapping_mul(0x1234_5678_9ABC_DEF1));
    match r.below(10) {
        0 | 1 => None,
        2 => Some(f64::NAN),
        3 => Some(f64::INFINITY),
        4 => Some(-0.0),
        5 => Some(value),
        _ => Some(r.below(2000) as f64 / 10.0 - 20.0),
    }
}

const METRICS: &[&str] = &["cpu.total", "disk.used_pct", "mem.used", "unreferenced"];
const COMPARATORS: &[&str] = &[
    "Above", "Below", "above", "below", "ABOVE", "gt", ">", "", "Sideways",
];
const RULE_FILTERS: &[Option<&str>] = &[
    None,
    Some("{}"),
    Some(r#"{"mount":"/"}"#),
    Some(r#"{"mount":"/data"}"#),
    Some(r#"{"iface":"eth0","mount":"/"}"#),
    Some("not json"),
    Some("[]"),
    Some(r#"{"mount":1}"#),
    Some(r#"{"é":"é"}"#),
    Some(""),
];

fn gen_rule(rng: &mut Rng, n: usize) -> EvaluatorRule {
    let filter = if rng.chance(5) {
        Some(gen_filter(rng))
    } else {
        rng.pick(RULE_FILTERS).map(str::to_string)
    };
    EvaluatorRule {
        id: rule_id(n),
        user_id: Uuid::from_u128(1),
        cluster_id: Uuid::from_u128(2),
        metric_key: rng.pick(&METRICS[..3]).to_string(),
        dimension_filter_json: filter,
        comparator: rng.pick(COMPARATORS).to_string(),
        warn_enabled: rng.chance(2),
        warn_threshold: rng.below(150) as i32 - 10,
        crit_enabled: rng.chance(2),
        crit_threshold: rng.below(150) as i32 - 10,
        cooldown_seconds: 300,
        channels_json: None,
        target_user_id: None,
        group_id: None,
    }
}

fn gen_points(rng: &mut Rng) -> Vec<(String, HashMap<String, String>, f64)> {
    let mounts = ["/", "/data", "/var"];
    (0..rng.below(9))
        .map(|_| {
            let mut labels = HashMap::new();
            if rng.chance(2) {
                labels.insert("mount".to_string(), rng.pick(&mounts).to_string());
            }
            if rng.chance(3) {
                labels.insert("iface".to_string(), "eth0".to_string());
            }
            if rng.chance(6) {
                labels.insert("\u{e9}".to_string(), "\u{e9}".to_string());
            }
            let value = *rng.pick(&[0.0, 50.0, 79.9, 80.0, 95.0, 100.0, f64::NAN, -0.0, 1e308]);
            (rng.pick(METRICS).to_string(), labels, value)
        })
        .collect()
}

type TriggerRow = (Uuid, String, u64, String);
type VerdictRow = (Uuid, Vec<String>, Vec<String>);

fn rows(
    triggers: &HashMap<Uuid, crate::alerting::RuleTrigger>,
    verdicts: &HashMap<Uuid, (HashSet<String>, HashSet<String>)>,
) -> (Vec<TriggerRow>, Vec<VerdictRow>) {
    let mut t: Vec<TriggerRow> = triggers
        .iter()
        .map(|(id, t)| {
            assert_eq!(*id, t.rule.id);
            (
                *id,
                t.severity.to_string(),
                t.avg_value.to_bits(),
                t.dim_hash.clone(),
            )
        })
        .collect();
    t.sort();
    let mut v: Vec<VerdictRow> = verdicts
        .iter()
        .map(|(id, (breaching, clear))| {
            let sorted = |s: &HashSet<String>| {
                let mut x: Vec<String> = s.iter().cloned().collect();
                x.sort();
                x
            };
            (*id, sorted(breaching), sorted(clear))
        })
        .collect();
    v.sort();
    (t, v)
}

#[test]
fn qa_d3a2_judge_message_gives_the_same_triggers_verdicts_window_calls_and_seam_calls_as_before() {
    let mut rng = Rng(0xD3A2_0005);
    let (mut fired, mut clear_seen, mut seam_seen, mut warm_up_none) =
        (0usize, 0usize, 0usize, 0usize);
    for round in 0..6000 {
        let n_rules = rng.below(6);
        let rules: Vec<EvaluatorRule> = (0..n_rules).map(|i| gen_rule(&mut rng, i)).collect();
        let points = gen_points(&mut rng);
        let salt = rng.next();

        let old_metrics: Vec<MetricPoint> = points
            .iter()
            .map(|(k, l, v)| MetricPoint {
                metric_key: k.clone(),
                labels: l.clone(),
                value: *v,
            })
            .collect();
        let new_metrics: Vec<crate::alerting_judge::MetricPoint> = points
            .iter()
            .map(|(k, l, v)| crate::alerting_judge::MetricPoint {
                metric_key: k.clone(),
                labels: l.clone(),
                value: *v,
            })
            .collect();

        let mut old_calls: Vec<(String, String, u64)> = Vec::new();
        take_malformed();
        let (old_triggers, old_verdicts) = judge_message(
            &rules,
            &TelemetryAccepted {
                metrics: old_metrics,
            },
            |m, dim| {
                old_calls.push((m.metric_key.clone(), dim.to_string(), m.value.to_bits()));
                answer(salt, old_calls.len(), m.value)
            },
        );
        let old_seam = take_malformed();

        let mut new_calls: Vec<(String, String, u64)> = Vec::new();
        let mut new_seam: Vec<Uuid> = Vec::new();
        let (new_triggers, new_verdicts) = crate::alerting_judge::judge_message(
            &rules,
            &new_metrics,
            |m, dim| {
                new_calls.push((m.metric_key.clone(), dim.to_string(), m.value.to_bits()));
                answer(salt, new_calls.len(), m.value)
            },
            |rule| new_seam.push(rule),
        );

        assert_eq!(
            old_calls, new_calls,
            "round {round}: the window is asked the same questions in the same order"
        );
        assert_eq!(
            old_seam, new_seam,
            "round {round}: the seam is called for the same rules in the same order"
        );
        let old_v: HashMap<Uuid, (HashSet<String>, HashSet<String>)> = old_verdicts
            .rules
            .into_iter()
            .map(|(id, v)| (id, (v.breaching, v.clear)))
            .collect();
        let new_v: HashMap<Uuid, (HashSet<String>, HashSet<String>)> = new_verdicts
            .rules
            .into_iter()
            .map(|(id, v)| (id, (v.breaching, v.clear)))
            .collect();
        assert_eq!(
            rows(&old_triggers, &old_v),
            rows(&new_triggers, &new_v),
            "round {round}"
        );
        fired += old_triggers.len();
        clear_seen += old_v.values().map(|(_, c)| c.len()).sum::<usize>();
        seam_seen += old_seam.len();
        warm_up_none += (old_calls.len() < points.len()) as usize;
    }
    assert!(
        fired >= 200 && clear_seen >= 500 && seam_seen >= 200 && warm_up_none >= 100,
        "{fired} {clear_seen} {seam_seen} {warm_up_none}"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------
// the readers of the stored metadata and the verdict queries
// ---------------------------------------------------------------------------------------------------------------------------

fn gen_metadata(rng: &mut Rng, uuids: &[Uuid]) -> Option<String> {
    if rng.chance(8) {
        return None;
    }
    if rng.chance(10) {
        return Some(
            rng.pick(&["", "null", "[]", "1", "\"x\"", "{", "{\"rule_id\":", "[{}]"])
                .to_string(),
        );
    }
    let uuid_text = |rng: &mut Rng| match rng.below(8) {
        0 => js(&rand_string(rng, 2)),
        1 => "7".to_string(),
        2 => "null".to_string(),
        3 => js(&uuids[0].simple().to_string()),
        4 => js(&uuids[1].to_string().to_uppercase()),
        _ => js(&rng.pick(uuids).to_string()),
    };
    let mut parts = Vec::new();
    if rng.chance(2) {
        parts.push(format!("\"rule_id\":{}", uuid_text(rng)));
    }
    if rng.chance(2) {
        let dim = match rng.below(4) {
            0 => "5".to_string(),
            1 => "null".to_string(),
            _ => js(rng.pick(&["default", "d1", "d2", "ad5c8b8f9b354048"])),
        };
        parts.push(format!("\"dim_hash\":{dim}"));
    }
    if rng.chance(2) {
        parts.push(format!("\"group_id\":{}", uuid_text(rng)));
    }
    if rng.chance(2) {
        let list = match rng.below(6) {
            0 => "[]".to_string(),
            1 => "\"x\"".to_string(),
            2 => "null".to_string(),
            _ => format!(
                "[{}]",
                (0..rng.below(4) + 1)
                    .map(|_| uuid_text(rng))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        };
        parts.push(format!("\"rule_ids\":{list}"));
    }
    if rng.chance(2) {
        let keys = match rng.below(5) {
            0 => "1".to_string(),
            1 => "[1,\"a\",null,\"b\"]".to_string(),
            _ => format!(
                "[{}]",
                (0..rng.below(3))
                    .map(|_| js(rng.pick(&["cpu.total", "disk.used_pct"])))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        };
        parts.push(format!("\"metric_keys\":{keys}"));
    }
    if rng.chance(3) {
        parts.push("\"metric_key\":\"cpu.total\",\"avg_value\":1.5,\"threshold\":90".to_string());
    }
    // a key may repeat (serde_json keeps the last for a Value)
    if rng.chance(8) && !parts.is_empty() {
        let again = parts[rng.below(parts.len())].clone();
        parts.push(again);
    }
    Some(format!("{{{}}}", parts.join(",")))
}

#[test]
fn qa_d3a2_the_metadata_readers_and_the_verdict_queries_answer_as_before() {
    let mut rng = Rng(0xD3A2_0006);
    let uuids: Vec<Uuid> = (0..6).map(rule_id).collect();
    let dims = ["default", "d1", "d2", "ad5c8b8f9b354048"];
    let (mut resolvable, mut held, mut parsed) = (0usize, 0usize, 0usize);
    for round in 0..20_000 {
        // the same verdicts recorded into both
        let mut old_verdicts = Verdicts::default();
        let mut new_verdicts = crate::alerting_judge::Verdicts::default();
        for _ in 0..rng.below(10) {
            let (rule, dim, breached) = (*rng.pick(&uuids), *rng.pick(&dims), rng.chance(2));
            old_verdicts.record(rule, dim, breached);
            new_verdicts.record(rule, dim, breached);
        }
        let meta = gen_metadata(&mut rng, &uuids);
        let meta = meta.as_deref();
        let rule = if rng.chance(5) {
            None
        } else {
            Some(*rng.pick(&uuids))
        };
        let (o, n) = (
            old_verdicts.may_resolve(rule, meta),
            new_verdicts.may_resolve(rule, meta),
        );
        assert_eq!(o, n, "round {round}: {rule:?} {meta:?}");
        resolvable += o as usize;
        let group: Vec<Uuid> = (0..rng.below(4)).map(|_| *rng.pick(&uuids)).collect();
        assert_eq!(
            old_verdicts.group_is_clear(&group),
            new_verdicts.group_is_clear(&group),
            "round {round}"
        );
        for id in &uuids {
            assert_eq!(
                old_verdicts.rule_is_clear(*id),
                new_verdicts.rule_is_clear(*id),
                "round {round}"
            );
            for dim in dims {
                assert_eq!(
                    old_verdicts.dimension_is_clear(*id, dim),
                    new_verdicts.dimension_is_clear(*id, dim),
                    "round {round}"
                );
            }
        }
        let (og, ng) = (
            GroupIncidentRef::parse(meta),
            crate::alerting_judge::GroupIncidentRef::parse(meta),
        );
        assert_eq!(
            og.as_ref()
                .map(|g| (g.group_id, g.rule_ids.clone(), g.metric_keys.clone())),
            ng.as_ref()
                .map(|g| (g.group_id, g.rule_ids.clone(), g.metric_keys.clone())),
            "round {round}: {meta:?}"
        );
        parsed += og.is_some() as usize;
        let key = if rng.chance(2) {
            CooldownKey::Rule {
                rule_id: *rng.pick(&uuids),
                dim_hash: rng.pick(&dims),
            }
        } else {
            CooldownKey::Group {
                group_id: *rng.pick(&uuids),
            }
        };
        let (oh, nh) = (
            incident_holds_cooldown(meta, &key),
            crate::alerting_judge::incident_holds_cooldown(meta, &key),
        );
        assert_eq!(oh, nh, "round {round}: {meta:?} {key:?}");
        held += oh as usize;
    }
    assert!(
        resolvable >= 2000 && held >= 300 && parsed >= 150,
        "{resolvable} {held} {parsed}"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------
// the window rules
// ---------------------------------------------------------------------------------------------------------------------------

const I64_EDGES: &[i64] = &[
    i64::MIN,
    i64::MIN + 1,
    -600_001,
    -1,
    0,
    1,
    29_999,
    30_000,
    30_001,
    59_999,
    60_000,
    60_001,
    599_999,
    600_000,
    600_001,
    1_000_000,
    i64::MAX - 1,
    i64::MAX,
];

#[test]
fn qa_d3a2_the_time_arithmetic_of_the_window_is_the_old_arithmetic_on_every_edge_pair() {
    use crate::alerting_window as w;
    // the constants themselves
    assert_eq!(
        (
            w::RETENTION_SECS,
            w::RETENTION_MS,
            w::MAX_SERIES_PER_CLUSTER,
            w::SERVER_QUOTA_DIVISOR,
            w::MAX_WINDOW_SAMPLES
        ),
        (
            RETENTION_SECS,
            RETENTION_MS,
            MAX_SERIES_PER_CLUSTER,
            SERVER_QUOTA_DIVISOR,
            MAX_WINDOW_SAMPLES
        )
    );
    assert_eq!(
        (
            w::SWEEP_INTERVAL_MS,
            w::CAP_SWEEP_INTERVAL_MS,
            w::RUN_SWEEP_INTERVAL_MS,
            w::REFUSAL_LOG_INTERVAL_MS,
            w::DEFAULT_WINDOW_SAMPLES
        ),
        (
            SWEEP_INTERVAL_MS,
            CAP_SWEEP_INTERVAL_MS,
            RUN_SWEEP_INTERVAL_MS,
            REFUSAL_LOG_INTERVAL_MS,
            DEFAULT_WINDOW_SAMPLES
        )
    );
    assert_eq!(
        (w::PEER_ALIVE_MS, w::PEER_LOG_INTERVAL_MS),
        (PEER_ALIVE_MS, PEER_LOG_INTERVAL_MS)
    );
    // the old IdleSweeper::due, line 777 of alert_window.rs at 9889d0f7
    let old_due =
        |last_ms: i64, now_ms: i64| now_ms.saturating_sub(last_ms) >= RUN_SWEEP_INTERVAL_MS;
    let (mut expired, mut due) = (0usize, 0usize);
    for &last in I64_EDGES {
        for &now in I64_EDGES {
            assert_eq!(
                is_expired(last, now),
                w::is_expired(last, now),
                "{last} {now}"
            );
            assert_eq!(
                old_due(last, now),
                w::idle_sweep_due(last, now),
                "{last} {now}"
            );
            expired += w::is_expired(last, now) as usize;
            due += w::idle_sweep_due(last, now) as usize;
        }
    }
    assert!(expired > 10 && due > 10);
    for max in [
        0usize,
        1,
        2,
        3,
        4,
        5,
        7,
        8,
        20_000,
        usize::MAX - 1,
        usize::MAX,
    ] {
        assert_eq!(server_quota(max), w::server_quota(max), "{max}");
    }
    // the continuation rule
    let sessions = ["", "a", "b", "a "];
    let stored = [
        None,
        Some(0),
        Some(1),
        Some(2),
        Some(u64::MAX - 1),
        Some(u64::MAX),
    ];
    let seqs = [0u64, 1, 2, 3, u64::MAX - 1, u64::MAX];
    let mut continued = 0usize;
    for ss in sessions {
        for st in stored {
            for s in sessions {
                for seq in seqs {
                    let old = window_continues(ss, st, s, seq);
                    assert_eq!(
                        old,
                        w::window_continues(ss, st, s, seq),
                        "{ss:?} {st:?} {s:?} {seq}"
                    );
                    continued += old as usize;
                }
            }
        }
    }
    assert!(continued >= 10, "{continued}");
}

#[test]
fn qa_d3a2_series_push_matches_the_old_series_on_random_streams() {
    let mut rng = Rng(0xD3A2_0007);
    let values = [
        0.0,
        1.0,
        -1.0,
        0.1,
        0.2,
        0.30000000000000004,
        1e308,
        -1e308,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -0.0,
        5e-324,
        100.0,
    ];
    let sessions = ["", "a", "b"];
    for window in [0usize, 1, 2, 3, 4, 10, 1024] {
        let mut old = Series::fresh(window);
        let mut new = crate::alerting_window::Series::fresh(window);
        let (mut last_seq, mut now) = (0u64, 0i64);
        let mut answered = 0usize;
        for step in 0..3000 {
            now = match rng.below(12) {
                0 => now.wrapping_sub(rng.below(1000) as i64),
                1 => *rng.pick(I64_EDGES),
                _ => now.saturating_add(rng.below(3000) as i64),
            };
            let seq = match rng.below(10) {
                0 => 0,
                1 => u64::MAX,
                2 => last_seq,
                3 => last_seq.wrapping_add(2),
                _ => last_seq.wrapping_add(1),
            };
            last_seq = seq;
            let value = if rng.chance(4) {
                *rng.pick(&values)
            } else {
                rng.below(1000) as f64 / 7.0
            };
            let session = *rng.pick(&sessions);
            let (a, b) = (
                old.push(now, value, session, seq),
                new.push(now, value, session, seq),
            );
            assert_eq!(
                a.map(f64::to_bits),
                b.map(f64::to_bits),
                "window {window} step {step}"
            );
            answered += a.is_some() as usize;
            assert_eq!(old.window_size, new.window_size);
            assert_eq!(
                old.ring.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
                new.ring.iter().map(|v| v.to_bits()).collect::<Vec<_>>()
            );
            assert_eq!(
                old.sum.to_bits(),
                new.sum.to_bits(),
                "window {window} step {step}"
            );
            assert_eq!(
                (
                    &old.last_session,
                    old.last_seq,
                    old.last_was_finite,
                    old.last_ms
                ),
                (
                    &new.last_session,
                    new.last_seq,
                    new.last_was_finite,
                    new.last_ms
                )
            );
        }
        assert!(answered > 20, "window {window}: {answered}");
    }
}

#[test]
fn qa_d3a2_release_and_the_presence_tracker_match_the_old_ones_on_random_sequences() {
    let mut rng = Rng(0xD3A2_0008);
    // release
    for _ in 0..2000 {
        let mut old: HashMap<Uuid, usize> = HashMap::new();
        for i in 0..rng.below(5) {
            old.insert(rule_id(i), rng.below(4));
        }
        let mut new = old.clone();
        let (server, n) = (
            rule_id(rng.below(6)),
            *rng.pick(&[0usize, 1, 2, 3, usize::MAX]),
        );
        release(&mut old, server, n);
        crate::alerting_window::release(&mut new, server, n);
        assert_eq!(old, new);
    }
    // the tracker: 70 other ids (past its bound of 64), our own id, odd clocks
    let own = rule_id(1000);
    let ids: Vec<Uuid> = (0..70)
        .map(|i| rule_id(2000 + i))
        .chain(std::iter::once(own))
        .collect();
    let steps = [
        0i64, 1, 29_999, 30_000, 30_001, 59_999, 60_000, 60_001, 1_000_000,
    ];
    for _ in 0..40 {
        let mut old = PresenceTracker::new(own);
        let mut new = crate::alerting_window::PresenceTracker::new(own);
        let mut now = 0i64;
        let mut logged = 0usize;
        for step in 0..600 {
            now = match rng.below(15) {
                0 => *rng.pick(I64_EDGES),
                1 => now.wrapping_sub(rng.below(100_000) as i64),
                _ => now.saturating_add(*rng.pick(&steps)),
            };
            let id = if rng.chance(3) {
                *rng.pick(&ids)
            } else {
                ids[rng.below(8)]
            };
            let (a, b) = (old.heard(id, now), new.heard(id, now));
            assert_eq!(a, b, "step {step}");
            logged += a.is_some() as usize;
            let sorted = |m: &HashMap<Uuid, i64>| {
                let mut v: Vec<(Uuid, i64)> = m.iter().map(|(k, v)| (*k, *v)).collect();
                v.sort();
                v
            };
            assert_eq!(sorted(&old.peers), sorted(&new.peers), "step {step}");
        }
        assert!(logged >= 1);
    }
    // the beat: what is written and what is read back
    for id in &ids {
        assert_eq!(
            presence_beat(*id),
            crate::alerting_window::presence_beat(*id)
        );
    }
    let good = presence_beat(ids[3]);
    let good_text = String::from_utf8(good.clone()).unwrap();
    let mut payloads: Vec<Vec<u8>> = vec![
        good.clone(),
        Vec::new(),
        b"null".to_vec(),
        b"{}".to_vec(),
        b"[1]".to_vec(),
        b"\xff\xfe".to_vec(),
        b"{\"instance\":1}".to_vec(),
        b"{\"instance\":\"x\"}".to_vec(),
        format!("{good_text} ").into_bytes(),
        format!("{good_text}x").into_bytes(),
        format!(" {good_text}").into_bytes(),
        good_text.replace('{', "{\"extra\":1,").into_bytes(),
        good_text.to_uppercase().into_bytes(),
        good_text.replace('-', "").into_bytes(),
        good_text
            .replace("\"instance\":\"", "\"instance\":\"urn:uuid:")
            .into_bytes(),
        good_text
            .replace("\"instance\":\"", "\"instance\":\"{")
            .replace("\"}", "}\"}")
            .into_bytes(),
        good_text.replace("instance", "instanc3").into_bytes(),
        format!("{good_text}{good_text}").into_bytes(),
    ];
    payloads.push(good[..good.len() - 1].to_vec());
    for p in &payloads {
        assert_eq!(
            parse_presence_beat(p),
            crate::alerting_window::parse_presence_beat(p),
            "{:?}",
            String::from_utf8_lossy(p)
        );
    }
    assert_eq!(
        crate::alerting_window::parse_presence_beat(&good),
        Some(ids[3])
    );
}

#[test]
fn qa_d3a2_the_hash_input_is_ordered_by_the_bytes_of_the_key_and_by_nothing_else() {
    // Expected values computed OUTSIDE the code: `printf '%s' 'aa=1,b=2' | sha256sum | cut -c1-16` (coreutils). The rows are the
    // ones where the common wrong orders (by length of the key, by value, by character class, case-folded) disagree with the
    // byte order of the key: a mutant that sorts by `(len, key)` passed every test of this crate (only the backend's golden test saw it).
    // (the labels, the text that is hashed, the first 16 hex digits of its SHA-256)
    type Row<'a> = (&'a [(&'a str, &'a str)], &'a str, &'a str);
    let rows: &[Row] = &[
        (&[("b", "2"), ("aa", "1")], "aa=1,b=2", "6f77963f431f9d68"),
        (&[("9", "y"), ("10", "x")], "10=x,9=y", "a39eb59f8e6d8a52"),
        (&[("a", "1"), ("B", "2")], "B=2,a=1", "ed63df725c6d46e8"),
        (
            &[("a_b", "3"), ("a.b", "2"), ("a-b", "1")],
            "a-b=1,a.b=2,a_b=3",
            "8aa643181e9cb59f",
        ),
        (&[("ab", "2"), ("a", "1")], "a=1,ab=2", "3b56f3ed8a7a8707"),
        (
            &[("\u{e9}", "1"), ("z", "2"), ("Z", "3")],
            "Z=3,z=2,\u{e9}=1",
            "10c91547c2ad0c3e",
        ),
        (&[("a", ""), ("b", "")], "a=,b=", "ed19ad3e7eb00be8"),
        (&[("k", "v=w")], "k=v=w", "2a0a7e8d24bc32a4"),
        (&[("w", "x"), ("k", "v")], "k=v,w=x", "e959552c3b5fcdc1"),
    ];
    for (pairs, input, expected) in rows {
        let labels: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        assert_eq!(
            crate::alerting_filter::compute_dim_hash(&labels),
            *expected,
            "{input}"
        );
        assert_eq!(
            compute_dim_hash(&labels),
            *expected,
            "{input}: the oracle (the code before the move) agrees"
        );
    }
    // nine pairs inserted in an order that is not the sorted one
    let nine: HashMap<String, String> = [
        ("q", "r"),
        ("a", "b"),
        ("m", "n"),
        ("c", "d"),
        ("o", "p"),
        ("e", "f"),
        ("k", "l"),
        ("g", "h"),
        ("i", "j"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    assert_eq!(
        crate::alerting_filter::compute_dim_hash(&nine),
        "9a4b7886d404277b"
    );
}
