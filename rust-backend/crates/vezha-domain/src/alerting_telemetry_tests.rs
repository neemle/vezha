//! VEZHA-34 D5 (note Q7 of the D3a2 QA): the telemetry payload of the NATS message `vezha.telemetry.accepted`
//! (`TelemetryAccepted`, with the `MetricPoint` it carries) lives in the domain crate next to `judge_message`, which is the only
//! rule that reads it. It derives `Deserialize` over `Uuid` fields, which needs the feature `serde` of `uuid` (the one feature the
//! domain manifest now asks for; no random source: see `scripts/ci/check-domain-deps.sh`, 2c).
//!
//! The wire is pinned by a DIFFERENTIAL: the struct exactly as it was in `vezha-backend/src/alert_eval.rs` (the oracle below,
//! with its `MetricPoint` of `9889d0f7`, the same three fields) and the moved one read the same texts: a generated corpus of valid
//! payloads, of every kind of malformed one, and of the hand-written edges (id spellings, number ranges, unknown and repeated
//! keys). Both must accept the same texts with the same values and refuse the same texts with the same error message.

use crate::alerting_judge::{MetricPoint, TelemetryAccepted};
use serde::Deserialize;
use std::collections::HashMap;
use uuid::Uuid;

// ---- ORACLE: the old definitions, verbatim (alert_eval.rs of the base commit), in a module of their own so that they carry
// the OLD NAMES: serde's error texts name the struct (`expected struct TelemetryAccepted`), and the texts are compared too
mod old {
    use super::*;

    #[derive(Deserialize, Clone)]
    pub(super) struct MetricPoint {
        pub(super) metric_key: String,
        #[serde(default)]
        pub(super) labels: HashMap<String, String>,
        pub(super) value: f64,
    }

    #[derive(Deserialize, Clone)]
    pub(super) struct TelemetryAccepted {
        pub(super) server_id: Uuid,
        #[serde(default)]
        pub(super) cluster_id: Option<Uuid>,
        pub(super) session_id: String,
        pub(super) seq: u64,
        pub(super) metrics: Vec<MetricPoint>,
    }
}

/// What a payload says, comparable: the ids, the session, the sequence and, per metric, the key, the sorted labels and the BITS
/// of the value (a `NaN` or `-0.0` that came back different would show).
type Seen = (
    Uuid,
    Option<Uuid>,
    String,
    u64,
    Vec<(String, Vec<(String, String)>, u64)>,
);

fn labels_of(map: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    v.sort();
    v
}

fn old_read(text: &str) -> Result<Seen, String> {
    let t: old::TelemetryAccepted = serde_json::from_str(text).map_err(|e| e.to_string())?;
    Ok((
        t.server_id,
        t.cluster_id,
        t.session_id,
        t.seq,
        t.metrics
            .iter()
            .map(|m| {
                (
                    m.metric_key.clone(),
                    labels_of(&m.labels),
                    m.value.to_bits(),
                )
            })
            .collect(),
    ))
}

fn new_read(text: &str) -> Result<Seen, String> {
    let t: TelemetryAccepted = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let metrics: &Vec<MetricPoint> = &t.metrics;
    Ok((
        t.server_id,
        t.cluster_id,
        t.session_id.clone(),
        t.seq,
        metrics
            .iter()
            .map(|m| {
                (
                    m.metric_key.clone(),
                    labels_of(&m.labels),
                    m.value.to_bits(),
                )
            })
            .collect(),
    ))
}

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[(self.next() as usize) % xs.len()]
    }
}

const IDS: &[&str] = &[
    "\"123e4567-e89b-12d3-a456-426614174000\"",
    "\"123E4567-E89B-12D3-A456-426614174000\"",
    "\"123e4567e89b12d3a456426614174000\"",
    "\"{123e4567-e89b-12d3-a456-426614174000}\"",
    "\"urn:uuid:123e4567-e89b-12d3-a456-426614174000\"",
    "\"00000000-0000-0000-0000-000000000000\"",
    "\"ffffffff-ffff-ffff-ffff-ffffffffffff\"",
    "\"123e4567-e89b-12d3-a456-42661417400\"",
    "\"123e4567-e89b-12d3-a456-4266141740000\"",
    "\"123e4567-e89b-12d3-a456-42661417400g\"",
    "\" 123e4567-e89b-12d3-a456-426614174000\"",
    "\"\"",
    "null",
    "123",
    "true",
    "[]",
    "{}",
    "\"not-an-id\"",
];

const SESSIONS: &[&str] = &[
    "\"s\"",
    "\"\"",
    "\"a-b|c\"",
    "\"\\u00e9\\ud83d\\ude00\"",
    "\"\\ud83d\"",
    "null",
    "7",
    "[]",
    "{}",
    "true",
];

const SEQS: &[&str] = &[
    "0",
    "1",
    "42",
    "18446744073709551615",
    "18446744073709551616",
    "-1",
    "1.0",
    "1.5",
    "1e3",
    "\"7\"",
    "null",
    "true",
    "[]",
];

const VALUES: &[&str] = &[
    "0",
    "-0",
    "0.0",
    "-0.0",
    "1",
    "97.25",
    "1e308",
    "4.9e-324",
    "9007199254740993",
    "123456789012345678901234567890",
    // from here on malformed (`GOOD_VALUES` entries above are valid): out of range, and not a number
    "1e309",
    "-1e309",
    "null",
    "\"1\"",
    "\"NaN\"",
    "true",
    "[]",
];

const KEYS: &[&str] = &[
    "\"cpu.total\"",
    "\"\"",
    "\"disk.used\"",
    "\"\\u00e9\"",
    "7",
    "null",
    "[]",
];

const LABELS: &[&str] = &[
    "{}",
    "{\"mount\":\"/\"}",
    "{\"a\":\"1\",\"b\":\"2\",\"c\":\"3\"}",
    "{\"a\":\"1\",\"a\":\"2\"}",
    "{\"a\":1}",
    "{\"a\":null}",
    "{\"a\":[\"x\"]}",
    "{\"\":\"\"}",
    "null",
    "[]",
    "\"x\"",
    "7",
];

/// The first entries of each table above are the VALID ones (`GOOD_*`); the rest are the malformed edges. A `good` payload picks
/// from the valid prefix only (so that a good share of the corpus is accepted), the others from the whole table.
const GOOD_IDS: usize = 7;
const GOOD_SESSIONS: usize = 4;
const GOOD_SEQS: usize = 4;
const GOOD_VALUES: usize = 10;
const GOOD_KEYS: usize = 4;
const GOOD_LABELS: usize = 4;

fn pick<'a>(rng: &mut Lcg, table: &'a [&'a str], good: bool, good_n: usize) -> &'a str {
    if good {
        rng.pick(&table[..good_n])
    } else {
        rng.pick(table)
    }
}

fn metric_text(rng: &mut Lcg, good: bool) -> String {
    let mut fields: Vec<String> = Vec::new();
    // each field is present most of the time; absent is the `missing field` / `default` edge (never in a good payload, except
    // the labels, which have a default)
    if good || !rng.next().is_multiple_of(12) {
        fields.push(format!(
            "\"metric_key\":{}",
            pick(rng, KEYS, good, GOOD_KEYS)
        ));
    }
    if !rng.next().is_multiple_of(3) {
        fields.push(format!(
            "\"labels\":{}",
            pick(rng, LABELS, good, GOOD_LABELS)
        ));
    }
    if good || !rng.next().is_multiple_of(12) {
        fields.push(format!(
            "\"value\":{}",
            pick(rng, VALUES, good, GOOD_VALUES)
        ));
    }
    if rng.next().is_multiple_of(9) {
        fields.push("\"unknown\":{\"x\":[1,2,3]}".to_string());
    }
    if !good && rng.next().is_multiple_of(17) {
        // a repeated key: the derive refuses it (`duplicate field`)
        fields.push(format!("\"value\":{}", rng.pick(VALUES)));
    }
    // the order of the keys is the payload's own
    if rng.next().is_multiple_of(2) {
        fields.reverse();
    }
    format!("{{{}}}", fields.join(","))
}

fn payload_text(rng: &mut Lcg) -> String {
    // a third of the corpus is built from valid parts only (any valid combination, the optional cluster id present or not)
    let good = rng.next().is_multiple_of(3);
    let mut fields: Vec<String> = Vec::new();
    if good || !rng.next().is_multiple_of(14) {
        fields.push(format!("\"server_id\":{}", pick(rng, IDS, good, GOOD_IDS)));
    }
    if !rng.next().is_multiple_of(3) {
        fields.push(format!("\"cluster_id\":{}", pick(rng, IDS, good, GOOD_IDS)));
    }
    if good || !rng.next().is_multiple_of(14) {
        fields.push(format!(
            "\"session_id\":{}",
            pick(rng, SESSIONS, good, GOOD_SESSIONS)
        ));
    }
    if good || !rng.next().is_multiple_of(14) {
        fields.push(format!("\"seq\":{}", pick(rng, SEQS, good, GOOD_SEQS)));
    }
    if good || !rng.next().is_multiple_of(14) {
        let metrics = match rng.next() % 12 {
            0 if !good => "null".to_string(),
            1 if !good => "{}".to_string(),
            2 if !good => "\"x\"".to_string(),
            3 => "[]".to_string(),
            4 if !good => "[null]".to_string(),
            _ => {
                let n = 1 + rng.next() % 4;
                let items: Vec<String> = (0..n).map(|_| metric_text(rng, good)).collect();
                format!("[{}]", items.join(","))
            }
        };
        fields.push(format!("\"metrics\":{metrics}"));
    }
    if rng.next().is_multiple_of(8) {
        fields.push("\"extra\":null".to_string());
    }
    if !good && rng.next().is_multiple_of(19) {
        fields.push(format!("\"seq\":{}", rng.pick(SEQS)));
    }
    if rng.next().is_multiple_of(2) {
        fields.reverse();
    }
    format!("{{{}}}", fields.join(","))
}

fn assert_same(text: &str) -> bool {
    let old = old_read(text);
    let new = new_read(text);
    assert_eq!(new, old, "the payload {text}");
    old.is_ok()
}

#[test]
fn the_moved_payload_reads_the_wire_like_the_old_one_over_a_generated_corpus() {
    let mut rng = Lcg(0x005E_EDD5);
    let (mut accepted, mut refused) = (0usize, 0usize);
    let mut distinct_errors = std::collections::BTreeSet::new();
    for _ in 0..60_000 {
        let text = payload_text(&mut rng);
        if assert_same(&text) {
            accepted += 1;
        } else {
            refused += 1;
            if let Err(e) = old_read(&text) {
                // the error text without the position, to count the KINDS of refusal the corpus reaches
                let kind = e.split(" at line").next().unwrap_or("").to_string();
                distinct_errors.insert(kind);
            }
        }
    }
    eprintln!(
        "telemetry corpus: {accepted} accepted, {refused} refused, {} kinds of refusal",
        distinct_errors.len()
    );
    // a corpus that never refuses, or never accepts, or reaches few kinds of refusal proves nothing
    assert!(accepted > 3_000, "accepted {accepted}");
    assert!(refused > 30_000, "refused {refused}");
    assert!(
        distinct_errors.len() >= 12,
        "kinds of refusal reached: {distinct_errors:?}"
    );
}

#[test]
fn the_moved_payload_reads_the_hand_written_edges_like_the_old_one() {
    let texts = [
        // the shape the ingress publishes
        r#"{"server_id":"123e4567-e89b-12d3-a456-426614174000","cluster_id":"00000000-0000-0000-0000-000000000001","session_id":"s","seq":1,"metrics":[{"metric_key":"cpu.total","labels":{},"value":97.25}]}"#,
        // no cluster id (an older publisher), no labels
        r#"{"server_id":"123e4567-e89b-12d3-a456-426614174000","session_id":"s","seq":0,"metrics":[{"metric_key":"m","value":1}]}"#,
        // a null cluster id
        r#"{"server_id":"123e4567-e89b-12d3-a456-426614174000","cluster_id":null,"session_id":"s","seq":0,"metrics":[]}"#,
        // an empty object, an empty text, text that is no JSON, a trailing comma, two documents
        "{}",
        "",
        "null",
        "[]",
        "{\"server_id\":",
        r#"{"server_id":"123e4567-e89b-12d3-a456-426614174000","session_id":"s","seq":0,"metrics":[],}"#,
        r#"{"server_id":"123e4567-e89b-12d3-a456-426614174000","session_id":"s","seq":0,"metrics":[]} {}"#,
        // a value that is an integer, a float, an exponent, a very large integer
        r#"{"server_id":"123e4567-e89b-12d3-a456-426614174000","session_id":"s","seq":0,"metrics":[{"metric_key":"m","value":12345678901234567890}]}"#,
        // an id in the hyphenless and in the braced spelling (both accepted by the id type's parser)
        r#"{"server_id":"123e4567e89b12d3a456426614174000","session_id":"s","seq":0,"metrics":[]}"#,
        r#"{"server_id":"{123e4567-e89b-12d3-a456-426614174000}","session_id":"s","seq":0,"metrics":[]}"#,
        // the seq at both ends of u64
        r#"{"server_id":"123e4567-e89b-12d3-a456-426614174000","session_id":"s","seq":18446744073709551615,"metrics":[]}"#,
        r#"{"server_id":"123e4567-e89b-12d3-a456-426614174000","session_id":"s","seq":18446744073709551616,"metrics":[]}"#,
    ];
    let mut accepted = 0;
    for text in texts {
        if assert_same(text) {
            accepted += 1;
        }
    }
    assert!(
        accepted >= 6,
        "the edges that must be accepted were {accepted}"
    );
}

#[test]
fn the_moved_payload_keeps_its_derives() {
    // `Clone` is what the evaluator's tests use; `Deserialize` is the wire. (Both were the only derives.)
    fn needs<T: Clone + serde::de::DeserializeOwned>() {}
    needs::<TelemetryAccepted>();
    needs::<MetricPoint>();
}
