//! VEZHA-34 D5 QA: an INDEPENDENT differential of the telemetry wire (`alerting_judge::TelemetryAccepted` with its `MetricPoint`)
//! against the definition as it was in `vezha-backend/src/alert_eval.rs` at `424b3b0f` (the oracle below, copied from that
//! commit, in a module of its own so that serde's error texts carry the old struct names).
//!
//! The dev's differential (`alerting_telemetry_tests.rs`) draws payloads from a list of per-field spellings; this one is a
//! different generator (a splitmix64 stream, per-field "kinds" that include the number extremes, strings that only LOOK like
//! numbers, NaN-like and infinity-like strings, nested nulls, duplicated and unknown keys written as raw text, keys in unicode
//! and in other letter cases, huge arrays, trailing garbage, a byte order mark, and a mutation pass that cuts, drops or flips
//! one byte of the text). It reads BYTES with `serde_json::from_slice`, which is what `alert_eval.rs` does with the NATS
//! payload, so invalid UTF-8 is in the corpus too. For every payload both definitions must give the same verdict (accept or
//! refuse), the same parsed values (the BITS of every float) and, for a refusal, the same error TEXT.

use crate::alerting_judge::{MetricPoint, TelemetryAccepted};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;

// ---- ORACLE: copied from `424b3b0f` (alert_eval.rs `TelemetryAccepted`; alerting_judge.rs `MetricPoint`)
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

type Point = (String, BTreeMap<String, String>, u64);
type Seen = (Uuid, Option<Uuid>, String, u64, Vec<Point>);

fn old_read(bytes: &[u8]) -> Result<Seen, String> {
    let t: old::TelemetryAccepted = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    Ok((
        t.server_id,
        t.cluster_id,
        t.session_id,
        t.seq,
        t.metrics
            .into_iter()
            .map(|m| {
                (
                    m.metric_key,
                    m.labels.into_iter().collect(),
                    m.value.to_bits(),
                )
            })
            .collect(),
    ))
}

fn new_read(bytes: &[u8]) -> Result<Seen, String> {
    let t: TelemetryAccepted = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let metrics: Vec<MetricPoint> = t.metrics;
    Ok((
        t.server_id,
        t.cluster_id,
        t.session_id,
        t.seq,
        metrics
            .into_iter()
            .map(|m| {
                (
                    m.metric_key,
                    m.labels.into_iter().collect(),
                    m.value.to_bits(),
                )
            })
            .collect(),
    ))
}

// ---- the generator: splitmix64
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
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
    fn pick<'a>(&mut self, of: &'a [&'a str]) -> &'a str {
        of[self.below(of.len())]
    }
}

const UUID_TEXTS: &[&str] = &[
    "\"4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5b\"",
    "\"4F8A2C1E-9B3D-4E6F-8A7B-0C1D2E3F4A5B\"",
    "\"4f8a2c1e9b3d4e6f8a7b0c1d2e3f4a5b\"",
    "\"{4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5b}\"",
    "\"urn:uuid:4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5b\"",
    "\"URN:UUID:4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5b\"",
    "\"00000000-0000-0000-0000-000000000000\"",
    "\"ffffffff-ffff-ffff-ffff-ffffffffffff\"",
    "\" 4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5b\"",
    "\"4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5b \"",
    "\"4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5\"",
    "\"4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5bc\"",
    "\"4f8a2c1e-9b3d-4e6f-8a7b0c1d2e3f4a5b\"",
    "\"4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5g\"",
    "\"4f8a2c1e_9b3d_4e6f_8a7b_0c1d2e3f4a5b\"",
    "\"\\u0034f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5b\"",
    "\"4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5b\\u0000\"",
    "\"\\u00e9f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5b\"",
    "\"\"",
    "\"nil\"",
    "null",
    "true",
    "0",
    "123456789012345678901234567890",
    "[]",
    "{}",
    "[null]",
    "{\"a\":null}",
    "\"4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5b\"\"x\"",
];

const SESSIONS: &[&str] = &[
    "\"s-1\"",
    "\"\"",
    "\"\\u0000\"",
    "\"\\ud83d\\ude00 emoji\"",
    "\"\\ud800\"",
    "\"\\udc00x\"",
    "\"\\ud83d\"",
    "\"\u{05d0}\u{05d1}\u{200f}\"",
    "\"line\\nbreak\\ttab\\\\ \\\" quote\"",
    "\"\\/slash\"",
    "\"\\x41\"",
    "\"\\u004\"",
    "null",
    "7",
    "true",
    "[]",
    "{}",
    "\"unterminated",
];

const SEQS: &[&str] = &[
    "0",
    "1",
    "42",
    "9007199254740993",
    "9223372036854775807",
    "9223372036854775808",
    "18446744073709551615",
    "18446744073709551616",
    "99999999999999999999999999999999",
    "-0",
    "-1",
    "1.0",
    "1.5",
    "1e3",
    "1E3",
    "1e0",
    "0.0",
    "18446744073709551615.0",
    "+1",
    "01",
    "0x10",
    "\"1\"",
    "\"\"",
    "null",
    "true",
    "[1]",
    "{}",
    "NaN",
    "Infinity",
    "1_000",
];

const VALUES: &[&str] = &[
    "0",
    "-0",
    "-0.0",
    "0.0",
    "1",
    "-1",
    "0.5",
    "73.25",
    "1e308",
    "1.7976931348623157e308",
    "-1.7976931348623157e308",
    "1.7976931348623159e308",
    "1e309",
    "-1e309",
    "1e-309",
    "5e-324",
    "4.9e-324",
    "2.4703282292062327e-324",
    "2.4703282292062328e-324",
    "4.9e-325",
    "9223372036854775807",
    "9223372036854775808",
    "-9223372036854775808",
    "-9223372036854775809",
    "18446744073709551615",
    "18446744073709551616",
    "9007199254740993",
    "0.1000000000000000055511151231257827021181583404541015625",
    "0.30000000000000004",
    "123456789012345678901234567890.123456789012345678901234567890",
    "1e1000",
    "1E+2",
    "1e-2",
    "1.e2",
    ".5",
    "5.",
    "00.5",
    "-",
    "1e",
    "\"NaN\"",
    "\"nan\"",
    "\"Infinity\"",
    "\"-Infinity\"",
    "\"inf\"",
    "\"1.5\"",
    "\"\"",
    "NaN",
    "Infinity",
    "-Infinity",
    "null",
    "true",
    "false",
    "[]",
    "[1]",
    "{}",
    "{\"v\":1}",
    "[null]",
    "\"1e5\"",
];

const KEYS: &[&str] = &[
    "cpu",
    "mem.used",
    "disk:/",
    "",
    "\u{0442}\u{0435}\u{043c}\u{043f}",
    "\u{1f4a5}",
    "k\\u0000k",
    "k\\ud83d\\ude00",
    "a b",
    "UPPER",
    "\\ud800",
];

// the spellings that ARE accepted (a "clean" payload draws from these; a "dirty" one from the full lists above)
const VALID_IDS: &[&str] = &[
    "\"4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5b\"",
    "\"4F8A2C1E-9B3D-4E6F-8A7B-0C1D2E3F4A5B\"",
    "\"4f8a2c1e9b3d4e6f8a7b0c1d2e3f4a5b\"",
    "\"{4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5b}\"",
    "\"urn:uuid:4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5b\"",
    "\"00000000-0000-0000-0000-000000000000\"",
    "\"ffffffff-ffff-ffff-ffff-ffffffffffff\"",
];
const VALID_SESSIONS: &[&str] = &[
    "\"s-1\"",
    "\"\"",
    "\"\\u0000\"",
    "\"\\ud83d\\ude00 emoji\"",
    "\"\u{05d0}\u{05d1}\u{200f}\"",
    "\"line\\nbreak\\ttab\\\\ \\\" quote\"",
    "\"\\/slash\"",
];
const VALID_SEQS: &[&str] = &[
    "0",
    "1",
    "42",
    "9007199254740993",
    "9223372036854775807",
    "9223372036854775808",
    "18446744073709551615",
];
const VALID_VALUES: &[&str] = &[
    "0",
    "-0",
    "-0.0",
    "0.0",
    "1",
    "-1",
    "0.5",
    "73.25",
    "1e308",
    "1.7976931348623157e308",
    "-1.7976931348623157e308",
    "1e-309",
    "5e-324",
    "4.9e-324",
    "9223372036854775807",
    "9223372036854775808",
    "-9223372036854775808",
    "18446744073709551615",
    "18446744073709551616",
    "9007199254740993",
    "0.1000000000000000055511151231257827021181583404541015625",
    "0.30000000000000004",
    "1E+2",
    "1e-2",
];

fn clean_metric(rng: &mut Rng) -> String {
    let mut fields = vec![format!("\"metric_key\":\"{}\"", rng.pick(&KEYS[..10]))];
    match rng.below(4) {
        0 => {}
        1 => fields.push("\"labels\":{}".into()),
        _ => {
            let n = 1 + rng.below(3);
            let parts: Vec<String> = (0..n)
                .map(|_| {
                    format!(
                        "\"{}\":\"{}\"",
                        rng.pick(&KEYS[..10]),
                        rng.pick(&KEYS[..10])
                    )
                })
                .collect();
            fields.push(format!("\"labels\":{{{}}}", parts.join(",")));
        }
    }
    fields.push(format!("\"value\":{}", rng.pick(VALID_VALUES)));
    if rng.chance(20) {
        fields.push(format!("\"extra_{}\":{}", rng.below(5), raw_value(rng)));
    }
    for i in (1..fields.len()).rev() {
        let j = rng.below(i + 1);
        fields.swap(i, j);
    }
    format!("{{{}}}", fields.join(","))
}

/// A payload built only from spellings that are accepted (about half of the corpus), so that the accepted side is covered as
/// densely as the refused one: the values come back and are compared bit for bit.
fn clean_payload(rng: &mut Rng) -> String {
    let mut fields = vec![
        format!("\"server_id\":{}", rng.pick(VALID_IDS)),
        format!("\"session_id\":{}", rng.pick(VALID_SESSIONS)),
        format!("\"seq\":{}", rng.pick(VALID_SEQS)),
    ];
    let metrics = match rng.below(60) {
        0..=2 => "[]".to_string(),
        3 => {
            let n = 1500 + rng.below(1500);
            let body: Vec<String> = (0..n)
                .map(|i| {
                    format!(
                        "{{\"metric_key\":\"m{}\",\"labels\":{{\"i\":\"{i}\"}},\"value\":{i}}}",
                        i % 17
                    )
                })
                .collect();
            format!("[{}]", body.join(","))
        }
        _ => {
            let n = 1 + rng.below(6);
            let body: Vec<String> = (0..n).map(|_| clean_metric(rng)).collect();
            format!("[{}]", body.join(","))
        }
    };
    fields.push(format!("\"metrics\":{metrics}"));
    match rng.below(4) {
        0 => fields.push(format!("\"cluster_id\":{}", rng.pick(VALID_IDS))),
        1 => fields.push("\"cluster_id\":null".into()),
        _ => {}
    }
    if rng.chance(25) {
        fields.push(format!("\"unknown{}\":{}", rng.below(4), raw_value(rng)));
    }
    for i in (1..fields.len()).rev() {
        let j = rng.below(i + 1);
        fields.swap(i, j);
    }
    let sep = if rng.chance(20) { " ,\n " } else { "," };
    let text = format!("{{{}}}", fields.join(sep));
    if rng.chance(5) {
        format!("  \n\t{text}\n ")
    } else {
        text
    }
}

fn raw_value(rng: &mut Rng) -> String {
    match rng.below(10) {
        0 => "null".into(),
        1 => "[null]".into(),
        2 => "{\"nested\":{\"deeper\":[null,{}]}}".into(),
        3 => "7".into(),
        4 => "\"text\"".into(),
        5 => "true".into(),
        6 => "[1,2,3]".into(),
        7 => "{\"a\":null,\"a\":1}".into(),
        8 => "1.5e300".into(),
        _ => "\"\"".into(),
    }
}

fn labels(rng: &mut Rng) -> Option<String> {
    match rng.below(12) {
        0 => None,
        1 => Some("null".into()),
        2 => Some("{}".into()),
        3 => Some("[]".into()),
        4 => Some("\"cpu=1\"".into()),
        5 => Some("{\"core\":null}".into()),
        6 => Some("{\"core\":1}".into()),
        7 => Some("{\"core\":{\"n\":\"0\"}}".into()),
        8 => Some("{\"core\":\"0\",\"core\":\"1\"}".into()),
        _ => {
            let n = 1 + rng.below(4);
            let mut parts = Vec::new();
            for _ in 0..n {
                parts.push(format!("\"{}\":\"{}\"", rng.pick(KEYS), rng.pick(KEYS)));
            }
            Some(format!("{{{}}}", parts.join(",")))
        }
    }
}

fn metric(rng: &mut Rng) -> String {
    let mut fields: Vec<String> = Vec::new();
    // metric_key
    match rng.below(14) {
        0 => {}
        1 => fields.push("\"metric_key\":null".into()),
        2 => fields.push("\"metric_key\":5".into()),
        3 => fields.push("\"metric_key\":[\"cpu\"]".into()),
        _ => fields.push(format!("\"metric_key\":\"{}\"", rng.pick(KEYS))),
    }
    if let Some(l) = labels(rng) {
        fields.push(format!("\"labels\":{l}"));
    }
    // value: sometimes absent, sometimes twice
    match rng.below(14) {
        0 => {}
        1 => {
            fields.push(format!("\"value\":{}", rng.pick(VALUES)));
            fields.push(format!("\"value\":{}", rng.pick(VALUES)));
        }
        _ => fields.push(format!("\"value\":{}", rng.pick(VALUES))),
    }
    if rng.chance(15) {
        fields.push(format!("\"extra_{}\":{}", rng.below(5), raw_value(rng)));
    }
    if rng.chance(5) {
        fields.push(format!("\"Value\":{}", rng.pick(VALUES)));
    }
    if rng.chance(4) {
        fields.push("\"labels\":{\"dup\":\"1\"}".into());
    }
    // a shuffle
    for i in (1..fields.len()).rev() {
        let j = rng.below(i + 1);
        fields.swap(i, j);
    }
    format!("{{{}}}", fields.join(","))
}

fn metrics(rng: &mut Rng) -> Option<String> {
    match rng.below(60) {
        0 => None,
        1 => Some("null".into()),
        2 => Some("{}".into()),
        3 => Some("[]".into()),
        4 => Some("[null]".into()),
        5 => Some("[[]]".into()),
        6 => Some("\"[]\"".into()),
        7 => {
            // a huge array
            let n = 1500 + rng.below(1500);
            let body: Vec<String> = (0..n)
                .map(|i| {
                    format!(
                        "{{\"metric_key\":\"m{}\",\"labels\":{{\"i\":\"{}\"}},\"value\":{}}}",
                        i % 17,
                        i,
                        i
                    )
                })
                .collect();
            Some(format!("[{}]", body.join(",")))
        }
        _ => {
            let n = 1 + rng.below(6);
            let body: Vec<String> = (0..n).map(|_| metric(rng)).collect();
            Some(format!("[{}]", body.join(",")))
        }
    }
}

fn payload(rng: &mut Rng) -> Vec<u8> {
    if rng.chance(50) {
        let mut bytes = clean_payload(rng).into_bytes();
        // the mutation pass on a third of the clean ones: the accepted side is also cut, dropped and flipped
        if !bytes.is_empty() && rng.chance(8) {
            let at = rng.below(bytes.len());
            match rng.below(4) {
                0 => bytes.truncate(at),
                1 => {
                    bytes.remove(at);
                }
                2 => bytes[at] ^= 1 << rng.below(8),
                _ => bytes.insert(at, 0xff),
            }
        }
        return bytes;
    }
    let mut fields: Vec<String> = Vec::new();
    // top-level shapes that are no object
    if rng.chance(3) {
        let junk = [
            "[]",
            "null",
            "1",
            "\"{}\"",
            "[{\"server_id\":1}]",
            "true",
            "",
        ];
        return junk[rng.below(junk.len())].as_bytes().to_vec();
    }
    if !rng.chance(4) {
        fields.push(format!("\"server_id\":{}", rng.pick(UUID_TEXTS)));
    }
    if rng.chance(70) {
        // cluster_id absent is the usual shape
        if rng.chance(75) {
            fields.push(format!("\"cluster_id\":{}", rng.pick(UUID_TEXTS)));
        } else {
            fields.push("\"cluster_id\":null".into());
        }
    }
    if !rng.chance(4) {
        fields.push(format!("\"session_id\":{}", rng.pick(SESSIONS)));
    }
    if !rng.chance(4) {
        fields.push(format!("\"seq\":{}", rng.pick(SEQS)));
    }
    if let Some(m) = metrics(rng) {
        fields.push(format!("\"metrics\":{m}"));
    }
    // unknown keys, repeated keys, other letter cases, unicode keys
    if rng.chance(25) {
        fields.push(format!("\"unknown{}\":{}", rng.below(4), raw_value(rng)));
    }
    if rng.chance(8) {
        fields.push(format!("\"Server_Id\":{}", rng.pick(UUID_TEXTS)));
    }
    if rng.chance(6) {
        fields.push(format!("\"{}\":1", rng.pick(KEYS)));
    }
    if rng.chance(8) {
        fields.push(format!("\"seq\":{}", rng.pick(SEQS)));
    }
    if rng.chance(5) {
        fields.push(format!("\"session_id\":{}", rng.pick(SESSIONS)));
    }
    if rng.chance(4) {
        fields.push("\"server_id\":null".into());
    }
    if rng.chance(4) {
        fields.push("\"cluster_id\":\"not-a-uuid\"".into());
    }
    for i in (1..fields.len()).rev() {
        let j = rng.below(i + 1);
        fields.swap(i, j);
    }
    let sep = if rng.chance(20) { " ,\n " } else { "," };
    let mut text = format!("{{{}}}", fields.join(sep));
    if rng.chance(3) {
        text.push_str(" trailing");
    }
    if rng.chance(2) {
        text.push_str("{}");
    }
    if rng.chance(2) {
        text.insert(0, '\u{feff}');
    }
    if rng.chance(2) {
        text.insert_str(0, "  \n\t");
    }
    let mut bytes = text.into_bytes();
    // a mutation pass: cut, drop or flip one byte (invalid UTF-8 included)
    if !bytes.is_empty() && rng.chance(12) {
        let at = rng.below(bytes.len());
        match rng.below(4) {
            0 => bytes.truncate(at),
            1 => {
                bytes.remove(at);
            }
            2 => bytes[at] ^= 1 << rng.below(8),
            _ => bytes.insert(at, 0xff),
        }
    }
    bytes
}

fn run(seed: u64, count: u64) -> (u64, u64, usize) {
    let mut rng = Rng(seed);
    let (mut accepted, mut refused) = (0u64, 0u64);
    let mut kinds: BTreeMap<String, u64> = BTreeMap::new();
    for n in 0..count {
        let bytes = payload(&mut rng);
        let (o, w) = (old_read(&bytes), new_read(&bytes));
        match (&o, &w) {
            (Ok(a), Ok(b)) => {
                assert_eq!(a, b, "payload {n} parses to different values");
                accepted += 1;
            }
            (Err(a), Err(b)) => {
                assert_eq!(a, b, "payload {n}: a different error text");
                refused += 1;
                // the kind: the text without the position and without quoted data
                let kind: String = a
                    .split(" at line ")
                    .next()
                    .unwrap_or("")
                    .chars()
                    .map(|c| if c.is_ascii_digit() { '#' } else { c })
                    .take(48)
                    .collect();
                *kinds.entry(kind).or_default() += 1;
            }
            _ => panic!(
                "payload {n}: the old definition says {} and the moved one says {}: {:?}",
                if o.is_ok() { "accept" } else { "refuse" },
                if w.is_ok() { "accept" } else { "refuse" },
                String::from_utf8_lossy(&bytes)
            ),
        }
    }
    (accepted, refused, kinds.len())
}

#[test]
fn qa_the_moved_wire_equals_the_old_wire_over_generated_payloads() {
    // 3 streams x 20 000 = 60 000 payloads
    let (mut accepted, mut refused, mut kinds) = (0, 0, 0);
    for seed in [0x51A_D501, 0xD5_0002, 0x0D5_0003] {
        let (a, r, k) = run(seed, 20_000);
        accepted += a;
        refused += r;
        kinds = kinds.max(k);
    }
    eprintln!(
        "qa telemetry differential: {accepted} accepted, {refused} refused, {kinds} kinds of refusal in the widest stream"
    );
    // the corpus must really exercise both sides (a generator that only produced refusals, or only accepted texts, proves
    // nothing about the other half) and many kinds of refusal
    assert!(
        accepted > 8_000,
        "only {accepted} payloads were accepted of 60000"
    );
    assert!(
        refused > 8_000,
        "only {refused} payloads were refused of 60000"
    );
    assert!(
        kinds >= 25,
        "only {kinds} kinds of refusal were reached by one stream"
    );
}

/// What the one decision the wire takes for the odd number forms is, written down (so that a change of the parser, of the
/// features of `serde_json` or of the struct shows here with the value): the old and the moved definition agree AND this is it.
#[test]
fn qa_the_edges_of_the_wire_are_pinned_by_value() {
    fn both(text: &str) -> Result<Seen, String> {
        let (o, w) = (old_read(text.as_bytes()), new_read(text.as_bytes()));
        assert_eq!(o, w, "old and moved differ on {text}");
        w
    }
    let id = "4f8a2c1e-9b3d-4e6f-8a7b-0c1d2e3f4a5b";
    let wrap = |m: &str, extra: &str| {
        format!("{{\"server_id\":\"{id}\",\"session_id\":\"s\",\"seq\":1,{extra}\"metrics\":{m}}}")
    };
    // the usual payload: no cluster id, one metric, no labels
    let ok = both(&wrap("[{\"metric_key\":\"cpu\",\"value\":1.5}]", "")).expect("usual payload");
    assert_eq!(ok.1, None);
    assert_eq!(ok.4.len(), 1);
    assert!(ok.4[0].1.is_empty(), "labels default to empty");
    // an integer value is read as a float; a huge integer rounds; a value past f64 is a refusal
    let v = |text: &str| {
        both(&wrap(
            &format!("[{{\"metric_key\":\"k\",\"value\":{text}}}]"),
            "",
        ))
    };
    assert_eq!(v("3").unwrap().4[0].2, 3f64.to_bits());
    assert_eq!(
        v("18446744073709551616").unwrap().4[0].2,
        18446744073709551616f64.to_bits()
    );
    assert!(v("1e309").is_err(), "an overflowing exponent is refused");
    assert!(v("\"NaN\"").is_err(), "a NaN-like string is no number");
    assert!(v("NaN").is_err(), "a bare NaN is no JSON");
    assert!(
        v("null").is_err(),
        "a null value is refused: f64 has no default"
    );
    assert_eq!(v("-0").unwrap().4[0].2, (-0f64).to_bits());
    // the sequence: u64 only
    let seq = |text: &str| {
        both(&format!(
            "{{\"server_id\":\"{id}\",\"session_id\":\"s\",\"seq\":{text},\"metrics\":[]}}"
        ))
    };
    assert_eq!(seq("18446744073709551615").unwrap().3, u64::MAX);
    assert!(seq("18446744073709551616").is_err());
    assert!(seq("-1").is_err());
    assert!(
        seq("1.0").is_err(),
        "a float spelling of an integer is no u64"
    );
    assert!(seq("1e3").is_err());
    // ids: the four spellings of uuid, nothing else
    let sid = |text: &str| {
        both(&format!(
            "{{\"server_id\":{text},\"session_id\":\"s\",\"seq\":1,\"metrics\":[]}}"
        ))
    };
    for spelling in [
        format!("\"{id}\""),
        format!("\"{}\"", id.to_uppercase()),
        format!("\"{}\"", id.replace('-', "")),
        format!("\"{{{id}}}\""),
        format!("\"urn:uuid:{id}\""),
    ] {
        assert_eq!(sid(&spelling).unwrap().0, Uuid::parse_str(id).unwrap());
    }
    assert!(sid("null").is_err());
    assert!(sid("\"\"").is_err());
    // cluster_id: absent and null are None; a bad one is a refusal
    assert_eq!(both(&wrap("[]", "\"cluster_id\":null,")).unwrap().1, None);
    assert!(both(&wrap("[]", "\"cluster_id\":\"x\",")).is_err());
    // an unknown key is ignored (no deny_unknown_fields); a repeated key is a refusal (serde's duplicate field)
    assert!(both(&wrap("[]", "\"other\":{\"a\":[null]},")).is_ok());
    let dup = both(&format!(
        "{{\"server_id\":\"{id}\",\"server_id\":\"{id}\",\"session_id\":\"s\",\"seq\":1,\"metrics\":[]}}"
    ));
    assert!(dup.is_err(), "a repeated field of the struct is refused");
    // a repeated key inside the labels map is not (a map takes the last)
    let lab = both(&wrap(
        "[{\"metric_key\":\"k\",\"labels\":{\"a\":\"1\",\"a\":\"2\"},\"value\":1}]",
        "",
    ))
    .unwrap();
    assert_eq!(lab.4[0].1.get("a").map(String::as_str), Some("2"));
    // the keys are case sensitive
    assert!(
        both(&format!(
            "{{\"Server_Id\":\"{id}\",\"session_id\":\"s\",\"seq\":1,\"metrics\":[]}}"
        ))
        .is_err()
    );
    // the top level must be an object
    for text in ["[]", "null", "1", "\"x\"", ""] {
        assert!(both(text).is_err(), "{text}");
    }
}
