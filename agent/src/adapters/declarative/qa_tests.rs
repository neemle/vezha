//! VEZHA-208 S2 QA round: seeded fuzz of every parser the engine puts a stranger's bytes through, the
//! caps checked on what comes out, and the probes of memory, threads and CPU (the `#[ignore]`d ones).
//!
//! The generator is a small splitmix64 with a fixed seed per test, so a failure repeats: the message of
//! a failed case carries the seed and the case number. None of these tests reaches beyond the loopback.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::collector::OWN_POINTS;
use super::definition::Definition;
use super::emit::Emitter;
use super::jsonpath::Path;
use super::openmetrics;
use super::sources::file_parse::check_definition_path;
use super::sources::http_json::JsonSource;
use super::sources::log_parse::LogSource;
use super::sources::probe::days_until_expiry;
use super::sources::scrape::ScrapeSource;
use super::sources::statsd::{self, Aggregator, StatsdSource};
use super::sources::Source;
use super::testkit::*;
use crate::wire::MetricPoint;

// ── the generator ────────────────────────────────────────────────────────────────────────────────

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x9E37_79B9_7F4A_7C15)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n.max(1) as u64) as usize
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// The number of cases of a fuzz test: the default keeps the suite short, `QA_FUZZ_CASES` raises it
/// (the QA round ran 20 000 of each).
fn cases(default: usize) -> usize {
    std::env::var("QA_FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

const TEXT_POOL: &[&str] = &[
    "a",
    "b",
    "GET",
    "/api/v1",
    "200",
    "\\\\",
    "\\\"",
    "\\n",
    "\\x",
    "\"",
    "\\",
    "{",
    "}",
    ",",
    "=",
    "#",
    " ",
    "\t",
    "é",
    "日本",
    "\u{202E}",
    "\u{200B}",
    "\u{0}",
    "\u{1b}[31m",
    "🙂",
    "instance",
    "le",
    "+Inf",
    "NaN",
];

fn gen_text(rng: &mut Rng) -> String {
    let n = match rng.below(12) {
        0 => 0,
        1..=7 => 1 + rng.below(4),
        8 => 20 + rng.below(40),
        9 => 300 + rng.below(300),
        10 => 2000 + rng.below(3000),
        _ => 9000 + rng.below(9000),
    };
    (0..n).map(|_| *rng.pick(TEXT_POOL)).collect()
}

/// The properties every point a collector emits must have, whatever the source read.
fn assert_safe(points: &[MetricPoint], id: &str, instance: &str, budget: usize, ctx: &str) {
    assert!(
        points.len() <= budget + OWN_POINTS,
        "{ctx}: {} points over a budget of {budget}",
        points.len()
    );
    let prefix = format!("app.{id}.");
    for p in points {
        assert!(p.value.is_finite(), "{ctx}: a non-finite value {p:?}");
        assert!(p.metric_key.len() <= 256, "{ctx}: key over 256 bytes");
        assert!(p.metric_key.starts_with(&prefix), "{ctx}: {}", p.metric_key);
        assert!(
            p.metric_key
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.')),
            "{ctx}: unsafe key {}",
            p.metric_key
        );
        assert!(p.labels.len() <= 32, "{ctx}: {} labels", p.labels.len());
        assert_eq!(
            p.labels.get("instance").map(String::as_str),
            Some(instance),
            "{ctx}: the instance label"
        );
        for (k, v) in &p.labels {
            assert!(
                k.len() <= 128
                    && !k.is_empty()
                    && k.bytes()
                        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_')),
                "{ctx}: unsafe label name {k:?}"
            );
            assert!(v.len() <= 256, "{ctx}: label value of {} bytes", v.len());
            assert!(
                !v.chars().any(char::is_control),
                "{ctx}: control character in a label value"
            );
        }
    }
}

fn run_map(
    f: impl FnOnce(&mut Emitter) -> Result<(), super::sources::SourceError>,
    id: &str,
    budget: usize,
) -> Vec<MetricPoint> {
    let mut em = Emitter::new(id, "inst", budget);
    let _ = f(&mut em);
    em.emit_own("up", 1.0);
    em.emit_own("dropped_series", (em.dropped + em.invalid) as f64);
    em.into_points()
}

// ── 1. the OpenMetrics text parser, through the source ───────────────────────────────────────────

const FZ_SCRAPE: &str = r#"
schema = 1
id = "fz"
name = "fuzz"
series_budget = 40

[source]
kind = "openmetrics"
default_path = "/metrics"

[metrics.g]
expr = "fz_gauge"
labels = ["a", "b", "code", "le"]

[metrics.r]
kind = "rate"
expr = "fz_total"
labels = ["code"]

[metrics.h]
expr = "fz_hist::bucket"

[metrics.hs]
expr = "fz_hist::sum"

[metrics.hc]
kind = "counter"
expr = "fz_hist::count"
labels = ["a"]

[metrics.q]
expr = "fz_sum::quantile"

[metrics.m]
expr = 'fz_gauge{a!="1",b="x"}'
labels = ["a", "b"]
aggregate = "max"

[metrics.s]
expr = "fz_gauge"
aggregate = "avg"
"#;

const SCRAPE_BINDING: &str = "enabled = true\ntarget = \"http://127.0.0.1:9\"\n";

const NAMES: &[&str] = &[
    "fz_gauge",
    "fz_total",
    "fz_hist_bucket",
    "fz_hist_sum",
    "fz_hist_count",
    "fz_hist",
    "fz_sum",
    "fz_sum_sum",
    "fz_sum_count",
    "x",
    "_",
    "a:b",
    "9bad",
    "fz gauge",
    "",
];
const LABEL_NAMES: &[&str] = &[
    "a", "b", "code", "le", "quantile", "instance", "__name__", "Ünï", "a b", "", "A", "c",
];
const NUMBERS: &[&str] = &[
    "1",
    "0",
    "-1",
    "1e308",
    "-1e308",
    "1e999",
    "NaN",
    "nan",
    "+Inf",
    "-Inf",
    "Inf",
    "inf",
    "infinity",
    "0x10",
    "1_000",
    ".5",
    "5.",
    "1e",
    "--1",
    "١٢٣",
    "1.7976931348623157e308",
    "4.9e-324",
    "1e-400",
    "",
    "+",
    "-",
    "-0",
    "12345678901234567890123",
];
const KINDS: &[&str] = &[
    "counter",
    "gauge",
    "histogram",
    "gaugehistogram",
    "summary",
    "untyped",
    "info",
    "stateset",
    "unknown",
    "bogus",
];

fn gen_sample(rng: &mut Rng) -> String {
    let mut line = String::new();
    line.push_str(rng.pick(NAMES));
    if rng.chance(75) {
        line.push('{');
        for i in 0..rng.below(7) {
            if i > 0 || rng.chance(5) {
                line.push(',');
            }
            line.push_str(rng.pick(LABEL_NAMES));
            line.push_str(if rng.chance(95) { "=\"" } else { "=" });
            line.push_str(&gen_text(rng));
            if rng.chance(95) {
                line.push('"');
            }
        }
        if rng.chance(92) {
            line.push('}');
        }
    }
    line.push(' ');
    line.push_str(rng.pick(NUMBERS));
    if rng.chance(25) {
        line.push(' ');
        line.push_str(rng.pick(NUMBERS));
    }
    if rng.chance(12) {
        line.push_str(" # {trace_id=\"abc\"} 1 1234");
    }
    line
}

fn gen_exposition(rng: &mut Rng) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for _ in 0..1 + rng.below(40) {
        let line = match rng.below(14) {
            0 => format!("# TYPE {} {}", rng.pick(NAMES), rng.pick(KINDS)),
            1 => format!("# HELP {} help \\n text", rng.pick(NAMES)),
            2 if rng.chance(10) => "# EOF".to_string(),
            2 => "# UNIT x seconds".to_string(),
            3..=9 => gen_sample(rng),
            10 => (0..rng.below(30))
                .map(|_| char::from_u32(rng.below(0x250) as u32).unwrap_or('?'))
                .collect(),
            11 => String::new(),
            12 => format!("fz_gauge{{a=\"{}\"}} 1", gen_text(rng)),
            _ => "fz_total{code=\"200\"} 5".to_string(),
        };
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(if rng.chance(20) { b"\r\n" } else { b"\n" });
    }
    if rng.chance(30) {
        for _ in 0..1 + rng.below(4) {
            if out.is_empty() {
                break;
            }
            let at = rng.below(out.len());
            match rng.below(5) {
                0 => out[at] ^= 1 << rng.below(8),
                1 => {
                    out.remove(at);
                }
                2 => out.insert(at, *rng.pick(&[0xff, 0xfe, 0xc0, 0x80, 0xed])),
                3 => out.truncate(at),
                _ => {
                    let copy = out.clone();
                    out.extend_from_slice(&copy);
                }
            }
        }
    }
    out
}

#[test]
fn qa_fuzz_the_openmetrics_parser_and_mapping() {
    let src = ScrapeSource::new(&plan(FZ_SCRAPE, SCRAPE_BINDING)).unwrap();
    let started = Instant::now();
    let mut rng = Rng::new(0x0E7C_0001);
    let mut with_samples = 0;
    for case in 0..cases(4_000) {
        let body = gen_exposition(&mut rng);
        let parsed = openmetrics::parse(&body, &openmetrics::Limits::default());
        assert!(parsed.samples.len() <= 100_000);
        with_samples += usize::from(!parsed.samples.is_empty());
        // twice: the second run has a rate baseline
        for run in 0..2 {
            let points = run_map(|em| src.map(&body, em, Instant::now()), "fz", 40);
            assert_safe(&points, "fz", "inst", 40, &format!("case {case} run {run}"));
        }
    }
    assert!(
        with_samples > cases(4_000) / 4,
        "the generator reaches the mapping"
    );
    assert!(started.elapsed() < Duration::from_secs(300));
}

#[test]
fn qa_the_openmetrics_parser_takes_the_hostile_shapes_in_linear_time() {
    let limits = openmetrics::Limits::default();
    let t = Instant::now();
    // a 10 MiB single line with no newline, a 10 MiB line of quotes, and 10 MiB of short bad lines
    let one = vec![b'a'; 10 * 1024 * 1024];
    let p = openmetrics::parse(&one, &limits);
    assert_eq!((p.samples.len(), p.stats.too_long), (0, 1));
    let mut quotes = b"x{a=\"".to_vec();
    quotes.extend(std::iter::repeat_n(b'"', 10 * 1024 * 1024));
    assert_eq!(openmetrics::parse(&quotes, &limits).samples.len(), 0);
    let bad: Vec<u8> = b"x{a=\"\\\n".repeat(1_500_000);
    assert_eq!(openmetrics::parse(&bad, &limits).samples.len(), 0);
    // 16 KiB lines of backslashes and of commas inside braces (the escape and label loops)
    let mut l = b"x{a=\"".to_vec();
    l.extend(std::iter::repeat_n(b'\\', 16 * 1024 - 8));
    l.extend_from_slice(b"\"} 1\n");
    let mut many = Vec::new();
    for _ in 0..600 {
        many.extend_from_slice(&l);
    }
    let _ = openmetrics::parse(&many, &limits);
    let mut commas = b"x{".to_vec();
    commas.extend(std::iter::repeat_n(b',', 16 * 1024 - 8));
    commas.extend_from_slice(b"} 1\n");
    let mut many = Vec::new();
    for _ in 0..600 {
        many.extend_from_slice(&commas);
    }
    let _ = openmetrics::parse(&many, &limits);
    // 100 000 samples with a name each, and a family per TYPE line
    let samples: Vec<u8> = (0..200_000)
        .flat_map(|i| format!("m{i} {i}\n").into_bytes())
        .collect();
    assert_eq!(openmetrics::parse(&samples, &limits).samples.len(), 100_000);
    assert!(
        t.elapsed() < Duration::from_secs(120),
        "{:?}: a quadratic shape",
        t.elapsed()
    );
}

#[test]
fn qa_the_declared_families_are_bounded_like_the_samples() {
    // a body of nothing but `# TYPE` lines declares one family per line; the sample cap does not
    // bound them, so the cap of the families has to
    let body: Vec<u8> = (0..400_000)
        .flat_map(|i| format!("# TYPE f{i} counter\n").into_bytes())
        .collect();
    let parsed = openmetrics::parse(&body, &openmetrics::Limits::default());
    assert!(
        parsed.families.len() <= 100_000,
        "{} families from one body",
        parsed.families.len()
    );
}

// ── 2. the JSON mapping and the path expressions ─────────────────────────────────────────────────

const FZ_JSON: &str = r#"
schema = 1
id = "fzj"
name = "fuzz json"
series_budget = 40

[source]
kind = "http_json"
default_path = "/stats"

[metrics.conns]
expr = "$.server.connections"

[metrics.active]
expr = "$.pools[*].active"
labels = { pool = "$.pools[*].name" }

[metrics.size]
expr = "$.pools[*].size"
labels = { slot = "@key" }

[metrics.any]
expr = "$.*"
labels = { k = "@key" }

[metrics.arr]
expr = "$[*]"
labels = { i = "@key" }

[metrics.rate]
kind = "rate"
expr = "$.pools[*].active"
labels = { pool = "$.pools[*].name" }
"#;

const JSON_KEYS: &[&str] = &[
    "pools",
    "name",
    "active",
    "size",
    "a",
    "b",
    "server",
    "connections",
    "x y",
    "日本",
    "instance",
    "\\u0000",
];
const JSON_SCALARS: &[&str] = &[
    "0",
    "1",
    "-1",
    "1.5",
    "1e308",
    "-1e308",
    "1e-320",
    "-0.0",
    "1e400",
    "123456789012345678901234567890",
    "true",
    "false",
    "null",
    "\"12\"",
    "\" 7 \"",
    "\"NaN\"",
    "\"inf\"",
    "\"1e999\"",
    "\"\"",
    "\"a\\u202eb\"",
    "\"\\u0000x\"",
];

fn gen_json(rng: &mut Rng, depth: usize, out: &mut String) {
    if depth > 0 && rng.chance(45) {
        if rng.chance(50) {
            out.push('[');
            for i in 0..rng.below(7) {
                if i > 0 {
                    out.push(',');
                }
                gen_json(rng, depth - 1, out);
            }
            out.push(']');
        } else {
            out.push('{');
            for i in 0..rng.below(7) {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(rng.pick(JSON_KEYS));
                out.push_str("\":");
                gen_json(rng, depth - 1, out);
            }
            out.push('}');
        }
    } else if rng.chance(30) {
        out.push('"');
        out.push_str(
            &gen_text(rng)
                .replace(['"', '\\'], "x")
                .replace(char::is_control, "y"),
        );
        out.push('"');
    } else {
        out.push_str(rng.pick(JSON_SCALARS));
    }
}

#[test]
fn qa_fuzz_the_json_mapping() {
    let src = JsonSource::new(&plan(FZ_JSON, SCRAPE_BINDING)).unwrap();
    let mut rng = Rng::new(0x0E7C_0002);
    let mut mapped = 0;
    for case in 0..cases(4_000) {
        let mut doc = String::new();
        if rng.chance(70) {
            // the shape the definition reads, with fuzzed leaves
            doc.push_str("{\"server\":{\"connections\":");
            gen_json(&mut rng, 1, &mut doc);
            doc.push_str("},\"pools\":[");
            for i in 0..rng.below(8) {
                if i > 0 {
                    doc.push(',');
                }
                doc.push_str("{\"name\":");
                gen_json(&mut rng, 1, &mut doc);
                doc.push_str(",\"active\":");
                gen_json(&mut rng, 1, &mut doc);
                doc.push_str(",\"size\":");
                gen_json(&mut rng, 1, &mut doc);
                doc.push('}');
            }
            doc.push_str("]}");
        } else {
            gen_json(&mut rng, 6, &mut doc);
        }
        let mut bytes = doc.into_bytes();
        if rng.chance(20) && !bytes.is_empty() {
            let at = rng.below(bytes.len());
            match rng.below(3) {
                0 => bytes[at] ^= 1 << rng.below(8),
                1 => bytes.truncate(at),
                _ => bytes.insert(at, 0xff),
            }
        }
        for run in 0..2 {
            let mut ok = false;
            let points = run_map(
                |em| {
                    let r = src.map(&bytes, em, Instant::now());
                    ok = r.is_ok();
                    r
                },
                "fzj",
                40,
            );
            mapped += usize::from(ok);
            assert_safe(
                &points,
                "fzj",
                "inst",
                40,
                &format!("case {case} run {run}"),
            );
        }
    }
    assert!(
        mapped > cases(4_000) / 4,
        "the generator reaches the mapping: {mapped}"
    );
}

#[test]
fn qa_the_json_bombs_are_survived() {
    let src = JsonSource::new(&plan(FZ_JSON, SCRAPE_BINDING)).unwrap();
    let t = Instant::now();
    let check = |body: Vec<u8>| {
        let points = run_map(|em| src.map(&body, em, Instant::now()), "fzj", 40);
        assert_safe(&points, "fzj", "inst", 40, "bomb");
    };
    // the depth bomb (the parser's own limit of 128), the depth bomb of objects, and the wide ones
    check("[".repeat(200_000).into_bytes());
    check("{\"a\":".repeat(100_000).into_bytes());
    check(format!("{}1{}", "[".repeat(127), "]".repeat(127)).into_bytes());
    let wide: String = format!(
        "{{\"pools\":[{}]}}",
        (0..40_000)
            .map(|i| format!("{{\"name\":\"p{i}\",\"active\":{i},\"size\":1}}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    check(wide.into_bytes());
    check(
        format!(
            "[{}]",
            (0..300_000)
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",")
        )
        .into_bytes(),
    );
    check(
        format!(
            "{{{}}}",
            (0..100_000)
                .map(|i| format!("\"k{i}\":{i}"))
                .collect::<Vec<_>>()
                .join(",")
        )
        .into_bytes(),
    );
    // numbers out of range: the document is refused as a whole, not half-read
    check(b"{\"server\":{\"connections\":1e999}}".to_vec());
    assert!(t.elapsed() < Duration::from_secs(120), "{:?}", t.elapsed());
}

#[test]
fn qa_fuzz_the_path_expressions() {
    let alphabet: Vec<&str> = vec![
        "$",
        ".",
        "[",
        "]",
        "*",
        "'",
        "\"",
        "\\",
        "a",
        "b",
        "0",
        "1",
        "9",
        "-",
        "_",
        " ",
        ",",
        "(",
        ")",
        "@",
        "?",
        ":",
        "=",
        "..",
        "[*]",
        ".*",
        "['a']",
        "[\"b\"]",
        "[0]",
        "[999999]",
        "[1000001]",
        "[18446744073709551616]",
        "é",
        "\u{0}",
        "$.a",
        "$[",
    ];
    let docs: Vec<serde_json::Value> = [
        r#"{"a":{"b":[1,2,3]},"b":[{"a":1},{"a":2}],"é":5}"#,
        r#"[[1,[2,[3,[4]]]],{"a":[{"b":1}]}]"#,
        r#"{"a":1,"b":true,"c":null,"d":"7","e":"x"}"#,
    ]
    .iter()
    .map(|d| serde_json::from_str(d).unwrap())
    .collect();
    let mut rng = Rng::new(0x0E7C_0003);
    let mut parsed = 0;
    for _ in 0..100_000 {
        let mut text = String::new();
        if rng.chance(80) {
            text.push('$');
        }
        for _ in 0..rng.below(14) {
            text.push_str(rng.pick(&alphabet));
        }
        if let Ok(path) = Path::parse(&text) {
            parsed += 1;
            for doc in &docs {
                let selected = path.select(doc, 10_000);
                assert!(selected.len() <= 10_000);
                let _ = path.select_at(doc, selected.first().and_then(|s| s.key.as_ref()));
            }
        }
    }
    assert!(
        parsed > 1000,
        "the generator makes paths that parse: {parsed}"
    );
    // the bounds of the grammar
    assert!(Path::parse(&format!("${}", ".a".repeat(17))).is_err());
    assert!(Path::parse(&format!("$['{}']", "a".repeat(300))).is_err());
    assert!(Path::parse("$[*][*]").is_err());
}

// ── 3. the TOML loader: the numbers at their edges, bombs, a mutation corpus ──────────────────────

const EDGES: &[&str] = &[
    "0",
    "1",
    "-1",
    "2",
    "59",
    "60",
    "61",
    "86399",
    "86400",
    "86401",
    "4999",
    "5000",
    "5001",
    "4294967295",
    "4294967296",
    "9223372036854775807",
    "9223372036854775808",
    "18446744073709551615",
    "18446744073709551616",
    "1.0",
    "1.5",
    "1e3",
    "0x10",
    "nan",
    "inf",
    "\"10\"",
    "true",
    "[]",
    "{}",
    "0b11",
    "1_0",
    "+5",
];

fn definition_with(field: &str, value: &str) -> String {
    let (interval, timeout, budget) = match field {
        "interval_secs" => (value, "5", "100"),
        "timeout_secs" => ("10", value, "100"),
        _ => ("10", "5", value),
    };
    format!(
        "schema = 1\nid = \"edge\"\nname = \"edge\"\ninterval_secs = {interval}\ntimeout_secs = {timeout}\nseries_budget = {budget}\n[source]\nkind = \"statsd\"\n[metrics.m]\nexpr = \"a.b\"\n"
    )
}

#[test]
fn qa_the_numbers_of_a_definition_and_a_binding_are_held_at_their_edges() {
    for field in ["interval_secs", "timeout_secs", "series_budget"] {
        for edge in EDGES {
            let text = definition_with(field, edge);
            if let Ok(def) = Definition::from_toml(&text) {
                assert!(
                    (1..=86_400).contains(&def.interval_secs()),
                    "{field}={edge}"
                );
                assert!((1..=60).contains(&def.timeout_secs()), "{field}={edge}");
                assert!(def.timeout_secs() <= def.interval_secs(), "{field}={edge}");
                assert!((1..=5000).contains(&def.series_budget()), "{field}={edge}");
                // a binding that overrides it again
                for over in EDGES {
                    let binding =
                        format!("enabled = true\nlisten = \"127.0.0.1:0\"\n{field} = {over}\n");
                    if let Ok(p) = try_plan("inst", &text, &binding) {
                        assert!(
                            p.interval >= Duration::from_secs(1),
                            "{field}={edge}/{over}"
                        );
                        assert!(p.interval <= Duration::from_secs(86_400));
                        assert!(p.timeout >= Duration::from_secs(1) && p.timeout <= p.interval);
                        assert!((1..=5000).contains(&p.series_budget));
                    }
                }
            }
        }
    }
    for over in ["max_series", "max_response_bytes"] {
        for edge in EDGES {
            let binding = format!("enabled = true\nlisten = \"127.0.0.1:0\"\n{over} = {edge}\n");
            let _ = try_plan("inst", &definition_with("series_budget", "100"), &binding);
        }
    }
}

/// One shape of hostile TOML at one size, parsed on a thread with a given stack: for finding which
/// shape overflows (a stack overflow aborts the process, so each run is one process).
/// `QA_TOML_SHAPE` = arr, inline, header, aot, keys, str; `QA_TOML_N`; `QA_STACK_KB`.
#[test]
#[ignore]
fn qa_probe_toml_shape() {
    let shape = std::env::var("QA_TOML_SHAPE").unwrap_or_else(|_| "arr".into());
    let n: usize = std::env::var("QA_TOML_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000);
    let kb: usize = std::env::var("QA_STACK_KB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(512);
    let who = std::env::var("QA_TOML_WHO").unwrap_or_else(|_| "definition".into());
    let base = "schema = 1\nid = \"x\"\nname = \"x\"\n[source]\nkind = \"statsd\"\n";
    let text = match shape.as_str() {
        "arr" => format!("{base}a = {}{}\n", "[".repeat(n), "]".repeat(n)),
        "inline" => format!("{base}a = {}1{}\n", "{b=".repeat(n), "}".repeat(n)),
        "header" => format!("{base}[{}]\n", vec!["a"; n].join(".")),
        "aot" => format!("{base}{}\n", "[[a]]\n".repeat(n)),
        "keys" => format!(
            "{base}{}\n",
            (0..n).map(|i| format!("k{i} = {i}\n")).collect::<String>()
        ),
        "dotted" => format!("{base}{} = 1\n", vec!["a"; n].join(".")),
        _ => format!("{base}a = \"{}\"\n", "x".repeat(n)),
    };
    println!(
        "shape {shape} n {n} stack {kb} KiB who {who}: {} bytes",
        text.len()
    );
    let t = std::thread::Builder::new()
        .stack_size(kb * 1024)
        .spawn(move || {
            let started = Instant::now();
            if who == "table" {
                let r = text
                    .parse::<toml::Table>()
                    .map(|_| ())
                    .map_err(|e| e.to_string().len());
                println!("raw toml parse: {:?}", r.is_ok());
            } else {
                let r = Definition::from_toml(&text);
                println!("from_toml: {:?}", r.map(|_| ()).map_err(|e| e.0));
            }
            started.elapsed()
        })
        .unwrap();
    println!("ok, took {:?}", t.join().unwrap());
}

#[test]
fn qa_no_key_of_the_operators_table_is_accepted_anywhere_in_a_definition() {
    // every key of `[collectors.<id>]` that is not also a number of the definition itself
    let binding_keys = [
        "enabled",
        "definition",
        "target",
        "targets",
        "listen",
        "file",
        "auth",
        "insecure_skip_verify",
        "max_response_bytes",
        "from_start",
        "max_series",
        "token_file",
        "password_file",
        "username",
    ];
    let base = |top: &str, source: &str, metric: &str, hint: &str| {
        format!(
            "schema = 1\nid = \"k\"\nname = \"k\"\n{top}\n[source]\nkind = \"statsd\"\n{source}\n[metrics.m]\nexpr = \"a.b\"\n{metric}\n[[hints.charts]]\nid = \"c\"\ntitle = \"t\"\nmetrics = [\"m\"]\n{hint}\n"
        )
    };
    assert!(Definition::from_toml(&base("", "", "", "")).is_ok());
    for key in binding_keys {
        for (place, text) in [
            ("top level", base(&format!("{key} = true"), "", "", "")),
            ("[source]", base("", &format!("{key} = true"), "", "")),
            ("[metrics.m]", base("", "", &format!("{key} = true"), "")),
            (
                "[[hints.charts]]",
                base("", "", "", &format!("{key} = true")),
            ),
            (
                "[source] as a string",
                base("", &format!("{key} = \"x\""), "", ""),
            ),
            (
                "top level as a table",
                base(&format!("{key} = {{ a = 1 }}"), "", "", ""),
            ),
        ] {
            assert!(
                Definition::from_toml(&text).is_err(),
                "`{key}` is accepted at the {place} of a definition"
            );
        }
    }
}

#[test]
fn qa_the_toml_bombs_do_not_overflow_the_stack_or_take_long() {
    // the loader runs on a tokio worker thread (2 MiB), not on a harness thread: the library bounds the nesting
    // (128 levels); in a debug build 512 KiB overflows at 100 levels and 2 MiB does not (measured)
    let handle = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let t = Instant::now();
            let base = "schema = 1\nid = \"x\"\nname = \"x\"\n[source]\nkind = \"statsd\"\n";
            let mut texts: Vec<String> = Vec::new();
            for n in [10usize, 100, 1000, 10_000, 30_000] {
                texts.push(format!("{base}a = {}{}\n", "[".repeat(n), "]".repeat(n)));
                texts.push(format!(
                    "{base}a = {}1{}\n",
                    "{b=".repeat(n.min(5000)),
                    "}".repeat(n.min(5000))
                ));
                texts.push(format!("{base}[{}]\n", vec!["a"; n.min(5000)].join(".")));
                texts.push(format!("{base}{}\n", "[[a]]\n".repeat(n)));
                texts.push(format!(
                    "{base}{}\n",
                    (0..n).map(|i| format!("k{i} = {i}\n")).collect::<String>()
                ));
                texts.push(format!("{base}a = \"{}\"\n", "x".repeat(n * 3)));
            }
            texts.push(format!("{base}{}", "\u{0}".repeat(1000)));
            texts.push(format!("\u{feff}{base}"));
            texts.push(format!("{base}a = '''{}'''\n", "\n".repeat(60_000)));
            for text in &texts {
                let _ = Definition::from_toml(text);
            }
            t.elapsed()
        })
        .unwrap();
    let took = handle
        .join()
        .expect("a stack overflow or a panic in the loader");
    assert!(took < Duration::from_secs(60), "{took:?}");
}

#[test]
fn qa_a_mutation_corpus_of_the_definitions_never_panics_and_stays_in_bounds() {
    let seeds: Vec<&str> = vec![
        include_str!("../../../collectors/examples/prometheus.toml"),
        include_str!("../../../collectors/examples/nginx.toml"),
        include_str!("../../../collectors/examples/probe_http.toml"),
        include_str!("../../../collectors/examples/probe_tcp.toml"),
        SCRAPE_DEF,
        JSON_DEF,
        STATSD_DEF,
        LOG_DEF,
        FILE_DEF,
        PROBE_TCP_DEF,
        PROBE_HTTP_DEF,
        FZ_SCRAPE,
        FZ_JSON,
    ];
    let tokens = [
        "\"",
        "'",
        "[",
        "]",
        "{",
        "}",
        "=",
        ".",
        ",",
        "\n",
        "\\",
        "#",
        "0",
        "9999999999999999999",
        "-1",
        "\"exec\"",
        "\"/etc/shadow\"",
        "\"/proc/self/environ\"",
        "target",
        "\u{202e}",
        "\u{0}",
    ];
    let mut rng = Rng::new(0x0E7C_0004);
    let mut accepted = 0;
    for case in 0..cases(4_000) {
        let mut text = rng.pick(&seeds).as_bytes().to_vec();
        for _ in 0..1 + rng.below(4) {
            if text.is_empty() {
                break;
            }
            let at = rng.below(text.len());
            match rng.below(6) {
                0 => text[at] ^= 1 << rng.below(8),
                1 => {
                    text.remove(at);
                }
                2 => {
                    let token = rng.pick(&tokens);
                    for (i, b) in token.bytes().enumerate() {
                        text.insert(at + i, b);
                    }
                }
                3 => text.truncate(at),
                4 => {
                    let end = (at + 1 + rng.below(200)).min(text.len());
                    let chunk = text[at..end].to_vec();
                    for (i, b) in chunk.into_iter().enumerate() {
                        text.insert(at + i, b);
                    }
                }
                _ => text[at] = *rng.pick(&[b'"', b'\n', b'[', b'=', 0u8, 0xff]),
            }
        }
        let text = String::from_utf8_lossy(&text).to_string();
        if let Ok(def) = Definition::from_toml(&text) {
            accepted += 1;
            // a definition that passed is inside every bound, and a second check agrees
            assert!(def.validate().is_ok(), "case {case}");
            assert!(
                def.metrics.len() <= 256 && !def.metrics.is_empty(),
                "case {case}"
            );
            assert!((1..=86_400).contains(&def.interval_secs()), "case {case}");
            assert!(def.timeout_secs() <= def.interval_secs(), "case {case}");
            // and it carries no route to a target: a plan needs a binding to run anything
            if let Ok(p) = try_plan("inst", &text, "") {
                assert!(p.series_budget <= 5000);
            }
        }
    }
    assert!(
        accepted > cases(4_000) / 200,
        "the mutations keep some definitions valid: {accepted}"
    );
}

// ── 4. the statsd parser and aggregator ──────────────────────────────────────────────────────────

fn gen_stat_line(rng: &mut Rng) -> String {
    let names = [
        "app.hits",
        "app.latency",
        "app.users",
        "app.queue",
        "g.x",
        "g.y.z",
        "a-b_c",
        "bad name",
        "",
        "x",
    ];
    let values = [
        "1", "-1", "+5", "-5", "1.5", "1e308", "1e999", "NaN", "inf", "", "x", "1:2:3", "0", "-0",
    ];
    let types = ["c", "g", "ms", "h", "d", "s", "x", "", "C"];
    let mut line = format!(
        "{}:{}|{}",
        rng.pick(&names),
        rng.pick(&values),
        rng.pick(&types)
    );
    for _ in 0..rng.below(4) {
        match rng.below(5) {
            0 => line.push_str(&format!(
                "|@{}",
                rng.pick(&[
                    "0.5", "0.1", "1", "0", "-1", "1.5", "1e-308", "1e-310", "nan", "x", ""
                ])
            )),
            1 => line.push_str(&format!(
                "|#route:{},{},k:v:w,:x",
                gen_text(rng).replace(['|', '\n'], "-"),
                rng.pick(&["a", "b:1", "", "c:"])
            )),
            2 => line.push_str("|T1700000000"),
            3 => line.push_str("|c:container"),
            _ => line.push_str(&format!("|{}", gen_text(rng).replace('\n', "-"))),
        }
    }
    line
}

#[test]
fn qa_fuzz_the_statsd_parser_aggregator_and_mapping() {
    let p = plan(
        STATSD_DEF,
        "enabled = true\nlisten = \"127.0.0.1:0\"\nmax_series = 30\n",
    );
    let src = StatsdSource::new(&p).unwrap();
    let mut rng = Rng::new(0x0E7C_0005);
    let mut agg = Aggregator::new(30);
    let mut events_seen = 0;
    for case in 0..cases(4_000) {
        let mut packet: Vec<u8> = Vec::new();
        for _ in 0..1 + rng.below(30) {
            packet.extend_from_slice(gen_stat_line(&mut rng).as_bytes());
            packet.push(if rng.chance(90) { b'\n' } else { b'\r' });
        }
        if rng.chance(10) {
            let at = rng.below(packet.len());
            packet[at] = *rng.pick(&[0xff, 0, b'|', b':']);
        }
        packet.truncate(statsd::MAX_DATAGRAM);
        let mut bad = 0;
        let events = statsd::parse_packet(&packet, &mut bad);
        for e in events {
            assert!(e.value.is_finite(), "case {case}: {e:?}");
            assert!(e.name.len() <= statsd::MAX_NAME_BYTES);
            assert!(e.tags.len() <= statsd::MAX_TAGS);
            events_seen += 1;
            agg.ingest(e);
            assert!(agg.len() <= 30, "case {case}: {} series", agg.len());
        }
        if case % 50 == 49 {
            let views = agg.drain();
            for v in &views {
                assert!(
                    v.counter_total.is_finite()
                        && v.counter_interval.is_finite()
                        && v.gauge.is_finite()
                        && v.timer_sum.is_finite(),
                    "case {case}: a series turned infinite: {v:?}"
                );
            }
            for elapsed in [0.0, 1.0] {
                let points = run_map(
                    |em| {
                        src.map(&views, elapsed, em);
                        Ok(())
                    },
                    "statsdapp",
                    50,
                );
                assert_safe(&points, "statsdapp", "inst", 50, &format!("case {case}"));
            }
        }
    }
    assert!(
        events_seen > cases(4_000) * 2,
        "the generator reaches the aggregator: {events_seen}"
    );
}

#[test]
fn qa_a_million_events_keep_the_aggregator_at_its_cap() {
    let mut agg = Aggregator::new(1000);
    let t = Instant::now();
    for i in 0..1_000_000u32 {
        agg.ingest(statsd::Event {
            name: format!("app.m{i}"),
            kind: statsd::Kind::Counter,
            value: 1.0,
            delta: false,
            member: None,
            tags: vec![("k".to_string(), i.to_string())],
        });
    }
    assert_eq!(agg.len(), 1000);
    assert!(agg.dropped_events >= 999_000);
    assert!(t.elapsed() < Duration::from_secs(120), "{:?}", t.elapsed());
}

// ── 5. patterns and the log tail ─────────────────────────────────────────────────────────────────

#[test]
fn qa_fuzz_the_patterns_compile_and_match_in_bounded_time() {
    let tokens = [
        "(",
        ")",
        "|",
        "*",
        "+",
        "?",
        "{1,100}",
        "{1000}",
        "{2,}",
        "\\w",
        "\\d",
        "\\s",
        ".",
        "[a-z]",
        "[^x]",
        "(?P<value>",
        "(?P<a>",
        "(?:",
        "\\1",
        "(?=",
        "(?!",
        "(?i)",
        "\\pL",
        "^",
        "$",
        "a",
        "b",
        "é",
        "[[:alpha:]]",
        "\\b",
        "(?s)",
        "(?x)",
        "\\x{10FFFF}",
        "[\\w\\W]",
        "(?P<value>\\d+)",
    ];
    let texts = [
        "a".repeat(16 * 1024),
        "ab ".repeat(5000),
        "é1 ".repeat(4000),
        "x".to_string(),
    ];
    let mut rng = Rng::new(0x0E7C_0006);
    let mut compiled = 0;
    let mut slowest = (Duration::ZERO, String::new());
    for _ in 0..cases(2_000) {
        let mut p = String::new();
        for _ in 0..1 + rng.below(18) {
            p.push_str(rng.pick(&tokens));
        }
        let t = Instant::now();
        if let Ok(re) = super::pattern::compile(&p) {
            compiled += 1;
            for text in &texts {
                let _ = re.captures(text);
            }
        }
        if t.elapsed() > slowest.0 {
            slowest = (t.elapsed(), p.clone());
        }
    }
    assert!(compiled > cases(2_000) / 10, "{compiled}");
    println!("slowest pattern: {:?} for {:?}", slowest.0, slowest.1);
    // a debug build of the regex crate on a loaded host: the bound is generous (a debug build at load
    // 50 took 12 s for one pattern of the 20 000 of the QA round) and catches an exponential or a
    // quadratic shape, which would take minutes, not a constant
    assert!(
        slowest.0 < Duration::from_secs(60),
        "{:?} for {:?}",
        slowest.0,
        slowest.1
    );
}

#[test]
fn qa_fuzz_the_log_tail_with_binary_long_and_rotating_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.log");
    let binding = format!(
        "enabled = true\nfile = \"{}\"\nfrom_start = true\n",
        // a TOML basic string: a Windows path needs its backslashes as slashes (`\U` is an escape)
        path.to_string_lossy().replace('\\', "/")
    );
    let src = LogSource::new(&plan(LOG_DEF, &binding)).unwrap();
    let mut rng = Rng::new(0x0E7C_0007);
    let mut content: Vec<u8> = Vec::new();
    for round in 0..300 {
        let mut chunk: Vec<u8> = Vec::new();
        for _ in 0..rng.below(30) {
            match rng.below(8) {
                0 => chunk.extend((0..rng.below(300)).map(|_| rng.below(256) as u8)),
                1 => chunk.extend(vec![b'a'; 15_000 + rng.below(3000)]),
                2 => chunk.extend_from_slice(
                    format!(
                        "10.0.0.{} - - [01/Jan/2026:00:00:00 +0000] \"GET /x{} HTTP/1.1\" {} {}",
                        rng.below(255),
                        gen_text(&mut rng).replace('\n', ""),
                        rng.pick(&[200, 404, 500, 99, 1000]),
                        rng.below(100_000)
                    )
                    .as_bytes(),
                ),
                3 => chunk.extend_from_slice(b"ERROR something took 12.5 ms"),
                4 => chunk.extend_from_slice(b"took 1e999 ms"),
                _ => chunk.extend_from_slice(gen_text(&mut rng).replace('\n', "").as_bytes()),
            }
            if rng.chance(85) {
                chunk.push(b'\n');
            }
        }
        match rng.below(10) {
            0 => {
                // rotate by rename: a new file under the same name
                let _ = std::fs::rename(&path, dir.path().join(format!("app.log.{round}")));
                content = chunk.clone();
                std::fs::write(&path, &content).unwrap();
            }
            1 => {
                // truncate in place
                content = chunk.clone();
                std::fs::write(&path, &content).unwrap();
            }
            2 => {
                // the file goes away for a run
                let _ = std::fs::remove_file(&path);
                content.clear();
            }
            _ => {
                content.extend_from_slice(&chunk);
                std::fs::write(&path, &content).unwrap();
            }
        }
        let points = run_map(|em| src.run(em, Instant::now()), "weblog", 50);
        assert_safe(&points, "weblog", "inst", 50, &format!("round {round}"));
    }
}

// ── 6. the path a definition may read, and the parse of a certificate ─────────────────────────────

#[test]
fn qa_a_definition_path_cannot_name_a_process_or_leave_proc_and_sys() {
    let parts = [
        "proc",
        "sys",
        "..",
        ".",
        "",
        "self",
        "thread-self",
        "1",
        "1234",
        "net",
        "dev",
        "environ",
        "mem",
        "kcore",
        "root",
        "cwd",
        "fd",
        "kernel",
        "debug",
        "tracing",
        "security",
        "meminfo",
        "%2e%2e",
        "..%2f",
        "\\",
        "etc",
        "shadow",
        "task",
        "x\ny",
    ];
    let mut rng = Rng::new(0x0E7C_0008);
    let mut allowed = 0;
    for _ in 0..200_000 {
        let mut path = String::from(*rng.pick(&["/", "/", "/", "", "//", "/./"]));
        for i in 0..1 + rng.below(6) {
            if i > 0 {
                path.push('/');
            }
            path.push_str(rng.pick(&parts));
        }
        if check_definition_path(&path).is_ok() {
            allowed += 1;
            assert!(
                path.starts_with("/proc/") || path.starts_with("/sys/"),
                "{path:?}"
            );
            let comps: Vec<&str> = path.split('/').skip(1).collect();
            assert!(
                comps
                    .iter()
                    .all(|c| !c.is_empty() && *c != "." && *c != ".."),
                "{path:?}"
            );
            assert!(!path.chars().any(char::is_control), "{path:?}");
            if let Some(rest) = path.strip_prefix("/proc/") {
                let first = rest.split('/').next().unwrap();
                assert!(
                    !first.chars().all(|c| c.is_ascii_digit())
                        && first != "self"
                        && first != "thread-self",
                    "{path:?}"
                );
            }
        }
    }
    assert!(allowed > 100, "{allowed}");
    // the named files that hold other programs' secrets
    for path in [
        "/proc/self/environ",
        "/proc/self/cmdline",
        "/proc/thread-self/environ",
        "/proc/1/environ",
        "/proc/1/root/etc/shadow",
        "/proc/12345/mem",
        "/proc/kcore",
        "/proc/kmsg",
        "/proc/kallsyms",
        "/proc/keys",
        "/proc//self/environ",
        "/proc/./self/environ",
        "/proc/sys/../1/environ",
        "/sys/../etc/shadow",
        "/sys/kernel/debug/x",
        "/sys/kernel/security/x",
        "/sys/firmware/dmi/tables/DMI",
        "/sys/fs/bpf/x",
        "/etc/shadow",
        "/proc",
        "/proc/",
        "/sys/",
        "proc/meminfo",
        "/PROC/meminfo",
    ] {
        assert!(check_definition_path(path).is_err(), "{path}");
    }
}

#[test]
fn qa_fuzz_the_certificate_parse_never_panics() {
    let mut rng = Rng::new(0x0E7C_0009);
    for case in 0..60_000 {
        let n = rng.below(600);
        let mut der: Vec<u8> = Vec::new();
        if rng.chance(70) {
            // a SEQUENCE header with a length that may lie, then noise or nested headers
            der.extend_from_slice(&[0x30, *rng.pick(&[0x82, 0x81, 0x84, 0x80, 0xff, 0x10])]);
            der.extend_from_slice(&[(n >> 8) as u8, n as u8]);
        }
        for _ in 0..n {
            der.push(if rng.chance(30) {
                *rng.pick(&[0x30, 0x31, 0x06, 0x02, 0x17, 0x18, 0xa0, 0x03, 0x82])
            } else {
                rng.below(256) as u8
            });
        }
        let r = days_until_expiry(&der);
        if let Some(days) = r {
            assert!(days.is_finite(), "case {case}");
        }
    }
}

// ── 7. the caps hold against a hostile target ────────────────────────────────────────────────────

#[test]
fn qa_a_hostile_scrape_with_unlimited_label_values_cannot_pass_the_budget() {
    let src = ScrapeSource::new(&plan(FZ_SCRAPE, SCRAPE_BINDING)).unwrap();
    for run in 0..60 {
        // 400 distinct series a run, each with 2 KiB of label value, all new every run
        let body: String = (0..400)
            .map(|i| format!("fz_gauge{{a=\"{run}-{i}-{}\",b=\"x\"}} {i}\nfz_total{{code=\"{run}-{i}\"}} {i}\n", "v".repeat(2000)))
            .collect();
        let points = run_map(|em| src.map(body.as_bytes(), em, Instant::now()), "fz", 40);
        assert_safe(&points, "fz", "inst", 40, &format!("run {run}"));
    }
}

// ── 8. the findings of the QA round, each with its test ──────────────────────────────────────────

#[test]
fn qa_a_log_series_over_the_cap_is_counted_in_dropped_series() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.log");
    std::fs::write(&path, "").unwrap();
    let def = "schema = 1\nid = \"lg\"\nname = \"L\"\nseries_budget = 3\n[source]\nkind = \"log_parse\"\n[metrics.by_path]\nkind = \"counter\"\nexpr = 'GET (?P<path>\\S+)'\nlabels = [\"path\"]\n";
    let binding = format!(
        "enabled = true\nfile = \"{}\"\nfrom_start = true\n",
        // a TOML basic string: a Windows path needs its backslashes as slashes (`\U` is an escape)
        path.to_string_lossy().replace('\\', "/")
    );
    let src = LogSource::new(&plan(def, &binding)).unwrap();
    let lines: String = (0..10).map(|i| format!("GET /p{i}\n")).collect();
    std::fs::write(&path, lines).unwrap();
    let mut em = Emitter::new("lg", "inst", 3);
    src.run(&mut em, Instant::now()).unwrap();
    // three series fit the cap of the metric; the other seven lines named a series that did not
    assert_eq!(em.len(), 3);
    assert_eq!(em.dropped, 7, "dropped series are counted");
    // the count is of one run: with nothing new, nothing is dropped
    let mut em = Emitter::new("lg", "inst", 3);
    src.run(&mut em, Instant::now()).unwrap();
    assert_eq!(em.dropped, 0);
}

#[cfg(unix)]
#[test]
fn qa_a_fifo_named_as_a_secret_or_a_file_to_parse_does_not_hold_the_worker() {
    use super::net;
    use super::sources::file_parse::FileSource;
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("pipe");
    let c = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let p = fifo.to_string_lossy().to_string();
    // a thread, so that a regression fails the test instead of hanging it
    let (tx, rx) = std::sync::mpsc::channel();
    let p2 = p.clone();
    std::thread::spawn(move || {
        let _ = tx.send(net::read_secret(&p2));
    });
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5))
            .expect("read_secret blocked on a FIFO"),
        Err(net::NetError("auth"))
    );
    let src = FileSource::new(&plan(
        FILE_DEF,
        &format!("enabled = true\nfile = \"{p}\"\n"),
    ))
    .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut em = Emitter::new("procfiles", "inst", 50);
        let _ = tx.send(src.run(&mut em, Instant::now()).map_err(|e| e.0));
    });
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5))
            .expect("file_parse blocked on a FIFO"),
        Err("file")
    );
}

#[test]
fn qa_the_identity_and_kernel_address_files_of_sysfs_are_refused_by_name_and_where_a_link_lands() {
    use super::sources::file_parse::real_path_allowed;
    for path in [
        "/sys/class/dmi/id/product_serial",
        "/sys/class/dmi/id/product_uuid",
        "/sys/devices/virtual/dmi/id/board_serial",
        "/sys/kernel/vmcoreinfo",
        "/sys/kernel/notes",
    ] {
        assert!(check_definition_path(path).is_err(), "{path}");
        assert!(!real_path_allowed(path), "{path}");
    }
    for path in [
        "/sys/class/net/eth0/statistics/rx_bytes",
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
        "/sys/class/thermal/thermal_zone0/temp",
        "/proc/meminfo",
        "/proc/net/dev",
        "/proc/sys/kernel/hostname",
    ] {
        assert!(check_definition_path(path).is_ok(), "{path}");
    }
    // where a link lands: the real path of `/sys/class/dmi/id/x` is under /sys/devices/virtual/dmi
    assert!(!real_path_allowed(
        "/sys/devices/virtual/dmi/id/product_uuid"
    ));
    assert!(!real_path_allowed("/sys/kernel/debug/x"));
    assert!(real_path_allowed("/sys/devices/system/cpu/cpu0/x"));
    // /proc/net is a link to /proc/<pid>/net: its landing place is allowed
    assert!(real_path_allowed("/proc/1234/net/dev"));
    for path in ["/etc/shadow", "/sys", "/system/x", "/procfs/x", ""] {
        assert!(!real_path_allowed(path), "{path:?}");
    }
}

#[test]
fn qa_a_statsd_series_cannot_be_turned_infinite_by_a_rate_or_by_a_sum() {
    // a rate that scales a finite value to infinity is a bad line
    let mut bad = 0;
    assert!(statsd::parse_packet(b"app.hits:1|c|@1e-310", &mut bad).is_empty());
    assert_eq!(bad, 1);
    // two values of 1e308 do not add up to infinity: the series keeps its last finite total
    let mut agg = Aggregator::new(10);
    for _ in 0..3 {
        for event in statsd::parse_packet(
            b"app.hits:1e308|c\napp.g:1e308|g\napp.g:+1e308|g\napp.t:1e308|ms",
            &mut bad,
        ) {
            agg.ingest(event);
        }
    }
    for v in agg.drain() {
        assert!(
            v.counter_total.is_finite() && v.gauge.is_finite() && v.timer_sum.is_finite(),
            "{v:?}"
        );
    }
}

#[test]
fn qa_a_pattern_that_is_slow_on_a_line_is_switched_off_after_its_strikes_and_the_others_go_on() {
    // `([a-z]{1000}){2,}x` is inside every limit of the engine and takes 1.2 s on ONE 16 KiB line of
    // letters in a release build (13 KB/s); the breaker bounds a hostile pattern or a hostile line to
    // a few slow matches. Here: 6000-character lines, a breaker of 50 ms and 2 strikes (a trivial pattern must not be tripped by a stall of this host: 1100 tests run at once).
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.log");
    std::fs::write(&path, "").unwrap();
    let def = "schema = 1\nid = \"lg\"\nname = \"L\"\nseries_budget = 10\n[source]\nkind = \"log_parse\"\n[metrics.slow]\nkind = \"counter\"\nexpr = '[a-z]{1000}{2,}x'\n[metrics.fast]\nkind = \"counter\"\nexpr = 'ERROR'\n";
    let binding = format!(
        "enabled = true\nfile = \"{}\"\nfrom_start = true\n",
        // a TOML basic string: a Windows path needs its backslashes as slashes (`\U` is an escape)
        path.to_string_lossy().replace('\\', "/")
    );
    let src = LogSource::with_breaker(&plan(def, &binding), Duration::from_millis(50), 2).unwrap();
    let long = "a".repeat(6000);
    let lines: String = (0..6).map(|i| format!("{long} ERROR {i}\n")).collect();
    std::fs::write(&path, lines).unwrap();
    let (_guard, logs) = capture_logs();
    let mut em = Emitter::new("lg", "inst", 10);
    src.run(&mut em, Instant::now()).unwrap();
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert_eq!(value_of(&rows, "app.lg.fast", ""), Some(6.0), "{rows:?}");
    let text = logs.text();
    assert_eq!(
        text.matches("switched off").count(),
        1,
        "the pattern is switched off once, and logged once: {text}"
    );
    assert!(text.contains("slow"), "the log names the metric: {text}");
}

#[test]
fn qa_a_pattern_that_is_slow_on_a_file_is_switched_off_after_its_strikes() {
    use super::sources::file_parse::FileSource;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f.txt");
    std::fs::write(&path, "").unwrap();
    let def = "schema = 1\nid = \"fp\"\nname = \"F\"\nseries_budget = 10\n[source]\nkind = \"file_parse\"\n[metrics.slow]\nexpr = '(?P<value>[a-z]{1000}{2,})x'\n[metrics.fast]\nexpr = '(?m)^(?P<value>\\d+) fast'\n";
    let binding = format!(
        "enabled = true\nfile = \"{}\"\n",
        path.to_string_lossy().replace('\\', "/")
    );
    let src = FileSource::with_breaker(&plan(def, &binding), Duration::from_millis(50), 2).unwrap();
    let (_guard, logs) = capture_logs();
    let content = format!("{}\n7 fast\n", "a".repeat(6000));
    // the first two passes are two strikes (the slow pattern is switched off at the second, with one
    // line in the log); the fast pattern gives its value in every pass
    for pass in 0..3 {
        let mut em = Emitter::new("fp", "inst", 10);
        src.map(&content, &mut em, Instant::now());
        let rows: Vec<_> = em.into_points().iter().map(row).collect();
        assert_eq!(
            value_of(&rows, "app.fp.fast", ""),
            Some(7.0),
            "pass {pass}: {rows:?}"
        );
    }
    let text = logs.text();
    assert_eq!(text.matches("switched off").count(), 1, "{text}");
    assert!(text.contains("slow"), "{text}");
}

#[test]
fn qa_a_compressed_answer_is_not_decoded_so_a_bomb_stays_as_small_as_it_is_on_the_wire() {
    use super::net::{self, Request};
    use std::io::Write;
    // 8 MiB of text that deflates to a few KiB, sent as `Content-Encoding: gzip` whether asked or not
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(&vec![b'#'; 8 * 1024 * 1024]).unwrap();
    let body = gz.finish().unwrap();
    assert!(body.len() < 20_000, "{}", body.len());
    let mut reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    reply.extend_from_slice(&body);
    let stub = Stub::start(move |_| Reply::Bytes(reply.clone()));
    let url = reqwest::Url::parse(&stub.url("/metrics")).unwrap();
    let got = net::get(&Request {
        url: &url,
        auth: None,
        timeout: Duration::from_secs(5),
        max_bytes: 1 << 20,
        insecure: false,
        want_cert: false,
        read_body: true,
        accept: "*/*",
    })
    .expect("the raw bytes are under the cap; decoded they would not be");
    assert_eq!(
        got.body.len(),
        body.len(),
        "the body is what was on the wire"
    );
}

/// A configuration directory for the loader: `agent.toml`, `conf.d/` and `collectors/` in it.
struct QaStore(tempfile::TempDir);

impl crate::ports::config::ConfigStore for QaStore {
    fn data_dir(&self) -> std::path::PathBuf {
        self.0.path().join("data")
    }
    fn config_path(&self) -> std::path::PathBuf {
        self.0.path().join("agent.toml")
    }
}

#[cfg(unix)]
#[test]
fn qa_a_symlinked_definition_or_conf_d_file_is_refused() {
    use super::loader;
    let def = "schema = 1\nid = \"a\"\nname = \"d\"\n[source]\nkind = \"statsd\"\n[metrics.m]\nexpr = \"a.b\"\n";
    let table = "[collectors.a]\nenabled = true\nlisten = \"127.0.0.1:0\"\n";
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("def.toml"), def).unwrap();
    std::fs::write(outside.path().join("table.toml"), table).unwrap();
    let make = || {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("collectors")).unwrap();
        std::fs::create_dir(dir.path().join("conf.d")).unwrap();
        dir
    };
    // the definition is a link, the table is a real file
    let dir = make();
    std::os::unix::fs::symlink(
        outside.path().join("def.toml"),
        dir.path().join("collectors/a.toml"),
    )
    .unwrap();
    std::fs::write(dir.path().join("agent.toml"), table).unwrap();
    let loaded = loader::load(&QaStore(dir));
    assert!(loaded.collectors.is_empty(), "a linked definition was read");
    assert!(
        loaded
            .rejected
            .iter()
            .any(|r| r.reason.contains("not a regular file")),
        "{:?}",
        loaded.rejected
    );
    // the definition is a real file, the table is a link in conf.d
    let dir = make();
    std::fs::write(dir.path().join("collectors/a.toml"), def).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("table.toml"),
        dir.path().join("conf.d/t.toml"),
    )
    .unwrap();
    let loaded = loader::load(&QaStore(dir));
    assert!(
        loaded.collectors.is_empty(),
        "a linked conf.d file was read"
    );
    assert!(
        loaded
            .rejected
            .iter()
            .any(|r| r.reason.contains("not a regular file")),
        "{:?}",
        loaded.rejected
    );
    // and the same files as real files do load (the test is not vacuous)
    let dir = make();
    std::fs::write(dir.path().join("collectors/a.toml"), def).unwrap();
    std::fs::write(dir.path().join("conf.d/t.toml"), table).unwrap();
    assert_eq!(loader::load(&QaStore(dir)).collectors.len(), 1);
}

#[test]
fn qa_the_expression_of_a_metric_is_at_most_1024_bytes_and_every_direction_mark_is_unsafe() {
    // a selector of exactly 1024 bytes is read, one of 1025 is not (`a{l="..."}`: 7 bytes besides the value)
    let def = |n: usize| {
        format!(
            "schema = 1\nid = \"e\"\nname = \"e\"\n[source]\nkind = \"openmetrics\"\n[metrics.m]\nexpr = 'a{{l=\"{}\"}}'\n",
            "x".repeat(n)
        )
    };
    assert!(Definition::from_toml(&def(1024 - 7)).is_ok());
    assert!(Definition::from_toml(&def(1025 - 7)).is_err());
    // the characters that reorder or hide text in a label value are all replaced
    for c in ('\u{200B}'..='\u{200F}')
        .chain('\u{202A}'..='\u{202E}')
        .chain('\u{2066}'..='\u{2069}')
        .chain(['\u{FEFF}', '\u{0}', '\u{7f}', '\u{85}'])
    {
        let shown = super::naming::sanitize_label_value(&format!("a{c}b"), 256);
        assert_eq!(shown, "a_b", "U+{:04X}", c as u32);
    }
}

#[test]
fn qa_a_rejected_table_names_the_class_and_never_a_value_of_the_file() {
    use super::loader;
    const SECRET: &str = "S3CR3T-VALUE-7731";
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("collectors")).unwrap();
    std::fs::write(
        dir.path().join("collectors/a.toml"),
        "schema = 1\nid = \"a\"\nname = \"d\"\n[source]\nkind = \"statsd\"\n[metrics.m]\nexpr = \"a.b\"\n",
    )
    .unwrap();
    // a value of the wrong type in each table: the serde message of the library quotes it
    let tables = format!(
        "[collectors.a]\nenabled = \"{SECRET}\"\n\
         [collectors.b]\ndefinition = \"a\"\ninterval_secs = \"{SECRET}\"\n\
         [collectors.c]\ndefinition = \"a\"\nlisten = 5\nseries_budget = \"{SECRET}\"\n\
         [collectors.d]\ndefinition = \"a\"\nauth = {{ kind = \"bearer\", token_file = 7 }}\n\
         [collectors.e]\ndefinition = \"a\"\ntargets = [{{ name = \"{SECRET}\", address = 1 }}]\n\
         [collectors.g]\ndefinition = \"a\"\nauth = {{ kind = \"{SECRET}\" }}\n"
    );
    std::fs::write(dir.path().join("agent.toml"), tables).unwrap();
    let loaded = loader::load(&QaStore(dir));
    assert_eq!(loaded.rejected.len(), 6, "{:?}", loaded.rejected);
    assert!(loaded.collectors.is_empty());
    for r in &loaded.rejected {
        assert!(
            !r.reason.contains(SECRET) && !r.subject.contains(SECRET),
            "a value of the file in a rejection: {r:?}"
        );
    }
}

#[test]
fn qa_the_total_budget_of_the_enabled_collectors_may_be_exactly_9000_and_no_more() {
    use super::loader;
    let load = |second: usize| {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("collectors")).unwrap();
        for id in ["a", "b"] {
            let def = format!(
                "schema = 1\nid = \"{id}\"\nname = \"d\"\n[source]\nkind = \"statsd\"\n[metrics.m]\nexpr = \"a.b\"\n"
            );
            std::fs::write(dir.path().join(format!("collectors/{id}.toml")), def).unwrap();
        }
        // each collector's budget counts its three own points on top: 5003 + (second + 3)
        let tables = format!(
            "[collectors.a]\nenabled = true\nlisten = \"127.0.0.1:0\"\nseries_budget = 5000\n[collectors.b]\nenabled = true\nlisten = \"127.0.0.1:0\"\nseries_budget = {second}\n"
        );
        std::fs::write(dir.path().join("agent.toml"), tables).unwrap();
        let loaded = loader::load(&QaStore(dir));
        (loaded.collectors.len(), loaded.rejected.len())
    };
    assert_eq!(load(3994), (2, 0), "5003 + 3997 = 9000 is inside the cap");
    assert_eq!(load(3995), (1, 1), "9001 is over it");
}

#[test]
fn qa_a_sample_line_may_have_exactly_64_labels_and_not_65() {
    let line = |n: usize| {
        let labels: Vec<String> = (0..n).map(|i| format!("l{i}=\"v\"")).collect();
        format!("m{{{}}} 1\n", labels.join(","))
    };
    let limits = openmetrics::Limits::default();
    let ok = openmetrics::parse(line(64).as_bytes(), &limits);
    assert_eq!((ok.samples.len(), ok.stats.malformed), (1, 0));
    let over = openmetrics::parse(line(65).as_bytes(), &limits);
    assert_eq!((over.samples.len(), over.stats.malformed), (0, 1));
}

#[test]
fn qa_a_target_that_dribbles_bytes_is_cut_at_the_total_timeout() {
    use std::io::Write;
    // headers, then a line every 100 ms for ever: every chunk arrives in time, so only the timeout of
    // the whole request can end it
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let server = std::thread::spawn(move || {
        if let Ok((mut c, _)) = listener.accept() {
            let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n");
            while !flag.load(Ordering::Relaxed) {
                if c.write_all(b"# a comment line\n").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    });
    let c = collector(
        SCRAPE_DEF,
        &format!("target = \"http://{addr}/metrics\"\ntimeout_secs = 1\n"),
    );
    let t = Instant::now();
    let rows = run_once(&c);
    let took = t.elapsed();
    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
    assert_eq!(value_of(&rows, "app.app1.up", ""), Some(0.0));
    assert!(took < Duration::from_secs(4), "{took:?}");
}

#[test]
fn qa_the_statsd_listener_is_loopback_only_and_a_second_one_cannot_take_its_port() {
    let try_listen = |listen: &str| {
        try_plan(
            "inst",
            STATSD_DEF,
            &format!("enabled = true\nlisten = \"{listen}\"\n"),
        )
        .and_then(|p| StatsdSource::new(&p).map(|_| ()))
    };
    for refused in [
        "0.0.0.0:8125",
        "[::]:8125",
        "[::ffff:127.0.0.1]:8125",
        "[::ffff:0.0.0.0]:8125",
        "192.168.0.1:8125",
        "10.0.0.1:8125",
        "localhost:8125",
        "127.0.0.1",
        "",
    ] {
        assert!(try_listen(refused).is_err(), "{refused}");
    }
    for accepted in [
        "127.0.0.1:0",
        "[::1]:0",
        "[::1%1]:0",
        "127.0.0.2:0",
        "127.1.2.3:0",
    ] {
        assert!(try_listen(accepted).is_ok(), "{accepted}");
    }
    // a bound listener holds its port: another one for the same address fails to bind and says so
    let first = StatsdSource::new(&plan(
        STATSD_DEF,
        "enabled = true\nlisten = \"127.0.0.1:0\"\n",
    ))
    .unwrap();
    first.start();
    let addr = first.local_addr().expect("bound");
    assert!(addr.ip().is_loopback());
    let second = StatsdSource::new(&plan(
        STATSD_DEF,
        &format!("enabled = true\nlisten = \"{addr}\"\n"),
    ))
    .unwrap();
    second.start();
    assert!(second.local_addr().is_none());
    let mut em = Emitter::new("statsdapp", "inst", 50);
    assert_eq!(second.run(&mut em, Instant::now()).unwrap_err().0, "bind");
    first.stop();
}

#[test]
fn qa_only_the_machine_itself_is_loopback_for_a_token_over_plain_http() {
    for (url, loopback) in [
        ("http://localhost/", true),
        ("http://LOCALHOST:9/", true),
        ("http://127.0.0.1/", true),
        ("http://127.1.2.3:80/", true),
        ("http://[::1]:9100/", true),
        ("http://notlocalhost/", false),
        ("http://xlocalhost:9/", false),
        ("http://localhost.example.com/", false),
        ("http://example.localhost.com/", false),
        ("http://[::ffff:127.0.0.1]/", false),
        ("http://10.0.0.1/", false),
        ("http://203.0.113.5/", false),
    ] {
        let parsed = reqwest::Url::parse(url).unwrap();
        assert_eq!(super::net::is_loopback(&parsed), loopback, "{url}");
    }
}

#[test]
fn qa_a_set_member_is_at_most_128_bytes() {
    let line = |n: usize| format!("app.users:{}|s", "m".repeat(n));
    let mut bad = 0;
    assert_eq!(
        statsd::parse_packet(line(128).as_bytes(), &mut bad).len(),
        1
    );
    assert!(statsd::parse_packet(line(129).as_bytes(), &mut bad).is_empty());
    assert_eq!(bad, 1);
}

#[test]
fn qa_a_timer_percentile_takes_its_rank_by_the_ceiling() {
    let src = StatsdSource::new(&plan(
        STATSD_DEF,
        "enabled = true\nlisten = \"127.0.0.1:0\"\n",
    ))
    .unwrap();
    let mut agg = Aggregator::new(10);
    for value in 1..=7 {
        agg.ingest(statsd::Event {
            name: "app.latency".to_string(),
            kind: statsd::Kind::Timer,
            value: f64::from(value),
            delta: false,
            member: None,
            tags: Vec::new(),
        });
    }
    let mut em = Emitter::new("statsdapp", "inst", 50);
    src.map(&agg.drain(), 1.0, &mut em);
    let points = em.into_points();
    let p90 = points
        .iter()
        .find(|p| p.metric_key == "app.statsdapp.latency_p90")
        .expect("the p90 point");
    // 7 values: rank ceil(0.9 x 7) = 7 -> 7 (a floor would give the 6th)
    assert_eq!(p90.value, 7.0);
}

#[test]
fn qa_values_that_are_not_finite_are_counted_in_dropped_series() {
    let stub = Stub::text(
        "room_temperature{room=\"a\"} NaN\nroom_temperature{room=\"b\"} 3\nroom_temperature{room=\"c\"} +Inf\n",
    );
    let c = collector(
        SCRAPE_DEF,
        &format!("enabled = true\ntarget = \"{}\"\n", stub.url("/metrics")),
    );
    let rows = run_once(&c);
    assert_eq!(value_of(&rows, "app.app1.temp", "room=b"), Some(3.0));
    assert_eq!(
        value_of(&rows, "app.app1.dropped_series", ""),
        Some(2.0),
        "{rows:?}"
    );
}

#[test]
fn qa_a_timer_keeps_at_most_512_values_and_its_count_and_sum_stay_exact() {
    let mut agg = Aggregator::new(10);
    let event = |value: f64| statsd::Event {
        name: "app.latency".to_string(),
        kind: statsd::Kind::Timer,
        value,
        delta: false,
        member: None,
        tags: Vec::new(),
    };
    for _ in 0..512 {
        agg.ingest(event(1.0));
    }
    for _ in 0..88 {
        agg.ingest(event(1000.0));
    }
    let views = agg.drain();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].timer.len(), statsd::TIMER_VALUES_CAP);
    assert_eq!(views[0].timer_count, 600);
    assert_eq!(views[0].timer_sum, 512.0 + 88_000.0);
}

#[test]
fn qa_a_line_of_a_statsd_packet_has_at_most_max_tags_however_many_sections() {
    let mut line = String::from("app.hits:1|c");
    for i in 0..200 {
        line.push_str(&format!("|#t{i}:v"));
    }
    let mut bad = 0;
    let events = statsd::parse_packet(line.as_bytes(), &mut bad);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].tags.len(), statsd::MAX_TAGS);
}

#[test]
fn qa_a_canary_secret_reaches_no_log_error_label_or_debug_on_any_failure_path() {
    const CANARY: &str = "CANARY-5f0c9a77d2e14b0e";
    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("tok");
    let pw = dir.path().join("pw");
    std::fs::write(&tok, format!("{CANARY}-token\n")).unwrap();
    std::fs::write(&pw, format!("{CANARY}-password\n")).unwrap();
    // slashes: the paths go into TOML basic strings, where a Windows `\U...` is an escape
    let (tok, pw) = (
        tok.to_string_lossy().replace('\\', "/"),
        pw.to_string_lossy().replace('\\', "/"),
    );
    let (_guard, logs) = capture_logs_at(tracing::Level::TRACE);
    let down = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let echo = Stub::start(|head| {
        http(
            200,
            "text/plain",
            &format!(
                "other_metric{{echo=\"{}\"}} 1\n",
                head.replace(['\r', '\n', '"'], " ")
            ),
        )
    });
    let unauthorized = Stub::start(|_| http(401, "text/plain", "no"));
    let off_origin = Stub::start(|_| redirect("http://127.0.0.2:9/stolen"));
    let looping = Stub::start(|_| redirect("/metrics"));
    let garbage = Stub::start(|_| Reply::Bytes(vec![0x00, 0xff, 0x13, 0x37]));
    let tls_to_plain = Stub::start(|_| http(200, "text/plain", "x"));
    let targets = [
        echo.url("/metrics"),
        unauthorized.url("/metrics"),
        off_origin.url("/metrics"),
        looping.url("/metrics"),
        garbage.url("/metrics"),
        format!("https://{}/metrics", tls_to_plain.addr),
        format!("http://127.0.0.1:{down}/metrics"),
    ];
    for target in &targets {
        for auth in [
            format!("{{ kind = \"bearer\", token_file = \"{tok}\" }}"),
            format!("{{ kind = \"basic\", username = \"scraper\", password_file = \"{pw}\" }}"),
        ] {
            // the https target carries the token over TLS to a plain server: a handshake that fails
            let binding = format!("target = \"{target}\"\nauth = {auth}\ntimeout_secs = 1\n");
            let p = plan(SCRAPE_DEF, &binding);
            let c = super::collector::DeclarativeCollector::new(&p).unwrap();
            let rows = run_once(&c);
            let shown = format!(
                "{rows:?} {p:?} {:?}",
                crate::ports::collector::Collector::describe(&c)
            );
            assert!(
                !shown.contains(CANARY),
                "a canary in a point or a Debug: {shown}"
            );
        }
    }
    let text = logs.text();
    assert!(!text.contains(CANARY), "a canary in the log");
    assert!(
        text.contains("declarative collector run failed"),
        "the failures were logged: {text}"
    );
}

// ── probes: numbers for the QA section of TESTING.md (ignored; run alone) ────────────────────────

fn proc_status(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with(field))
                .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        })
        .unwrap_or(0)
}

fn rss_kb() -> u64 {
    proc_status("VmRSS:")
}

fn thread_cpu_ms(comm_prefix: &str) -> u64 {
    let mut total = 0;
    for entry in std::fs::read_dir("/proc/self/task")
        .into_iter()
        .flatten()
        .flatten()
    {
        let stat = std::fs::read_to_string(entry.path().join("stat")).unwrap_or_default();
        let (Some(open), Some(close)) = (stat.find('('), stat.rfind(')')) else {
            continue;
        };
        if !stat[open + 1..close].starts_with(comm_prefix) {
            continue;
        }
        let rest: Vec<&str> = stat[close + 2..].split_whitespace().collect();
        let ticks = |i: usize| rest.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        total += (ticks(11) + ticks(12)) * 10;
    }
    total
}

fn thread_names() -> String {
    let mut names: HashMap<String, usize> = HashMap::new();
    for entry in std::fs::read_dir("/proc/self/task")
        .into_iter()
        .flatten()
        .flatten()
    {
        let comm = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        *names.entry(comm.trim().to_string()).or_default() += 1;
    }
    let mut v: Vec<_> = names.into_iter().collect();
    v.sort();
    v.iter()
        .map(|(k, n)| format!("{k}x{n}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
#[ignore]
fn qa_probe_hostile_scrape_memory() {
    let src = ScrapeSource::new(&plan(FZ_SCRAPE, SCRAPE_BINDING)).unwrap();
    let rss0 = rss_kb();
    let mut peak = 0;
    for run in 0..300 {
        // about 1 MiB a run of fresh series with long label values, every run different
        let body: String = (0..500)
            .map(|i| format!("fz_gauge{{a=\"{run}-{i}-{}\",b=\"x\"}} {i}\nfz_total{{code=\"{run}-{i}-{}\"}} {i}\n", "v".repeat(1000), "w".repeat(1000)))
            .collect();
        let mut em = Emitter::new("fz", "inst", 40);
        let _ = src.map(body.as_bytes(), &mut em, Instant::now());
        peak = peak.max(rss_kb());
        if run % 100 == 99 {
            println!(
                "run {run}: body {} KiB, RSS {} kB (start {rss0} kB)",
                body.len() / 1024,
                rss_kb()
            );
        }
    }
    println!("peak RSS {peak} kB");
}

#[test]
#[ignore]
fn qa_probe_statsd_flood() {
    let p = plan(STATSD_DEF, "enabled = true\nlisten = \"127.0.0.1:0\"\n");
    let src = StatsdSource::new(&p).unwrap();
    src.start();
    let addr = src.local_addr().expect("bound");
    assert!(addr.ip().is_loopback());
    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicUsize::new(0));
    let mut senders = Vec::new();
    for s in 0..2u64 {
        let (stop, sent) = (Arc::clone(&stop), Arc::clone(&sent));
        senders.push(std::thread::spawn(move || {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let mut rng = Rng::new(s + 77);
            while !stop.load(Ordering::Relaxed) {
                let mut packet = String::new();
                for _ in 0..40 {
                    packet.push_str(&format!(
                        "app.hits:1|c|#route:r{}\ng.{}:{}|g\napp.latency:{}|ms\n",
                        rng.below(1_000_000),
                        rng.below(1_000_000),
                        rng.below(100),
                        rng.below(500)
                    ));
                }
                if socket.send_to(packet.as_bytes(), addr).is_ok() {
                    sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    let rss0 = rss_kb();
    let cpu0 = thread_cpu_ms("vezha-statsd");
    let wall = Instant::now();
    let mut dropped_total = 0;
    let mut points_max = 0;
    for _ in 0..8 {
        std::thread::sleep(Duration::from_secs(1));
        let mut em = Emitter::new("statsdapp", "inst", 50);
        let _ = src.run(&mut em, Instant::now());
        dropped_total += em.dropped;
        points_max = points_max.max(em.into_points().len());
    }
    stop.store(true, Ordering::Relaxed);
    for s in senders {
        s.join().unwrap();
    }
    let cpu = thread_cpu_ms("vezha-statsd") - cpu0;
    println!(
        "statsd flood {:?}: sent {} datagrams, taken {}, listener CPU {} ms ({:.0} % of one core), dropped_series total {}, max points a run {}, RSS {} -> {} kB",
        wall.elapsed(),
        sent.load(Ordering::Relaxed),
        src.datagrams.load(Ordering::Relaxed),
        cpu,
        cpu as f64 / wall.elapsed().as_millis() as f64 * 100.0,
        dropped_total,
        points_max,
        rss0,
        rss_kb()
    );
    src.stop();
}

#[test]
#[ignore]
fn qa_probe_net_get_memory_and_threads() {
    use super::net::{self, Request};
    let stub = Stub::text("up 1\n");
    let url = reqwest::Url::parse(&stub.url("/metrics")).unwrap();
    let call = || {
        net::get(&Request {
            url: &url,
            auth: None,
            timeout: Duration::from_secs(5),
            max_bytes: 1 << 20,
            insecure: false,
            want_cert: false,
            read_body: true,
            accept: "*/*",
        })
        .unwrap()
    };
    let split = || {
        format!(
            "RSS {} kB (anon {} kB, file {} kB), threads {}",
            rss_kb(),
            proc_status("RssAnon:"),
            proc_status("RssFile:"),
            proc_status("Threads:")
        )
    };
    println!("start: {}", split());
    for n in [1, 2, 3, 5, 10, 20] {
        for _ in 0..n {
            call();
        }
        println!("after {n} more calls: {}", split());
    }
    for batch in 0..4 {
        let t = Instant::now();
        for _ in 0..50 {
            call();
        }
        println!(
            "same thread, batch {batch}: 50 calls in {:?}, RSS {} kB, threads {}",
            t.elapsed(),
            rss_kb(),
            proc_status("Threads:")
        );
    }
    for batch in 0..4 {
        let t = Instant::now();
        for _ in 0..50 {
            std::thread::scope(|s| {
                s.spawn(call);
            });
        }
        println!(
            "fresh thread, batch {batch}: 50 calls in {:?}, RSS {} kB, threads {}",
            t.elapsed(),
            rss_kb(),
            proc_status("Threads:")
        );
    }
    for batch in 0..4 {
        let t = Instant::now();
        for _ in 0..10 {
            std::thread::scope(|s| {
                for _ in 0..16 {
                    s.spawn(call);
                }
            });
        }
        println!(
            "16 parallel, batch {batch}: 160 calls in {:?}, RSS {} kB, threads {}",
            t.elapsed(),
            rss_kb(),
            proc_status("Threads:")
        );
    }
}

/// With a resolver that never answers (the script of the QA round points `/etc/resolv.conf` at a UDP
/// socket that reads and says nothing): how long do the collectors that name a host hold their worker?
#[test]
#[ignore]
fn qa_probe_hung_resolver() {
    use super::net::{self, Request};
    let url = reqwest::Url::parse("http://qa-hung.example.test:9/x").unwrap();
    let t = Instant::now();
    let r = net::get(&Request {
        url: &url,
        auth: None,
        timeout: Duration::from_secs(1),
        max_bytes: 1 << 20,
        insecure: false,
        want_cert: false,
        read_body: true,
        accept: "*/*",
    });
    println!(
        "net::get, hung resolver, timeout 1 s: {:?} after {:?}",
        r.map(|r| r.status),
        t.elapsed()
    );
    let tcp = collector(
        PROBE_TCP_DEF,
        "enabled = true\ntimeout_secs = 1\ntargets = [{ name = \"a\", address = \"qa-hung.example.test:9\" }]\n",
    );
    let t = Instant::now();
    let rows = run_once(&tcp);
    println!(
        "tcp probe, hung resolver, timeout 1 s: run took {:?}, up {:?}",
        t.elapsed(),
        value_of(&rows, "app.tcpcheck.up_check", "target=a")
    );
    let http = collector(
        PROBE_HTTP_DEF,
        "enabled = true\ntimeout_secs = 1\ntargets = [{ name = \"a\", address = \"http://qa-hung.example.test:9/\" }]\n",
    );
    let t = Instant::now();
    let rows = run_once(&http);
    println!(
        "http probe, hung resolver, timeout 1 s: run took {:?}, up {:?}",
        t.elapsed(),
        value_of(&rows, "app.httpcheck.ok", "target=a")
    );
    let scrape = collector(
        SCRAPE_DEF,
        "enabled = true\ntimeout_secs = 1\ntarget = \"http://qa-hung.example.test:9\"\n",
    );
    let t = Instant::now();
    let rows = run_once(&scrape);
    println!(
        "scrape, hung resolver, timeout 1 s: run took {:?}, up {:?}",
        t.elapsed(),
        value_of(&rows, "app.app1.up", "")
    );
}

#[test]
#[ignore]
fn qa_probe_threads_with_a_target_that_never_answers() {
    use crate::adapters::scheduling::MonotonicClock;
    use crate::ports::collector::{CollectCtx, Platform};
    use crate::ports::registry::CollectorRegistry;
    use crate::ports::scheduler::Scheduler;
    // a listener that accepts and keeps the connections open without a byte: no thread of its own
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let held = Arc::new(std::sync::Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let acceptor = {
        let (held, stop) = (Arc::clone(&held), Arc::clone(&stop));
        std::thread::Builder::new()
            .name("qa-acceptor".into())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((c, _)) => held.lock().unwrap().push(c),
                        Err(_) => std::thread::sleep(Duration::from_millis(5)),
                    }
                }
            })
            .unwrap()
    };
    let ticks: usize = std::env::var("QA_TICKS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let registry = Arc::new(CollectorRegistry::new(Platform::Linux));
        let c = collector(
            SCRAPE_DEF,
            &format!("enabled = true\ninterval_secs = 1\ntimeout_secs = 1\ntarget = \"http://{addr}\"\n"),
        );
        registry.register(Arc::new(c));
        registry.set_enabled("app.inst", true);
        let mut scheduler = Scheduler::new(Arc::clone(&registry), Arc::new(MonotonicClock::new()));
        let (mut ran, mut timed_out, mut busy) = (0, 0, 0);
        let rss0 = rss_kb();
        for tick in 0..ticks {
            let (_s, report) = scheduler.collect(CollectCtx::default()).await;
            ran += report.ran.len();
            timed_out += report.timed_out.len();
            busy += report.skipped_busy.len();
            if tick % 20 == 19 {
                println!(
                    "tick {tick}: threads {} (ran {ran}, timed out {timed_out}, skipped busy {busy}), RSS {} kB (start {rss0}), {}",
                    proc_status("Threads:"),
                    rss_kb(),
                    thread_names()
                );
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    drop(rt);
    stop.store(true, Ordering::Relaxed);
    let _ = acceptor.join();
}
