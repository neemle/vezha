//! The `http_json` source (VEZHA-208 S2): the mapping of a JSON document through restricted paths,
//! and the failure modes against a stub.

use std::time::Instant;

use super::emit::Emitter;
use super::sources::http_json::JsonSource;
use super::testkit::*;

const T: &str = "target = \"http://127.0.0.1:1/stats\"";

const DOC: &str = r#"{
  "server": {"connections": 42, "up": true, "name": "main", "ratio": "0.75"},
  "pools": [
    {"name": "alpha", "active": 3, "size": 10},
    {"name": "beta",  "active": 5, "size": 20},
    {"name": "gamma", "active": null, "size": "x"}
  ]
}"#;

fn mapped(doc: &str) -> Vec<(String, String, f64)> {
    let src = JsonSource::new(&plan(JSON_DEF, T)).unwrap();
    let mut em = Emitter::new("jsonapp", "inst", 50);
    src.map(doc.as_bytes(), &mut em, Instant::now()).unwrap();
    let mut rows: Vec<_> = em.into_points().iter().map(row).collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    rows
}

#[test]
fn a_path_selects_a_number_and_a_wildcard_selects_one_per_element_with_its_labels() {
    let rows = mapped(DOC);
    assert_eq!(value_of(&rows, "app.jsonapp.conns", ""), Some(42.0));
    // a wildcard with a label read from the same element
    assert_eq!(
        value_of(&rows, "app.jsonapp.pool_active", "pool=alpha"),
        Some(3.0)
    );
    assert_eq!(
        value_of(&rows, "app.jsonapp.pool_active", "pool=beta"),
        Some(5.0)
    );
    // gamma's value is null: no point
    assert_eq!(
        value_of(&rows, "app.jsonapp.pool_active", "pool=gamma"),
        None
    );
    // @key is the index of the element
    assert_eq!(
        value_of(&rows, "app.jsonapp.pool_idx_size", "slot=0"),
        Some(10.0)
    );
    assert_eq!(
        value_of(&rows, "app.jsonapp.pool_idx_size", "slot=1"),
        Some(20.0)
    );
    assert_eq!(
        value_of(&rows, "app.jsonapp.pool_idx_size", "slot=2"),
        None,
        "\"x\" is not a number"
    );
}

#[test]
fn booleans_and_numeric_strings_are_numbers_and_other_values_are_not() {
    let def = r#"
schema = 1
id = "j"
name = "J"
[source]
kind = "http_json"
[metrics.flag]
expr = "$.server.up"
[metrics.ratio]
expr = "$.server.ratio"
[metrics.name]
expr = "$.server.name"
[metrics.object]
expr = "$.server"
[metrics.missing]
expr = "$.nope.deeper"
"#;
    let src = JsonSource::new(&plan(def, T)).unwrap();
    let mut em = Emitter::new("j", "inst", 50);
    src.map(DOC.as_bytes(), &mut em, Instant::now()).unwrap();
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert_eq!(value_of(&rows, "app.j.flag", ""), Some(1.0));
    assert_eq!(value_of(&rows, "app.j.ratio", ""), Some(0.75));
    assert_eq!(rows.len(), 2, "{rows:?}");
}

#[test]
fn an_object_wildcard_labels_by_member_name_and_equal_label_sets_are_aggregated() {
    let def = r#"
schema = 1
id = "j"
name = "J"
[source]
kind = "http_json"
[metrics.by_db]
expr = "$.dbs.*.size"
labels = { db = "@key" }
[metrics.total]
expr = "$.dbs.*.size"
[metrics.biggest]
expr = "$.dbs.*.size"
aggregate = "max"
"#;
    let src = JsonSource::new(&plan(def, T)).unwrap();
    let mut em = Emitter::new("j", "inst", 50);
    src.map(
        br#"{"dbs": {"a": {"size": 5}, "b": {"size": 7}}}"#,
        &mut em,
        Instant::now(),
    )
    .unwrap();
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert_eq!(value_of(&rows, "app.j.by_db", "db=a"), Some(5.0));
    assert_eq!(value_of(&rows, "app.j.by_db", "db=b"), Some(7.0));
    assert_eq!(value_of(&rows, "app.j.total", ""), Some(12.0));
    assert_eq!(value_of(&rows, "app.j.biggest", ""), Some(7.0));
}

#[test]
fn a_rate_over_a_json_counter() {
    let def = r#"
schema = 1
id = "j"
name = "J"
[source]
kind = "http_json"
[metrics.reqs]
kind = "rate"
expr = "$.requests"
"#;
    let src = JsonSource::new(&plan(def, T)).unwrap();
    let t0 = Instant::now();
    let run = |doc: &str, at: std::time::Duration| {
        let mut em = Emitter::new("j", "inst", 50);
        src.map(doc.as_bytes(), &mut em, t0 + at).unwrap();
        em.into_points().iter().map(row).collect::<Vec<_>>()
    };
    assert!(run(r#"{"requests": 100}"#, std::time::Duration::ZERO).is_empty());
    let rows = run(r#"{"requests": 130}"#, std::time::Duration::from_secs(10));
    assert_eq!(value_of(&rows, "app.j.reqs", ""), Some(3.0));
}

#[test]
fn bad_documents_fail_the_run_and_never_panic() {
    let src = JsonSource::new(&plan(JSON_DEF, T)).unwrap();
    let bodies: Vec<String> = vec![
        String::new(),
        "not json".into(),
        "{".into(),
        "[1,2".into(),
        "\u{0}\u{1}".into(),
        "{\"a\": 1} trailing".into(),
        "[".repeat(100_000),
        format!("{}1{}", "[".repeat(500), "]".repeat(500)),
        format!("{{\"a\": \"{}\"", "x".repeat(2_000_000)),
    ];
    for body in &bodies {
        let mut em = Emitter::new("jsonapp", "inst", 50);
        assert!(
            src.map(body.as_bytes(), &mut em, Instant::now()).is_err(),
            "{:?}",
            &body[..body.len().min(20)]
        );
    }
    // valid JSON of another shape is not an error: the paths find nothing
    for body in ["null", "[]", "\"text\"", "5", "{}"] {
        let mut em = Emitter::new("jsonapp", "inst", 50);
        assert!(
            src.map(body.as_bytes(), &mut em, Instant::now()).is_ok(),
            "{body}"
        );
        assert_eq!(em.len(), 0);
    }
}

#[test]
fn a_wide_document_is_bounded_by_the_budget() {
    let pools: Vec<String> = (0..20_000)
        .map(|i| format!("{{\"name\":\"p{i}\",\"active\":{i},\"size\":1}}"))
        .collect();
    let doc = format!("{{\"pools\":[{}]}}", pools.join(","));
    let src = JsonSource::new(&plan(JSON_DEF, T)).unwrap();
    let mut em = Emitter::new("jsonapp", "inst", 50);
    src.map(doc.as_bytes(), &mut em, Instant::now()).unwrap();
    assert_eq!(em.len(), 50);
    assert!(em.dropped > 0);
}

#[test]
fn the_collector_reads_the_stub_over_http_and_a_bad_status_fails_the_run() {
    let stub = Stub::start(|_| http(200, "application/json", DOC));
    let c = collector(JSON_DEF, &format!("target = \"{}\"", stub.url("/stats")));
    let rows = run_once(&c);
    assert_eq!(value_of(&rows, "app.jsonapp.conns", ""), Some(42.0));
    assert_eq!(value_of(&rows, "app.jsonapp.up", ""), Some(1.0));
    assert!(stub
        .last_request()
        .to_ascii_lowercase()
        .contains("accept: application/json"));
    let bad = Stub::start(|_| http(404, "application/json", DOC));
    let c = collector(JSON_DEF, &format!("target = \"{}\"", bad.url("/stats")));
    let rows = run_once(&c);
    assert_eq!(value_of(&rows, "app.jsonapp.up", ""), Some(0.0));
    assert_eq!(value_of(&rows, "app.jsonapp.conns", ""), None);
}

#[test]
fn an_html_answer_is_a_parse_failure() {
    let stub = Stub::start(|_| http(200, "text/html", "<html>login</html>"));
    let c = collector(JSON_DEF, &format!("target = \"{}\"", stub.url("/stats")));
    assert_eq!(value_of(&run_once(&c), "app.jsonapp.up", ""), Some(0.0));
}
