//! Golden samples (VEZHA-208 S2): for a sample definition of each source kind, the exact points a
//! fixed input is mapped into, key, labels and value, as literal text. A change to a key, a label, a
//! sort, a rate or a rounding is a change of these strings, made on purpose.

use std::time::{Duration, Instant};

use super::emit::Emitter;
use super::sources::file_parse::FileSource;
use super::sources::http_json::JsonSource;
use super::sources::log_parse::LogSource;
use super::sources::probe::{Outcome, ProbeSource};
use super::sources::scrape::ScrapeSource;
use super::sources::statsd::{parse_packet, Aggregator, StatsdSource};
use super::sources::Source;
use super::testkit::*;
use crate::ports::collector::CollectCtx;
use crate::ports::collector::Collector;

fn render(mut rows: Vec<(String, String, f64)>) -> String {
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    rows.iter()
        .map(|(k, l, v)| format!("{k} {{{l}}} {v:.4}\n"))
        .collect()
}

fn points(em: Emitter) -> Vec<(String, String, f64)> {
    em.into_points().iter().map(row).collect()
}

#[test]
fn golden_openmetrics() {
    let body = "\
# TYPE room_temperature gauge
room_temperature{room=\"kitchen\",floor=\"1\"} 21.5
room_temperature{room=\"cellar\",floor=\"0\"} 12
# TYPE http_requests_total counter
http_requests_total{code=\"200\",method=\"get\"} 100
http_requests_total{code=\"200\",method=\"post\"} 50
http_requests_total{code=\"500\",method=\"get\"} 3
";
    let later = body
        .replace("} 100", "} 130")
        .replace("} 50", "} 80")
        .replace("} 3\n", "} 9\n");
    let src =
        ScrapeSource::new(&plan(SCRAPE_DEF, "target = \"http://127.0.0.1:1/metrics\"")).unwrap();
    let t0 = Instant::now();
    let mut first = Emitter::new("app1", "inst", 50);
    src.map(body.as_bytes(), &mut first, t0).unwrap();
    let mut second = Emitter::new("app1", "inst", 50);
    src.map(later.as_bytes(), &mut second, t0 + Duration::from_secs(10))
        .unwrap();
    assert_eq!(
        render(points(first)),
        "app.app1.temp {instance=inst,room=cellar} 12.0000\n\
         app.app1.temp {instance=inst,room=kitchen} 21.5000\n"
    );
    assert_eq!(
        render(points(second)),
        "app.app1.reqs_per_s {code=200,instance=inst} 6.0000\n\
         app.app1.reqs_per_s {code=500,instance=inst} 0.6000\n\
         app.app1.temp {instance=inst,room=cellar} 12.0000\n\
         app.app1.temp {instance=inst,room=kitchen} 21.5000\n"
    );
}

#[test]
fn golden_http_json() {
    let doc = r#"{"server":{"connections":42},"pools":[{"name":"alpha","active":3,"size":10},{"name":"beta","active":5,"size":20},{"name":"gamma","active":null,"size":"x"}]}"#;
    let src = JsonSource::new(&plan(JSON_DEF, "target = \"http://127.0.0.1:1/stats\"")).unwrap();
    let mut em = Emitter::new("jsonapp", "inst", 50);
    src.map(doc.as_bytes(), &mut em, Instant::now()).unwrap();
    assert_eq!(
        render(points(em)),
        "app.jsonapp.conns {instance=inst} 42.0000\n\
         app.jsonapp.pool_active {instance=inst,pool=alpha} 3.0000\n\
         app.jsonapp.pool_active {instance=inst,pool=beta} 5.0000\n\
         app.jsonapp.pool_idx_size {instance=inst,slot=0} 10.0000\n\
         app.jsonapp.pool_idx_size {instance=inst,slot=1} 20.0000\n"
    );
}

#[test]
fn golden_statsd() {
    let src = StatsdSource::new(&plan(STATSD_DEF, "listen = \"127.0.0.1:0\"")).unwrap();
    let mut agg = Aggregator::new(100);
    let latency: String = (1..=10)
        .map(|i| format!("app.latency:{}|ms\n", i * 10))
        .collect();
    for packet in [
        "app.hits:10|c|#route:/a,env:x",
        "app.hits:20|c|#route:/a,env:y",
        "app.hits:5|c|#route:/b",
        "app.queue:9|g",
        latency.as_str(),
        "app.users:a|s\napp.users:b|s\napp.users:a|s",
        "g.a:1|g\ng.b.c:2|g",
        "ignored.name:1|c",
    ] {
        let mut bad = 0;
        for e in parse_packet(packet.as_bytes(), &mut bad) {
            agg.ingest(e);
        }
    }
    let mut em = Emitter::new("statsdapp", "inst", 50);
    src.map(&agg.drain(), 5.0, &mut em);
    assert_eq!(
        render(points(em)),
        "app.statsdapp.any_gauge {instance=inst,name=a} 1.0000\n\
         app.statsdapp.any_gauge {instance=inst,name=b.c} 2.0000\n\
         app.statsdapp.hits_per_s {instance=inst,route=/a} 6.0000\n\
         app.statsdapp.hits_per_s {instance=inst,route=/b} 1.0000\n\
         app.statsdapp.hits_total {instance=inst,route=/a} 30.0000\n\
         app.statsdapp.hits_total {instance=inst,route=/b} 5.0000\n\
         app.statsdapp.latency_p90 {instance=inst} 90.0000\n\
         app.statsdapp.queue {instance=inst} 9.0000\n\
         app.statsdapp.users {instance=inst} 2.0000\n"
    );
}

#[test]
fn golden_log_parse() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("access.log");
    std::fs::write(
        &path,
        "203.0.113.5 - - [01/Dec/2026:10:00:00 +0000] \"GET /a HTTP/1.1\" 200 512\n\
         203.0.113.6 - - [01/Dec/2026:10:00:01 +0000] \"POST /b HTTP/1.1\" 500 20\n\
         203.0.113.5 - - [01/Dec/2026:10:00:02 +0000] \"GET /c HTTP/1.1\" 200 100\n\
         ERROR something broke\n\
         request took 12.5 ms\n\
         request took 40 ms\n",
    )
    .unwrap();
    let binding = format!(
        "file = \"{}\"\nfrom_start = true",
        path.to_string_lossy().replace('\\', "/")
    );
    let src = LogSource::new(&plan(LOG_DEF, &binding)).unwrap();
    let mut em = Emitter::new("weblog", "inst", 50);
    src.run(&mut em, Instant::now()).unwrap();
    assert_eq!(
        render(points(em)),
        "app.weblog.errors {instance=inst} 1.0000\n\
         app.weblog.last_ms {instance=inst} 40.0000\n\
         app.weblog.requests {instance=inst,status=200} 2.0000\n\
         app.weblog.requests {instance=inst,status=500} 1.0000\n"
    );
}

#[test]
fn golden_file_parse() {
    let src = FileSource::new(&plan(FILE_DEF, "")).unwrap();
    let mut em = Emitter::new("procfiles", "inst", 50);
    src.map(
        "MemTotal:       16384 kB\nMemFree:         1024 kB\nMemAvailable:    8192 kB\nBuffers:            5 kB\n",
        &mut em,
        Instant::now(),
    );
    assert_eq!(
        render(points(em)),
        "app.procfiles.mem_all {field=MemAvailable,instance=inst} 8192.0000\n\
         app.procfiles.mem_all {field=MemFree,instance=inst} 1024.0000\n\
         app.procfiles.mem_all {field=MemTotal,instance=inst} 16384.0000\n\
         app.procfiles.mem_total_kib {instance=inst} 16384.0000\n"
    );
}

#[test]
fn golden_probe() {
    let binding = "targets = [{ name = \"a\", address = \"http://127.0.0.1:1/\" }, { name = \"b\", address = \"http://127.0.0.1:2/\" }]";
    let src = ProbeSource::new(
        &plan(PROBE_HTTP_DEF, binding),
        super::definition::ProbeCheck::Http,
    )
    .unwrap();
    let outcomes = [
        Outcome {
            up: true,
            latency_ms: Some(12.5),
            status_code: Some(200.0),
            ..Outcome::default()
        },
        Outcome::default(),
    ];
    let mut em = Emitter::new("httpcheck", "inst", 50);
    src.map(&outcomes, &mut em);
    assert_eq!(
        render(points(em)),
        "app.httpcheck.code {instance=inst,target=a} 200.0000\n\
         app.httpcheck.ms {instance=inst,target=a} 12.5000\n\
         app.httpcheck.ok {instance=inst,target=a} 1.0000\n\
         app.httpcheck.ok {instance=inst,target=b} 0.0000\n"
    );
}

#[test]
fn golden_a_whole_collector_run_with_its_own_points() {
    let stub = Stub::text("room_temperature{room=\"kitchen\"} 21.5\n");
    let c = collector(
        SCRAPE_DEF,
        &format!("target = \"{}\"", stub.url("/metrics")),
    );
    let samples = c.collect(&CollectCtx::default());
    let mut rows: Vec<_> = samples.metrics.iter().map(row).collect();
    rows.retain(|r| r.0 != "app.app1.collect_ms"); // a duration: not a golden value
    assert_eq!(
        render(rows),
        "app.app1.dropped_series {instance=inst} 0.0000\n\
         app.app1.temp {instance=inst,room=kitchen} 21.5000\n\
         app.app1.up {instance=inst} 1.0000\n"
    );
    assert!(
        samples.process_groups.is_empty()
            && samples.services.is_empty()
            && samples.containers.is_empty()
    );
}
