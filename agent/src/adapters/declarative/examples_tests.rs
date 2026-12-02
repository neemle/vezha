//! The example definitions of `agent/collectors/examples/` (VEZHA-208 S2): they parse and validate, the
//! example bindings fit them, and the whole set runs through the loader against stub servers.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use super::binding::{Binding, Plan};
use super::definition::Definition;
use super::loader;
use super::testkit::*;
use crate::ports::collector::{CollectCtx, Platform};
use crate::ports::config::ConfigStore;
use crate::ports::registry::CollectorRegistry;

const PROMETHEUS: &str = include_str!("../../../collectors/catalog/prometheus.toml");
const NGINX: &str = include_str!("../../../collectors/catalog/nginx.toml");
const PROBE_HTTP: &str = include_str!("../../../collectors/catalog/probe_http.toml");
const PROBE_TCP: &str = include_str!("../../../collectors/catalog/probe_tcp.toml");
const BINDINGS: &str = include_str!("../../../collectors/examples/bindings.example.toml");

#[test]
fn every_example_definition_parses_and_validates() {
    for (id, text) in [
        ("prometheus", PROMETHEUS),
        ("nginx", NGINX),
        ("probe_http", PROBE_HTTP),
        ("probe_tcp", PROBE_TCP),
    ] {
        let def = Definition::from_toml(text).unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(def.id, id);
        assert!(
            !def.hints.charts.is_empty() || !def.hints.alerts.is_empty(),
            "{id} carries its hints"
        );
        assert!(def.interval_secs() >= 1);
    }
}

#[test]
fn the_example_bindings_fit_their_definitions_and_build() {
    let defs: Vec<Arc<Definition>> = [PROMETHEUS, NGINX, PROBE_HTTP, PROBE_TCP]
        .iter()
        .map(|t| Arc::new(Definition::from_toml(t).unwrap()))
        .collect();
    let root: toml::Table = BINDINGS.parse().unwrap();
    let tables = root["collectors"].as_table().unwrap();
    assert_eq!(tables.len(), 4);
    for (id, value) in tables {
        let binding: Binding = value
            .clone()
            .try_into()
            .unwrap_or_else(|e: toml::de::Error| panic!("{id}: {e}"));
        let wanted = binding.definition.clone().unwrap();
        let def = defs
            .iter()
            .find(|d| d.id == wanted)
            .unwrap_or_else(|| panic!("{id}: no example definition {wanted}"));
        let plan = Plan::new(id, Arc::clone(def), binding).unwrap_or_else(|e| panic!("{id}: {e}"));
        super::collector::DeclarativeCollector::new(&plan).unwrap_or_else(|e| panic!("{id}: {e}"));
    }
}

#[test]
fn nothing_in_the_examples_runs_by_itself() {
    // the loader reads the agent's own configuration directory: no path into collectors/examples
    let loader_src = include_str!("loader.rs");
    assert!(!loader_src.contains("examples"));
    // and the one example table that carries a credential keeps it as a comment, as a file path
    assert!(BINDINGS.contains("# auth = { kind = \"bearer\", token_file"));
    for line in BINDINGS
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
    {
        assert!(!line.contains("token ="), "{line}");
    }
}

struct DirStore {
    root: tempfile::TempDir,
}

impl ConfigStore for DirStore {
    fn data_dir(&self) -> PathBuf {
        self.root.path().join("data")
    }
    fn config_path(&self) -> PathBuf {
        self.root.path().join("agent.toml")
    }
}

const NGINX_EXPORTER: &str = "\
# TYPE nginx_connections_active gauge
nginx_connections_active 291
# TYPE nginx_connections_accepted counter
nginx_connections_accepted 16630948
# TYPE nginx_connections_handled counter
nginx_connections_handled 16630948
# TYPE nginx_connections_reading gauge
nginx_connections_reading 6
# TYPE nginx_connections_waiting gauge
nginx_connections_waiting 106
# TYPE nginx_connections_writing gauge
nginx_connections_writing 179
# TYPE nginx_http_requests_total counter
nginx_http_requests_total 31070465
# TYPE nginx_up gauge
nginx_up 1
";

const GO_EXPORTER: &str = "\
# TYPE process_cpu_seconds_total counter
process_cpu_seconds_total 12.5
# TYPE process_resident_memory_bytes gauge
process_resident_memory_bytes 5.2e+07
# TYPE process_open_fds gauge
process_open_fds 23
# TYPE process_max_fds gauge
process_max_fds 1024
# TYPE go_goroutines gauge
go_goroutines 17
# TYPE go_memstats_alloc_bytes gauge
go_memstats_alloc_bytes 3.1e+06
# TYPE go_gc_duration_seconds summary
go_gc_duration_seconds{quantile=\"0.5\"} 0.0001
go_gc_duration_seconds_sum 0.25
go_gc_duration_seconds_count 40
";

/// The example bindings with their targets pointed at stubs, the definitions in `collectors/`.
fn store_with_examples(
    prom: &Stub,
    nginx: &Stub,
    web: &Stub,
    tcp: std::net::SocketAddr,
) -> DirStore {
    let s = DirStore {
        root: tempfile::tempdir().unwrap(),
    };
    let put = |rel: &str, text: &str| {
        let path = s.root.path().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    // (S3) the definitions are the built-in catalog's: no file of collectors/ is needed, and the tables
    // ship `enabled = false` (F-17): the test switches the four collector tables on, not the discovery
    let (head, _discovery) = BINDINGS.split_once("# The local discovery (S3)").unwrap();
    let bindings = head
        .replace("enabled = false", "enabled = true")
        .replace("http://127.0.0.1:9102/metrics", &prom.url("/metrics"))
        .replace("http://127.0.0.1:9113", &format!("http://{}", nginx.addr))
        .replace("http://127.0.0.1:8080/health", &web.url("/health"))
        .replace(
            "\"http://127.0.0.1:8080/\"",
            &format!("\"{}\"", web.url("/")),
        )
        .replace("http://127.0.0.1:8081/", &web.url("/legacy"))
        .replace("127.0.0.1:5432", &tcp.to_string())
        .replace("127.0.0.1:6379", "127.0.0.1:1");
    put(
        "agent.toml",
        &format!("server_id = \"srv\"\nendpoint = \"https://e.example\"\n{bindings}"),
    );
    s
}

// ── the footprint probe (run by hand) ────────────────────────────────────────────────────────────
//
//   cargo test qa_probe_footprint_with_the_examples -- --ignored --nocapture --test-threads 1
//
// The real sampling loop with the native collectors as `run_stream` has them, measured for a window
// (`QA_FOOTPRINT_SECS`, default 60) as it is; then the four examples are registered against stub servers
// of this process (accepting without polling, answering at once) and the loop is measured again for the
// same window. It prints the CPU time (`utime + stime` of /proc/self), the resident size and the threads
// of each window; it asserts nothing about the machine.

#[derive(Default)]
struct CountingSink {
    frames: std::sync::atomic::AtomicUsize,
    points: std::sync::atomic::AtomicUsize,
}

impl crate::ports::metric::MetricSink for CountingSink {
    fn publish(
        &self,
        frame: crate::ports::metric::MetricFrame,
    ) -> crate::ports::command::BoxFuture<'_, Result<(), crate::ports::metric::SinkClosed>> {
        use std::sync::atomic::Ordering::Relaxed;
        if let crate::ports::metric::MetricFrame::Telemetry(s) = &frame {
            self.points.fetch_add(s.metrics.len(), Relaxed);
        }
        self.frames.fetch_add(1, Relaxed);
        Box::pin(async { Ok(()) })
    }
}

/// `(utime + stime in clock ticks, VmRSS kB, Threads)` of this process.
fn proc_numbers() -> (u64, u64, u64) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let after = stat.rsplit_once(')').map(|(_, r)| r).unwrap_or("");
    let f: Vec<&str> = after.split_whitespace().collect();
    let tick = |i: usize| f.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kb = |key: &str| {
        status
            .lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    (tick(11) + tick(12), kb("VmRSS:"), kb("Threads:"))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a probe: measures this machine, run by hand"]
async fn qa_probe_footprint_with_the_examples() {
    use crate::adapters::collectors::native_registry;
    use crate::adapters::platform::HostProbe;
    use crate::adapters::scheduling::MonotonicClock;
    use crate::ports::scheduler::Scheduler;
    use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
    use std::sync::Mutex;

    let secs = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let warm = secs("QA_WARMUP_SECS", 8);
    let window = secs("QA_FOOTPRINT_SECS", 60);
    let registry = native_registry(Arc::new(HostProbe::native()));
    registry.apply_features(&[]);
    let sink = Arc::new(CountingSink::default());
    let knobs = crate::sampling::LoopKnobs {
        topn: Arc::new(AtomicU32::new(10)),
        ingest: Arc::new(AtomicI32::new(crate::wire::IngestMode::Active as i32)),
        watches: Arc::new(Mutex::new(Vec::new())),
        entry_limit: Arc::new(AtomicU32::new(200)),
        favorites: Arc::new(Mutex::new(Vec::new())),
    };
    let task = tokio::spawn(crate::sampling::run(
        sink.clone(),
        "srv".to_string(),
        "sess".to_string(),
        knobs,
        Scheduler::new(registry.clone(), Arc::new(MonotonicClock::new())),
    ));
    let measure = |label: &'static str| {
        let sink = sink.clone();
        async move {
            tokio::time::sleep(std::time::Duration::from_secs(warm)).await;
            let (cpu0, _, _) = proc_numbers();
            let (frames0, points0) = (
                sink.frames.load(Ordering::Relaxed),
                sink.points.load(Ordering::Relaxed),
            );
            let t0 = Instant::now();
            tokio::time::sleep(std::time::Duration::from_secs(window)).await;
            let (cpu1, rss, threads) = proc_numbers();
            let wall = t0.elapsed().as_secs_f64();
            println!(
                "QA-FOOTPRINT {label}: window {wall:.1} s, samples {}, points {}, cpu {:.3} s ({:.2} % of one core), rss {rss} kB, threads {threads}",
                sink.frames.load(Ordering::Relaxed) - frames0,
                sink.points.load(Ordering::Relaxed) - points0,
                (cpu1 - cpu0) as f64 / 100.0,
                (cpu1 - cpu0) as f64 / wall
            );
        }
    };
    measure("natives only").await;

    // the four examples, against stubs
    let prom = Stub::text(GO_EXPORTER);
    let nginx = Stub::text(NGINX_EXPORTER);
    let web = Stub::start(|_| http(200, "text/html", "<html>home</html>"));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let store = store_with_examples(&prom, &nginx, &web, listener.local_addr().unwrap());
    let loaded = loader::register(&registry, &store);
    assert!(loaded.rejected.is_empty(), "{:?}", loaded.rejected);
    measure("natives + 4 examples").await;
    task.abort();
    registry.disable_all();
}

#[test]
fn the_three_examples_run_through_the_loader_against_stubs_and_emit_what_they_promise() {
    let prom = Stub::text(GO_EXPORTER);
    let nginx = Stub::text(NGINX_EXPORTER);
    let web = Stub::start(|head| {
        if head.starts_with("GET /health ") {
            http(200, "application/json", "{\"status\": \"ok\"}")
        } else if head.starts_with("GET /legacy ") {
            http(302, "text/plain", "")
        } else {
            http(200, "text/html", "<html>home</html>")
        }
    });
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let store = store_with_examples(&prom, &nginx, &web, listener.local_addr().unwrap());
    let registry = CollectorRegistry::new(Platform::Linux);
    let loaded = loader::register(&registry, &store);
    assert!(loaded.rejected.is_empty(), "{:?}", loaded.rejected);
    assert_eq!(loaded.collectors.len(), 4);
    assert_eq!(registry.enabled().len(), 4, "the tables say enabled = true");

    let mut rows = Vec::new();
    for (spec, collector) in registry.enabled() {
        // twice, so that the rates have a baseline (the scheduler's period is 10 s or more; the
        // second reading here is a moment later, which is enough for a rate to exist, not for its value)
        collector.collect(&CollectCtx::default());
        std::thread::sleep(std::time::Duration::from_millis(30));
        let samples = collector.collect(&CollectCtx::default());
        assert!(
            samples.metrics.len() <= spec.series_budget.unwrap(),
            "{}",
            spec.id
        );
        rows.extend(samples.metrics.iter().map(row));
    }
    // nginx
    assert_eq!(
        value_of(&rows, "app.nginx.connections_active", ""),
        Some(291.0)
    );
    assert_eq!(
        value_of(&rows, "app.nginx.connections_waiting", ""),
        Some(106.0)
    );
    assert_eq!(value_of(&rows, "app.nginx.exporter_up", ""), Some(1.0));
    assert!(
        value_of(&rows, "app.nginx.requests_per_s", "").is_some(),
        "a rate after two readings"
    );
    assert_eq!(value_of(&rows, "app.nginx.up", ""), Some(1.0));
    // the generic exporter
    assert_eq!(value_of(&rows, "app.prometheus.goroutines", ""), Some(17.0));
    assert_eq!(
        value_of(&rows, "app.prometheus.resident_memory_bytes", ""),
        Some(5.2e7)
    );
    assert_eq!(value_of(&rows, "app.prometheus.max_fds", ""), Some(1024.0));
    assert!(value_of(&rows, "app.prometheus.cpu_cores", "").is_some());
    assert!(value_of(&rows, "app.prometheus.gc_seconds_per_s", "").is_some());
    // the HTTP checks: home is up, the health body matched, legacy answers 302 and its expectation lists it
    assert_eq!(
        value_of(&rows, "app.probe_http.reachable", "target=home"),
        Some(1.0)
    );
    assert_eq!(
        value_of(&rows, "app.probe_http.reachable", "target=api_health"),
        Some(1.0)
    );
    assert_eq!(
        value_of(&rows, "app.probe_http.reachable", "target=legacy"),
        Some(1.0)
    );
    assert_eq!(
        value_of(&rows, "app.probe_http.status_code", "target=legacy"),
        Some(302.0)
    );
    // the TCP checks: postgres is the listener, redis (port 1) is closed
    assert_eq!(
        value_of(&rows, "app.probe_tcp.reachable", "target=postgres"),
        Some(1.0)
    );
    assert_eq!(
        value_of(&rows, "app.probe_tcp.reachable", "target=redis"),
        Some(0.0)
    );
    assert_eq!(
        value_of(&rows, "app.probe_tcp.connect_ms", "target=redis"),
        None
    );
    // every point of every collector is namespaced and carries its instance
    assert!(rows
        .iter()
        .all(|r| r.0.starts_with("app.") && r.1.contains("instance=")));
    drop(listener);
}
