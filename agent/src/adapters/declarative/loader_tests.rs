//! Loading and registering the declarative collectors (VEZHA-208 S2): default deny, the local
//! configuration as the only source, fail-safe rejection, the registry hooks and the scheduler.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::loader::*;
use super::testkit::*;
use crate::ports::collector::{CollectCtx, Platform};
use crate::ports::config::ConfigStore;
use crate::ports::registry::CollectorRegistry;

/// A configuration directory: `agent.toml`, `conf.d/`, `collectors/` (the defaults of the port).
struct DirStore {
    root: tempfile::TempDir,
}

impl DirStore {
    fn new() -> DirStore {
        DirStore {
            root: tempfile::tempdir().unwrap(),
        }
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.root.path().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn registry(&self) -> CollectorRegistry {
        CollectorRegistry::new(Platform::Linux)
    }
}

impl ConfigStore for DirStore {
    fn data_dir(&self) -> PathBuf {
        self.root.path().join("data")
    }
    fn config_path(&self) -> PathBuf {
        self.root.path().join("agent.toml")
    }
}

fn ids(r: &CollectorRegistry) -> Vec<(String, bool)> {
    r.snapshot().into_iter().map(|(s, on)| (s.id, on)).collect()
}

fn reasons(l: &Loaded) -> String {
    l.rejected
        .iter()
        .map(|r| format!("{}: {}", r.subject, r.reason))
        .collect::<Vec<_>>()
        .join("\n")
}

const BASE_AGENT_TOML: &str = "server_id = \"srv\"\nendpoint = \"https://e.example\"\n";

#[test]
fn the_default_store_puts_the_directories_next_to_agent_toml() {
    let s = DirStore::new();
    assert_eq!(s.conf_dir(), s.root.path().join("conf.d"));
    assert_eq!(
        s.collector_definitions_dir(),
        s.root.path().join("collectors")
    );
}

#[test]
fn nothing_configured_registers_nothing_and_logs_nothing() {
    let (_g, logs) = capture_logs();
    let s = DirStore::new();
    let r = s.registry();
    let loaded = register(&r, &s);
    assert!(r.snapshot().is_empty());
    assert!(loaded.rejected.is_empty());
    assert!(!logs.text().contains("declarative"), "{}", logs.text());
    // an agent.toml without the table: the same
    s.write("agent.toml", BASE_AGENT_TOML);
    let loaded = register(&s.registry(), &s);
    assert!(loaded.collectors.is_empty() && loaded.rejected.is_empty());
}

#[test]
fn a_definition_alone_runs_nothing_default_deny() {
    let s = DirStore::new();
    s.write("collectors/scrape.toml", SCRAPE_DEF);
    s.write("agent.toml", BASE_AGENT_TOML);
    let r = s.registry();
    let loaded = register(&r, &s);
    assert_eq!(loaded.definitions, 1);
    assert!(
        r.snapshot().is_empty(),
        "no [collectors.x] table: no collector at all"
    );
}

#[test]
fn a_table_without_enabled_is_registered_off_and_enabled_true_switches_it_on() {
    let s = DirStore::new();
    s.write("collectors/app1.toml", SCRAPE_DEF);
    s.write(
        "agent.toml",
        &format!(
            "{BASE_AGENT_TOML}[collectors.app1]\ntarget = \"http://127.0.0.1:1/metrics\"\n[collectors.second]\ndefinition = \"app1\"\nenabled = true\ntarget = \"http://127.0.0.1:2/metrics\"\n"
        ),
    );
    let r = s.registry();
    let loaded = register(&r, &s);
    assert!(loaded.rejected.is_empty(), "{}", reasons(&loaded));
    assert_eq!(
        ids(&r),
        vec![
            ("app.app1".to_string(), false),
            ("app.second".to_string(), true)
        ]
    );
    // the spec the scheduler sees
    let (spec, _) = &r.enabled()[0];
    assert_eq!(spec.id, "app.second");
    assert_eq!(spec.feature, None);
    assert!(spec.local_only);
    assert_eq!(spec.interval, Duration::from_secs(10));
    assert_eq!(spec.series_budget, Some(50 + 3));
    assert!(spec.jitter > Duration::ZERO && spec.jitter <= Duration::from_secs(10));
}

#[test]
fn the_backends_feature_list_cannot_start_or_stop_a_declarative_collector() {
    let s = DirStore::new();
    s.write("collectors/app1.toml", SCRAPE_DEF);
    s.write(
        "agent.toml",
        &format!(
            "{BASE_AGENT_TOML}[collectors.off]\ndefinition = \"app1\"\ntarget = \"http://127.0.0.1:1/m\"\n[collectors.on]\ndefinition = \"app1\"\nenabled = true\ntarget = \"http://127.0.0.1:2/m\"\n"
        ),
    );
    let r = s.registry();
    register(&r, &s);
    let before = ids(&r);
    // an empty list means "every collector" to the backend; a list without any feature means none
    for features in [vec![], vec![1, 2, 3], vec![99]] {
        r.apply_features(&features);
        assert_eq!(ids(&r), before, "features {features:?}");
    }
}

#[test]
fn per_collector_enable_and_disable_go_through_the_registry() {
    let s = DirStore::new();
    s.write("collectors/app1.toml", SCRAPE_DEF);
    s.write(
        "agent.toml",
        &format!("{BASE_AGENT_TOML}[collectors.x]\ndefinition = \"app1\"\ntarget = \"http://127.0.0.1:1/m\"\n"),
    );
    let r = s.registry();
    register(&r, &s);
    assert!(!r.is_enabled("app.x"));
    assert!(r.set_enabled("app.x", true));
    assert!(r.is_enabled("app.x"));
    assert!(r.set_enabled("app.x", false));
    assert!(!r.is_enabled("app.x"));
    assert!(!r.set_enabled("app.nope", true));
    r.set_enabled("app.x", true);
    r.disable_all();
    assert!(!r.is_enabled("app.x"));
}

#[test]
fn conf_d_files_are_read_in_name_order_after_agent_toml_and_the_first_id_wins() {
    let s = DirStore::new();
    s.write("collectors/app1.toml", SCRAPE_DEF);
    s.write(
        "agent.toml",
        &format!("{BASE_AGENT_TOML}[collectors.a]\ndefinition = \"app1\"\ntarget = \"http://127.0.0.1:1/m\"\n"),
    );
    s.write("conf.d/20-b.toml", "[collectors.b]\ndefinition = \"app1\"\nenabled = true\ntarget = \"http://127.0.0.1:3/m\"\n");
    s.write("conf.d/10-a.toml", "[collectors.a]\ndefinition = \"app1\"\nenabled = true\ntarget = \"http://127.0.0.1:2/m\"\n[collectors.c]\ndefinition = \"app1\"\ntarget = \"http://127.0.0.1:4/m\"\n");
    s.write("conf.d/readme.txt", "[collectors.ignored]\n");
    s.write("conf.d/.hidden.toml", "[collectors.hidden]\n");
    let r = s.registry();
    let loaded = register(&r, &s);
    // `a` from agent.toml (off) wins over the `a` of 10-a.toml, which is rejected; then c, b by file name
    assert_eq!(
        ids(&r),
        vec![
            ("app.a".to_string(), false),
            ("app.c".to_string(), false),
            ("app.b".to_string(), true)
        ]
    );
    assert_eq!(loaded.rejected.len(), 1, "{}", reasons(&loaded));
    assert!(loaded.rejected[0].reason.contains("already defined"));
}

#[test]
fn a_bad_definition_a_bad_table_and_a_good_one_in_the_same_directory_the_good_one_loads() {
    let s = DirStore::new();
    s.write("collectors/good.toml", SCRAPE_DEF);
    s.write(
        "collectors/bad_syntax.toml",
        "schema = 1\nid = \"x\nname = \n",
    );
    s.write(
        "collectors/bad_key.toml",
        &SCRAPE_DEF.replace(
            "id = \"app1\"",
            "id = \"app2\"\nsecret_token = \"SECRET123\"",
        ),
    );
    s.write(
        "collectors/bad_kind.toml",
        &SCRAPE_DEF
            .replace("\"openmetrics\"", "\"exec\"")
            .replace("id = \"app1\"", "id = \"app3\""),
    );
    s.write("collectors/same_id.toml", SCRAPE_DEF);
    s.write("collectors/binary.toml", "");
    std::fs::write(
        s.root.path().join("collectors/binary.toml"),
        [0xffu8, 0xfe, 0x00, 0x01],
    )
    .unwrap();
    s.write(
        "collectors/huge.toml",
        &format!("# {}\n", "x".repeat(70_000)),
    );
    s.write(
        "agent.toml",
        &format!(
            "{BASE_AGENT_TOML}\
             [collectors.app1]\ntarget = \"http://127.0.0.1:1/m\"\nenabled = true\n\
             [collectors.typo]\ndefinition = \"app1\"\nenable = true\n\
             [collectors.orphan]\ndefinition = \"nothing\"\n\
             [collectors.BadId]\ndefinition = \"app1\"\n\
             [collectors.badtarget]\ndefinition = \"app1\"\ntarget = \"ftp://x/\"\n\
             [collectors.secretkey]\ndefinition = \"app1\"\ntarget = \"http://127.0.0.1:1/m\"\npassword = \"SECRET456\"\n\
             [collectors.notatable]\n"
        ),
    );
    let (_g, logs) = capture_logs();
    let r = s.registry();
    let loaded = register(&r, &s);
    assert_eq!(
        ids(&r),
        vec![("app.app1".to_string(), true)],
        "{}",
        reasons(&loaded)
    );
    let text = reasons(&loaded);
    for expect in [
        "bad_syntax.toml: a syntax error at line",
        "bad_key.toml: an unknown key `secret_token`",
        "bad_kind.toml: an unknown value",
        "same_id.toml: a definition with the id `app1` was already loaded",
        "binary.toml: the definition file is not UTF-8 text",
        "huge.toml: the definition file is larger than 64 KiB",
        "an unknown key `enable`",
        "no definition with the id `nothing`",
        "BadId",
        "the target must be an http:// or https:// URL",
        "an unknown key `password`",
    ] {
        assert!(text.contains(expect), "{expect}\n---\n{text}");
    }
    // none of it stopped anything, all of it was logged at ERROR, and no value of a file was
    let log = logs.text();
    assert!(log.matches("ERROR").count() >= 9, "{log}");
    for hidden in ["SECRET123", "SECRET456"] {
        assert!(
            !text.contains(hidden) && !log.contains(hidden),
            "{hidden} leaked"
        );
    }
}

#[test]
fn a_broken_agent_toml_or_a_collectors_key_of_the_wrong_type_loads_nothing_and_does_not_panic() {
    for body in [
        "this is = not [ toml",
        "collectors = 5",
        "collectors = [1, 2]",
        "[collectors]\nx = 5",
        "[collectors.x]\nenabled = \"yes\"",
        "[collectors.x]\nauth = 5",
        "[collectors.x]\n[collectors.x]\n",
    ] {
        let s = DirStore::new();
        s.write("collectors/app1.toml", SCRAPE_DEF);
        s.write("agent.toml", body);
        let r = s.registry();
        let loaded = register(&r, &s);
        assert!(r.snapshot().is_empty(), "{body}");
        assert!(!loaded.rejected.is_empty(), "{body}");
    }
}

#[test]
fn hostile_directories_are_survived() {
    let s = DirStore::new();
    s.write("collectors/app1.toml", SCRAPE_DEF);
    // a directory called x.toml, a symlink to a definition, a fifo
    std::fs::create_dir_all(s.root.path().join("collectors/dir.toml")).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            s.root.path().join("collectors/app1.toml"),
            s.root.path().join("collectors/link.toml"),
        )
        .unwrap();
        let fifo = s.root.path().join("collectors/pipe.toml");
        let c = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    }
    s.write(
        "agent.toml",
        &format!("{BASE_AGENT_TOML}[collectors.app1]\ntarget = \"http://127.0.0.1:1/m\"\n"),
    );
    let started = Instant::now();
    let loaded = register(&s.registry(), &s);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "a fifo must not block the loader"
    );
    assert_eq!(
        loaded.definitions,
        1,
        "only the regular file: {}",
        reasons(&loaded)
    );
    assert_eq!(loaded.collectors.len(), 1);
    // an agent.toml that is a directory
    let s2 = DirStore::new();
    std::fs::create_dir_all(s2.root.path().join("agent.toml")).unwrap();
    let loaded = register(&s2.registry(), &s2);
    assert!(loaded.collectors.is_empty());
}

#[test]
fn the_number_of_files_and_tables_is_bounded() {
    let s = DirStore::new();
    for i in 0..(MAX_DEFINITION_FILES + 5) {
        s.write(
            &format!("collectors/d{i:05}.toml"),
            &SCRAPE_DEF.replace("\"app1\"", &format!("\"d{i}\"")),
        );
    }
    let loaded = load(&s);
    assert_eq!(loaded.definitions, MAX_DEFINITION_FILES);
    assert!(reasons(&loaded).contains("more than 1000 files"));

    let s = DirStore::new();
    s.write("collectors/app1.toml", SCRAPE_DEF);
    let tables: String = (0..(MAX_COLLECTORS + 10))
        .map(|i| {
            format!("[collectors.c{i}]\ndefinition = \"app1\"\ntarget = \"http://127.0.0.1:1/m\"\n")
        })
        .collect();
    s.write("agent.toml", &tables);
    let loaded = load(&s);
    assert_eq!(loaded.collectors.len(), MAX_COLLECTORS);
    assert!(reasons(&loaded).contains("more than 256 collector tables"));
}

#[test]
fn the_budgets_of_the_enabled_collectors_together_are_capped() {
    let s = DirStore::new();
    s.write("collectors/app1.toml", SCRAPE_DEF);
    let t = |id: &str, on: bool| {
        format!("[collectors.{id}]\ndefinition = \"app1\"\nenabled = {on}\nseries_budget = 5000\ntarget = \"http://127.0.0.1:1/m\"\n")
    };
    s.write(
        "agent.toml",
        &format!("{}{}{}", t("a", true), t("b", true), t("c", false)),
    );
    let loaded = load(&s);
    // 5003 fits, 10006 does not; a disabled one takes no part of the cap
    let names: Vec<&str> = loaded.collectors.iter().map(|c| c.0.as_str()).collect();
    assert_eq!(names, vec!["a", "c"], "{}", reasons(&loaded));
    assert!(reasons(&loaded).contains("over 9000"));
}

#[test]
fn a_definition_for_another_platform_is_left_out_without_an_error() {
    let s = DirStore::new();
    s.write(
        "collectors/win.toml",
        &SCRAPE_DEF.replace("id = \"app1\"", "id = \"win\"\nplatforms = [\"windows\"]"),
    );
    s.write(
        "agent.toml",
        &format!("{BASE_AGENT_TOML}[collectors.win]\nenabled = true\ntarget = \"http://127.0.0.1:1/m\"\n"),
    );
    let (_g, logs) = capture_logs();
    let r = s.registry();
    let loaded = register(&r, &s);
    assert!(r.snapshot().is_empty());
    assert!(loaded.rejected.is_empty());
    assert!(
        logs.text().contains("not for this platform"),
        "{}",
        logs.text()
    );
}

#[test]
fn an_id_that_a_native_collector_already_has_is_refused_at_registration() {
    use crate::ports::collector::CollectorSpec;
    use crate::ports::doubles::ScriptedCollector;
    let s = DirStore::new();
    s.write("collectors/app1.toml", SCRAPE_DEF);
    s.write("agent.toml", &format!("{BASE_AGENT_TOML}[collectors.web]\ndefinition = \"app1\"\ntarget = \"http://127.0.0.1:1/m\"\n"));
    let r = s.registry();
    r.register(Arc::new(ScriptedCollector::with_points(
        CollectorSpec::native("app.web", None),
        1,
    )));
    let loaded = register(&r, &s);
    assert_eq!(loaded.collectors.len(), 0);
    assert!(reasons(&loaded).contains("another collector"));
    assert_eq!(r.snapshot().len(), 1, "the native one stays");
}

#[test]
fn a_statsd_listener_follows_the_registry_hooks() {
    let port = {
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        u.local_addr().unwrap().port()
    };
    let s = DirStore::new();
    s.write("collectors/statsdapp.toml", STATSD_DEF);
    s.write(
        "agent.toml",
        &format!("{BASE_AGENT_TOML}[collectors.statsdapp]\nenabled = true\nlisten = \"127.0.0.1:{port}\"\n"),
    );
    let r = s.registry();
    register(&r, &s);
    // on: the port is taken
    assert!(
        std::net::UdpSocket::bind(("127.0.0.1", port)).is_err(),
        "the listener holds the port"
    );
    r.set_enabled("app.statsdapp", false);
    assert!(port_becomes_free(port), "switched off: the port is free");
    r.set_enabled("app.statsdapp", true);
    assert!(std::net::UdpSocket::bind(("127.0.0.1", port)).is_err());
    // dropping the registry (the stream ended) switches everything off
    drop(r);
    assert!(
        port_becomes_free(port),
        "the stream ended: no listener left"
    );
}

/// The port can be bound within 3 s (the stop of a listener is a join, so it is at once; the wait is
/// for a loaded machine, not for a slow listener).
fn port_becomes_free(port: u16) -> bool {
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end {
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

#[test]
fn a_disabled_statsd_table_binds_nothing() {
    let port = {
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        u.local_addr().unwrap().port()
    };
    let s = DirStore::new();
    s.write("collectors/statsdapp.toml", STATSD_DEF);
    s.write(
        "agent.toml",
        &format!("{BASE_AGENT_TOML}[collectors.statsdapp]\nlisten = \"127.0.0.1:{port}\"\n"),
    );
    let r = s.registry();
    register(&r, &s);
    assert!(
        std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok(),
        "default deny: no socket"
    );
}

// ── through the scheduler ────────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scheduler_runs_a_declarative_collector_on_its_worker_thread_and_cuts_it_to_its_budget()
{
    use crate::adapters::scheduling::MonotonicClock;
    use crate::ports::scheduler::Scheduler;
    let many: String = (0..100)
        .map(|i| format!("room_temperature{{room=\"r{i}\"}} {i}\n"))
        .collect();
    let stub = Stub::start(move |_| http(200, "text/plain", &many));
    let s = DirStore::new();
    s.write("collectors/app1.toml", SCRAPE_DEF);
    s.write(
        "agent.toml",
        &format!("{BASE_AGENT_TOML}[collectors.x]\ndefinition = \"app1\"\nenabled = true\ninterval_secs = 1\ntimeout_secs = 1\nseries_budget = 10\ntarget = \"{}\"\n", stub.url("/metrics")),
    );
    let r = Arc::new(s.registry());
    register(&r, &s);
    let mut scheduler = Scheduler::new(Arc::clone(&r), Arc::new(MonotonicClock::new()));
    // the first run is after the jitter (at most the interval, 1 s): ask until it ran
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let (samples, report) = scheduler.collect(CollectCtx::default()).await;
        if report.ran.contains(&"app.x".to_string()) {
            let temps = samples
                .metrics
                .iter()
                .filter(|m| m.metric_key == "app.app1.temp")
                .count();
            assert_eq!(temps, 10, "the collector's own budget");
            assert!(samples
                .metrics
                .iter()
                .any(|m| m.metric_key == "app.app1.up" && m.value == 1.0));
            assert!(
                report.capped.is_empty(),
                "the emitter stopped at the budget before the scheduler had to"
            );
            break;
        }
        assert!(Instant::now() < end, "never ran");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hung_declarative_collector_delays_no_other_collector() {
    use crate::adapters::scheduling::MonotonicClock;
    use crate::ports::collector::CollectorSpec;
    use crate::ports::doubles::ScriptedCollector;
    use crate::ports::scheduler::Scheduler;
    let hung = Stub::start(|_| Reply::Hang(Duration::from_secs(30)));
    let s = DirStore::new();
    s.write("collectors/app1.toml", SCRAPE_DEF);
    s.write(
        "agent.toml",
        &format!("{BASE_AGENT_TOML}[collectors.slow]\ndefinition = \"app1\"\nenabled = true\ninterval_secs = 2\ntimeout_secs = 1\ntarget = \"{}\"\n", hung.url("/metrics")),
    );
    let r = Arc::new(s.registry());
    r.register(Arc::new(ScriptedCollector::with_points(
        CollectorSpec::native("fast", None),
        3,
    )));
    register(&r, &s);
    r.apply_features(&[]);
    let mut scheduler = Scheduler::new(Arc::clone(&r), Arc::new(MonotonicClock::new()));
    let started = Instant::now();
    let mut fast_ran = false;
    for _ in 0..28 {
        let (_samples, report) = scheduler.collect(CollectCtx::default()).await;
        fast_ran |= report.ran.contains(&"fast".to_string());
        if report.timed_out.contains(&"app.slow".to_string())
            || report.ran.contains(&"app.slow".to_string())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(fast_ran, "the native collector ran on its tick");
    assert!(started.elapsed() < Duration::from_secs(10));
}
