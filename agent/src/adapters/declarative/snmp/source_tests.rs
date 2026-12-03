//! The `snmp` source (VEZHA-208 S4b) end to end over real UDP on the loopback: a definition and a binding
//! made into a source, a fake agent that answers from a MIB, the points and the classes of failure.
//! The clock of a run is the `started` instant the test hands in, so rates and the rate limit are exact
//! and nothing sleeps.

use std::time::{Duration, Instant};

use super::message::Value;
use super::source::SnmpSource;
use super::testkit::*;
use crate::adapters::declarative::emit::Emitter;
use crate::adapters::declarative::sources::{Source, SourceError};
use crate::adapters::declarative::testkit::{row, try_plan, value_of};

/// The result of a run and the points it made, as `(key, labels, value)` rows.
pub type RunRows = (Result<(), SourceError>, Vec<(String, String, f64)>);

pub const DEMO: &str = r#"
schema = 1
id = "snmp_demo"
name = "demo"
category = "test"
interval_secs = 10
timeout_secs = 2
series_budget = 100

[source]
kind = "snmp"
max_repetitions = 4
max_varbinds = 500
max_rows = 20

[source.tables.ifs]
index_label = "ifindex"
name_oid = "1.3.6.1.2.1.31.1.1.1.1"
name_label = "ifname"

[metrics.uptime_s]
unit = "s"
expr = "get 1.3.6.1.2.1.1.3.0 scale 0.01"

[metrics.descr]
expr = "get 1.3.6.1.2.1.1.1.0 info descr"

[metrics.in_bytes_per_s]
unit = "bytes/s"
kind = "rate"
expr = "col ifs 1.3.6.1.2.1.31.1.1.1.6"

[metrics.in_octets]
kind = "counter"
expr = "col ifs 1.3.6.1.2.1.31.1.1.1.6"

[metrics.in_errors_per_s]
kind = "rate"
expr = "col ifs 1.3.6.1.2.1.2.2.1.14"

[metrics.oper_up]
expr = "col ifs 1.3.6.1.2.1.2.2.1.8 map 1=1,*=0"
"#;

pub fn demo_mib() -> Mib {
    let mut m = Mib::new();
    m.set("1.3.6.1.2.1.1.1.0", s("Linux box 5.15"));
    m.set("1.3.6.1.2.1.1.3.0", Value::TimeTicks(123_456));
    for (i, name) in ["eth0", "eth1", "lo"].iter().enumerate() {
        let i = i as u32 + 1;
        m.set(&format!("1.3.6.1.2.1.31.1.1.1.1.{i}"), s(name));
        m.set(
            &format!("1.3.6.1.2.1.31.1.1.1.6.{i}"),
            Value::Counter64(u64::from(i) * 1_000_000),
        );
        m.set(
            &format!("1.3.6.1.2.1.2.2.1.8.{i}"),
            Value::Integer(if i == 2 { 2 } else { 1 }),
        );
        m.set(
            &format!("1.3.6.1.2.1.2.2.1.14.{i}"),
            Value::Counter32(i * 10),
        );
    }
    m
}

pub struct Rig {
    pub agent: FakeAgent,
    pub mib: std::sync::Arc<std::sync::Mutex<Mib>>,
    pub dir: tempfile::TempDir,
    pub source: SnmpSource,
    pub t0: Instant,
}

impl Rig {
    pub fn new(definition: &str, mib: Mib) -> Rig {
        Self::with(definition, mib, "")
    }

    pub fn with(definition: &str, mib: Mib, extra: &str) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let file = community_file(dir.path(), "demo-community");
        let responder = Responder::new(mib, "demo-community");
        let handle = std::sync::Arc::clone(&responder.mib);
        let agent = FakeAgent::serving(responder);
        let binding = binding_toml(agent.addr, &file, extra);
        let plan = try_plan("inst", definition, &binding).unwrap_or_else(|e| panic!("{e}"));
        let source = SnmpSource::new(&plan).unwrap_or_else(|e| panic!("{e}"));
        Rig {
            agent,
            mib: handle,
            dir,
            source,
            t0: Instant::now(),
        }
    }

    /// A run `secs` after the start of the rig.
    pub fn run_at(&self, secs: u64) -> RunRows {
        self.run_at_budget(secs, 100)
    }

    pub fn run_at_budget(&self, secs: u64, budget: usize) -> RunRows {
        let (result, em) = self.run_em(secs, budget);
        let mut rows: Vec<_> = em.into_points().iter().map(row).collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        (result, rows)
    }

    pub fn run_em(&self, secs: u64, budget: usize) -> (Result<(), SourceError>, Emitter) {
        let mut em = Emitter::new("snmp_demo", "inst", budget);
        let at = self.t0 + Duration::from_secs(secs);
        let result = self.source.run(&mut em, at);
        (result, em)
    }

    pub fn set(&self, oid: &str, v: Value) {
        self.mib.lock().unwrap().set(oid, v);
    }
}

#[test]
fn the_first_run_reads_scalars_and_rows_and_has_no_rate_yet() {
    let rig = Rig::new(DEMO, demo_mib());
    let (result, rows) = rig.run_at(0);
    assert_eq!(result, Ok(()));
    let expect: Vec<(&str, &str, f64)> = vec![
        (
            "app.snmp_demo.in_octets",
            "ifindex=1,ifname=eth0",
            1_000_000.0,
        ),
        (
            "app.snmp_demo.in_octets",
            "ifindex=2,ifname=eth1",
            2_000_000.0,
        ),
        (
            "app.snmp_demo.in_octets",
            "ifindex=3,ifname=lo",
            3_000_000.0,
        ),
        ("app.snmp_demo.oper_up", "ifindex=1,ifname=eth0", 1.0),
        ("app.snmp_demo.oper_up", "ifindex=2,ifname=eth1", 0.0),
        ("app.snmp_demo.oper_up", "ifindex=3,ifname=lo", 1.0),
        ("app.snmp_demo.uptime_s", "", 1234.56),
    ];
    let have: Vec<(String, String, f64)> = rows
        .iter()
        .filter(|(k, _, _)| !k.ends_with("descr"))
        .map(|(k, l, v)| {
            (
                k.clone(),
                l.split(',')
                    .filter(|p| !p.starts_with("instance="))
                    .collect::<Vec<_>>()
                    .join(","),
                *v,
            )
        })
        .collect();
    let want: Vec<(String, String, f64)> = expect
        .iter()
        .map(|(k, l, v)| (k.to_string(), l.to_string(), *v))
        .collect();
    assert_eq!(have.len(), want.len(), "{have:?}");
    for w in &want {
        assert!(
            have.iter()
                .any(|h| h.0 == w.0 && h.1 == w.1 && (h.2 - w.2).abs() < 1e-6),
            "missing {w:?} in {have:?}"
        );
    }
    // the info metric: 1 with the text as a label
    let info = rows.iter().find(|(k, _, _)| k.ends_with("descr")).unwrap();
    assert_eq!(info.2, 1.0);
    assert!(info.1.contains("descr=Linux box 5.15"), "{}", info.1);
    // no rate on the first run
    assert!(rows.iter().all(|(k, _, _)| !k.ends_with("_per_s")));
}

#[test]
fn the_second_run_has_a_per_second_rate_over_the_time_between() {
    let rig = Rig::new(DEMO, demo_mib());
    let _ = rig.run_at(0);
    rig.set(
        "1.3.6.1.2.1.31.1.1.1.6.1",
        Value::Counter64(1_000_000 + 5_000),
    );
    rig.set(
        "1.3.6.1.2.1.31.1.1.1.6.2",
        Value::Counter64(2_000_000 + 50_000),
    );
    rig.set("1.3.6.1.2.1.2.2.1.14.3", Value::Counter32(30 + 25));
    let (result, rows) = rig.run_at(10);
    assert_eq!(result, Ok(()));
    let rate = |l: &str| value_of(&rows, "app.snmp_demo.in_bytes_per_s", l).unwrap();
    assert!((rate("ifindex=1,ifname=eth0") - 500.0).abs() < 1e-9);
    assert!((rate("ifindex=2,ifname=eth1") - 5000.0).abs() < 1e-9);
    assert!((rate("ifindex=3,ifname=lo") - 0.0).abs() < 1e-9);
    let err = value_of(
        &rows,
        "app.snmp_demo.in_errors_per_s",
        "ifindex=3,ifname=lo",
    )
    .unwrap();
    assert!((err - 2.5).abs() < 1e-9, "{err}");
}

#[test]
fn a_rate_is_scaled_and_a_counter64_read_as_a_gauge_is_its_value() {
    let def = format!(
        "{DEMO}\n[metrics.in_bits_per_s]\nkind = \"rate\"\nexpr = \"col ifs 1.3.6.1.2.1.31.1.1.1.6 scale 8\"\n\n[metrics.in_octets_now]\nexpr = \"col ifs 1.3.6.1.2.1.31.1.1.1.6\"\n"
    );
    let rig = Rig::new(&def, demo_mib());
    let (_, rows) = rig.run_at(0);
    // a Counter64 read as a gauge is the number it holds
    assert_eq!(
        value_of(
            &rows,
            "app.snmp_demo.in_octets_now",
            "ifindex=2,ifname=eth1"
        ),
        Some(2_000_000.0)
    );
    rig.set(
        "1.3.6.1.2.1.31.1.1.1.6.2",
        Value::Counter64(2_000_000 + 5_000),
    );
    let (_, rows) = rig.run_at(10);
    // 500 octets a second, as bits
    let bits = value_of(
        &rows,
        "app.snmp_demo.in_bits_per_s",
        "ifindex=2,ifname=eth1",
    )
    .unwrap();
    assert!((bits - 4_000.0).abs() < 1e-9, "{bits}");
    let bytes = value_of(
        &rows,
        "app.snmp_demo.in_bytes_per_s",
        "ifindex=2,ifname=eth1",
    )
    .unwrap();
    assert!((bytes - 500.0).abs() < 1e-9, "{bytes}");
}

#[test]
fn a_counter32_that_wrapped_is_a_rate_and_a_counter64_that_went_back_is_a_reset() {
    let rig = Rig::new(DEMO, demo_mib());
    rig.set("1.3.6.1.2.1.2.2.1.14.1", Value::Counter32(u32::MAX - 100));
    rig.set("1.3.6.1.2.1.31.1.1.1.6.1", Value::Counter64(9_000_000));
    let _ = rig.run_at(0);
    // 101 events to the wrap and 399 after it: 500 in ten seconds
    rig.set("1.3.6.1.2.1.2.2.1.14.1", Value::Counter32(399));
    // a counter that restarted from nothing
    rig.set("1.3.6.1.2.1.31.1.1.1.6.1", Value::Counter64(40));
    let (_, rows) = rig.run_at(10);
    let err = value_of(
        &rows,
        "app.snmp_demo.in_errors_per_s",
        "ifindex=1,ifname=eth0",
    )
    .unwrap();
    assert!((err - 50.0).abs() < 1e-9, "{err}");
    assert_eq!(
        value_of(
            &rows,
            "app.snmp_demo.in_bytes_per_s",
            "ifindex=1,ifname=eth0"
        ),
        None,
        "a reset has no rate"
    );
    // the reading after the reset is the new baseline
    rig.set("1.3.6.1.2.1.31.1.1.1.6.1", Value::Counter64(140));
    let (_, rows) = rig.run_at(20);
    let rate = value_of(
        &rows,
        "app.snmp_demo.in_bytes_per_s",
        "ifindex=1,ifname=eth0",
    )
    .unwrap();
    assert!((rate - 10.0).abs() < 1e-9);
}

#[test]
fn a_run_too_soon_after_the_last_is_not_sent() {
    let rig = Rig::new(DEMO, demo_mib());
    assert_eq!(rig.run_at(0).0, Ok(()));
    let sent = rig.agent.received.lock().unwrap().len();
    assert!(sent >= 2);
    for secs in [0, 1, 5, 7] {
        let (r, rows) = rig.run_at(secs);
        assert_eq!(r, Err(SourceError("rate_limited")), "{secs}");
        assert!(rows.is_empty());
    }
    assert_eq!(
        rig.agent.received.lock().unwrap().len(),
        sent,
        "nothing was sent"
    );
    // 8 s is 80% of the 10 s minimum: allowed (the scheduler's own jitter must not trip it)
    assert_eq!(rig.run_at(8).0, Ok(()));
    // a refused run does not move the clock: 9 s after the one at 8 is refused, 16 s is not
    assert_eq!(rig.run_at(9).0, Err(SourceError("rate_limited")));
    assert_eq!(rig.run_at(16).0, Ok(()));
}

#[test]
fn stopping_the_collector_forgets_the_baselines_but_not_the_clock() {
    let rig = Rig::new(DEMO, demo_mib());
    let _ = rig.run_at(0);
    rig.source.stop();
    let (_, rows) = rig.run_at(10);
    assert!(
        rows.iter().all(|(k, _, _)| !k.ends_with("_per_s")),
        "no baseline, no rate"
    );
    // and the clock stayed: a run right after is refused
    assert_eq!(rig.run_at(11).0, Err(SourceError("rate_limited")));
}

#[test]
fn what_the_device_does_not_have_is_left_out_and_is_not_an_error() {
    let mut mib = demo_mib();
    mib.entries.remove(&oid("1.3.6.1.2.1.1.3.0"));
    let rig = Rig::new(DEMO, mib);
    let (result, rows) = rig.run_at(0);
    assert_eq!(result, Ok(()));
    assert!(rows.iter().all(|(k, _, _)| !k.ends_with("uptime_s")));
    assert!(rows.iter().any(|(k, _, _)| k.ends_with("oper_up")));
}

#[test]
fn a_value_of_the_wrong_type_is_dropped_and_counted_not_a_failure() {
    let rig = Rig::new(DEMO, demo_mib());
    rig.set("1.3.6.1.2.1.2.2.1.8.1", s("up")); // an OCTET STRING where an enumeration is
    rig.set("1.3.6.1.2.1.31.1.1.1.6.2", Value::Gauge32(7)); // a gauge where a Counter64 is read as a rate
    rig.set("1.3.6.1.2.1.1.3.0", s("later")); // a string where TimeTicks is read
    let (result, em) = rig.run_em(0, 100);
    assert_eq!(result, Ok(()));
    assert_eq!(
        em.invalid, 3,
        "the string as an enumeration, the gauge as a rate, the string as TimeTicks"
    );
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert!(value_of(&rows, "app.snmp_demo.oper_up", "ifindex=1,ifname=eth0").is_none());
    assert!(value_of(&rows, "app.snmp_demo.oper_up", "ifindex=3,ifname=lo").is_some());
}

#[test]
fn the_series_budget_is_a_cap_on_points_and_the_overflow_is_counted() {
    let rig = Rig::new(DEMO, demo_mib());
    let (result, em) = rig.run_em(0, 4);
    assert_eq!(result, Ok(()));
    assert_eq!(em.len(), 4);
    assert!(em.dropped > 0);
}

#[test]
fn a_table_over_its_row_cap_is_cut_and_counted() {
    let mut mib = demo_mib();
    for i in 4..=40u32 {
        mib.set(&format!("1.3.6.1.2.1.2.2.1.8.{i}"), Value::Integer(1));
        mib.set(
            &format!("1.3.6.1.2.1.31.1.1.1.1.{i}"),
            s(&format!("port{i}")),
        );
        mib.set(&format!("1.3.6.1.2.1.31.1.1.1.6.{i}"), Value::Counter64(5));
        mib.set(&format!("1.3.6.1.2.1.2.2.1.14.{i}"), Value::Counter32(5));
    }
    let rig = Rig::new(DEMO, mib);
    let (result, em) = rig.run_em(0, 1000);
    assert_eq!(result, Ok(()));
    assert_eq!(em.dropped, 1, "one table cut");
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    let ups = rows
        .iter()
        .filter(|(k, _, _)| k.ends_with("oper_up"))
        .count();
    assert_eq!(ups, 20, "max_rows = 20");
}

#[test]
fn a_loop_in_one_table_fails_the_run_but_the_scalars_are_still_there() {
    let rig = Rig::new(DEMO, demo_mib());
    // the agent answers every GETBULK with the same rows: install a looping responder instead
    let loopy = FakeAgent::start(|datagram, socket, src| {
        let Some(req) = parse_request(datagram) else {
            return;
        };
        use super::message::VarBind;
        let responder = Responder::new(demo_mib(), "demo-community");
        let vbs: Vec<VarBind> = if req.tag == 0xA5 {
            req.oids
                .iter()
                .map(|_| VarBind {
                    name: oid("1.3.6.1.2.1.31.1.1.1.1.1"),
                    value: s("eth0"),
                })
                .collect()
        } else {
            responder.varbinds(&req)
        };
        let _ = socket.send_to(
            &encode_response(b"demo-community", req.request_id, 0, 0, &vbs),
            src,
        );
    });
    let file = community_file(rig.dir.path(), "demo-community");
    let plan = try_plan("inst", DEMO, &binding_toml(loopy.addr, &file, "")).unwrap();
    let source = SnmpSource::new(&plan).unwrap();
    let mut em = Emitter::new("snmp_demo", "inst", 100);
    let result = source.run(&mut em, Instant::now());
    assert_eq!(result, Err(SourceError("walk_loop")));
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert!(
        rows.iter().any(|(k, _, _)| k.ends_with("uptime_s")),
        "the scalars came first"
    );
    assert!(
        rows.iter().all(|(k, _, _)| !k.ends_with("oper_up")),
        "nothing of the looping table"
    );
}

struct Dir(tempfile::TempDir);

impl crate::ports::config::ConfigStore for Dir {
    fn data_dir(&self) -> std::path::PathBuf {
        self.0.path().join("data")
    }
    fn config_path(&self) -> std::path::PathBuf {
        self.0.path().join("agent.toml")
    }
}

#[test]
fn an_operators_table_runs_an_snmp_profile_through_the_loader() {
    use crate::ports::collector::{CollectCtx, Platform};
    use crate::ports::registry::CollectorRegistry;
    let agent = FakeAgent::serving(Responder::new(
        super::profile_tests::system_mib(),
        "lab-community",
    ));
    let store = Dir(tempfile::tempdir().unwrap());
    let file = community_file(store.0.path(), "lab-community");
    std::fs::write(
        store.0.path().join("agent.toml"),
        format!(
            "[collectors.sw1]\ndefinition = \"snmp_system\"\nenabled = true\ntarget = \"{}\"\ninterval_secs = 60\ntimeout_secs = 2\nsnmp = {{ community_file = \"{file}\" }}\n",
            agent.addr
        ),
    )
    .unwrap();
    let registry = CollectorRegistry::new(Platform::Linux);
    let loaded = crate::adapters::declarative::loader::register(&registry, &store);
    assert!(loaded.rejected.is_empty(), "{:?}", loaded.rejected);
    let enabled = registry.enabled();
    assert_eq!(enabled.len(), 1);
    let samples = enabled[0].1.collect(&CollectCtx::default());
    let rows: Vec<_> = samples.metrics.iter().map(row).collect();
    assert_eq!(value_of(&rows, "app.snmp_system.up", ""), Some(1.0));
    assert_eq!(
        value_of(&rows, "app.snmp_system.uptime_s", ""),
        Some(86_400.0)
    );
    assert!(
        rows.iter().all(|r| r.1.contains("instance=sw1")),
        "{rows:?}"
    );
}

#[test]
fn a_bad_snmp_table_is_rejected_by_the_loader_with_no_value_in_the_reason_and_the_rest_goes_on() {
    use crate::ports::collector::Platform;
    use crate::ports::registry::CollectorRegistry;
    let store = Dir(tempfile::tempdir().unwrap());
    let file = community_file(store.0.path(), "lab-community");
    std::fs::write(
        store.0.path().join("agent.toml"),
        format!(
            "[collectors.a]\ndefinition = \"snmp_system\"\nenabled = true\ntarget = \"secret-router.lan\"\nsnmp = {{ community_file = \"{file}\" }}\n\
             [collectors.b]\ndefinition = \"snmp_system\"\nenabled = true\ntarget = \"10.0.0.1\"\nsnmp = {{ community_file = \"relative-secret-name\" }}\n\
             [collectors.c]\ndefinition = \"snmp_system\"\nenabled = true\ntarget = \"10.0.0.1\"\n\
             [collectors.d]\ndefinition = \"snmp_system\"\nenabled = true\ntarget = \"224.0.0.1\"\nsnmp = {{ community_file = \"{file}\" }}\n\
             [collectors.e]\ndefinition = \"snmp_system\"\nenabled = true\ntarget = \"10.0.0.1\"\ninterval_secs = 60\nsnmp = {{ community_file = \"{file}\" }}\n"
        ),
    )
    .unwrap();
    let registry = CollectorRegistry::new(Platform::Linux);
    let loaded = crate::adapters::declarative::loader::register(&registry, &store);
    let said = format!("{:?}", loaded.rejected);
    assert_eq!(loaded.rejected.len(), 4, "{said}");
    for secret in ["secret-router", "relative-secret-name", "224.0.0.1"] {
        assert!(!said.contains(secret), "the reason repeats a value: {said}");
    }
    assert_eq!(loaded.collectors.len(), 1, "the good table is registered");
    assert_eq!(registry.enabled().len(), 1);
}

#[test]
fn a_run_sends_all_its_requests_from_one_socket() {
    let ports = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u16>::new()));
    let p2 = std::sync::Arc::clone(&ports);
    let responder = Responder::new(demo_mib(), "demo-community");
    let agent = FakeAgent::start(move |datagram, socket, src| {
        p2.lock().unwrap().push(src.port());
        if let Some(req) = parse_request(datagram) {
            if let Some(answer) = responder.answer(&req) {
                let _ = socket.send_to(&answer, src);
            }
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let file = community_file(dir.path(), "demo-community");
    let plan = try_plan("inst", DEMO, &binding_toml(agent.addr, &file, "")).unwrap();
    let source = SnmpSource::new(&plan).unwrap();
    let t0 = Instant::now();
    for secs in [0u64, 10] {
        let mut em = Emitter::new("snmp_demo", "inst", 100);
        assert_eq!(source.run(&mut em, t0 + Duration::from_secs(secs)), Ok(()));
    }
    let ports = ports.lock().unwrap().clone();
    assert_eq!(ports.len(), 4, "a GET and a GETBULK a run");
    assert_eq!(ports[0], ports[1], "one socket for the whole run");
    assert_eq!(ports[2], ports[3]);
    // (the next run opens its own socket: that it is another port is the system's choice, not asserted)
}

#[test]
fn an_agent_that_answers_a_bulk_with_2500_bindings_is_not_believed() {
    use super::message::VarBind;
    let responder = Responder::new(demo_mib(), "demo-community");
    let agent = FakeAgent::start(move |datagram, socket, src| {
        let Some(req) = parse_request(datagram) else {
            return;
        };
        let vbs: Vec<VarBind> = if req.tag == 0xA5 {
            // 2,500 bindings under the first column, strictly increasing, for a question of 16
            (1..=2500u32)
                .map(|i| VarBind {
                    name: oid(&format!("1.3.6.1.2.1.31.1.1.1.6.{i}")),
                    value: Value::Counter64(u64::from(i)),
                })
                .collect()
        } else {
            responder.varbinds(&req)
        };
        let _ = socket.send_to(
            &encode_response(b"demo-community", req.request_id, 0, 0, &vbs),
            src,
        );
    });
    let dir = tempfile::tempdir().unwrap();
    let file = community_file(dir.path(), "demo-community");
    let binding =
        binding_toml(agent.addr, &file, "timeout_secs = 1").replace("timeout_secs = 2\n", "");
    let plan = try_plan("inst", DEMO, &binding).unwrap();
    let source = SnmpSource::new(&plan).unwrap();
    let mut em = Emitter::new("snmp_demo", "inst", 5000);
    let t = Instant::now();
    assert_eq!(source.run(&mut em, t), Err(SourceError("timeout")));
    assert!(t.elapsed() < Duration::from_secs(5));
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert!(
        rows.iter().any(|(k, _, _)| k.ends_with("uptime_s")),
        "the scalars were read"
    );
    assert!(
        rows.iter().all(|(k, _, _)| !k.contains("in_octets")),
        "none of the 2,500 bindings was used"
    );
}

#[test]
fn a_run_over_its_varbind_cap_fails_with_limit_and_keeps_the_scalars() {
    let def = DEMO.replace("max_varbinds = 500", "max_varbinds = 6");
    let rig = Rig::new(&def, demo_mib());
    let (result, rows) = rig.run_at(0);
    assert_eq!(result, Err(SourceError("limit")));
    assert!(rows.iter().any(|(k, _, _)| k.ends_with("uptime_s")));
    assert!(rows.iter().all(|(k, _, _)| !k.ends_with("oper_up")));
    // the device was asked for the scalars once and for the table once, and then no more
    assert_eq!(rig.agent.received.lock().unwrap().len(), 2);
}

#[test]
fn a_silent_device_is_a_timeout_that_takes_the_collectors_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let file = community_file(dir.path(), "x");
    let silent = FakeAgent::start(|_, _, _| {});
    let binding = binding_toml(silent.addr, &file, "timeout_secs = 1");
    let plan = try_plan("inst", DEMO, &binding.replace("timeout_secs = 2\n", "")).unwrap();
    let source = SnmpSource::new(&plan).unwrap();
    let mut em = Emitter::new("snmp_demo", "inst", 100);
    let t = Instant::now();
    assert_eq!(source.run(&mut em, t), Err(SourceError("timeout")));
    let took = t.elapsed();
    // the run's own deadline is the timeout less a quarter of a second
    assert!(took >= Duration::from_millis(650), "{took:?}");
    assert!(took < Duration::from_secs(8), "{took:?}");
    // the request was sent three times (the first try and two retries), no more
    assert_eq!(silent.received.lock().unwrap().len(), 3);
}

#[test]
fn the_unreadable_community_file_is_a_class_and_nothing_is_sent() {
    let rig = Rig::new(DEMO, demo_mib());
    std::fs::remove_file(rig.dir.path().join("community")).unwrap();
    let (r, rows) = rig.run_at(0);
    assert_eq!(r, Err(SourceError("auth")));
    assert!(rows.is_empty());
    assert!(rig.agent.received.lock().unwrap().is_empty());
}

#[test]
fn the_community_is_read_at_every_run_so_a_rotation_is_picked_up() {
    let rig = Rig::new(DEMO, demo_mib());
    assert_eq!(rig.run_at(0).0, Ok(()));
    community_file(rig.dir.path(), "rotated-community");
    // the device still has the old one: it does not answer the new one
    let (r, _) = rig.run_at(10);
    assert_eq!(r, Err(SourceError("timeout")));
    // and the request that went out carried the NEW community
    let got = rig.agent.received.lock().unwrap();
    let last = parse_request(got.last().unwrap()).unwrap();
    assert_eq!(last.community, b"rotated-community");
}

// ---- counters ------------------------------------------------------------------------------------------------

#[test]
fn growth_of_a_counter_is_a_difference_a_wrap_or_a_reset() {
    use super::counter::growth;
    let half = 1u64 << 31;
    for (before, now, bits, expect) in [
        (100u64, 150u64, 32u8, Some(50u64)),
        (5, 5, 32, Some(0)),
        (0, 0, 64, Some(0)),
        // the wrap: 10 to the top, then 10 more
        (u64::from(u32::MAX) - 9, 10, 32, Some(20)),
        (3_000_000_000, 100, 32, Some(1_294_967_396)),
        // a drop of exactly half the range is a wrap, one less is a reset
        (half + 100, 100, 32, Some(half)),
        (half + 99, 100, 32, None),
        (2_000_000_000, 100, 32, None),
        (1_000, 999, 32, None),
        // a Counter64 never wraps: any drop is a reset
        (10, 5, 64, None),
        (1 << 40, 5, 64, None),
        (u64::MAX, 0, 64, None),
        (u64::MAX - 1, u64::MAX, 64, Some(1)),
    ] {
        assert_eq!(
            growth(before, now, bits),
            expect,
            "{before} -> {now} ({bits} bits)"
        );
    }
}

#[test]
fn the_tracker_needs_two_readings_keeps_the_baseline_of_a_too_close_one_and_forgets_what_went_away()
{
    use super::counter::CounterTracker;
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let mut t = CounterTracker::new(2);
    assert_eq!(t.rate("a".into(), 100, 64, at(0)), None);
    t.finish_run();
    // 50 ms later is no new reading: no rate, and the old reading stays the baseline
    assert_eq!(t.rate("a".into(), 150, 64, at(50)), None);
    t.finish_run();
    let r = t.rate("a".into(), 200, 64, at(10_000)).unwrap();
    assert!(
        (r - 100.0 / 10.0).abs() < 1e-9,
        "{r}: from the first reading, 10 s ago"
    );
    t.finish_run();
    // the width changed (the device was replaced): no rate, a new baseline, even where the new reading read
    // against the old would be a 32-bit wrap
    assert!(t.rate("a".into(), 3_000_000_000, 64, at(15_000)).is_some());
    t.finish_run();
    assert_eq!(t.rate("a".into(), 100, 32, at(20_000)), None);
    t.finish_run();
    // two series fit, a third does not (the cap), and one that was not seen is dropped at the end of a run
    t.rate("b".into(), 1, 64, at(30_000));
    t.rate("c".into(), 1, 64, at(30_000));
    t.rate("d".into(), 1, 64, at(30_000));
    t.finish_run();
    assert_eq!(t.tracked(), 2);
    t.rate("b".into(), 2, 64, at(40_000));
    t.finish_run();
    assert_eq!(t.tracked(), 1);
    t.clear();
    assert_eq!(t.tracked(), 0);
}
