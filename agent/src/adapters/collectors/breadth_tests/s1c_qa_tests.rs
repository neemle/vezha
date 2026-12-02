//! VEZHA-208 S1c QA and TL review (an independent reviewer's tests): the reader of the operator's
//! `[host_metrics]` table under hostile and random input, the ten-second lanes under counter resets, clock jumps and
//! a feature cycle, the places the slow lanes land, and the order the points of a lane have in a sample.
//!
//! Every test here is new; none changes an existing assertion. The ones that pin a behaviour the review found
//! unsatisfying say so in their name (`qa_f..`) and in their comment: they pin what IS, so that a later change
//! to it is a decision.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::adapters::collectors::descriptors::{DefaultClass, HOST_METRICS};
use crate::adapters::collectors::host_config::{self, HostMetricsConfig, MAX_NAMES};
use crate::adapters::collectors::{host_cadenced, Cadenced, FAMILIES};
use crate::ports::collector::Samples;
use crate::ports::config::ConfigStore;
use crate::ports::registry::CollectorRegistry;
use crate::ports::scheduler::Scheduler;

fn cadenced(r: &Rig, id: &str, config: &HostMetricsConfig) -> Cadenced {
    let make = FAMILIES.iter().find(|(i, _)| *i == id).expect("a family").1;
    Cadenced::for_family(id, config, || make(r.p(), r.c()))
}

fn family(r: &Rig, id: &str) -> Arc<dyn Collector> {
    let make = FAMILIES.iter().find(|(i, _)| *i == id).expect("a family").1;
    make(r.p(), r.c())
}

fn opt_in_keys() -> BTreeSet<&'static str> {
    HOST_METRICS
        .iter()
        .filter(|d| d.default == DefaultClass::OptIn)
        .map(|d| d.key)
        .collect()
}

fn parse(text: &str) -> host_config::Parsed {
    host_config::parse_table(text)
}

// ── the reader of [host_metrics] under hostile input ───────────────────────────────────────────

/// A deep nesting must be an error of the parser, not a stack overflow of the agent (an overflow aborts the
/// process: the agent would not start on a bad optional file). Each shape is read on a thread with the default
/// 2 MiB stack of a test, like the agent's own.
#[test]
fn qa_deeply_nested_input_cannot_overflow_the_stack_of_the_reader() {
    let shapes: Vec<(&str, String)> = vec![
        (
            "arrays",
            format!(
                "[host_metrics]\nextra = {}{}\n",
                "[".repeat(200_000),
                "]".repeat(200_000)
            ),
        ),
        (
            "arrays, open",
            format!("[host_metrics]\nextra = {}\n", "[".repeat(200_000)),
        ),
        (
            "inline tables",
            format!(
                "[host_metrics]\nextra = {}1{}\n",
                "{a=".repeat(50_000),
                "}".repeat(50_000)
            ),
        ),
        (
            "dotted keys",
            format!(
                "[host_metrics.{}]\nx = 1\n",
                (0..20_000)
                    .map(|i| format!("k{i}"))
                    .collect::<Vec<_>>()
                    .join(".")
            ),
        ),
    ];
    for (what, text) in shapes {
        assert!(text.len() < 1024 * 1024, "{what}: {} bytes", text.len());
        let handle = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || parse(&text))
            .unwrap();
        let parsed = handle
            .join()
            .unwrap_or_else(|_| panic!("{what}: the reader panicked"));
        assert!(parsed.names.is_empty(), "{what}");
    }
}

/// Every shape the TOML grammar offers for "a table called host_metrics with an extra" has a defined outcome:
/// the list is read whatever the spelling, anything else costs one note and nothing else.
#[test]
fn qa_every_spelling_of_the_table_has_a_defined_outcome() {
    let cases: &[(&str, usize, &str)] = &[
        // (text, names taken, a word the notes must hold ("" = no notes))
        ("[host_metrics]\nextra = [\"a\"]\n", 1, ""),
        ("host_metrics.extra = [\"a\", \"b\"]\n", 2, ""),
        ("host_metrics = { extra = [\"a\"] }\n", 1, ""),
        (
            "[host_metrics]\nextra = [\"a\"]\n[host_metrics.more]\nx = 1\n",
            1,
            "unknown key",
        ),
        ("[host_metrics.extra]\nx = 1\n", 0, "list of names"),
        ("[[host_metrics]]\nextra = [\"a\"]\n", 0, "not a table"),
        ("host_metrics = [\"a\"]\n", 0, "not a table"),
        ("host_metrics = \"a\"\n", 0, "not a table"),
        ("host_metrics = 7\n", 0, "not a table"),
        ("[host_metrics]\nextra = \"a\"\n", 0, "list of names"),
        ("[host_metrics]\nextra = 5\n", 0, "list of names"),
        (
            "[host_metrics]\nextra = [[\"a\"], {x = 1}, 2, 2.5, true, 1979-05-27]\n",
            0,
            "not text",
        ),
        ("[host_metrics]\nextra = []\n", 0, ""),
        ("[host_metrics]\n", 0, ""),
        ("", 0, ""),
        ("# only a comment\n", 0, ""),
        // two tables of one name are a TOML error: the whole file is refused with its line
        (
            "[host_metrics]\nextra = [\"a\"]\n[host_metrics]\nextra = [\"b\"]\n",
            0,
            "syntax error at line 3",
        ),
        // a duplicate key is an error too
        (
            "[host_metrics]\nextra = [\"a\"]\nextra = [\"b\"]\n",
            0,
            "syntax error at line 3",
        ),
        ("[Host_Metrics]\nextra = [\"a\"]\n", 0, ""),
        ("[host_metrics]\nEXTRA = [\"a\"]\n", 0, "unknown key"),
        // a BOM and CRLF line ends
        ("\u{feff}[host_metrics]\r\nextra = [\"a\"]\r\n", 1, ""),
    ];
    for (text, names, note) in cases {
        let p = parse(text);
        assert_eq!(p.names.len(), *names, "{text:?}: {p:?}");
        if note.is_empty() {
            assert!(p.notes.is_empty(), "{text:?}: {:?}", p.notes);
        } else {
            assert!(
                p.notes.iter().any(|n| n.contains(note)),
                "{text:?}: {:?}",
                p.notes
            );
        }
    }
}

/// Names that look like a known one and are not: full-width letters, a zero-width space, a combining mark,
/// the Kelvin sign and the Turkish dotted capital I (which a unicode-aware lower-casing would fold onto ASCII
/// letters), a NUL and a bidi override. None of them switches anything on; each is one unknown name.
#[test]
fn qa_look_alike_names_are_unknown_and_never_switch_a_key_on() {
    let names = [
        "ｐｓｉ_ｆｕｌｌ",
        "psi_full\u{200b}",
        "psi_ful\u{6c}\u{301}",
        "\u{212a}",
        "PSİ_FULL",
        "psi_full\u{0}",
        "\u{202e}psi_full",
        "psi.full_pct\u{feff}",
        "hugepages\u{a0}x",
        "ａｌｌ",
        "al\u{6c}\u{200d}",
        "soc\u{212a}.in_use",
    ];
    let (config, notes) = HostMetricsConfig::from_names(&names);
    assert!(config.keys().is_empty(), "{:?}", config.keys());
    assert_eq!(notes.len(), 8 + 1, "{notes:?}");
    // the ones that DO fold: ASCII case and ASCII whitespace round the name
    let (config, notes) = HostMetricsConfig::from_names(&["  PSI_FULL\t", "ALL ", "\nHugePages\r"]);
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(config.keys(), opt_in_keys().into_iter().collect::<Vec<_>>());
    // the non-breaking space is not ASCII whitespace for `trim` of an ASCII-lowercased name? it is Unicode
    // white space, which `str::trim` strips: pinned as it is
    let (config, _) = HostMetricsConfig::from_names(&["\u{a0}psi_full\u{a0}"]);
    assert_eq!(config.keys(), vec!["psi.full_pct"]);
}

/// A seeded random mutation of valid and invalid tables (byte-range deletes, inserts of syntax and of odd
/// characters, repeated slices): the reader never panics, never takes more than it may and never switches on
/// a key that is not opt-in. 30 000 files.
#[test]
fn qa_a_seeded_fuzz_of_the_table_never_panics_and_stays_inside_the_bounds() {
    let seeds: &[&str] = &[
        "[host_metrics]\nextra = [\"psi_full\", \"hugepages\", \"disk_io_detail\"]\n",
        "server_id = \"x\"\n[host_metrics]\nextra = [\"all\", 1, true, [2]]\n[collectors.a]\nenabled = true\n",
        "host_metrics.extra = [\"sock.in_use\", \"SYS.FD_MAX\", \" slab_detail \"]\n",
        "[host_metrics]\nextra = [\"cpu.total_pct\", \"nope\", \"\", \"all\"]\nbogus = 1\n",
    ];
    let alphabet: Vec<char> =
        "[]{}=,.\n\r\t\\\"' #psi_fulalhgNONE0123é\u{0}\u{202e}😀\u{feff}\u{a0}"
            .chars()
            .collect();
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let allowed = opt_in_keys();
    let mut parsed_ok = 0usize;
    for _ in 0..30_000 {
        let mut text: Vec<char> = seeds[(next() % seeds.len() as u64) as usize]
            .chars()
            .collect();
        for _ in 0..(1 + next() % 6) {
            let len = text.len().max(1);
            let at = (next() as usize) % len;
            match next() % 4 {
                0 => {
                    let to = (at + (next() as usize) % 12).min(text.len());
                    text.drain(at.min(text.len())..to);
                }
                1 => {
                    let c = alphabet[(next() as usize) % alphabet.len()];
                    text.insert(at.min(text.len()), c);
                }
                2 => {
                    let to = (at + (next() as usize) % 30).min(text.len());
                    let slice: Vec<char> = text[at.min(text.len())..to].to_vec();
                    for _ in 0..(next() % 9) {
                        for (i, c) in slice.iter().enumerate() {
                            text.insert((at + i).min(text.len()), *c);
                        }
                    }
                }
                _ => {
                    let c = alphabet[(next() as usize) % alphabet.len()];
                    if at < text.len() {
                        text[at] = c;
                    }
                }
            }
        }
        let text: String = text.into_iter().collect();
        let p = parse(&text);
        assert!(p.names.len() <= MAX_NAMES + 1, "{text:?}");
        assert!(p.notes.len() <= 8, "{text:?}: {:?}", p.notes);
        let (config, notes) = HostMetricsConfig::from_names(&p.names);
        assert!(notes.len() <= 8 + 2, "{text:?}: {notes:?}");
        for key in config.keys() {
            assert!(allowed.contains(key), "{text:?}: {key}");
        }
        if p.notes.iter().all(|n| !n.contains("not valid TOML")) {
            parsed_ok += 1;
        }
    }
    // the mutations keep a good share of the files parseable, so the fuzz is not only testing the syntax error
    assert!(parsed_ok > 3_000, "only {parsed_ok} of 30000 parsed");
}

struct Store {
    dir: PathBuf,
}

impl ConfigStore for Store {
    fn data_dir(&self) -> PathBuf {
        self.dir.clone()
    }
    fn config_path(&self) -> PathBuf {
        self.dir.join("agent.toml")
    }
}

/// A hundred thousand entries in an `agent.toml` of most of a mebibyte and 256 `conf.d` files of 100 KiB of
/// names each (25 MiB in all, more than a start-up should ever meet): read in a bounded time, 256 names taken,
/// the notes bounded.
#[test]
fn qa_a_mebibyte_of_names_and_a_full_conf_d_are_read_in_bounded_time() {
    let dir = tempfile::tempdir().unwrap();
    let body = format!("[host_metrics]\nextra = [{}]\n", "\"x\",".repeat(200_000));
    assert!(body.len() < 1024 * 1024);
    std::fs::write(dir.path().join("agent.toml"), &body).unwrap();
    std::fs::create_dir(dir.path().join("conf.d")).unwrap();
    let file = format!(
        "[host_metrics]\nextra = [{}]\n",
        "\"hugepages\",".repeat(9_000)
    );
    for i in 0..256 {
        std::fs::write(dir.path().join(format!("conf.d/{i:03}.toml")), &file).unwrap();
    }
    let started = std::time::Instant::now();
    let (config, problems) = host_config::read(&Store {
        dir: dir.path().to_path_buf(),
    });
    let took = started.elapsed();
    // the 256 names of all are the first 256 of agent.toml (`x`: unknown): nothing is on and nothing later is read
    assert!(config.keys().is_empty(), "{:?}", config.keys());
    assert!(problems.len() <= 8 + 2 + 256, "{} problems", problems.len());
    assert!(took < Duration::from_secs(20), "took {took:?}");
}

/// What a write of `agent.toml` and a read of it do to the table: the reader finds it where a plain
/// `toml::to_string_pretty` of a new config left it (it does not: the struct has no such field, so the text of
/// `AgentConfig::save_to` of THIS tree has no `[host_metrics]` after a rewrite by `join`: finding F-2, which S3's
/// rewrite fixes for every table the struct does not own). Pinned here as the reader sees the text.
#[test]
#[ignore = "a probe: says whether the rewrite of agent.toml by join keeps [host_metrics] on this tree"]
fn qa_probe_f2_the_rewrite_of_agent_toml_and_host_metrics() {
    let mut cfg = crate::config::AgentConfig::new_for_join("https://new.example");
    cfg.server_id = "s".into();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.toml");
    std::fs::write(&path, "[host_metrics]\nextra = [\"all\"]\n").unwrap();
    cfg.save_to(&path).unwrap();
    let (config, problems) = host_config::read(&Store {
        dir: dir.path().to_path_buf(),
    });
    assert!(problems.is_empty(), "{problems:?}");
    println!(
        "QA-F2 after the rewrite of agent.toml by save_to the opt-in keys are {:?}",
        config.keys()
    );
}

// ── the ten-second lanes ───────────────────────────────────────────────────────────────────────

/// A slow lane that meets a counter that went backwards loses that one run (the rate of the interface is not
/// a number) and is right again at the next, over its own ten seconds.
#[test]
fn qa_a_counter_reset_costs_a_slow_lane_one_run_and_the_rate_after_it_is_right() {
    let r = Rig::new();
    let c = cadenced(&r, "network_detail", &HostMetricsConfig::none());
    let mut seen: Vec<Option<f64>> = Vec::new();
    for k in [1u64, 2, 3, 1, 2, 3] {
        world(&r.probe, k, true);
        let out = run(&c);
        seen.push(
            out.iter()
                .find(|p| {
                    p.metric_key == "net.rx_packets_s"
                        && p.labels.get("iface").map(String::as_str) == Some("eth0")
                })
                .map(|p| p.value),
        );
        r.tick(10.0);
    }
    // eth0 rx_packets grows 1000 a step: 100 a second over ten
    assert_eq!(
        seen,
        vec![
            None,
            Some(100.0),
            Some(100.0),
            None,
            Some(100.0),
            Some(100.0)
        ],
        "baseline, rate, rate, the reset, rate again from the new baseline, rate"
    );
}

/// A pause longer than the five minutes the rate helpers accept (a suspended laptop, a stopped VM) is a new
/// baseline: no point, and not a rate over the whole sleep. The next run is normal.
#[test]
fn qa_a_gap_of_more_than_five_minutes_gives_no_slow_rate_and_the_next_run_is_normal() {
    let r = Rig::new();
    let c = cadenced(&r, "network_detail", &HostMetricsConfig::none());
    let mut seen = Vec::new();
    for (k, wait) in [(1u64, 10.0), (2, 400.0), (3, 10.0), (4, 10.0)] {
        world(&r.probe, k, true);
        let out = run(&c);
        seen.push(has(&out, "net.rx_packets_s"));
        r.tick(wait);
    }
    assert_eq!(seen, vec![false, true, false, true]);
}

/// F-6, pinned. A feature cycle (`on_disable`, then `on_enable`: what the backend's `ConfigUpdate` does) starts
/// the CALL COUNT again (the first call runs every lane) but not the previous readings of the families
/// (they keep none of their own on `on_disable`): the first ten-second rate after the switch is the growth over
/// the whole time the collector was off (up to five minutes), reported at once, not "one period later" as the
/// S1c record says of a switched-on collector (D-2). Honest, as an average over the time measured; not a
/// one-period baseline.
#[test]
fn qa_f6_after_a_feature_cycle_the_first_slow_rate_is_the_average_over_the_time_off() {
    let r = Rig::new();
    let c = cadenced(&r, "network_detail", &HostMetricsConfig::none());
    world(&r.probe, 1, true);
    assert!(!has(&run(&c), "net.rx_packets_s"), "the baseline");
    r.tick(10.0);
    world(&r.probe, 2, true);
    assert!(has(&run(&c), "net.rx_packets_s"));
    c.on_disable();
    r.tick(100.0);
    c.on_enable();
    world(&r.probe, 3, true);
    let out = run(&c);
    assert!(
        has(&out, "net.rx_packets_s"),
        "the first call after the switch has the rate"
    );
    let eth0 = out
        .iter()
        .find(|p| {
            p.metric_key == "net.rx_packets_s"
                && p.labels.get("iface").map(String::as_str) == Some("eth0")
        })
        .unwrap();
    // 1000 packets over the 100 seconds since the last reading (taken at second 10, the run after at 110)
    assert!((eth0.value - 1000.0 / 100.0).abs() < 1e-9, "{}", eth0.value);
}

/// Where the slow points land: all seven families through the real scheduler on a clock moved by hand for
/// 60 seconds over the scripted full host. Prints the points of each second and the collectors that ran; the
/// assertion is the bound that matters to the transport: no second carries more than the always class
/// plus half of the whole ten-second slow set, and the slow families do not all fire on one second.
#[tokio::test(flavor = "multi_thread")]
async fn qa_the_slow_points_do_not_land_on_one_second() {
    const NOT_HOST: [&str; 6] = [
        "ssl",
        "processes",
        "containers",
        "services",
        "web_stats",
        "stream_web",
    ];
    let r = Rig::new();
    let registry = Arc::new(CollectorRegistry::new(Platform::Linux));
    for c in default_collectors(r.p(), r.c()) {
        if !NOT_HOST.contains(&c.describe().id.as_str()) {
            registry.register(c);
        }
    }
    registry.apply_features(&[]);
    let mut scheduler = Scheduler::new(registry, r.clock.clone() as Arc<dyn Clock>);
    let mut per_second: Vec<usize> = Vec::new();
    let mut fired: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for t in 0..60u64 {
        r.clock.set(Duration::from_secs(t));
        world(&r.probe, t + 1, true);
        let (sample, report) = scheduler.collect(CollectCtx::default()).await;
        per_second.push(sample.metrics.len());
        for id in report.ran {
            fired.entry(id).or_default().push(t);
        }
    }
    println!("QA-PHASE points per second: {per_second:?}");
    for (id, seconds) in &fired {
        if seconds.len() < 50 {
            println!("QA-PHASE {id} ran at {seconds:?}");
        }
    }
    // after the first twenty seconds (the first runs spread over five and the rates' baselines)
    let steady = &per_second[20..];
    let always = *steady.iter().min().unwrap();
    let spike = *steady.iter().max().unwrap();
    let slow_total: usize = steady.iter().map(|n| n - always).sum::<usize>() / (steady.len() / 10);
    assert!(
        spike - always <= slow_total * 6 / 10,
        "one second carries {} slow points of the {slow_total} of ten seconds ({per_second:?})",
        spike - always
    );
    let slow_families = [
        "network_detail",
        "disk_detail",
        "network_state",
        "inodes",
        "system",
    ];
    // how many of the five ten-second families run on each second of 20..60
    let mut by_second: BTreeMap<u64, usize> = BTreeMap::new();
    for id in slow_families {
        for t in fired[id].iter().filter(|t| **t >= 20) {
            *by_second.entry(*t).or_default() += 1;
        }
    }
    println!("QA-PHASE slow families by second: {by_second:?}");
    // S1c as built: the five families land on three seconds of ten (disk_detail with inodes, network_state with
    // system, network_detail alone): never more than two on one second. A change of the jitter that stacks
    // three or more on a second is a decision, not an accident.
    assert!(
        by_second.values().all(|n| *n <= 2),
        "more than two slow families on one second: {by_second:?}"
    );
    let seconds_used: BTreeSet<u64> = by_second.keys().map(|t| t % 10).collect();
    assert!(seconds_used.len() >= 3, "{seconds_used:?}");
}

/// The always lane of a family sends its points in the family's own order, and a call that also runs a slow
/// lane sends the slow points AFTER them (the lanes are in the order of their periods): the order of the points
/// of S1b's families is kept inside each lane and not across them. The backend's size cut keeps the first points
/// of a message, so the always points are the last to be cut, which is the order of importance.
#[test]
fn qa_f4_a_lane_keeps_the_order_of_the_family_and_the_slow_lane_follows_the_second() {
    let r = Rig::new();
    let c = cadenced(&r, "cpu_detail", &HostMetricsConfig::none());
    let f = family(&r, "cpu_detail");
    for k in 1..=20u64 {
        world(&r.probe, k, true);
        let cut = run(&c);
        let whole = run(f.as_ref());
        r.tick(1.0);
        let order = |points: &[MetricPoint]| -> Vec<String> {
            text(points)
                .into_iter()
                .map(|t| t.rsplit_once(' ').unwrap().0.to_string())
                .collect()
        };
        let cut_ids = order(&cut);
        let slow_at = cut
            .iter()
            .position(|p| descriptor(&p.metric_key).map(|d| d.default) == Some(DefaultClass::Slow));
        if let Some(at) = slow_at {
            assert!(
                cut[at..]
                    .iter()
                    .all(|p| descriptor(&p.metric_key).map(|d| d.default)
                        == Some(DefaultClass::Slow)),
                "call {k}: a second-class point after a slow one: {cut_ids:?}"
            );
        }
        // within each class the order is the family's
        for class in [DefaultClass::Always, DefaultClass::Slow] {
            let of_class = |points: &[MetricPoint]| -> Vec<String> {
                order(
                    &points
                        .iter()
                        .filter(|p| descriptor(&p.metric_key).map(|d| d.default) == Some(class))
                        .cloned()
                        .collect::<Vec<_>>(),
                )
            };
            let (got, want) = (of_class(&cut), of_class(&whole));
            if !got.is_empty() {
                assert_eq!(got, want, "call {k}, {class:?}");
            }
        }
    }
}

/// A sample of the registry a stream builds, switched on, on the scripted host, has the registry's collectors
/// in the same order as the S1b registry and the ids of the families unchanged: the contract the byte cut of the
/// backend relies on.
#[test]
fn qa_the_cadenced_registry_lists_the_s1b_ids_in_the_s1b_order() {
    let r = Rig::new();
    let old: Vec<String> = host_breadth(r.p(), r.c())
        .iter()
        .map(|c| c.describe().id)
        .collect();
    let new: Vec<String> = host_cadenced(r.p(), r.c(), &HostMetricsConfig::all())
        .iter()
        .map(|c| c.describe().id)
        .collect();
    assert_eq!(old, new);
}

/// The families emit, between them, exactly the keys of the table, and the lanes send every one of those the
/// default sends: no key of an always or a slow row is lost to a lane (a family that emits a key under a
/// different spelling than its row would send nothing and nothing else would notice but the probe's counts).
#[test]
fn qa_every_always_and_slow_key_of_the_table_is_sent_by_its_family_on_a_full_host() {
    let r = Rig::new();
    let collectors = host_cadenced(r.p(), r.c(), &HostMetricsConfig::none());
    let mut sent: BTreeSet<String> = BTreeSet::new();
    // thirty one-second calls cover every lane (the slow ones fire at 0, 9..10, 19..20, 29..30)
    for k in 1..=31u64 {
        world(&r.probe, k, true);
        for c in &collectors {
            for p in run(c.as_ref()) {
                sent.insert(p.metric_key);
            }
        }
        r.tick(1.0);
    }
    let natives = ["cpu", "memory", "network", "disk", "filesystem"];
    let want: BTreeSet<String> = HOST_METRICS
        .iter()
        .filter(|d| d.default != DefaultClass::OptIn && !natives.contains(&d.collector))
        .map(|d| d.key.to_string())
        .collect();
    let missing: Vec<&String> = want.difference(&sent).collect();
    let extra: Vec<&String> = sent.difference(&want).collect();
    assert!(missing.is_empty(), "never sent: {missing:?}");
    assert!(extra.is_empty(), "sent without being on: {extra:?}");
}

/// What the lanes of a family send in one second is a `Samples` whose collector-level `merge` the scheduler
/// also does: nothing else of a `Samples` (processes, services) comes from a lane.
#[test]
fn qa_a_cadenced_family_returns_metrics_only() {
    let r = Rig::new();
    for (id, _) in FAMILIES {
        let c = cadenced(&r, id, &HostMetricsConfig::all());
        world(&r.probe, 1, true);
        let out: Samples = c.collect(&CollectCtx::default());
        assert!(
            out.process_groups.is_empty() && out.services.is_empty() && out.containers.is_empty(),
            "{id}"
        );
        assert!(out.web_stats.is_empty(), "{id}");
    }
}
