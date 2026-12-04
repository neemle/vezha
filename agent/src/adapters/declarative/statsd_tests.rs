//! The `statsd` source (VEZHA-208 S2): the line parser, the bounded aggregator, and the UDP listener
//! on the loopback.

use std::net::UdpSocket;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::emit::Emitter;
use super::sources::statsd::*;
use super::sources::Source;
use super::testkit::*;

fn events(packet: &str) -> (Vec<Event>, usize) {
    let mut bad = 0;
    let e = parse_packet(packet.as_bytes(), &mut bad);
    (e, bad)
}

#[test]
fn line_table() {
    let (e, bad) = events("hits:1|c\nlat:12.5|ms\nlat2:3|h\nlat3:4|d\nq:7|g\nusers:alice|s\n");
    assert_eq!(bad, 0);
    let kinds: Vec<_> = e.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        vec![
            Kind::Counter,
            Kind::Timer,
            Kind::Timer,
            Kind::Timer,
            Kind::Gauge,
            Kind::Set
        ]
    );
    assert_eq!(e[1].value, 12.5);
    assert_eq!(e[5].member.as_deref(), Some("alice"));
}

#[test]
fn counters_are_scaled_by_their_sample_rate() {
    let (e, _) = events("c:3|c|@0.1\n");
    assert!((e[0].value - 30.0).abs() < 1e-9);
    for bad in ["c:3|c|@0", "c:3|c|@1.5", "c:3|c|@-1", "c:3|c|@x"] {
        assert_eq!(events(bad).1, 1, "{bad}");
    }
}

#[test]
fn a_gauge_with_a_sign_is_a_change() {
    let (e, _) = events("g:+5|g\ng:-3|g\ng:7|g\ng:0|g");
    assert_eq!(
        e.iter().map(|e| e.delta).collect::<Vec<_>>(),
        vec![true, true, false, false]
    );
    assert_eq!(e[1].value, -3.0);
}

#[test]
fn tags_are_read_in_the_dogstatsd_form() {
    let (e, _) = events("hits:1|c|#route:/a,env:prod,flag\nhits:1|c|@0.5|#x:1\n");
    assert_eq!(
        e[0].tags,
        vec![
            ("env".to_string(), "prod".to_string()),
            ("flag".to_string(), "true".to_string()),
            ("route".to_string(), "/a".to_string())
        ],
        "sorted, a bare tag is \"true\""
    );
    assert_eq!(e[1].tags.len(), 1);
}

#[test]
fn several_values_after_one_name_and_several_lines_in_one_datagram() {
    let (e, bad) = events("lat:1:2:3|ms\nhits:1|c\r\n\r\nhits:2|c");
    assert_eq!((e.len(), bad), (5, 0));
    assert_eq!(e.iter().filter(|e| e.kind == Kind::Timer).count(), 3);
}

#[test]
fn malformed_lines_are_skipped_and_counted_and_the_rest_of_the_packet_is_read() {
    for bad in [
        "",
        "justaname",
        ":1|c",
        "a:1",
        "a:1|",
        "a:1|x",
        "a:abc|c",
        "a:NaN|c",
        "a:inf|g",
        "a b:1|c",
        "a/b:1|c",
        "a:|c",
        "s:|s",
        format!("{}:1|c", "n".repeat(201)).as_str(),
    ] {
        let (e, n) = events(&format!("{bad}\nok:1|c\n"));
        let expected_bad = usize::from(!bad.is_empty());
        assert_eq!(n, expected_bad, "{bad:?}");
        assert_eq!(e.len(), 1, "{bad:?}: the good line is read");
    }
}

#[test]
fn binary_unicode_and_huge_packets_never_panic() {
    let mut bad = 0;
    let binary: Vec<u8> = (0..=255u8).cycle().take(8192).collect();
    parse_packet(&binary, &mut bad);
    parse_packet("名前:1|c\nok:1|c|#ключ:значение\n".as_bytes(), &mut bad);
    let many_tags = format!(
        "a:1|c|#{}",
        (0..500)
            .map(|i| format!("t{i}:v"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let (e, _) = events(&many_tags);
    assert!(e[0].tags.len() <= MAX_TAGS);
    let many_values = format!("a:{}|ms", vec!["1"; 5000].join(":"));
    let (e, _) = events(&many_values);
    assert_eq!(e.len(), MAX_VALUES_PER_LINE);
    let line = "hits:12|c|@0.5|#a:b,c\n".as_bytes();
    for cut in 0..=line.len() {
        parse_packet(&line[..cut], &mut bad);
    }
}

// ── the expression ──────────────────────────────────────────────────────────────────────────────

#[test]
fn expressions_parse_names_prefixes_and_statistics() {
    let e = parse_expr("app.hits").unwrap();
    assert_eq!(
        (e.name.as_str(), e.wildcard, e.stat),
        ("app.hits", false, None)
    );
    let e = parse_expr("app.*:p99").unwrap();
    assert_eq!(
        (e.name.as_str(), e.wildcard, e.stat),
        ("app.", true, Some(TimerStat::P99))
    );
    for bad in [
        "",
        ".*",
        "*",
        "a b",
        "a:",
        "a:avg",
        "a/b",
        "a".repeat(201).as_str(),
    ] {
        assert!(parse_expr(bad).is_err(), "{bad:?}");
    }
}

// ── the aggregator ──────────────────────────────────────────────────────────────────────────────

fn ev(name: &str, kind: Kind, value: f64) -> Event {
    Event {
        name: name.into(),
        kind,
        value,
        delta: false,
        member: None,
        tags: vec![],
    }
}

#[test]
fn counters_gauges_timers_and_sets_aggregate_per_interval() {
    let mut a = Aggregator::new(100);
    for v in [1.0, 2.0, 3.0] {
        a.ingest(ev("c", Kind::Counter, v));
    }
    a.ingest(ev("g", Kind::Gauge, 5.0));
    a.ingest(Event {
        delta: true,
        ..ev("g", Kind::Gauge, -2.0)
    });
    for v in [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0, 90.0, 100.0] {
        a.ingest(ev("t", Kind::Timer, v));
    }
    for m in ["x", "y", "x"] {
        a.ingest(Event {
            member: Some(m.into()),
            ..ev("s", Kind::Set, 0.0)
        });
    }
    let views = a.drain();
    let get = |name: &str| views.iter().find(|v| v.name == name).unwrap();
    assert_eq!(
        (get("c").counter_total, get("c").counter_interval),
        (6.0, 6.0)
    );
    assert_eq!(get("g").gauge, 3.0);
    assert_eq!((get("t").timer_count, get("t").timer_sum), (10, 550.0));
    assert_eq!(get("s").set_count, 2);
    // the next interval: the counter's interval part and the set restart, the total and the gauge stay
    a.ingest(ev("c", Kind::Counter, 4.0));
    let views = a.drain();
    let get = |name: &str| views.iter().find(|v| v.name == name).unwrap();
    assert_eq!(
        (get("c").counter_total, get("c").counter_interval),
        (10.0, 4.0)
    );
    assert_eq!(get("g").gauge, 3.0);
    assert_eq!(get("s").set_count, 0);
    assert_eq!(get("t").timer_count, 0);
}

#[test]
fn the_aggregator_keeps_at_most_max_series_and_drops_new_ones_counting_them() {
    let mut a = Aggregator::new(10);
    for i in 0..100 {
        a.ingest(ev(&format!("m{i}"), Kind::Counter, 1.0));
    }
    assert_eq!((a.len(), a.dropped_events), (10, 90));
    // the series it has go on counting
    a.ingest(ev("m3", Kind::Counter, 5.0));
    assert_eq!(a.dropped_events, 90);
    let views = a.drain();
    assert_eq!(
        views.iter().find(|v| v.name == "m3").unwrap().counter_total,
        6.0
    );
}

#[test]
fn timer_values_and_set_members_are_bounded_while_the_count_and_sum_stay_exact() {
    let mut a = Aggregator::new(10);
    for i in 0..(TIMER_VALUES_CAP * 4) {
        a.ingest(ev("t", Kind::Timer, i as f64));
        a.ingest(Event {
            member: Some(i.to_string()),
            ..ev("s", Kind::Set, 0.0)
        });
    }
    let views = a.drain();
    let t = views.iter().find(|v| v.name == "t").unwrap();
    assert_eq!(t.timer.len(), TIMER_VALUES_CAP);
    assert_eq!(t.timer_count as usize, TIMER_VALUES_CAP * 4);
    let s = views.iter().find(|v| v.name == "s").unwrap();
    assert_eq!(s.set_count, SET_MEMBERS_CAP);
}

#[test]
fn a_series_not_seen_for_ten_runs_is_forgotten() {
    // literal numbers: a test that loops on the constant follows a changed constant and pins nothing
    assert_eq!(IDLE_RUNS_BEFORE_FORGET, 10);
    let mut a = Aggregator::new(10);
    a.ingest(ev("gone", Kind::Gauge, 1.0));
    for _ in 0..10 {
        a.drain();
    }
    assert_eq!(a.len(), 1, "ten runs without a line: still there");
    a.drain();
    assert_eq!(a.len(), 0, "the eleventh forgets it");
    a.ingest(ev("kept", Kind::Gauge, 1.0));
    for i in 0..30 {
        a.drain();
        a.ingest(ev("kept", Kind::Gauge, i as f64));
    }
    assert_eq!(a.len(), 1, "a series that keeps coming is kept");
}

#[test]
fn one_name_with_two_types_is_two_series() {
    let mut a = Aggregator::new(10);
    a.ingest(ev("x", Kind::Counter, 1.0));
    a.ingest(ev("x", Kind::Gauge, 9.0));
    assert_eq!(a.len(), 2);
}

// ── the mapping of the definition ───────────────────────────────────────────────────────────────

fn source() -> StatsdSource {
    StatsdSource::new(&plan(STATSD_DEF, "listen = \"127.0.0.1:0\"")).unwrap()
}

fn map(src: &StatsdSource, views: &[View], elapsed: f64) -> Vec<(String, String, f64)> {
    let mut em = Emitter::new("statsdapp", "inst", 50);
    src.map(views, elapsed, &mut em);
    let mut rows: Vec<_> = em.into_points().iter().map(row).collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    rows
}

fn drained(packets: &[&str]) -> Vec<View> {
    let mut a = Aggregator::new(100);
    for p in packets {
        let mut bad = 0;
        for e in parse_packet(p.as_bytes(), &mut bad) {
            a.ingest(e);
        }
    }
    a.drain()
}

#[test]
fn a_counter_is_read_as_total_rate_or_interval_change() {
    let views = drained(&[
        "app.hits:10|c|#route:/a,env:x",
        "app.hits:20|c|#route:/a,env:y",
        "app.hits:5|c|#route:/b",
    ]);
    let rows = map(&source(), &views, 5.0);
    // the allow-list is [route]: env is dropped and the two /a series are summed
    assert_eq!(
        value_of(&rows, "app.statsdapp.hits_total", "route=/a"),
        Some(30.0)
    );
    assert_eq!(
        value_of(&rows, "app.statsdapp.hits_total", "route=/b"),
        Some(5.0)
    );
    assert_eq!(
        value_of(&rows, "app.statsdapp.hits_per_s", "route=/a"),
        Some(6.0)
    );
    assert_eq!(
        value_of(&rows, "app.statsdapp.hits_per_s", "route=/b"),
        Some(1.0)
    );
}

#[test]
fn gauges_timers_and_sets_are_read_as_their_statistic() {
    let views = drained(&[
        "app.queue:9|g",
        "app.latency:10|ms\napp.latency:20|ms\napp.latency:30|ms\napp.latency:40|ms\napp.latency:50|ms\napp.latency:60|ms\napp.latency:70|ms\napp.latency:80|ms\napp.latency:90|ms\napp.latency:100|ms",
        "app.users:a|s\napp.users:b|s\napp.users:a|s",
    ]);
    let rows = map(&source(), &views, 5.0);
    assert_eq!(value_of(&rows, "app.statsdapp.queue", ""), Some(9.0));
    assert_eq!(
        value_of(&rows, "app.statsdapp.latency_p90", ""),
        Some(90.0),
        "nearest rank: 10 values, the 9th"
    );
    assert_eq!(value_of(&rows, "app.statsdapp.users", ""), Some(2.0));
}

#[test]
fn a_prefix_wildcard_puts_the_rest_of_the_name_in_a_label() {
    let views = drained(&["g.a:1|g", "g.b.c:2|g", "g.:3|g", "other:4|g"]);
    let rows = map(&source(), &views, 5.0);
    assert_eq!(
        value_of(&rows, "app.statsdapp.any_gauge", "name=a"),
        Some(1.0)
    );
    assert_eq!(
        value_of(&rows, "app.statsdapp.any_gauge", "name=b.c"),
        Some(2.0)
    );
    assert_eq!(
        rows.iter()
            .filter(|r| r.0 == "app.statsdapp.any_gauge")
            .count(),
        2,
        "the bare prefix and `other` do not match"
    );
}

#[test]
fn a_hostile_stat_name_cannot_make_a_key_only_a_label_and_it_is_sanitised() {
    // stat names are matched, never turned into keys: the key is the definition's
    let views = drained(&["g.evil\u{202E}name:1|g", "g.\u{1}ctl:2|g"]);
    let rows = map(&source(), &views, 5.0);
    // the name goes through the character set check of the parser: names with such characters are not events at all
    assert!(rows.is_empty(), "{rows:?}");
}

// ── the listener ────────────────────────────────────────────────────────────────────────────────

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    // a bound on a test that has gone wrong, not a measure (S4a: it was 5 s, and a loaded host lost it)
    let end = Instant::now() + Duration::from_secs(120);
    while Instant::now() < end {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {what}");
}

fn send(to: std::net::SocketAddr, payload: &[u8]) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.send_to(payload, to).unwrap();
}

#[test]
fn the_listener_takes_datagrams_on_loopback_and_a_run_reports_them() {
    let src = source();
    src.start();
    let addr = src.local_addr().expect("bound");
    assert!(addr.ip().is_loopback());
    send(
        addr,
        b"app.hits:3|c|#route:/a\napp.queue:7|g\nunrelated.stat:9|c\n",
    );
    wait_for("the datagram", || src.datagrams.load(Ordering::SeqCst) >= 1);
    let mut em = Emitter::new("statsdapp", "inst", 50);
    // let the aggregator take the lines the listener thread parsed
    wait_for("the series", || src.aggregator().lock().unwrap().len() >= 2);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        src.aggregator().lock().unwrap().len(),
        2,
        "a stat the definition does not read is not kept"
    );
    src.run(&mut em, Instant::now() + Duration::from_secs(1))
        .unwrap();
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert_eq!(
        value_of(&rows, "app.statsdapp.hits_total", "route=/a"),
        Some(3.0)
    );
    assert_eq!(value_of(&rows, "app.statsdapp.queue", ""), Some(7.0));
    src.stop();
}

/// LOAD-PROOF (VEZHA-208 S4a; it failed at a load average of 100): the claim is that `stop` WAKES the
/// listener out of its read, and the old test measured it as "returns in under 400 ms" against a read
/// timeout of 500 ms, a margin a loaded host loses. The listener's read timeout is now an hour, so only the
/// wake-up datagram of `stop` can end the read: a `stop` that did not wake the thread would not return at
/// all, and the test would fail on its bound of minutes. The same claim with no wall-clock margin in it.
#[test]
fn stopping_closes_the_socket_at_once_and_the_port_can_be_taken_again() {
    let src = std::sync::Arc::new(source().with_read_timeout(Duration::from_secs(3600)));
    src.start();
    let addr = src.local_addr().unwrap();
    let (done, stopped) = std::sync::mpsc::channel();
    let stopper = std::sync::Arc::clone(&src);
    std::thread::spawn(move || {
        stopper.stop();
        let _ = done.send(());
    });
    stopped
        .recv_timeout(Duration::from_secs(180))
        .expect("stop did not wake the listener: it was left waiting for its read timeout");
    assert!(src.local_addr().is_none());
    // the same port, bound again by another source
    let again = StatsdSource::new(&plan(STATSD_DEF, &format!("listen = \"{addr}\""))).unwrap();
    again.start();
    assert_eq!(again.local_addr(), Some(addr), "the port was free");
    again.stop();
}

#[test]
fn start_and_stop_are_idempotent_and_a_second_start_does_not_bind_twice() {
    let src = source();
    src.start();
    let first = src.local_addr();
    src.start();
    assert_eq!(src.local_addr(), first);
    src.stop();
    src.stop();
    src.start();
    assert!(src.local_addr().is_some(), "it can be switched on again");
    src.stop();
}

#[test]
fn a_port_that_is_taken_fails_the_run_with_a_class_and_does_not_panic() {
    let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    let src = StatsdSource::new(&plan(STATSD_DEF, &format!("listen = \"{addr}\""))).unwrap();
    src.start();
    let mut em = Emitter::new("statsdapp", "inst", 50);
    let e = src.run(&mut em, Instant::now()).unwrap_err();
    assert_eq!(e.0, "bind");
    src.stop();
}

#[test]
fn a_run_before_the_listener_started_is_a_failed_run() {
    let src = source();
    let mut em = Emitter::new("statsdapp", "inst", 50);
    assert_eq!(
        src.run(&mut em, Instant::now()).unwrap_err().0,
        "not_running"
    );
}

#[test]
fn a_flood_of_distinct_names_is_bounded_and_the_drops_are_reported() {
    let src = StatsdSource::new(&plan(
        STATSD_DEF,
        "listen = \"127.0.0.1:0\"\nmax_series = 20",
    ))
    .unwrap();
    src.start();
    let addr = src.local_addr().unwrap();
    let flood: String = (0..2000).map(|i| format!("g.n{i}:1|g\n")).collect();
    // one datagram holds about 8 KiB: send the lines in several
    for chunk in flood.as_bytes().chunks(4000) {
        // keep lines whole: cut at the last newline of the chunk is not needed for the bound
        send(addr, chunk);
    }
    wait_for("the flood", || src.datagrams.load(Ordering::SeqCst) >= 3);
    std::thread::sleep(Duration::from_millis(100));
    let agg = src.aggregator();
    assert!(agg.lock().unwrap().len() <= 20);
    let mut em = Emitter::new("statsdapp", "inst", 50);
    src.run(&mut em, Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert!(
        em.dropped > 0,
        "the overflow is reported through dropped_series"
    );
    src.stop();
}

#[test]
fn a_datagram_over_the_read_size_is_cut_and_its_tail_is_not_a_crash() {
    let src = source();
    src.start();
    let addr = src.local_addr().unwrap();
    let mut big = b"app.queue:1|g\n".to_vec();
    big.extend(std::iter::repeat_n(b'x', 60_000));
    send(addr, &big);
    send(addr, b"app.queue:2|g\n");
    wait_for("both", || src.datagrams.load(Ordering::SeqCst) >= 2);
    std::thread::sleep(Duration::from_millis(50));
    let mut em = Emitter::new("statsdapp", "inst", 50);
    src.run(&mut em, Instant::now() + Duration::from_secs(1))
        .unwrap();
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert_eq!(value_of(&rows, "app.statsdapp.queue", ""), Some(2.0));
    src.stop();
}

#[test]
fn the_collector_switches_the_listener_with_its_hooks() {
    use crate::ports::collector::Collector;
    let c = collector(STATSD_DEF, "listen = \"127.0.0.1:0\"");
    // not on: a run is a failed run
    assert_eq!(value_of(&run_once(&c), "app.statsdapp.up", ""), Some(0.0));
    c.on_enable();
    assert_eq!(value_of(&run_once(&c), "app.statsdapp.up", ""), Some(1.0));
    c.on_disable();
    assert_eq!(value_of(&run_once(&c), "app.statsdapp.up", ""), Some(0.0));
}
