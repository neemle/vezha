//! Unit tests of the ingress validation of agent telemetry (VEZHA-172): one group per rule, no
//! database, no socket, no sleeping (the clock is injected). The same rules through the real
//! gRPC stream, NATS and the metrics database are in `grpc_ingress_tests/telemetry_ingest_tests.rs`.

use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::time::Instant;

use super::*;

fn point(key: &str, value: f64) -> grpc::MetricPoint {
    grpc::MetricPoint {
        metric_key: key.to_string(),
        labels: Default::default(),
        value,
    }
}

fn keys(metrics: &[grpc::MetricPoint]) -> Vec<&str> {
    metrics.iter().map(|m| m.metric_key.as_str()).collect()
}

fn sample(seq: u64, metrics: Vec<grpc::MetricPoint>) -> grpc::TelemetrySample {
    grpc::TelemetrySample {
        seq,
        metrics,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------------------------
// rule 1: non-finite values
// ---------------------------------------------------------------------------------------------

#[test]
fn nan_and_both_infinities_are_dropped_and_the_rest_is_kept_in_order() {
    let mut metrics = vec![
        point("a", 1.0),
        point("nan", f64::NAN),
        point("b", 2.0),
        point("inf", f64::INFINITY),
        point("ninf", f64::NEG_INFINITY),
        point("c", -3.5),
    ];
    let report = filter_metrics(&mut metrics);
    assert_eq!(keys(&metrics), ["a", "b", "c"]);
    assert_eq!(
        report,
        FilterReport {
            non_finite: 3,
            reserved: 0,
            ..Default::default()
        }
    );
}

#[test]
fn finite_extremes_are_not_non_finite() {
    let mut metrics = vec![
        point("max", f64::MAX),
        point("min", f64::MIN),
        point("tiny", f64::MIN_POSITIVE),
        point("subnormal", 5e-324),
        point("zero", 0.0),
        point("negzero", -0.0),
    ];
    let report = filter_metrics(&mut metrics);
    assert_eq!(metrics.len(), 6);
    assert_eq!(report, FilterReport::default());
}

#[test]
fn a_sample_of_only_bad_values_becomes_an_empty_metric_list() {
    let mut metrics = vec![point("x", f64::NAN), point("y", f64::INFINITY)];
    assert_eq!(filter_metrics(&mut metrics).non_finite, 2);
    assert!(metrics.is_empty());
    assert_eq!(
        filter_metrics(&mut Vec::new()),
        FilterReport::default(),
        "an empty list is fine"
    );
}

// ---------------------------------------------------------------------------------------------
// rule 2: the reserved licence namespace
// ---------------------------------------------------------------------------------------------

#[test]
fn the_licence_namespace_is_reserved_in_both_spellings_any_case_and_with_padding() {
    for key in [
        "license.days_until_expiry",
        "license.anything",
        "license.",
        "LICENSE.x",
        "License.X",
        "licence.x",
        "LICENCE.days",
        "Licence.Days_Until_Expiry",
        " license.x",
        "license.x ",
        "\tlicense.days_until_expiry\n",
        "license",
        "LICENCE",
        " License ",
    ] {
        assert!(is_reserved_metric_key(key), "{key:?} must be reserved");
    }
}

#[test]
fn names_outside_the_namespace_are_not_reserved() {
    for key in [
        "cpu.total",
        "licensed.users",
        "license_total",
        "licenses.count",
        "licenceplate.count",
        "my.license.x",
        "x.licence.y",
        "lic.ense.x",
        "licens.x",
        "",
        " ",
        ".license.x",
        // a character that only looks like one of the letters
        "licen\u{0455}e.x",
        "l\u{0131}cense.x",
    ] {
        assert!(!is_reserved_metric_key(key), "{key:?} must NOT be reserved");
    }
}

#[test]
fn a_prefix_test_never_panics_on_multibyte_text() {
    // `get(..n)` is None inside a character: no panic, not reserved
    for key in [
        "\u{1F600}license.x",
        "licens\u{00E9}.x",
        "\u{00E9}",
        "日本語.license",
    ] {
        assert!(!is_reserved_metric_key(key), "{key:?}");
    }
}

#[test]
fn reserved_names_are_dropped_whatever_their_value_and_labels() {
    let mut forged = point("license.days_until_expiry", 9999.0);
    forged
        .labels
        .insert("plan".to_string(), "total".to_string());
    let mut metrics = vec![
        point("cpu.total", 12.5),
        forged,
        point("LICENSE.x", 1.0),
        point("licence.y", f64::NAN),
        point("mem.used_pct", 40.0),
    ];
    let report = filter_metrics(&mut metrics);
    assert_eq!(keys(&metrics), ["cpu.total", "mem.used_pct"]);
    assert_eq!(
        report,
        FilterReport {
            non_finite: 0,
            reserved: 3,
            ..Default::default()
        },
        "a name that is reserved AND non-finite counts once, as reserved"
    );
}

// ---------------------------------------------------------------------------------------------
// rule 3: sequence numbers
// ---------------------------------------------------------------------------------------------

#[test]
fn a_new_stream_accepts_any_first_number() {
    for first in [0u64, 1, 7, u64::MAX] {
        assert_eq!(
            SequenceGuard::new().observe(first),
            SequenceVerdict::Accept,
            "first {first}"
        );
    }
}

#[test]
fn an_increasing_sequence_and_a_gap_are_accepted() {
    let mut guard = SequenceGuard::new();
    for seq in [1u64, 2, 3, 10, 11, 500, u64::MAX] {
        assert_eq!(guard.observe(seq), SequenceVerdict::Accept, "{seq}");
    }
}

#[test]
fn a_repeat_is_a_duplicate_and_a_decrease_is_a_replay() {
    let mut guard = SequenceGuard::new();
    assert_eq!(guard.observe(5), SequenceVerdict::Accept);
    assert_eq!(guard.observe(5), SequenceVerdict::Duplicate);
    assert_eq!(guard.observe(4), SequenceVerdict::Replay);
    assert_eq!(guard.observe(0), SequenceVerdict::Replay);
    assert_eq!(guard.observe(5), SequenceVerdict::Duplicate);
}

#[test]
fn a_dropped_number_does_not_move_the_expectation() {
    let mut guard = SequenceGuard::new();
    assert_eq!(guard.observe(10), SequenceVerdict::Accept);
    assert_eq!(guard.observe(3), SequenceVerdict::Replay);
    // 3 was refused, the expectation is still 10: 11 is next, 10 is still a repeat
    assert_eq!(guard.observe(10), SequenceVerdict::Duplicate);
    assert_eq!(guard.observe(11), SequenceVerdict::Accept);
}

#[test]
fn a_new_guard_is_the_reset_of_a_reconnect() {
    let mut old_stream = SequenceGuard::new();
    assert_eq!(old_stream.observe(900), SequenceVerdict::Accept);
    assert_eq!(old_stream.observe(1), SequenceVerdict::Replay);
    // the agent reconnects and starts again at 1: a new stream owns a new guard
    let mut new_stream = SequenceGuard::new();
    assert_eq!(new_stream.observe(1), SequenceVerdict::Accept);
    assert_eq!(new_stream.observe(2), SequenceVerdict::Accept);
}

#[test]
fn a_sequence_of_zero_is_a_number_like_any_other() {
    let mut guard = SequenceGuard::new();
    assert_eq!(guard.observe(0), SequenceVerdict::Accept);
    assert_eq!(
        guard.observe(0),
        SequenceVerdict::Duplicate,
        "an agent that never numbers its samples sends 0 each time: only the first is taken"
    );
    assert_eq!(guard.observe(1), SequenceVerdict::Accept);
}

// ---------------------------------------------------------------------------------------------
// rule 4: the token bucket (the clock is an argument)
// ---------------------------------------------------------------------------------------------

fn at(base: Instant, ms: u64) -> Instant {
    base + Duration::from_millis(ms)
}

#[test]
fn the_documented_constants() {
    assert_eq!(RATE_PER_SECOND, 5, "sustained samples per second");
    assert_eq!(BURST, 30, "burst");
    const {
        // the real agent sends 1 sample a second: it must fit with room
        assert!(RATE_PER_SECOND >= 1 && BURST >= RATE_PER_SECOND);
    }
    assert_eq!(LOG_WINDOW, Duration::from_secs(10));
}

#[test]
fn a_full_bucket_lets_a_burst_through_and_then_refuses() {
    let base = Instant::now();
    let mut bucket = TokenBucket::standard(base);
    let taken = (0..300).filter(|_| bucket.try_take(base)).count();
    assert_eq!(
        taken, BURST as usize,
        "300 at one instant: the burst, no more"
    );
    assert!(!bucket.try_take(base));
}

#[test]
fn the_bucket_refills_at_the_sustained_rate() {
    let base = Instant::now();
    let mut bucket = TokenBucket::new(5, 30, base);
    for _ in 0..30 {
        assert!(bucket.try_take(base));
    }
    assert!(!bucket.try_take(base), "empty");
    // 5 per second: one token per 200 ms
    assert!(!bucket.try_take(at(base, 199)), "199 ms: not yet");
    assert!(bucket.try_take(at(base, 200)), "200 ms: one token");
    assert!(!bucket.try_take(at(base, 200)), "and it is spent");
    // one second later: five more, not six
    let later = at(base, 1200);
    let n = (0..20).filter(|_| bucket.try_take(later)).count();
    assert_eq!(n, 5, "one second refills the rate, 5 tokens");
}

#[test]
fn an_idle_bucket_refills_only_up_to_the_burst() {
    let base = Instant::now();
    let mut bucket = TokenBucket::standard(base);
    for _ in 0..30 {
        assert!(bucket.try_take(base));
    }
    // an hour later the bucket is full, not 18 000 tokens deep
    let later = base + Duration::from_secs(3600);
    let n = (0..300).filter(|_| bucket.try_take(later)).count();
    assert_eq!(n, BURST as usize);
}

#[test]
fn the_real_agents_rate_is_never_limited() {
    // one sample a second for two hours
    let base = Instant::now();
    let mut bucket = TokenBucket::standard(base);
    for second in 0..7200 {
        assert!(bucket.try_take(at(base, second * 1000)), "second {second}");
    }
}

#[test]
fn a_steady_flood_gets_the_sustained_rate_plus_the_burst_and_no_more() {
    // 100 samples a second for 10 s: 1000 frames
    let base = Instant::now();
    let mut bucket = TokenBucket::standard(base);
    let taken = (0..1000u64)
        .filter(|i| bucket.try_take(at(base, i * 10)))
        .count();
    // 30 at the start + 5/s over 9.99 s
    assert!(
        (30 + 49..=30 + 50).contains(&taken),
        "burst + 10 s of 5/s, got {taken}"
    );
}

#[test]
fn a_clock_that_goes_backwards_adds_no_tokens() {
    let base = Instant::now();
    let mut bucket = TokenBucket::standard(at(base, 10_000));
    for _ in 0..30 {
        assert!(bucket.try_take(at(base, 10_000)));
    }
    assert!(!bucket.try_take(base), "an earlier instant is no refill");
    assert!(!bucket.try_take(at(base, 5_000)));
    assert!(bucket.try_take(at(base, 10_200)));
}

#[test]
fn fractions_of_a_token_are_kept_between_calls() {
    let base = Instant::now();
    let mut bucket = TokenBucket::new(5, 1, base);
    assert!(bucket.try_take(base));
    // 4 calls 50 ms apart add 200 ms of refill together: one token, not zero
    let results: Vec<bool> = (1..=4).map(|i| bucket.try_take(at(base, i * 50))).collect();
    assert_eq!(results, [false, false, false, true]);
}

#[test]
fn a_bucket_with_no_refill_never_refills() {
    let base = Instant::now();
    let mut bucket = TokenBucket::new(0, 2, base);
    assert!(bucket.try_take(base));
    assert!(bucket.try_take(base));
    assert!(!bucket.try_take(base + Duration::from_secs(86_400)));
}

// ---------------------------------------------------------------------------------------------
// the per-stream state: order of the rules, counters, log window
// ---------------------------------------------------------------------------------------------

#[test]
fn an_accepted_sample_is_filtered_in_place_and_counted() {
    let base = Instant::now();
    let counters = TelemetryIngestCounters::default();
    let mut ingest = StreamIngest::new(base);
    let mut s = sample(
        1,
        vec![
            point("cpu", 1.0),
            point("nan", f64::NAN),
            point("license.days_until_expiry", 9999.0),
            point("mem", 2.0),
        ],
    );
    let (admission, log) = ingest.admit(&mut s, base, &counters);
    assert_eq!(admission, Admission::Accept);
    assert_eq!(keys(&s.metrics), ["cpu", "mem"]);
    assert_eq!(
        counters.stats(),
        TelemetryIngestStats {
            accepted: 1,
            non_finite: 1,
            reserved: 1,
            ..Default::default()
        }
    );
    let log = log.expect("a dropped value is logged at once");
    assert_eq!((log.non_finite, log.reserved), (1, 1));
}

#[test]
fn a_clean_sample_is_not_logged_and_changes_only_the_accepted_count() {
    let base = Instant::now();
    let counters = TelemetryIngestCounters::default();
    let mut ingest = StreamIngest::new(base);
    let mut s = sample(1, vec![point("cpu", 1.0)]);
    let (admission, log) = ingest.admit(&mut s, base, &counters);
    assert_eq!((admission, log), (Admission::Accept, None));
    assert_eq!(counters.accepted.load(Ordering::Relaxed), 1);
    assert_eq!(counters.stats().rate_limited, 0);
}

#[test]
fn duplicates_and_replays_are_dropped_whole_and_counted_apart() {
    let base = Instant::now();
    let counters = TelemetryIngestCounters::default();
    let mut ingest = StreamIngest::new(base);
    let mut verdicts = Vec::new();
    for seq in [5u64, 5, 4, 9, 9, 8, 10] {
        let mut s = sample(seq, vec![point("cpu", 1.0)]);
        verdicts.push(ingest.admit(&mut s, base, &counters).0);
    }
    use Admission::*;
    assert_eq!(
        verdicts,
        [
            Accept, Duplicate, Replayed, Accept, Duplicate, Replayed, Accept
        ]
    );
    assert_eq!(
        counters.stats(),
        TelemetryIngestStats {
            accepted: 3,
            duplicate: 2,
            replayed: 2,
            ..Default::default()
        }
    );
}

#[test]
fn a_dropped_frame_keeps_its_metrics_untouched_and_counts_none_of_them() {
    let base = Instant::now();
    let counters = TelemetryIngestCounters::default();
    let mut ingest = StreamIngest::new(base);
    ingest.admit(&mut sample(5, vec![]), base, &counters);
    let mut replay = sample(
        2,
        vec![
            point("nan", f64::NAN),
            point("license.x", 1.0),
            point("ok", 1.0),
        ],
    );
    assert_eq!(
        ingest.admit(&mut replay, base, &counters).0,
        Admission::Replayed
    );
    assert_eq!(replay.metrics.len(), 3, "the frame is dropped, not edited");
    let stats = counters.stats();
    assert_eq!((stats.non_finite, stats.reserved), (0, 0));
}

#[test]
fn the_rate_is_checked_first_and_a_limited_frame_does_not_move_the_sequence() {
    let base = Instant::now();
    let counters = TelemetryIngestCounters::default();
    let mut ingest = StreamIngest::new(base);
    for seq in 1..=30u64 {
        assert_eq!(
            ingest.admit(&mut sample(seq, vec![]), base, &counters).0,
            Admission::Accept
        );
    }
    // the bucket is empty: even a perfectly good next frame is refused, and a replay is
    // reported as the rate (the rate is the first rule)
    assert_eq!(
        ingest.admit(&mut sample(31, vec![]), base, &counters).0,
        Admission::RateLimited
    );
    assert_eq!(
        ingest.admit(&mut sample(1, vec![]), base, &counters).0,
        Admission::RateLimited
    );
    // 200 ms later one token: 31 is still the next number (the refused 31 did not move it) and
    // is accepted
    assert_eq!(
        ingest
            .admit(&mut sample(31, vec![]), at(base, 200), &counters)
            .0,
        Admission::Accept
    );
    let stats = counters.stats();
    assert_eq!((stats.accepted, stats.rate_limited), (31, 2));
    assert_eq!((stats.duplicate, stats.replayed), (0, 0));
}

#[test]
fn a_flood_is_counted_and_the_log_line_comes_once_per_window_with_the_counts() {
    let base = Instant::now();
    let counters = TelemetryIngestCounters::default();
    let mut ingest = StreamIngest::new(base);
    let mut lines: Vec<(u64, DropSummary)> = Vec::new();
    // 300 frames at one instant, then 300 more 1 s apart in the same 10 s window... then one
    // after the window
    let mut seq = 0u64;
    let mut send = |ingest: &mut StreamIngest, ms: u64| {
        seq += 1;
        let (_, log) = ingest.admit(&mut sample(seq, vec![]), at(base, ms), &counters);
        if let Some(log) = log {
            lines.push((ms, log));
        }
    };
    for _ in 0..300 {
        send(&mut ingest, 0);
    }
    for i in 1..9 {
        for _ in 0..20 {
            send(&mut ingest, i * 1000);
        }
    }
    send(&mut ingest, 10_000);
    for _ in 0..50 {
        send(&mut ingest, 10_001);
    }
    // the first drop writes a line at once (frame 31, at 0 ms); then nothing until the window
    // has passed (10 s): the line at 10 000 ms carries everything dropped in between
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0].0, 0);
    assert_eq!(lines[0].1.rate_limited, 1, "the first drop only");
    assert_eq!(lines[1].0, 10_000);
    assert!(
        lines[1].1.rate_limited > 200,
        "the counts of the whole window are in the second line: {:?}",
        lines[1].1
    );
    // every drop is in the counters whether or not it was logged
    let stats = counters.stats();
    assert_eq!(stats.accepted + stats.rate_limited, 300 + 8 * 20 + 1 + 50);
    assert_eq!(stats.duplicate + stats.replayed + stats.non_finite, 0);
}

#[test]
fn a_stream_that_drops_nothing_never_logs() {
    let base = Instant::now();
    let counters = TelemetryIngestCounters::default();
    let mut ingest = StreamIngest::new(base);
    for seq in 1..=100u64 {
        let (admission, log) = ingest.admit(
            &mut sample(seq, vec![point("a", 1.0)]),
            at(base, seq * 1000),
            &counters,
        );
        assert_eq!((admission, log), (Admission::Accept, None));
    }
}

#[test]
fn two_streams_do_not_share_a_bucket_or_a_sequence() {
    let base = Instant::now();
    let counters = TelemetryIngestCounters::default();
    let mut one = StreamIngest::new(base);
    let mut two = StreamIngest::new(base);
    for seq in 1..=30u64 {
        assert_eq!(
            one.admit(&mut sample(seq, vec![]), base, &counters).0,
            Admission::Accept
        );
    }
    assert_eq!(
        one.admit(&mut sample(31, vec![]), base, &counters).0,
        Admission::RateLimited
    );
    // the other stream is untouched, and may use the same numbers
    assert_eq!(
        two.admit(&mut sample(1, vec![]), base, &counters).0,
        Admission::Accept
    );
}

// ---------------------------------------------------------------------------------------------
// the caps and the shape of the text (the QA follow-up)
// ---------------------------------------------------------------------------------------------

fn labelled(key: &str, labels: &[(&str, &str)], value: f64) -> grpc::MetricPoint {
    grpc::MetricPoint {
        metric_key: key.to_string(),
        labels: labels
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        value,
    }
}

#[test]
fn a_metric_key_with_a_control_character_is_dropped_and_the_valid_ones_stay() {
    let mut metrics = vec![
        point("ok.a", 1.0),
        point("nul\0key", 2.0),
        point("new\nline", 3.0),
        point("tab\tkey", 4.0),
        point("del\u{7f}key", 5.0),
        point("ok.b", 6.0),
    ];
    let report = filter_metrics(&mut metrics);
    assert_eq!(keys(&metrics), ["ok.a", "ok.b"]);
    assert_eq!(report.malformed, 4);
    assert_eq!(report.non_finite + report.reserved + report.over_limit, 0);
}

#[test]
fn a_metric_key_is_limited_in_bytes_not_characters() {
    let at_limit = "k".repeat(MAX_METRIC_KEY_BYTES);
    let too_long = "k".repeat(MAX_METRIC_KEY_BYTES + 1);
    // 128 two-byte characters are 256 bytes: fine; 129 are 258: too long
    let wide_ok = "é".repeat(MAX_METRIC_KEY_BYTES / 2);
    let wide_long = "é".repeat(MAX_METRIC_KEY_BYTES / 2 + 1);
    let mut metrics = vec![
        point(&at_limit, 1.0),
        point(&too_long, 1.0),
        point(&wide_ok, 1.0),
        point(&wide_long, 1.0),
    ];
    let report = filter_metrics(&mut metrics);
    assert_eq!(metrics.len(), 2);
    assert_eq!(metrics[0].metric_key, at_limit);
    assert_eq!(metrics[1].metric_key, wide_ok);
    assert_eq!(report.malformed, 2);
}

#[test]
fn the_label_set_of_a_metric_is_limited_in_count_and_in_length() {
    let with_count = |n: usize| grpc::MetricPoint {
        metric_key: "m".into(),
        labels: (0..n).map(|i| (format!("l{i}"), "v".to_string())).collect(),
        value: 1.0,
    };
    let key_ok = "k".repeat(MAX_LABEL_KEY_BYTES);
    let key_long = "k".repeat(MAX_LABEL_KEY_BYTES + 1);
    let val_ok = "v".repeat(MAX_LABEL_VALUE_BYTES);
    let val_long = "v".repeat(MAX_LABEL_VALUE_BYTES + 1);
    let mut metrics = vec![
        with_count(MAX_LABELS),
        with_count(MAX_LABELS + 1),
        labelled("m", &[(&key_ok, "v")], 1.0),
        labelled("m", &[(&key_long, "v")], 1.0),
        labelled("m", &[("path", &val_ok)], 1.0),
        labelled("m", &[("path", &val_long)], 1.0),
    ];
    let report = filter_metrics(&mut metrics);
    assert_eq!(metrics.len(), 3, "the three at their limit stay");
    assert_eq!(metrics[0].labels.len(), MAX_LABELS);
    assert_eq!(report.malformed, 3);
}

#[test]
fn the_metrics_of_a_sample_are_capped_and_the_first_ones_are_kept() {
    let mut metrics: Vec<grpc::MetricPoint> = (0..MAX_METRICS_PER_SAMPLE + 7)
        .map(|i| point(&format!("m{i}"), 1.0))
        .collect();
    let report = filter_metrics(&mut metrics);
    assert_eq!(metrics.len(), MAX_METRICS_PER_SAMPLE);
    assert_eq!(metrics[0].metric_key, "m0");
    assert_eq!(
        metrics[MAX_METRICS_PER_SAMPLE - 1].metric_key,
        format!("m{}", MAX_METRICS_PER_SAMPLE - 1)
    );
    assert_eq!(report.over_limit, 7);

    // exactly at the cap nothing is dropped, and a dropped (bad) metric does not use the cap up
    let mut at_cap: Vec<grpc::MetricPoint> = (0..MAX_METRICS_PER_SAMPLE)
        .map(|i| point(&format!("m{i}"), 1.0))
        .collect();
    assert_eq!(filter_metrics(&mut at_cap), FilterReport::default());
    let mut with_bad: Vec<grpc::MetricPoint> = (0..MAX_METRICS_PER_SAMPLE)
        .map(|i| point(&format!("m{i}"), 1.0))
        .collect();
    with_bad.extend((0..100).map(|i| point(&format!("bad{i}"), f64::NAN)));
    let report = filter_metrics(&mut with_bad);
    assert_eq!(with_bad.len(), MAX_METRICS_PER_SAMPLE);
    assert_eq!((report.non_finite, report.over_limit), (100, 0));
}

fn many<T: Default>(n: usize) -> Vec<T> {
    (0..n).map(|_| T::default()).collect()
}

#[test]
fn every_list_of_a_sample_is_capped_and_counted() {
    let n = MAX_LIST_ENTRIES + 3;
    let mut s = grpc::TelemetrySample {
        process_groups: many(n),
        process_entries: many(n),
        services: many(n),
        containers: many(n),
        web_stats: many(n),
        stream_web: many(n),
        ..Default::default()
    };
    let report = filter_lists(&mut s);
    assert_eq!(s.process_groups.len(), MAX_LIST_ENTRIES);
    assert_eq!(s.process_entries.len(), MAX_LIST_ENTRIES);
    assert_eq!(s.services.len(), MAX_LIST_ENTRIES);
    assert_eq!(s.containers.len(), MAX_LIST_ENTRIES);
    assert_eq!(s.web_stats.len(), MAX_LIST_ENTRIES);
    assert_eq!(s.stream_web.len(), MAX_LIST_ENTRIES);
    assert_eq!(report.over_limit, 6 * 3);
    assert_eq!(report.non_finite + report.malformed + report.reserved, 0);
}

#[test]
fn an_entry_with_a_non_finite_number_is_dropped_whole_and_the_others_stay() {
    let mut s = grpc::TelemetrySample {
        process_entries: vec![
            grpc::ProcessEntry {
                pid: 1,
                ..Default::default()
            },
            grpc::ProcessEntry {
                pid: 2,
                cpu_pct: f64::NAN,
                ..Default::default()
            },
            grpc::ProcessEntry {
                pid: 3,
                write_bytes_sec: f64::NEG_INFINITY,
                ..Default::default()
            },
        ],
        containers: vec![
            grpc::ContainerInfo {
                name: "good".into(),
                ..Default::default()
            },
            grpc::ContainerInfo {
                name: "bad".into(),
                memory_limit_mib: f64::INFINITY,
                ..Default::default()
            },
        ],
        web_stats: vec![
            grpc::WebStatsEntry {
                vhost: "good".into(),
                ..Default::default()
            },
            grpc::WebStatsEntry {
                vhost: "bad".into(),
                avg_response_time_ms: f64::NAN,
                ..Default::default()
            },
            grpc::WebStatsEntry {
                vhost: "bad-url".into(),
                top_by_time: vec![grpc::WebTopUrl {
                    avg_time_ms: f64::INFINITY,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        stream_web: vec![
            grpc::StreamWebEntry {
                container_key: "good".into(),
                ..Default::default()
            },
            grpc::StreamWebEntry {
                container_key: "bad".into(),
                worst_error_rate_pct: f64::NAN,
                ..Default::default()
            },
            grpc::StreamWebEntry {
                container_key: "bad-ip".into(),
                top_offenders: vec![grpc::WebOffenderIp {
                    error_rate_pct: f64::NAN,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let report = filter_lists(&mut s);
    assert_eq!(
        s.process_entries.iter().map(|p| p.pid).collect::<Vec<_>>(),
        [1]
    );
    assert_eq!(s.containers.len(), 1);
    assert_eq!(s.containers[0].name, "good");
    assert_eq!(s.web_stats.len(), 1);
    assert_eq!(s.web_stats[0].vhost, "good");
    assert_eq!(s.stream_web.len(), 1);
    assert_eq!(s.stream_web[0].container_key, "good");
    assert_eq!(report.non_finite, 2 + 1 + 2 + 2);
}

#[test]
fn a_process_group_loses_its_bad_metrics_and_is_itself_dropped_for_a_bad_id_or_labels() {
    let group = |id: &str, metrics: Vec<grpc::MetricPoint>| grpc::ProcessGroupSample {
        group_id: id.to_string(),
        metrics,
        ..Default::default()
    };
    let mut bad_labels = group("labels", vec![]);
    bad_labels
        .labels
        .insert("exe".into(), "x".repeat(MAX_LABEL_VALUE_BYTES + 1));
    let mut s = grpc::TelemetrySample {
        process_groups: vec![
            group(
                "keep",
                vec![
                    point("cpu", 1.0),
                    point("nan", f64::NAN),
                    point("nul\0", 2.0),
                    point("rss", 3.0),
                ],
            ),
            group(&"g".repeat(MAX_GROUP_ID_BYTES + 1), vec![point("cpu", 1.0)]),
            bad_labels,
            group(
                "wide",
                (0..MAX_METRICS_PER_GROUP + 4)
                    .map(|i| point(&format!("m{i}"), 1.0))
                    .collect(),
            ),
        ],
        ..Default::default()
    };
    let report = filter_lists(&mut s);
    let ids: Vec<&str> = s
        .process_groups
        .iter()
        .map(|g| g.group_id.as_str())
        .collect();
    assert_eq!(ids, ["keep", "wide"]);
    assert_eq!(keys(&s.process_groups[0].metrics), ["cpu", "rss"]);
    assert_eq!(s.process_groups[1].metrics.len(), MAX_METRICS_PER_GROUP);
    assert_eq!(report.non_finite, 1);
    assert_eq!(report.malformed, 1 + 2);
    assert_eq!(report.over_limit, 4);
}

#[test]
fn the_largest_realistic_host_is_not_touched() {
    // 512 cores x 4 metrics, 300 mounts, 500 virtual hosts x 7 web metrics with labels, a
    // certificate metric with the longest labels the agent sends; 100 process groups of 8
    // metrics, 2 000 process entries (the agent's own cap), 1 000 containers, 1 500 services,
    // 300 web statistics entries.
    let mut metrics = Vec::new();
    for core in 0..512 {
        for k in ["cpu.user", "cpu.system", "cpu.idle", "cpu.iowait"] {
            metrics.push(labelled(k, &[("core", &core.to_string())], 1.5));
        }
    }
    for i in 0..300 {
        metrics.push(labelled(
            "fs.used_pct",
            &[("mount", &format!("/mnt/{i}"))],
            40.0,
        ));
    }
    for vh in 0..500 {
        for k in [
            "web.requests_per_min",
            "web.2xx_per_min",
            "web.3xx_per_min",
            "web.4xx_per_min",
            "web.5xx_per_min",
            "web.error_rate_pct",
            "web.requests_per_sec",
        ] {
            metrics.push(labelled(
                k,
                &[
                    ("vhost", &format!("site{vh}.example.com")),
                    ("server", "nginx"),
                ],
                2.0,
            ));
        }
    }
    metrics.push(labelled(
        "ssl.days_left",
        &[
            ("path", &"p".repeat(MAX_LABEL_VALUE_BYTES)),
            ("subject", &"s".repeat(512)),
            ("issuer", &"i".repeat(512)),
            ("serial", "00"),
            ("not_before", "2026-01-01"),
            ("not_after", "2027-01-01"),
            ("vhost", "a.example.com"),
            ("source", "scan"),
        ],
        90.0,
    ));
    assert!(metrics.len() < MAX_METRICS_PER_SAMPLE, "{}", metrics.len());
    let mut s = grpc::TelemetrySample {
        seq: 1,
        metrics,
        process_groups: (0..100)
            .map(|i| grpc::ProcessGroupSample {
                group_id: format!("systemd:unit{i}.service"),
                metrics: (0..8).map(|k| point(&format!("proc.m{k}"), 1.0)).collect(),
                ..Default::default()
            })
            .collect(),
        process_entries: many(2000),
        containers: many(1000),
        services: many(1500),
        web_stats: many(300),
        ..Default::default()
    };
    let before = s.clone();
    let mut report = filter_metrics(&mut s.metrics);
    report.add(filter_lists(&mut s));
    assert_eq!(report, FilterReport::default());
    assert_eq!(
        s, before,
        "nothing of a real host's sample is dropped or changed"
    );
}

#[test]
fn an_accepted_sample_counts_the_malformed_and_over_limit_entries_and_logs_them_as_numbers() {
    let base = Instant::now();
    let counters = TelemetryIngestCounters::default();
    let mut ingest = StreamIngest::new(base);
    let mut s = sample(1, vec![point("ok", 1.0), point("bad\0key", 1.0)]);
    s.containers = many(MAX_LIST_ENTRIES + 2);
    let (admission, log) = ingest.admit(&mut s, base, &counters);
    assert_eq!(admission, Admission::Accept);
    assert_eq!(s.containers.len(), MAX_LIST_ENTRIES);
    assert_eq!(
        counters.stats(),
        TelemetryIngestStats {
            accepted: 1,
            malformed: 1,
            over_limit: 2,
            ..Default::default()
        }
    );
    let log = log.expect("a drop is logged at once");
    assert_eq!((log.malformed, log.over_limit), (1, 2));
}

#[test]
fn the_metrics_of_a_sample_are_limited_to_what_one_nats_message_can_carry() {
    // 300 metrics, each with a 4 000 byte label: about 1.2 MB as JSON, over the 1 MiB a NATS
    // server takes by default. The first ones that fit the budget are kept.
    let big = "v".repeat(4_000);
    let mut metrics: Vec<grpc::MetricPoint> = (0..300)
        .map(|i| labelled(&format!("big.{i}"), &[("path", &big)], 1.0))
        .collect();
    let report = filter_metrics(&mut metrics);
    let kept = metrics.len();
    assert!(
        (150..300).contains(&kept),
        "about 900 KB of 4 KB metrics: {kept}"
    );
    assert_eq!(report.over_limit, 300 - kept as u64);
    assert_eq!(metrics[0].metric_key, "big.0");
    assert_eq!(metrics[kept - 1].metric_key, format!("big.{}", kept - 1));
    // what is kept really serialises under the NATS limit, with the envelope and a licence metric
    let json = serde_json::json!({
        "server_id": "00000000-0000-0000-0000-000000000000",
        "session_id": "s".repeat(MAX_SESSION_ID_BYTES),
        "seq": u64::MAX,
        "metrics": metrics
            .iter()
            .map(|m| serde_json::json!({
                "metric_key": m.metric_key,
                "labels": m.labels,
                "value": f64::MIN_POSITIVE,
            }))
            .collect::<Vec<_>>(),
    });
    let len = serde_json::to_vec(&json).unwrap().len();
    assert!(len < 1_048_576 - 1_000, "{len} bytes");
}

#[test]
fn over_the_budget_the_web_metrics_are_cut_and_the_system_metrics_survive() {
    // The agent collects cpu, memory, network, disk, filesystem and certificates first and
    // appends the web metrics last (`collect_telemetry_sample`), and the cut keeps the FIRST
    // metrics that fit: so a host with thousands of virtual hosts loses web metrics, never the
    // system ones the default alert rules read.
    let mut metrics = vec![
        point("cpu.total", 12.5),
        point("mem.used_pct", 40.0),
        labelled("fs.used_pct", &[("mount", "/")], 55.0),
    ];
    let vhost = "h".repeat(150);
    for vh in 0..1_200 {
        for k in [
            "web.requests_per_min",
            "web.2xx_per_min",
            "web.error_rate_pct",
        ] {
            metrics.push(labelled(k, &[("vhost", &format!("{vh}{vhost}"))], 2.0));
        }
    }
    let total = metrics.len();
    let report = filter_metrics(&mut metrics);
    assert!(report.over_limit > 0, "the web metrics are over the budget");
    assert_eq!(metrics.len() as u64 + report.over_limit, total as u64);
    assert_eq!(
        keys(&metrics)[..3],
        ["cpu.total", "mem.used_pct", "fs.used_pct"]
    );
    assert!(
        metrics.len() > 3
            && metrics
                .iter()
                .skip(3)
                .all(|m| m.metric_key.starts_with("web."))
    );
}

#[test]
fn escapes_count_as_the_bytes_they_take_in_json() {
    assert_eq!(json_len("abc"), 3);
    assert_eq!(json_len("a\"b\\c"), 7);
    assert_eq!(json_len("\u{1}"), 6);
    assert_eq!(json_len("é"), 2);
    // a label full of quotes costs double, so fewer of them fit
    let quotes = "\"".repeat(4_000);
    let plain = "x".repeat(4_000);
    let mut q: Vec<grpc::MetricPoint> = (0..300)
        .map(|i| labelled(&format!("q{i}"), &[("l", &quotes)], 1.0))
        .collect();
    let mut p: Vec<grpc::MetricPoint> = (0..300)
        .map(|i| labelled(&format!("q{i}"), &[("l", &plain)], 1.0))
        .collect();
    filter_metrics(&mut q);
    filter_metrics(&mut p);
    assert!(q.len() < p.len());
}

#[test]
fn a_session_id_over_the_limit_drops_the_frame_without_moving_the_sequence() {
    let base = Instant::now();
    let counters = TelemetryIngestCounters::default();
    let mut ingest = StreamIngest::new(base);
    let mut long = sample(5, vec![point("a", 1.0)]);
    long.session_id = "s".repeat(MAX_SESSION_ID_BYTES + 1);
    let (admission, log) = ingest.admit(&mut long, base, &counters);
    assert_eq!(admission, Admission::Malformed);
    assert_eq!(log.expect("logged").malformed, 1);
    assert_eq!(long.metrics.len(), 1, "a dropped frame is left untouched");
    // the same number is still accepted: the dropped frame did not move the expectation
    let mut fine = sample(5, vec![point("a", 1.0)]);
    fine.session_id = "s".repeat(MAX_SESSION_ID_BYTES);
    assert_eq!(
        ingest.admit(&mut fine, base, &counters).0,
        Admission::Accept
    );
}

#[test]
fn unicode_whitespace_around_a_reserved_name_is_trimmed_and_a_zero_width_prefix_is_a_different_name()
 {
    // Unicode white space (no-break space, ideographic space, em space) is trimmed like ASCII
    for key in ["\u{a0}license.x", "\u{3000}LICENSE.x\u{2003}"] {
        assert!(is_reserved_metric_key(key), "{key:?}");
    }
    // a zero-width space and a BOM are not white space: the name differs from the licence's, no
    // rule or the evaluator reads it as `license.*` (rules compare the key exactly), so it passes
    for key in [
        "\u{200b}license.days_until_expiry",
        "license\u{200b}.days_until_expiry",
        "\u{feff}license.x",
    ] {
        assert!(!is_reserved_metric_key(key), "{key:?}");
    }
}

// under the default `max_payload` of a NATS server (1 MiB), with room for the envelope
const _: () = assert!(NATS_METRICS_BUDGET_BYTES + 100_000 < 1_048_576);

#[test]
fn the_documented_caps() {
    // The numbers of the module documentation and of TESTING.md: a change of one is a decision,
    // made here and there together.
    assert_eq!(MAX_METRICS_PER_SAMPLE, 10_000);
    assert_eq!(NATS_METRICS_BUDGET_BYTES, 900_000);
    assert_eq!(MAX_LIST_ENTRIES, 5_000);
    assert_eq!(MAX_METRICS_PER_GROUP, 100);
    assert_eq!(MAX_METRIC_KEY_BYTES, 256);
    assert_eq!(MAX_LABELS, 32);
    assert_eq!(MAX_LABEL_KEY_BYTES, 128);
    assert_eq!(MAX_LABEL_VALUE_BYTES, 4_096);
    assert_eq!(MAX_GROUP_ID_BYTES, 1_024);
    assert_eq!(MAX_SESSION_ID_BYTES, 256);
}
