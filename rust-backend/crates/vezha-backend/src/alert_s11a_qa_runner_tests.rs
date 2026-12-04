//! VEZHA-208 S11a, QA and TL review: the RUNNER (`ClusterWindows::push`, the function the evaluator calls) against the
//! window of `6be09e6d`, for every key that works today (the one-second keys of the catalog and keys nobody lists),
//! and the policy of the runner for the `app.` namespace (QA of S11a, F-2).
//!
//! The old window is `vezha-domain/src/alerting_window_s11a_qa_old.rs`, the file of `6be09e6d` cut before its test
//! modules, included by path.
#[path = "../../vezha-domain/src/alerting_window_s11a_qa_old.rs"]
#[allow(dead_code, clippy::all)]
mod old_window;

use crate::alert_window::ClusterWindows;
use uuid::Uuid;
use vezha_domain::alerting_catalog::{ALERT_CATALOG, DefaultClass};
use vezha_domain::alerting_window::{Sample, SeriesRef};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// One-second stream with holes, repeats, steps back, restarts at 0 and new sessions.
fn stream(rng: &mut Rng, n: usize) -> Vec<(&'static str, u64, f64)> {
    let sessions = ["a", "b", ""];
    let mut session = sessions[rng.below(3) as usize];
    let mut seq = rng.below(3);
    let mut out = Vec::new();
    for _ in 0..n {
        match rng.below(100) {
            0..=69 => seq = seq.saturating_add(1),
            70..=79 => seq = seq.saturating_add(2 + rng.below(8)),
            80..=84 => {}
            85..=89 => seq = seq.saturating_sub(1 + rng.below(4)),
            90..=92 => seq = 0,
            93..=96 => {
                session = sessions[rng.below(3) as usize];
                seq = rng.below(2);
            }
            _ => seq = u64::MAX - rng.below(2),
        }
        let value = match rng.below(40) {
            0 => f64::NAN,
            1 => f64::INFINITY,
            _ => (rng.below(1000) as f64) / 10.0,
        };
        out.push((session, seq, value));
    }
    out
}

#[test]
fn the_runner_is_the_old_window_for_every_one_second_key_and_every_unlisted_key() {
    let mut keys: Vec<String> = ALERT_CATALOG
        .iter()
        .filter(|r| r.class == DefaultClass::Always)
        .map(|r| r.key.to_string())
        .collect();
    assert_eq!(keys.len(), 44);
    keys.extend(
        [
            "cpu.total",
            "mem.used",
            "load.1m",
            "",
            "x",
            "app",
            "app.",
            "discovery.x.y",
            "APP.x.y",
        ]
        .map(String::from),
    );
    let cluster = Uuid::from_u128(1);
    let server = Uuid::from_u128(2);
    let mut compared = 0u64;
    for (ki, key) in keys.iter().enumerate() {
        for seed in 0..40u64 {
            let mut rng = Rng(0x9E37_79B9 ^ ((seed + 1) * 7919) ^ ((ki as u64 + 1) * 104_729));
            let windows = ClusterWindows::new();
            let mut shard = old_window::Shard::new(20_000, 2_000, 0);
            let items = stream(&mut rng, 300);
            for (i, (session, seq, value)) in items.iter().enumerate() {
                let dim = if i % 7 == 0 { "core=1" } else { "default" };
                let got = windows.push(
                    cluster,
                    &SeriesRef {
                        server_id: server,
                        metric_key: key,
                        dim_hash: dim,
                    },
                    &Sample {
                        value: *value,
                        session_id: session,
                        seq: *seq,
                    },
                    10,
                );
                let want = shard
                    .push(
                        (i as i64) * 1000,
                        &old_window::SeriesRef {
                            server_id: server,
                            metric_key: key,
                            dim_hash: dim,
                        },
                        &old_window::Sample {
                            value: *value,
                            session_id: session,
                            seq: *seq,
                        },
                        10,
                    )
                    .average;
                assert_eq!(
                    got.map(f64::to_bits),
                    want.map(f64::to_bits),
                    "key {key:?} seed {seed} i {i}"
                );
                compared += 1;
            }
            windows.assert_consistent();
        }
    }
    eprintln!(
        "runner differential: {compared} pushes through ClusterWindows::push identical to the old shard"
    );
}

/// The window sizes the runner clamps: 0 and 5000 behave as the old shard with the same clamp in front.
#[test]
fn the_runner_clamps_the_window_as_before() {
    let windows = ClusterWindows::new();
    let (cluster, server) = (Uuid::from_u128(1), Uuid::from_u128(2));
    for size in [0usize, 1, 3, 1024, 1025, 5000, usize::MAX] {
        let mut shard = old_window::Shard::new(20_000, 2_000, 0);
        for seq in 1..40u64 {
            let key = format!("k{size}");
            let got = windows.push(
                cluster,
                &SeriesRef {
                    server_id: server,
                    metric_key: &key,
                    dim_hash: "d",
                },
                &Sample {
                    value: seq as f64,
                    session_id: "s",
                    seq,
                },
                size,
            );
            let want = shard
                .push(
                    0,
                    &old_window::SeriesRef {
                        server_id: server,
                        metric_key: &key,
                        dim_hash: "d",
                    },
                    &old_window::Sample {
                        value: seq as f64,
                        session_id: "s",
                        seq,
                    },
                    size.clamp(1, 1024),
                )
                .average;
            assert_eq!(
                got.map(f64::to_bits),
                want.map(f64::to_bits),
                "size {size} seq {seq}"
            );
        }
    }
}

fn averages_of(key: &str, step: u64, pushes: u64) -> usize {
    let windows = ClusterWindows::new();
    let (cluster, server) = (Uuid::from_u128(1), Uuid::from_u128(2));
    (0..pushes)
        .filter(|i| {
            windows
                .push(
                    cluster,
                    &SeriesRef {
                        server_id: server,
                        metric_key: key,
                        dim_hash: "",
                    },
                    &Sample {
                        value: 1.0,
                        session_id: "s",
                        seq: 10 + i * step,
                    },
                    10,
                )
                .is_some()
        })
        .count()
}

/// QA of S11a, F-2: a declarative collector (`app.<definition>.<metric>`, `interval_secs` 10 by default) was Fixed and a
/// rule on its key never fired; it learns now. Keys of other namespaces that nobody lists stay Fixed.
#[test]
fn the_runner_evaluates_a_declarative_key_at_its_interval() {
    assert_eq!(
        averages_of("app.nginx.requests", 10, 12),
        10,
        "default interval 10"
    );
    assert_eq!(
        averages_of("app.nginx.requests", 5, 12),
        8,
        "5 s: learned in three steps, then complete"
    );
    assert_eq!(averages_of("app.redis.hits", 30, 12), 8, "30 s");
    assert_eq!(
        averages_of("app.x.y", 1, 40),
        36,
        "1 s: learned in three steps"
    );
    // the keys that are not the namespace keep the old rule
    assert_eq!(averages_of("application.x", 10, 12), 0);
    assert_eq!(averages_of("discovery.x.y", 10, 12), 0);
}
