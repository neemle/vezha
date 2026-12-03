//! VEZHA-208 S1c QA: a probe that runs on the tree of S1b AND on the tree of S1c (it names only what both have:
//! `native_registry`, the real probe, the real scheduler and `sampling::assemble`), so that the same binary
//! source can be built on both and the output compared line by line.
//!
//! `cargo test qa_s1c_dump -- --ignored --nocapture` runs the default registry of a stream for
//! `QA_DUMP_SECS` seconds (default 60) on a one second grid like the sampling loop's, and prints
//!
//! * `QADUMP n=.. pts=.. bytes=.. collect_us=..` for every second: the points of the sample, the size of the
//!   assembled `TelemetrySample` on the wire and what the scheduler's `collect` took;
//! * `QARAN n=.. [ids]` the collectors that ran that second;
//! * `QAID n=.. i=.. key{labels}` every point, in the order the sample has it, and `QAV n=.. i=.. value` its
//!   value on the next line (the values differ between two runs: the identity and the order are what is compared).

use std::sync::Arc;
use std::time::{Duration, Instant};

use prost::Message;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a probe: measures this machine, run by hand"]
async fn qa_s1c_dump() {
    use crate::adapters::platform::HostProbe;
    use crate::adapters::scheduling::MonotonicClock;
    use crate::ports::collector::CollectCtx;
    use crate::ports::scheduler::Scheduler;

    let secs: u64 = std::env::var("QA_DUMP_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60);
    let registry = crate::adapters::collectors::native_registry(Arc::new(HostProbe::native()));
    registry.apply_features(&[]);
    let mut scheduler = Scheduler::new(registry.clone(), Arc::new(MonotonicClock::new()));
    let mut grid = tokio::time::interval(Duration::from_secs(1));
    grid.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    for n in 1..=secs {
        grid.tick().await;
        let started = Instant::now();
        let (samples, report) = scheduler
            .collect(CollectCtx {
                seq: n,
                ..CollectCtx::default()
            })
            .await;
        let took = started.elapsed();
        let ids: Vec<String> = samples
            .metrics
            .iter()
            .map(|p| {
                let mut labels: Vec<String> =
                    p.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
                labels.sort();
                format!("{}{{{}}}", p.metric_key, labels.join(","))
            })
            .collect();
        let values: Vec<f64> = samples.metrics.iter().map(|p| p.value).collect();
        let points = samples.metrics.len();
        let sample = crate::sampling::assemble("qa-server", "qa-session", n, samples);
        println!(
            "QADUMP n={n} pts={points} bytes={} collect_us={}",
            sample.encoded_len(),
            took.as_micros()
        );
        println!("QARAN n={n} {:?}", report.ran);
        if !report.timed_out.is_empty() || !report.failed.is_empty() {
            println!(
                "QAFAULT n={n} timed_out={:?} failed={:?}",
                report.timed_out, report.failed
            );
        }
        for (i, id) in ids.iter().enumerate() {
            println!("QAID n={n} i={i} {id}");
            println!("QAV n={n} i={i} {}", values[i]);
        }
    }
    registry.disable_all();
}
