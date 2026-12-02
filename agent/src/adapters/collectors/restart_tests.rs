//! VEZHA-208 S1b, the restart race of the background collectors (finding F-1 of the S1 QA, measured
//! there as 6 probe calls in 25 s where 3 are expected): a collector that is switched on, off and on
//! again within the sleep of its worker used to keep ONE run flag for its whole life, so the old worker
//! woke to a flag that was `true` again and went on beside the new one, for good.
//!
//! The test written first (red on the unchanged code, `77fb4eba` plus the `with_refresh` constructor
//! that lets a test run the worker at a short period) lets the worker of the services collector
//! run at 200 ms, restarts it inside the sleep and names the threads that ask the probe once the old
//! worker has had time to wake: one thread must be left, not two.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::ServiceCollector;
use crate::ports::collector::Collector;
use crate::ports::doubles::ScriptedProbe;

const REFRESH: Duration = Duration::from_millis(200);

/// The threads that asked the probe at or after `since`.
fn askers(probe: &ScriptedProbe, since: Instant) -> HashSet<std::thread::ThreadId> {
    probe
        .service_calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(at, _)| *at >= since)
        .map(|(_, id)| *id)
        .collect()
}

fn calls(probe: &ScriptedProbe) -> usize {
    probe.service_calls.lock().unwrap().len()
}

#[test]
fn a_restart_within_the_sleep_of_the_worker_leaves_one_worker_not_two() {
    let probe = Arc::new(ScriptedProbe::default());
    let collector = ServiceCollector::with_refresh(probe.clone(), REFRESH);
    collector.on_enable();
    std::thread::sleep(Duration::from_millis(60)); // the first worker asked once and sleeps
    collector.on_disable();
    collector.on_enable(); // a viewer left and another arrived inside the sleep

    // the old worker wakes at 200 ms after its start; look from 120 ms after the restart to the
    // 700 ms mark: both workers (if there are two) have asked at least once in that window
    std::thread::sleep(Duration::from_millis(120));
    let from = Instant::now();
    std::thread::sleep(Duration::from_millis(580));
    let threads = askers(&probe, from);
    collector.on_disable();
    assert_eq!(
        threads.len(),
        1,
        "{} workers asked the probe after the restart",
        threads.len()
    );
}

/// Without a restart one worker asks about every period: the guard against the fix that stops the
/// worker altogether (it would pass the test above).
#[test]
fn a_worker_that_was_not_restarted_keeps_asking_every_period() {
    let probe = Arc::new(ScriptedProbe::default());
    let collector = ServiceCollector::with_refresh(probe.clone(), REFRESH);
    collector.on_enable();
    std::thread::sleep(Duration::from_millis(900));
    collector.on_disable();
    let n = calls(&probe);
    // t = 0, 200, 400, 600, 800 ms: five calls (a stalled machine asks fewer, never more)
    assert!(
        (3..=5).contains(&n),
        "{n} calls in 900 ms at a 200 ms period"
    );
}

/// After a restart the new worker asks, and it asks again every period (it is not the stale one).
#[test]
fn the_worker_after_a_restart_is_alive_and_the_stale_one_is_gone() {
    let probe = Arc::new(ScriptedProbe::default());
    let collector = ServiceCollector::with_refresh(probe.clone(), REFRESH);
    collector.on_enable();
    std::thread::sleep(Duration::from_millis(60));
    collector.on_disable();
    collector.on_enable();
    let restarted = Instant::now();
    std::thread::sleep(Duration::from_millis(1000));
    collector.on_disable();
    let late = askers(&probe, restarted + Duration::from_millis(300));
    assert_eq!(late.len(), 1, "one asker after the old worker's wake-up");
    // and it kept asking: at least two calls after 300 ms (t = 200 and 400 ms of the new worker, and so on)
    let n = probe
        .service_calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(at, _)| *at >= restarted + Duration::from_millis(300))
        .count();
    assert!(n >= 2, "{n} calls of the new worker after 300 ms");
}

// ── the run control itself (run.rs) ─────────────────────────────────────────────────────────────

use super::run::{clear, finish, store, RunControl};
use std::sync::Mutex;

#[test]
fn a_run_starts_once_and_a_restart_gets_a_fresh_flag() {
    let control = RunControl::new();
    assert!(!control.is_running());
    let first = control.start().expect("the first start begins a run");
    assert!(
        control.start().is_none(),
        "a second start while running begins nothing"
    );
    assert!(first.alive() && !first.superseded());

    assert!(control.stop(|| {}), "a run was going");
    assert!(!first.alive(), "its flag is down");
    assert!(!control.stop(|| panic!("nothing was going: the after-step must not run")));

    let second = control.start().expect("a restart begins a new run");
    assert!(second.alive(), "the new run has a flag of its own");
    assert!(
        !first.alive(),
        "and the old run's flag stays down: nothing raises it again"
    );
    assert!(first.superseded() && !second.superseded());
}

#[test]
fn a_stopped_worker_cannot_put_its_answer_back_after_the_cache_was_emptied() {
    let control = RunControl::new();
    let cache = Mutex::new(vec![1, 2, 3]);
    let token = control.start().unwrap();
    store(&cache, &token, vec![4]);
    assert_eq!(*cache.lock().unwrap(), vec![4]);
    // the collector is switched off: the flag goes down, then the cache is emptied ...
    control.stop(|| clear(&cache));
    assert!(cache.lock().unwrap().is_empty());
    // ... and the worker, which was in the middle of a slow read, delivers it
    store(&cache, &token, vec![5, 6]);
    assert!(
        cache.lock().unwrap().is_empty(),
        "a stopped run writes nothing"
    );
}

#[test]
fn an_old_worker_on_its_way_out_does_not_empty_what_the_new_worker_wrote() {
    let control = RunControl::new();
    let cache = Mutex::new(Vec::<u32>::new());
    let old = control.start().unwrap();
    control.stop(|| clear(&cache));
    let new = control.start().unwrap();
    store(&cache, &new, vec![7]);
    // the old worker wakes, sees its flag down and leaves
    finish(&cache, &old);
    assert_eq!(*cache.lock().unwrap(), vec![7], "the new run's data stays");
    // the last worker out empties it
    control.stop(|| {});
    finish(&cache, &new);
    assert!(cache.lock().unwrap().is_empty());
}

/// The three collectors with a tokio task or a thread of their own: on, off, on leaves a dead run and a
/// live one, never one flag for both.
#[tokio::test]
async fn the_container_and_process_collectors_restart_on_a_fresh_run_flag() {
    use super::{ContainerCollector, ProcessCollector};

    let containers = ContainerCollector::new();
    containers.on_enable();
    let old = containers.run_token().expect("running");
    containers.on_disable();
    assert!(!old.alive());
    containers.on_enable();
    let new = containers.run_token().expect("running again");
    assert!(new.alive() && !old.alive() && old.superseded());
    containers.on_enable(); // switched on twice: still one run
    assert!(containers.run_token().is_some());
    containers.on_disable();
    assert!(!new.alive());

    let processes = ProcessCollector::new();
    processes.on_enable();
    let old = processes.run_token().expect("running");
    processes.on_disable();
    processes.on_enable();
    let new = processes.run_token().expect("running again");
    assert!(!old.alive() && new.alive() && old.superseded());
    processes.on_disable();
    assert!(!new.alive());
}
