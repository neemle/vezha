//! QA of VEZHA-208 E-CONT-4 F-2 (the warning about a slow list): the edge millisecond by millisecond, the counter across
//! a recovery, the window of 30 cycles when failed lists fall inside it, other budgets, a host without an engine.
//! Paused clock, an in-process engine, no real waiting (tracker item T01). Single-threaded runtime: the log lines are
//! read through a subscriber of this thread.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::time::sleep;

use super::container_sweep::{list_cliff_cycles, Engine, Listing, Sweep, SweepConfig};
use super::container_sweep_tests::{listed, one_shot};

struct Slow {
    list_ms: AtomicU64,
    list_hangs: AtomicBool,
    no_engine: AtomicBool,
}

impl Slow {
    fn new(list_ms: u64) -> Self {
        Self {
            list_ms: AtomicU64::new(list_ms),
            list_hangs: AtomicBool::new(false),
            no_engine: AtomicBool::new(false),
        }
    }
    fn set(&self, ms: u64) {
        self.list_hangs.store(false, Ordering::SeqCst);
        self.list_ms.store(ms, Ordering::SeqCst);
    }
}

impl Engine for Slow {
    async fn list(&self) -> Result<Listing, String> {
        if self.list_hangs.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        sleep(Duration::from_millis(self.list_ms.load(Ordering::SeqCst))).await;
        if self.no_engine.load(Ordering::SeqCst) {
            return Ok(Listing::NoEngine);
        }
        Ok(Listing::Containers(vec![
            listed("c0000secret", "running"),
            listed("c0001secret", "running"),
        ]))
    }

    async fn stats(&self, _id: &str) -> Result<Value, String> {
        sleep(Duration::from_millis(100)).await;
        Ok(one_shot(0, 0, 64))
    }
}

fn config(budget: u64, stats: u64, list: u64) -> SweepConfig {
    SweepConfig::bounded(
        Duration::from_millis(budget),
        6,
        Duration::from_millis(stats),
        Duration::from_millis(list),
    )
}

fn standard() -> Sweep {
    Sweep::new(config(4000, 2000, 4000))
}

#[derive(Clone)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

fn capture_logs() -> (tracing::subscriber::DefaultGuard, LogBuf) {
    // the one global subscriber of the test process first (E-CONT-10: a call site first reached by a thread without a
    // subscriber, while this capture is the only one alive, is cached as "nobody listens"; see docker_econt4_body_tests.rs)
    crate::config::install_global_log_capture();
    let buf = LogBuf(Default::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (tracing::subscriber::set_default(subscriber), buf)
}

/// The counted/not counted decision around 3 000 ms, one millisecond at a time (a fresh sweep for each): 2 995 to 3 000
/// quiet, 3 001 to 3 005 counted and warned.
#[tokio::test(start_paused = true)]
async fn qa4_the_edge_is_exactly_one_millisecond_wide() {
    let (_guard, _log) = capture_logs();
    for ms in 2995..=3005u64 {
        let mut sweep = standard();
        let engine = Slow::new(ms);
        sweep.cycle(&engine).await.expect("an engine");
        let slow = ms > 3000;
        assert_eq!(
            sweep.list_cliff_cycles(),
            u64::from(slow),
            "list of {ms} ms"
        );
        assert_eq!(
            sweep.list_cliff_warnings(),
            u64::from(slow),
            "list of {ms} ms"
        );
    }
}

/// The counter across a recovery: slow, slow, slow, then three fast cycles, then one slow again: 4 counted, one warning
/// (the window of 30 cycles is counted from the first); the engine comes back and the counter does not reset or go back.
#[tokio::test(start_paused = true)]
async fn qa4_the_counter_survives_a_recovery_and_the_window_counts_cycles_not_slow_cycles() {
    let (_guard, log) = capture_logs();
    let mut sweep = standard();
    let engine = Slow::new(3500);
    for _ in 0..3 {
        sweep.cycle(&engine).await.unwrap();
    }
    assert_eq!(
        (sweep.list_cliff_cycles(), sweep.list_cliff_warnings()),
        (3, 1)
    );
    engine.set(50);
    for _ in 0..3 {
        sweep.cycle(&engine).await.unwrap();
    }
    assert_eq!(
        (sweep.list_cliff_cycles(), sweep.list_cliff_warnings()),
        (3, 1),
        "a recovery adds nothing"
    );
    engine.set(3500);
    sweep.cycle(&engine).await.unwrap(); // cycle 7
    assert_eq!(
        (sweep.list_cliff_cycles(), sweep.list_cliff_warnings()),
        (4, 1),
        "6 cycles after the warning: quiet"
    );
    engine.set(50);
    for _ in 0..39 {
        sweep.cycle(&engine).await.unwrap();
    }
    engine.set(3500);
    sweep.cycle(&engine).await.unwrap(); // cycle 47: 46 after the first warning
    assert_eq!(
        (sweep.list_cliff_cycles(), sweep.list_cliff_warnings()),
        (5, 2)
    );
    assert_eq!(
        log.text().matches("container list took more than").count(),
        2
    );
}

/// Failed lists (a hang is cut by the list timeout) are not counted and warn of nothing, but they ARE cycles: a window of
/// 30 cycles that failed lists fall in runs out all the same. Slow at cycle 1, 28 failed, slow at cycle 30: counted, quiet
/// (29 cycles); one more failed, slow at cycle 32 (31 after): warned.
#[tokio::test(start_paused = true)]
async fn qa4_failed_lists_are_not_counted_but_their_cycles_run_the_window() {
    let (_guard, log) = capture_logs();
    let mut sweep = standard();
    let engine = Slow::new(3500);
    sweep.cycle(&engine).await.unwrap(); // 1
    engine.list_hangs.store(true, Ordering::SeqCst);
    for _ in 0..28 {
        sweep.cycle(&engine).await.unwrap(); // 2..=29: the list times out
    }
    assert_eq!(
        (sweep.list_cliff_cycles(), sweep.list_cliff_warnings()),
        (1, 1),
        "timed-out lists are not counted"
    );
    engine.set(3500);
    sweep.cycle(&engine).await.unwrap(); // 30: 29 after the warning
    assert_eq!(
        (sweep.list_cliff_cycles(), sweep.list_cliff_warnings()),
        (2, 1)
    );
    engine.list_hangs.store(true, Ordering::SeqCst);
    sweep.cycle(&engine).await.unwrap(); // 31
    engine.set(3500);
    sweep.cycle(&engine).await.unwrap(); // 32
    assert_eq!(
        (sweep.list_cliff_cycles(), sweep.list_cliff_warnings()),
        (3, 2),
        "31 cycles after the first warning"
    );
    assert_eq!(
        log.text().matches("container list took more than").count(),
        2
    );
}

/// Other bounds, other cliff: a 6 s budget with a 2 s call limit and a 6 s list limit is 5 000 ms; a 4 s budget with a 1 s
/// call limit is 3 500 ms; and a list cannot be slower than its own limit (it fails instead), so a cliff at the list limit
/// never warns.
#[tokio::test(start_paused = true)]
async fn qa4_the_edge_follows_the_configured_bounds() {
    let (_guard, _log) = capture_logs();
    for (budget, stats, list, edge) in [
        (6000, 2000, 6000, 5000u64),
        (4000, 1000, 4000, 3500),
        (5000, 2000, 4000, 4000),
    ] {
        for ms in [edge - 1, edge, edge + 1] {
            let mut sweep = Sweep::new(config(budget, stats, list));
            let engine = Slow::new(ms);
            sweep.cycle(&engine).await.unwrap();
            let expect = u64::from(ms > edge && ms < list);
            assert_eq!(
                sweep.list_cliff_cycles(),
                expect,
                "budget {budget}, call {stats}, list limit {list}: list of {ms} ms"
            );
        }
    }
}

/// A host with no engine is never a slow list, however long the answer takes (nothing is published); and the warning names
/// no container (the ids of the listing are not in the log).
#[tokio::test(start_paused = true)]
async fn qa4_no_engine_is_never_slow_and_the_warning_names_no_container() {
    let (_guard, log) = capture_logs();
    let mut sweep = standard();
    let engine = Slow::new(3900);
    engine.no_engine.store(true, Ordering::SeqCst);
    assert!(sweep.cycle(&engine).await.is_none());
    assert_eq!(sweep.list_cliff_cycles(), 0);
    engine.no_engine.store(false, Ordering::SeqCst);
    let before = list_cliff_cycles();
    sweep.cycle(&engine).await.unwrap();
    assert!(
        list_cliff_cycles() > before,
        "the process-wide counter moved with the sweep"
    );
    let text = log.text();
    assert!(text.contains("container list took more than"), "{text}");
    assert!(
        !text.contains("secret"),
        "no id of the listing in the log: {text}"
    );
}
