//! The wiring of the cells that `run_stream` shares between the message loop and the telemetry loop
//! (VEZHA-208 S1, finding F-3 of the S0 QA: four plants in these lines survived every test, among
//! them a top-N cell wired to the entry limit). The Welcome becomes the cells in `initial_knobs`, a
//! function of its own now; each cell gets a value no other cell has, so a swapped pair fails.

use std::sync::atomic::Ordering;

use super::super::proto::{IngestMode, MetricConfig, ProcessWatch, Welcome};
use super::{initial_features, initial_knobs, MAX_PROCESS_ENTRIES};

fn welcome(config: Option<MetricConfig>, mode: IngestMode) -> Welcome {
    Welcome {
        ingest_mode: mode as i32,
        metric_config: config,
        ..Default::default()
    }
}

fn config() -> MetricConfig {
    MetricConfig {
        topn_size: 7,
        process_entry_limit: 33,
        watches: vec![
            ProcessWatch {
                watch_id: "w1".into(),
                ..Default::default()
            },
            ProcessWatch {
                watch_id: "w2".into(),
                ..Default::default()
            },
        ],
        favorite_cmdlines: vec!["nginx".into(), "postgres".into(), "redis".into()],
        active_collectors: vec![10, 11],
        ..Default::default()
    }
}

#[test]
fn every_cell_gets_the_value_of_its_own_field_of_the_welcome() {
    let w = welcome(Some(config()), IngestMode::Active);
    let knobs = initial_knobs(&w, 50);
    assert_eq!(knobs.topn.load(Ordering::Relaxed), 7);
    assert_eq!(knobs.entry_limit.load(Ordering::Relaxed), 33);
    assert_eq!(
        knobs.ingest.load(Ordering::Relaxed),
        IngestMode::Active as i32
    );
    let watches: Vec<String> = knobs
        .watches
        .lock()
        .unwrap()
        .iter()
        .map(|w| w.watch_id.clone())
        .collect();
    assert_eq!(watches, vec!["w1", "w2"]);
    assert_eq!(
        *knobs.favorites.lock().unwrap(),
        vec!["nginx", "postgres", "redis"]
    );
    assert_eq!(initial_features(&w), vec![10, 11]);
}

#[test]
fn the_ingest_mode_is_the_one_the_welcome_admitted_the_stream_with() {
    for mode in [IngestMode::Active, IngestMode::Ignore] {
        let knobs = initial_knobs(&welcome(Some(config()), mode), 50);
        assert_eq!(knobs.ingest.load(Ordering::Relaxed), mode as i32);
    }
}

/// No metric config: the agent's own top-N, the default entry limit (200), nothing watched, no
/// favourites and no feature list (= every collector).
#[test]
fn without_a_metric_config_the_cells_hold_the_defaults() {
    let w = welcome(None, IngestMode::Active);
    let knobs = initial_knobs(&w, 50);
    assert_eq!(knobs.topn.load(Ordering::Relaxed), 50);
    assert_eq!(knobs.entry_limit.load(Ordering::Relaxed), 200);
    assert!(knobs.watches.lock().unwrap().is_empty());
    assert!(knobs.favorites.lock().unwrap().is_empty());
    assert!(initial_features(&w).is_empty());
}

/// A zero (or negative) top-N and a zero entry limit mean "use the default"; the limit never goes
/// above the cap.
#[test]
fn a_zero_means_the_default_and_the_entry_limit_has_a_cap() {
    let zero = MetricConfig {
        topn_size: 0,
        process_entry_limit: 0,
        ..config()
    };
    let knobs = initial_knobs(&welcome(Some(zero), IngestMode::Active), 50);
    assert_eq!(knobs.topn.load(Ordering::Relaxed), 50);
    assert_eq!(knobs.entry_limit.load(Ordering::Relaxed), 200);

    let huge = MetricConfig {
        process_entry_limit: 100_000,
        ..config()
    };
    let knobs = initial_knobs(&welcome(Some(huge), IngestMode::Active), 50);
    assert_eq!(
        knobs.entry_limit.load(Ordering::Relaxed),
        MAX_PROCESS_ENTRIES
    );
    assert_eq!(MAX_PROCESS_ENTRIES, 2000);
}

/// The cells are independent: writing one leaves the others alone (they are not one cell cloned).
#[test]
fn the_cells_are_separate() {
    let knobs = initial_knobs(&welcome(Some(config()), IngestMode::Active), 50);
    knobs.topn.store(1, Ordering::Relaxed);
    assert_eq!(knobs.entry_limit.load(Ordering::Relaxed), 33);
    knobs.entry_limit.store(2, Ordering::Relaxed);
    assert_eq!(knobs.topn.load(Ordering::Relaxed), 1);
    knobs
        .ingest
        .store(IngestMode::Ignore as i32, Ordering::Relaxed);
    assert_eq!(knobs.topn.load(Ordering::Relaxed), 1);
    assert_eq!(knobs.entry_limit.load(Ordering::Relaxed), 2);
}
