//! VEZHA-36 O1b QA, mutation round 3: closers for the survivors of the backend's plain tier (plant N27b: the slow-consumer series
//! is not refreshed at the scrape).

use std::sync::Arc;

use crate::metrics::{NatsTotals, NatsTotalsSource, VezhaMetrics};

/// Each of the four `vezha_nats_*` series stores ITS OWN total of the adapter at the scrape (`NatsMetrics::refresh`): four different
/// numbers, so a series that is not refreshed (stuck at 0) or that stores another counter's total is a red test. The one test of the
/// dev's that reads the series (`the_counters_of_the_bus_reach_the_scrape_and_only_with_a_nats_bus`) cannot make the slow-consumer
/// total move without a full channel, so it never looks at that series.
#[test]
fn qa_each_nats_series_stores_its_own_total_at_the_scrape() {
    let source: NatsTotalsSource = Arc::new(|| NatsTotals {
        skipped_malformed: 11,
        dropped_unopened: 22,
        slow_consumers: 33,
        publish_dropped_down: 44,
    });
    let metrics = VezhaMetrics::new_with_bus(Default::default(), false, Some(source));
    let before = metrics.encode();
    for series in [
        "vezha_nats_skipped_malformed_total 0",
        "vezha_nats_dropped_unopened_total 0",
        "vezha_nats_slow_consumer_total 0",
        "vezha_nats_publish_dropped_down_total 0",
    ] {
        assert!(before.lines().any(|l| l == series), "{series}: {before}");
    }
    metrics.nats.refresh();
    let after = metrics.encode();
    for series in [
        "vezha_nats_skipped_malformed_total 11",
        "vezha_nats_dropped_unopened_total 22",
        "vezha_nats_slow_consumer_total 33",
        "vezha_nats_publish_dropped_down_total 44",
    ] {
        assert!(after.lines().any(|l| l == series), "{series}: {after}");
    }
}
