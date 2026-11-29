//! VEZHA-36 O2, plain tier: the SAME contract suites the adapter runs (`tests/model_redis.rs` on the in-process server,
//! `tests/real_redis.rs` on a real Redis) run here against the in-memory double of the application crate, on its hand-moved clock. A
//! suite that the double and the adapter read differently is a bug in one of them, so the suites are never copied: they are
//! `vezha_application::testing::port_contract_cache` and `port_contract_cache_expiry`, called from three places.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use vezha_application::testing::{
    Doubles, block_on, port_contract_cache, port_contract_cache_expiry,
};

#[test]
fn the_double_passes_the_cache_contract() {
    let doubles = Doubles::new();
    block_on(port_contract_cache(&*doubles.cache));
}

#[test]
fn the_double_passes_the_expiry_contract_on_its_clock() {
    let doubles = Doubles::new();
    let clock = doubles.clock.clone();
    let wait = move |by: Duration| -> Pin<Box<dyn Future<Output = ()>>> {
        clock.advance_seconds(i64::try_from(by.as_secs()).expect("whole seconds"));
        Box::pin(async {})
    };
    block_on(port_contract_cache_expiry(&*doubles.cache, &wait));
}
