use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use crate::testing::{
    InMemoryBus, ManualClock, block_on, join2, port_contract_event_bus,
    port_contract_event_bus_timeout, yield_now,
};
use crate::{BusError, EventBus, Subject, SubjectPattern};

fn subject(text: &str) -> Subject {
    Subject::new(text).unwrap()
}

fn pattern(text: &str) -> SubjectPattern {
    SubjectPattern::new(text).unwrap()
}

#[test]
fn the_double_passes_the_event_bus_contract() {
    let bus = InMemoryBus::new();
    block_on(port_contract_event_bus(&bus, "contract.t1"));
}

#[test]
fn a_publish_with_no_subscriber_is_recorded_and_succeeds() {
    let bus = InMemoryBus::new();
    block_on(bus.publish(&subject("a.b"), Bytes::from_static(b"x"))).unwrap();
    let published = bus.published();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].subject.as_str(), "a.b");
    assert_eq!(published[0].reply, None);
    assert_eq!(bus.published_on(&pattern("a.*")).len(), 1);
    assert!(bus.published_on(&pattern("z.*")).is_empty());
}

#[test]
fn a_request_with_a_responder_that_stays_silent_times_out_when_the_test_says_so() {
    let bus = InMemoryBus::new();
    block_on(async {
        let mut silent = bus.subscribe(&pattern("rpc")).await.unwrap();
        let rpc = subject("rpc");
        let ask = bus.request(&rpc, Bytes::from_static(b"?"), Duration::from_secs(30));
        let watcher = async {
            // the responder sees the request and never answers; the test then expires it
            let seen = silent.next().await.unwrap();
            assert!(seen.reply.is_some());
            assert_eq!(bus.pending_requests(), 1);
            assert_eq!(bus.expire_requests(), 1);
        };
        let (result, ()) = join2(ask, watcher).await;
        assert_eq!(result, Err(BusError::Timeout));
    });
    assert_eq!(
        bus.pending_requests(),
        0,
        "a finished request leaves nothing behind"
    );
    assert_eq!(bus.request_timeouts(), vec![Duration::from_secs(30)]);
}

#[test]
fn the_first_reply_wins_and_the_inbox_is_removed() {
    let bus = InMemoryBus::new();
    block_on(async {
        let mut responder = bus.subscribe(&pattern("rpc")).await.unwrap();
        let rpc = subject("rpc");
        let ask = bus.request(&rpc, Bytes::new(), Duration::from_secs(1));
        let answer = async {
            let request = responder.next().await.unwrap();
            let reply = request.reply.unwrap();
            bus.publish(&reply, Bytes::from_static(b"first"))
                .await
                .unwrap();
            // a second reply to a finished request is just a message to a subject nobody holds
            bus.publish(&reply, Bytes::from_static(b"second"))
                .await
                .unwrap();
        };
        let (result, ()) = join2(ask, answer).await;
        assert_eq!(result.unwrap().as_ref(), b"first");
        assert_eq!(bus.subscriber_count(), 1, "only the responder is left");
    });
}

#[test]
fn dropping_a_subscription_removes_it() {
    let bus = InMemoryBus::new();
    let sub = block_on(bus.subscribe(&pattern("a.>"))).unwrap();
    assert_eq!(bus.subscriber_count(), 1);
    drop(sub);
    assert_eq!(bus.subscriber_count(), 0);
    // and a request now finds nobody
    let result = block_on(bus.request(&subject("a.b"), Bytes::new(), Duration::from_secs(1)));
    assert_eq!(result, Err(BusError::NoResponders));
}

#[test]
fn a_down_bus_fails_every_call_and_ends_the_subscriptions() {
    let bus = InMemoryBus::new();
    block_on(async {
        let mut sub = bus.subscribe(&pattern("a.>")).await.unwrap();
        bus.set_down(Some("connection refused"));
        assert!(
            sub.next().await.is_none(),
            "the subscription ends with the bus"
        );
        let down = BusError::Down("connection refused".to_string());
        assert_eq!(
            bus.publish(&subject("a.b"), Bytes::new()).await,
            Err(down.clone())
        );
        assert_eq!(
            bus.request(&subject("a.b"), Bytes::new(), Duration::from_secs(1))
                .await,
            Err(down.clone())
        );
        assert_eq!(bus.subscribe(&pattern("a.>")).await.err(), Some(down));
        bus.set_down(None);
        bus.publish(&subject("a.b"), Bytes::new()).await.unwrap();
    });
}

#[test]
fn a_request_in_flight_when_the_bus_goes_down_loses_its_reply() {
    let bus = InMemoryBus::new();
    block_on(async {
        let mut responder = bus.subscribe(&pattern("rpc")).await.unwrap();
        let rpc = subject("rpc");
        let ask = bus.request(&rpc, Bytes::new(), Duration::from_secs(1));
        let cut = async {
            responder.next().await.unwrap();
            bus.set_down(Some("gone"));
        };
        let (result, ()) = join2(ask, cut).await;
        assert_eq!(result, Err(BusError::ReplyLost));
    });
}

#[test]
fn unsubscribe_stops_delivery_and_is_repeatable() {
    let bus = InMemoryBus::new();
    block_on(async {
        let mut sub = bus.subscribe(&pattern("a")).await.unwrap();
        bus.publish(&subject("a"), Bytes::from_static(b"1"))
            .await
            .unwrap();
        sub.unsubscribe().await.unwrap();
        // what was queued before is still readable, then the end
        assert_eq!(sub.next().await.unwrap().payload.as_ref(), b"1");
        assert!(sub.next().await.is_none());
        bus.publish(&subject("a"), Bytes::from_static(b"2"))
            .await
            .unwrap();
        assert!(
            sub.next().await.is_none(),
            "nothing arrives after unsubscribe"
        );
        sub.unsubscribe().await.unwrap();
    });
    assert_eq!(bus.subscriber_count(), 0);
}

#[test]
fn bus_errors_read_as_text() {
    assert_eq!(BusError::NoResponders.to_string(), "no responders");
    assert_eq!(BusError::Down("x".to_string()).to_string(), "bus down: x");
    assert_eq!(
        BusError::NotConfigured.to_string(),
        "no event bus is configured"
    );
}

#[test]
fn a_payload_over_the_servers_limit_reads_as_text_and_is_not_any_other_failure() {
    let error = BusError::PayloadTooLarge("1048577 bytes".to_string());
    assert_eq!(error.to_string(), "payload too large: 1048577 bytes");
    assert_ne!(error, BusError::PublishFailed("1048577 bytes".to_string()));
}

/// A `wait` for the contract suites: moves the clock and times the due requests out (what the real bus does with its timer).
fn clock_wait<'a>(
    clock: &'a ManualClock,
    bus: &'a InMemoryBus,
) -> impl Fn(Duration) -> Pin<Box<dyn Future<Output = ()>>> + 'a {
    move |d: Duration| {
        clock.advance_seconds(i64::try_from(d.as_secs()).unwrap());
        bus.expire_due_requests();
        Box::pin(async {})
    }
}

#[test]
fn the_double_passes_the_request_timeout_contract_on_its_clock() {
    let clock = Arc::new(ManualClock::at_unix(1_800_000_000));
    let bus = InMemoryBus::with_clock(clock.clone());
    let wait = clock_wait(&clock, &bus);
    block_on(port_contract_event_bus_timeout(
        &bus,
        "contract.timeout",
        &wait,
    ));
    assert_eq!(
        bus.pending_requests(),
        0,
        "a timed out request leaves nothing behind"
    );
}

#[test]
fn a_request_times_out_when_the_clock_reaches_its_deadline_and_not_before() {
    let clock = Arc::new(ManualClock::at_unix(1_800_000_000));
    let bus = InMemoryBus::with_clock(clock.clone());
    block_on(async {
        let _responder = bus.subscribe(&pattern("t.silent")).await.unwrap();
        let silent = subject("t.silent");
        let ask = bus.request(&silent, Bytes::new(), Duration::from_millis(1500));
        let time = async {
            yield_now().await;
            assert_eq!(bus.pending_requests(), 1);
            clock.advance_seconds(1);
            assert_eq!(
                bus.expire_due_requests(),
                0,
                "1 s of 1.5 s (rounded up to 2 s)"
            );
            clock.advance_seconds(1);
            assert_eq!(bus.expire_due_requests(), 1, "at the deadline itself");
        };
        let (reply, ()) = join2(ask, time).await;
        assert_eq!(reply, Err(BusError::Timeout));
        assert_eq!(bus.pending_requests(), 0);
        assert_eq!(bus.expire_due_requests(), 0, "nothing left to expire");
    });
}

#[test]
fn a_bus_with_no_clock_never_times_a_request_out_by_itself_and_a_huge_timeout_does_not_panic() {
    let bus = InMemoryBus::new();
    assert_eq!(bus.expire_due_requests(), 0);
    let clock = Arc::new(ManualClock::at_unix(1_800_000_000));
    let timed = InMemoryBus::with_clock(clock.clone());
    block_on(async {
        let _responder = timed.subscribe(&pattern("t.silent")).await.unwrap();
        let silent = subject("t.silent");
        let ask = timed.request(&silent, Bytes::new(), Duration::MAX);
        let time = async {
            yield_now().await;
            clock.advance_seconds(365 * 24 * 3600);
            assert_eq!(timed.expire_due_requests(), 0, "a century has not passed");
            assert_eq!(timed.expire_requests(), 1);
        };
        let (reply, ()) = join2(ask, time).await;
        assert_eq!(reply, Err(BusError::Timeout));
    });
}
